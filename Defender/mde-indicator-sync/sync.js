#!/usr/bin/env node
'use strict';
/**
 * DugganUSA feed -> Microsoft Defender for Endpoint custom indicators.
 *
 * Runs in YOUR tenant (a scheduled GitHub Action, Azure Function, Automation runbook or cron box). Your Entra
 * credentials never reach DugganUSA; your DugganUSA key is sent only to analytics.dugganusa.com, in a header.
 *
 * DRY RUN BY DEFAULT. Nothing is written to Defender unless you pass --apply.
 *
 *   node sync.js                       # plan only: what would be added, refreshed and removed
 *   node sync.js --apply               # do it
 *   node sync.js --apply --action Block   # opt in to blocking (default is Audit + alert)
 *
 * Configuration (environment only; never put secrets on the command line):
 *   DUGGANUSA_API_KEY        DugganUSA key (free works: one run = 4 feed queries of the 10/day free allowance)
 *   AZURE_TENANT_ID          your Entra tenant id
 *   AZURE_CLIENT_ID          the app registration's client id
 *   AZURE_CLIENT_SECRET      its secret (prefer a Key Vault reference or your CI's secret store)
 *   DUGGANUSA_MIN_CONFIDENCE default 80
 *   DUGGANUSA_MAX_INDICATORS default 5000 (MDE allows 15,000 per tenant in total, shared with your own)
 *   DUGGANUSA_ACTION         Audit (default) | Warn | Block
 *   DUGGANUSA_DAYS           feed window in days, default 7 (curated campaign research is always included)
 *   DUGGANUSA_PROTECTED_DOMAINS  your own domains, comma-separated: never made into indicators, with every
 *                            subdomain. Required for Warn and Block. Major platforms, identity and mail providers,
 *                            CDNs and link rewriters are protected by default (lib.js SAFETY_DOMAINS).
 *
 * Permission: WindowsDefenderATP application permission Ti.ReadWrite (the app sees and manages only the
 * indicators it created). Learn's Delete Indicator page lists only Ti.ReadWrite.All; if removals return 403
 * with Ti.ReadWrite, see README.md.
 */
const lib = require('./lib');

const FEED_BASE = 'https://analytics.dugganusa.com/api/v1/stix-feed';
const MDE_BASE = 'https://api.security.microsoft.com/api';
const TOKEN_SCOPE = 'https://api.securitycenter.microsoft.com/.default';
const IMPORT_BATCH = 500;           // Learn: max 500 per import call
const IMPORT_SPACING_MS = 2100;     // Learn: 30 import calls per minute
const CALL_SPACING_MS = 650;        // Learn: 100 calls per minute for list/delete
const LIST_PAGE = 10000;            // Learn: $top max 10,000

function parseArgs(argv) {
  const a = { apply: false, allowMassDelete: false, action: null, json: false };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--apply') a.apply = true;
    else if (argv[i] === '--allow-mass-delete') a.allowMassDelete = true;
    else if (argv[i] === '--json') a.json = true;
    else if (argv[i] === '--action') a.action = argv[++i];
    else if (argv[i] === '--help' || argv[i] === '-h') a.help = true;
    else throw new Error(`unknown argument: ${argv[i]}`);
  }
  return a;
}

function config(env, args) {
  const need = ['DUGGANUSA_API_KEY', 'AZURE_TENANT_ID', 'AZURE_CLIENT_ID', 'AZURE_CLIENT_SECRET'];
  const missing = need.filter((k) => !env[k]);
  if (missing.length) throw new Error(`missing environment: ${missing.join(', ')}`);
  return {
    feedKey: env.DUGGANUSA_API_KEY,
    tenantId: env.AZURE_TENANT_ID,
    clientId: env.AZURE_CLIENT_ID,
    clientSecret: env.AZURE_CLIENT_SECRET,
    minConfidence: Number(env.DUGGANUSA_MIN_CONFIDENCE || 80),
    maxIndicators: Number(env.DUGGANUSA_MAX_INDICATORS || 5000),
    action: args.action || env.DUGGANUSA_ACTION || 'Audit',
    days: Number(env.DUGGANUSA_DAYS || 7),
    protectedDomains: String(env.DUGGANUSA_PROTECTED_DOMAINS || '').split(',').map((d) => d.trim()).filter(Boolean),
  };
}

async function withRetry(fn, { sleep, tries = 5 }) {
  for (let attempt = 1; ; attempt++) {
    const res = await fn();
    if (res.status !== 429 && res.status < 500) return res;
    if (attempt >= tries) return res;
    const ra = Number(res.headers && res.headers.get && res.headers.get('retry-after'));
    await sleep(Number.isFinite(ra) && ra > 0 ? Math.min(ra, 120) * 1000 : 2000 * attempt);
  }
}

/** Pull the four CSV lanes. A lane that fails is reported, never read as empty. */
async function fetchFeed(cfg, { fetch, sleep }) {
  const lanes = {};
  const failed = [];
  const urls = {
    ips: `${FEED_BASE}/ips.csv?min_confidence=${cfg.minConfidence}&days=${cfg.days}`,
    domains: `${FEED_BASE}/domains.csv?days=${cfg.days}`,
    urls: `${FEED_BASE}/urls.csv?days=${cfg.days}`,
    hashes: `${FEED_BASE}/hashes.csv?days=${cfg.days}`,
  };
  for (const [lane, url] of Object.entries(urls)) {
    const res = await withRetry(() => fetch(url, {
      headers: { Authorization: `Bearer ${cfg.feedKey}`, Accept: 'text/csv', 'User-Agent': 'dugganusa-mde-indicator-sync/1.0' },
    }), { sleep, tries: 2 });
    if (!res.ok) { failed.push(`${lane}=HTTP ${res.status}`); continue; }
    const meta = lib.parseCsvMeta(await res.text());
    const problem = lib.laneProblem(lane, meta);                       // notices, wrong header, empty, nothing usable
    if (problem) { failed.push(`${lane}=${problem}`); continue; }      // a failed lane also turns removals off
    lanes[lane] = meta.rows;
  }
  return { lanes, failed };
}

async function getToken(cfg, { fetch }) {
  const body = new URLSearchParams({
    client_id: cfg.clientId, client_secret: cfg.clientSecret, scope: TOKEN_SCOPE, grant_type: 'client_credentials',
  });
  const res = await fetch(`https://login.microsoftonline.com/${encodeURIComponent(cfg.tenantId)}/oauth2/v2.0/token`, {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body,
  });
  if (!res.ok) throw new Error(`Entra token request failed: HTTP ${res.status}`);
  const j = await res.json();
  if (!j.access_token) throw new Error('Entra token response had no access_token');
  return j.access_token;
}

async function listOwned(cfg, token, { fetch, sleep }) {
  const out = [];
  const filter = encodeURIComponent(`createdBy eq '${cfg.clientId}'`);
  for (let skip = 0; ; skip += LIST_PAGE) {
    const res = await withRetry(() => fetch(`${MDE_BASE}/indicators?$filter=${filter}&$top=${LIST_PAGE}&$skip=${skip}`, {
      headers: { Authorization: `Bearer ${token}` },
    }), { sleep });
    if (!res.ok) throw new Error(`List indicators failed: HTTP ${res.status}`);
    const page = (await res.json()).value || [];
    out.push(...page);
    if (page.length < LIST_PAGE) return out;
    await sleep(CALL_SPACING_MS);
  }
}

async function run({ argv = process.argv.slice(2), env = process.env, fetch = globalThis.fetch, sleep, now = Date.now(), log = console.log } = {}) {
  sleep = sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
  const args = parseArgs(argv);
  if (args.help) { log('See the header of sync.js and README.md.'); return { help: true }; }
  const cfg = config(env, args);
  const summary = { mode: args.apply ? 'apply' : 'dry-run', action: cfg.action, startedAt: new Date(now).toISOString() };

  if (args.apply && cfg.action !== 'Audit' && !cfg.protectedDomains.length) {
    summary.result = `refused: --action ${cfg.action} needs DUGGANUSA_PROTECTED_DOMAINS (your own domains and your <tenant>.sharepoint.com, <tenant>-my.sharepoint.com and <tenant>.onmicrosoft.com hosts, comma-separated) so a feed `
      + 'row can never block them. Audit (the default) does not need it.';
    log(JSON.stringify(summary, null, 2));
    return summary;
  }

  const feed = await fetchFeed(cfg, { fetch, sleep });
  summary.feedLanes = Object.fromEntries(Object.entries(feed.lanes).map(([k, v]) => [k, v.length]));
  summary.feedFailures = feed.failed;
  if (!Object.keys(feed.lanes).length) {
    summary.result = 'aborted: no feed lane could be read (check the key, and the 10/day free quota)';
    log(JSON.stringify(summary, null, 2));
    return summary;
  }

  const safety = {};
  const desired = lib.buildDesired(feed.lanes, {
    minConfidence: cfg.minConfidence, maxIndicators: cfg.maxIndicators, action: cfg.action, now,
    customerSet: lib.makeCustomerSet(cfg.protectedDomains), stats: safety,
  });
  summary.safetyListSkipped = safety.safetyListed;
  summary.safetyListSamples = safety.safetySamples;
  const token = await getToken(cfg, { fetch });
  const existing = await listOwned(cfg, token, { fetch, sleep });
  const plan = lib.planReconcile(desired, existing, {
    clientId: cfg.clientId, now, allowDeletes: feed.failed.length === 0, maxDeleteFraction: args.allowMassDelete ? 1 : 0.5,
  });
  Object.assign(summary, {
    desired: desired.length,
    desiredByType: desired.reduce((m, d) => ((m[d.indicatorType] = (m[d.indicatorType] || 0) + 1), m), {}),
    ownedBefore: plan.owned, toImport: plan.toImport.length, unchanged: plan.unchanged, toDelete: plan.toDelete.length,
    refusals: plan.refusals,
  });

  if (args.apply) {
    let imported = 0, importErrors = 0, deleted = 0, deleteErrors = 0;
    const deleteStatuses = {};
    for (const batch of lib.chunk(plan.toImport, IMPORT_BATCH)) {
      const res = await withRetry(() => fetch(`${MDE_BASE}/indicators/import`, {
        method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify(lib.importBody(batch)),
      }), { sleep });
      if (!res.ok) { importErrors += batch.length; } else {
        const j = await res.json().catch(() => ({}));
        const results = Array.isArray(j.value) ? j.value : [];
        const failedHere = results.filter((r) => r && r.isFailed === true).length;
        imported += batch.length - failedHere;
        importErrors += failedHere;
      }
      await sleep(IMPORT_SPACING_MS);
    }
    for (const ind of plan.toDelete) {
      const res = await withRetry(() => fetch(`${MDE_BASE}/indicators/${encodeURIComponent(ind.id)}`, {
        method: 'DELETE', headers: { Authorization: `Bearer ${token}` },
      }), { sleep });
      if (res.status === 204 || res.status === 404) deleted++;
      else { deleteErrors++; deleteStatuses[res.status] = (deleteStatuses[res.status] || 0) + 1; }
      await sleep(CALL_SPACING_MS);
    }
    // Read back: a write is not done until it is read back.
    const after = await listOwned(cfg, token, { fetch, sleep });
    Object.assign(summary, { imported, importErrors, deleted, deleteErrors, deleteStatuses, ownedAfter: after.filter((i) => lib.isOwned(i, cfg.clientId)).length });
    if (deleteStatuses[403]) summary.note = 'Deletes returned 403: grant Ti.ReadWrite.All or remove them in Settings > Endpoints > Indicators (see README).';
  }
  summary.result = args.apply ? 'applied' : 'dry-run: nothing written. Rerun with --apply.';
  log(JSON.stringify(summary, null, 2));
  return summary;
}

if (require.main === module) {
  run().catch((e) => { console.error(`error: ${e.message}`); process.exit(1); });
}

module.exports = { run, parseArgs, config, fetchFeed };
