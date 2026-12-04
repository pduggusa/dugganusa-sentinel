#!/usr/bin/env node
'use strict';
/**
 * Defender -> DugganUSA hit reporter. OPT-IN, OFF BY DEFAULT.
 *
 * Tells DugganUSA which of its indicators were useful in your tenant: for each Defender alert raised by a
 * DugganUSA custom indicator (or a custom detection that names one), it sends the indicator value, the
 * action (blocked or alerted), the direction and the time. No data about your environment is sent: no
 * device, user, internal address, mail address, file path, alert title or alert id (the alert id is only
 * hashed into an idempotency key). See lib.js for how that is enforced.
 *
 * Run it after mde-indicator-sync (same app registration). Exchange hits are reported by the Exchange
 * TABL sync itself (-ReportHits), because only Exchange Online PowerShell can read that list.
 *
 *   DUGGANUSA_REPORT_HITS=1 node report.js --dry-run   # show exactly what would be sent; send nothing
 *   DUGGANUSA_REPORT_HITS=1 node report.js             # send
 *
 * Without DUGGANUSA_REPORT_HITS=1 it exits at once and makes no network call at all.
 *
 * Configuration (environment only; never on the command line):
 *   DUGGANUSA_API_KEY            your DugganUSA key (hits must be attributable to a registered key)
 *   AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET   the mde-indicator-sync app registration
 *   DUGGANUSA_REPORT_HITS        1 to turn reporting on
 *   DUGGANUSA_HIT_LOOKBACK_HOURS default 26 (run daily; the overlap is deduplicated by event id)
 *   DUGGANUSA_HIT_MAX            default 500 per run (the server takes at most 1000 per request)
 *
 * Permissions on the app: WindowsDefenderATP Ti.ReadWrite (already there for the sync; used here only to
 * list the indicators the app created) and Microsoft Graph SecurityAlert.Read.All (application).
 */
const lib = require('./lib');
const mde = require('../mde-indicator-sync/lib');

const HIT_URL = 'https://analytics.dugganusa.com/api/v1/feed/hit';   // fixed: the key is never sent anywhere else
const MDE_BASE = 'https://api.security.microsoft.com/api';
const GRAPH_BASE = 'https://graph.microsoft.com/v1.0';
const MDE_SCOPE = 'https://api.securitycenter.microsoft.com/.default';
const GRAPH_SCOPE = 'https://graph.microsoft.com/.default';
const LIST_PAGE = 10000;
const MAX_ALERT_PAGES = 20;

function parseArgs(argv) {
  const a = { dryRun: false };
  for (const x of argv) {
    if (x === '--dry-run') a.dryRun = true;
    else if (x === '--help' || x === '-h') a.help = true;
    else throw new Error(`unknown argument: ${x}`);   // no way to pass a key or a URL on the command line
  }
  return a;
}

const enabled = (env) => /^(1|true|yes)$/i.test(String(env.DUGGANUSA_REPORT_HITS || ''));

function config(env) {
  const need = ['DUGGANUSA_API_KEY', 'AZURE_TENANT_ID', 'AZURE_CLIENT_ID', 'AZURE_CLIENT_SECRET'];
  const missing = need.filter((k) => !env[k]);
  if (missing.length) throw new Error(`missing environment: ${missing.join(', ')}`);
  const hours = Number(env.DUGGANUSA_HIT_LOOKBACK_HOURS || 26);
  const max = Number(env.DUGGANUSA_HIT_MAX || 500);
  return {
    feedKey: env.DUGGANUSA_API_KEY, tenantId: env.AZURE_TENANT_ID, clientId: env.AZURE_CLIENT_ID, clientSecret: env.AZURE_CLIENT_SECRET,
    lookbackMs: (Number.isFinite(hours) && hours > 0 && hours <= 24 * 7 ? hours : 26) * 3600000,
    max: Number.isFinite(max) && max > 0 ? Math.min(max, 1000) : 500,
  };
}

async function getToken(cfg, scope, { fetch }) {
  const body = new URLSearchParams({ client_id: cfg.clientId, client_secret: cfg.clientSecret, scope, grant_type: 'client_credentials' });
  const res = await fetch(`https://login.microsoftonline.com/${encodeURIComponent(cfg.tenantId)}/oauth2/v2.0/token`, {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body,
  });
  if (!res.ok) throw new Error(`Entra token request failed: HTTP ${res.status}`);
  const j = await res.json();
  if (!j.access_token) throw new Error('Entra token response had no access_token');
  return j.access_token;
}

async function listOwnedIndicators(cfg, token, { fetch }) {
  const out = [];
  const filter = encodeURIComponent(`createdBy eq '${cfg.clientId}'`);
  for (let skip = 0; ; skip += LIST_PAGE) {
    const res = await fetch(`${MDE_BASE}/indicators?$filter=${filter}&$top=${LIST_PAGE}&$skip=${skip}`, { headers: { Authorization: `Bearer ${token}` } });
    if (!res.ok) throw new Error(`List indicators failed: HTTP ${res.status}`);
    const page = (await res.json()).value || [];
    out.push(...page);
    if (page.length < LIST_PAGE) return out.filter((i) => mde.isOwned(i, cfg.clientId));
  }
}

/** Defender for Endpoint alerts created inside the window. A failed page ends the read; what was read is kept. */
async function listAlerts(cfg, token, now, { fetch }) {
  const since = new Date(now - cfg.lookbackMs).toISOString();
  const filter = encodeURIComponent(`createdDateTime ge ${since} and serviceSource eq 'microsoftDefenderForEndpoint'`);
  let url = `${GRAPH_BASE}/security/alerts_v2?$filter=${filter}`;
  const alerts = [];
  let incomplete = false;
  for (let page = 0; url && page < MAX_ALERT_PAGES; page++) {
    // Only ever follow links back to Graph: the bearer token must not be sent to any other host.
    if (!url.startsWith(`${GRAPH_BASE}/`)) { incomplete = true; break; }
    const res = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
    if (!res.ok) { incomplete = true; break; }
    const j = await res.json();
    alerts.push(...(j.value || []));
    url = j['@odata.nextLink'] || null;
    if (url && page === MAX_ALERT_PAGES - 1) incomplete = true;
  }
  return { alerts, incomplete };
}

async function post(cfg, body, { fetch, sleep }) {
  for (let attempt = 1; attempt <= 2; attempt++) {
    const res = await fetch(HIT_URL, {
      method: 'POST',
      headers: { Authorization: `Bearer ${cfg.feedKey}`, 'Content-Type': 'application/json', 'User-Agent': 'dugganusa-defender-hit-reporter/1.0' },
      body: JSON.stringify(body),
    });
    if (res.status !== 503 || attempt === 2) return res;
    const ra = Number(res.headers && res.headers.get && res.headers.get('retry-after'));
    await sleep((Number.isFinite(ra) && ra > 0 ? Math.min(ra, 60) : 5) * 1000);
  }
  return null;
}

async function run({ argv = process.argv.slice(2), env = process.env, fetch = globalThis.fetch, sleep, now = Date.now(), log = console.log } = {}) {
  sleep = sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
  const args = parseArgs(argv);
  if (args.help) { log('See the header of report.js and README.md.'); return { help: true }; }
  if (!enabled(env)) {
    const s = { result: 'disabled: hit reporting is opt-in. Set DUGGANUSA_REPORT_HITS=1 to tell DugganUSA which of its indicators fired. Nothing was read or sent.' };
    log(JSON.stringify(s, null, 2));
    return s;
  }
  const cfg = config(env);
  const summary = { mode: args.dryRun ? 'dry-run' : 'send', startedAt: new Date(now).toISOString() };

  const mdeToken = await getToken(cfg, MDE_SCOPE, { fetch });
  const owned = await listOwnedIndicators(cfg, mdeToken, { fetch });
  summary.ownedIndicators = owned.length;
  if (!owned.length) {
    summary.result = 'nothing to report: this app has no DugganUSA indicators loaded (run mde-indicator-sync first)';
    log(JSON.stringify(summary, null, 2));
    return summary;
  }
  const graphToken = await getToken(cfg, GRAPH_SCOPE, { fetch });
  const { alerts, incomplete } = await listAlerts(cfg, graphToken, now, { fetch });
  const b = lib.buildHits(alerts, owned, { now, lookbackMs: cfg.lookbackMs, max: cfg.max });
  Object.assign(summary, { alertsRead: alerts.length, alertsIncomplete: incomplete, alertsMatched: b.alertsMatched, hits: b.hits.length, capped: b.capped });

  const body = { consumer_kind: 'defender', hits: b.hits };
  lib.assertCleanBody(body, owned);

  if (!b.hits.length) { summary.result = 'no DugganUSA indicator fired in the window; nothing sent'; log(JSON.stringify(summary, null, 2)); return summary; }
  if (args.dryRun) {
    summary.wouldSend = body;
    summary.result = 'dry-run: nothing sent';
    log(JSON.stringify(summary, null, 2));
    return summary;
  }
  const res = await post(cfg, body, { fetch, sleep });
  summary.status = res ? res.status : null;
  if (res && res.ok) {
    const j = await res.json().catch(() => ({}));
    Object.assign(summary, { accepted: j.accepted, resolved: j.resolved, unresolved: j.unresolved, writeStatus: j.write_status });
    summary.result = 'sent';
  } else {
    summary.result = `not sent: HTTP ${summary.status} (nothing retried beyond one 503 back-off; the next daily run re-sends, deduplicated by event id)`;
  }
  log(JSON.stringify(summary, null, 2));
  return summary;
}

if (require.main === module) {
  run().catch((e) => {
    const k = process.env.DUGGANUSA_API_KEY;
    console.error(`error: ${k ? String(e.message).split(k).join('[redacted]') : e.message}`);
    process.exit(1);
  });
}

module.exports = { run, parseArgs, config, enabled, HIT_URL };
