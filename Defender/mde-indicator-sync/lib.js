'use strict';
/**
 * Pure logic for the DugganUSA -> Microsoft Defender for Endpoint custom-indicator sync. No I/O here.
 *
 * Facts this is built on (Microsoft Learn, read 2026-12-02):
 *   - 15,000 active indicators per tenant, no increases (defender-endpoint/indicators-overview).
 *   - Types: FileSha1, FileMd5, FileSha256, CertificateThumbprint, IpAddress, DomainName, Url. No CIDR
 *     (defender-endpoint/api/post-ti-indicator, defender-endpoint/indicator-ip-domain).
 *   - Only external IPs can be indicators (indicator-ip-domain).
 *   - Audit + generateAlert=true raises alerts with OUR title and severity; Block and Warn raise only generic
 *     informational alerts (indicators-overview, known issues). So Audit is the default and Block is opt-in.
 *   - "AlertAndBlock" and "Alert" are legacy action values (api/ti-indicator); never sent.
 */

const TITLE_PREFIX = 'DugganUSA:';
const MDE_TENANT_LIMIT = 15000;
const TTL_DAYS = { IpAddress: 30, Url: 30, DomainName: 60, FileSha256: 120, FileSha1: 120, FileMd5: 120 };
const CURATED_TTL_DAYS = 90;          // curated campaign research never expires on our side; re-extended each run
const ACTIONS = new Set(['Audit', 'Warn', 'Block']);
const DAY_MS = 86400000;

/**
 * RFC 4180 CSV -> {rows, comments, header}. Lines starting with '#' are comments (the feed uses them for
 * notices such as truncation or quota); rows are objects keyed by the lowercased header.
 */
function parseCsvMeta(text) {
  const records = [];
  let rec = [], field = '', inQ = false, touched = false;
  const s = String(text || '');
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (inQ) {
      if (c === '"') { if (s[i + 1] === '"') { field += '"'; i++; } else inQ = false; } else field += c;
    } else if (c === '"') { inQ = true; touched = true; }
    else if (c === ',') { rec.push(field); field = ''; touched = true; }
    else if (c === '\n') { rec.push(field); records.push(rec); rec = []; field = ''; touched = false; }
    else if (c !== '\r') { field += c; touched = true; }
  }
  if (touched || field) { rec.push(field); records.push(rec); }
  const comments = records.filter((r) => r.length >= 1 && String(r[0]).startsWith('#')).map((r) => r.join(','));
  const rows = records.filter((r) => !(r.length === 1 && r[0] === '') && !String(r[0]).startsWith('#'));
  if (!rows.length) return { rows: [], comments, header: [] };
  const header = rows[0].map((h) => h.trim().toLowerCase());
  return { rows: rows.slice(1).map((r) => Object.fromEntries(header.map((h, i) => [h, (r[i] ?? '').trim()]))), comments, header };
}

/** Rows only (comments dropped). */
function parseCsv(text) { return parseCsvMeta(text).rows; }

const LANE_COLUMN = { ips: 'ip', domains: 'domain', urls: 'url', hashes: 'hash' };
const BAD_NOTICE = /truncat|partial|incomplete|error|unauthori|quota|rate.?limit|exceeded/i;

/**
 * Why a fetched lane must not be trusted, or null when it is usable. A lane we cannot trust is reported
 * as failed, which also turns removals off for that run (a partial feed must never delete indicators).
 */
function laneProblem(lane, meta) {
  const bad = (meta.comments || []).find((c) => BAD_NOTICE.test(c));
  if (bad) return `notice: ${clean(bad).slice(0, 120)}`;
  const col = LANE_COLUMN[lane];
  if (!meta.header.includes(col) || !meta.header.includes('confidence')) return `header missing ${col} or confidence`;
  if (!meta.rows.length) return 'empty';
  if (!meta.rows.some((r) => classify(lane, r))) return 'no usable rows';
  return null;
}

function isPublicIPv4(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return false;
  const o = m.slice(1).map(Number);
  if (o.some((x) => x > 255)) return false;
  const [a, b] = o;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;           // CGNAT
  if (a === 192 && b === 0 && o[2] === 2) return false;         // documentation ranges
  if (a === 198 && b === 51 && o[2] === 100) return false;
  if (a === 203 && b === 0 && o[2] === 113) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  return true;
}
function isPublicIPv6(ip) {
  if (!/^[0-9a-f:]+$/i.test(ip) || !ip.includes(':')) return false;
  const l = ip.toLowerCase();
  return !(l === '::' || l === '::1' || l.startsWith('fe8') || l.startsWith('fe9') || l.startsWith('fea') || l.startsWith('feb')
    || l.startsWith('fc') || l.startsWith('fd') || l.startsWith('ff') || l.startsWith('2001:db8'));
}
const DOMAIN_RE = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/;

/** Feed row -> {indicatorType, indicatorValue} or null when MDE cannot hold it. */
function classify(lane, row) {
  if (lane === 'ips') {
    const ip = String(row.ip || '').trim();
    if (ip.includes('/')) return null;                                // MDE has no CIDR indicators
    if (isPublicIPv4(ip) || isPublicIPv6(ip)) return { indicatorType: 'IpAddress', indicatorValue: ip.toLowerCase() };
    return null;
  }
  if (lane === 'domains') {
    const d = String(row.domain || '').trim().toLowerCase().replace(/\.$/, '');
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(d)) {                          // an IP literal is never a DomainName
      return isPublicIPv4(d) ? { indicatorType: 'IpAddress', indicatorValue: d } : null;
    }
    return DOMAIN_RE.test(d) ? { indicatorType: 'DomainName', indicatorValue: d } : null;
  }
  if (lane === 'urls') {
    const u = String(row.url || '').trim();
    if (!/^https?:\/\/[^\s]+$/i.test(u) || u.length > 2048) return null;
    try { new URL(u); } catch { return null; }
    return { indicatorType: 'Url', indicatorValue: u };
  }
  if (lane === 'hashes') {
    const h = String(row.hash || '').trim().toLowerCase();
    if (/^[a-f0-9]{64}$/.test(h)) return { indicatorType: 'FileSha256', indicatorValue: h };
    if (/^[a-f0-9]{40}$/.test(h)) return { indicatorType: 'FileSha1', indicatorValue: h };
    if (/^[a-f0-9]{32}$/.test(h)) return { indicatorType: 'FileMd5', indicatorValue: h };
    return null;
  }
  return null;
}

/**
 * Domains we never turn into indicators, the same list the Exchange sync uses: major platforms and shared
 * hosting (an indicator on the platform hits everyone on it), mail and identity providers, CDNs, mail-security
 * link rewriters, and DugganUSA's own domains. A value equal to or under one of these is skipped and counted.
 * A tenant's own host on a multi-tenant platform is still allowed (see PLATFORM_SUFFIXES). Add your own
 * domains with DUGGANUSA_PROTECTED_DOMAINS (comma-separated); those are skipped with every subdomain.
 */
const SAFETY_DOMAINS = [
  'microsoft.com','office.com','office.net','office365.com','microsoftonline.com','microsoftonline-p.com','live.com',
  'outlook.com','hotmail.com','msn.com','windows.com','windows.net','windowsupdate.com','azure.com','azure.net',
  'azureedge.net','azurewebsites.net','azurefd.net','cloudapp.net','sharepoint.com','sharepointonline.com',
  'onmicrosoft.com','onedrive.com','1drv.ms','skype.com','bing.com','msauth.net','msftauth.net','aka.ms',
  'microsoftstore.com','xbox.com','visualstudio.com','dynamics.com','powerbi.com','teams.microsoft.com',
  'safelinks.protection.outlook.com','linkedin.com','github.com','githubusercontent.com','github.io',
  'githubassets.com','google.com','googleapis.com','gstatic.com','gmail.com','googlemail.com','googleusercontent.com',
  'googlevideo.com','youtube.com','ytimg.com','goo.gl','g.co','firebaseapp.com','web.app','appspot.com',
  'blogspot.com','withgoogle.com','apple.com','icloud.com','me.com','amazon.com','amazonaws.com','cloudfront.net',
  'awsstatic.com','facebook.com','fbcdn.net','instagram.com','whatsapp.com','whatsapp.net','twitter.com','x.com',
  't.co','yahoo.com','aol.com','proton.me','protonmail.com','zoom.us','slack.com','salesforce.com','force.com',
  'dropbox.com','dropboxusercontent.com','box.com','docusign.com','docusign.net','adobe.com','paypal.com',
  'wikipedia.org','mozilla.org','mozilla.net','zendesk.com','atlassian.net','atlassian.com','notion.so',
  'cloudflare.com','cloudflare.net','pages.dev','workers.dev','r2.dev','akamai.net','akamaihd.net','akamaized.net',
  'edgekey.net','edgesuite.net','fastly.net','fastly.com','gitlab.com','gitlab.io','bitbucket.org','herokuapp.com',
  'vercel.app','netlify.app','netlify.com','onrender.com','fly.dev','wixsite.com','wix.com','squarespace.com',
  'shopify.com','myshopify.com','wordpress.com','wp.com','medium.com','weebly.com','godaddysites.com',
  'digitaloceanspaces.com','ondigitalocean.app','sendgrid.net','mailchimp.com','list-manage.com','mcusercontent.com',
  'digicert.com','letsencrypt.org','sectigo.com','cloud.microsoft','microsoft365.com','live.net','msecnd.net',
  'trafficmanager.net','static.microsoft','urldefense.com','urldefense.proofpoint.com','proofpoint.com',
  'pphosted.com','mimecast.com','mimecastprotect.com','cudasvc.com','barracudanetworks.com','trendmicro.com',
  'sophos.com','cisco.com','messagelabs.com','symanteccloud.com','avanan.click','checkpoint.com','fireeye.com',
  'trellix.com','forcepoint.net','zscaler.net','zscaler.com','safelinks.protection.office365.us','translate.goog',
  'ampproject.org','ampproject.net','notion.site','canva.com','canva.site','webflow.io','framer.app','framer.website',
  'glitch.me','replit.app','repl.co','surge.sh','jimdo.com','jimdosite.com','typeform.com','jotform.com',
  'hubspot.com','hs-sites.com','zoho.com','zohopublic.com','sharepoint-df.com','ipfs.io','dweb.link',
  'cloudflare-ipfs.com','azurestaticapps.net','dugganusa.com','aipmsec.com'
];
/** SHA-256 values that are never malware: the empty file. */
const BENIGN_HASHES = new Set(['e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']);

function makeSafetySet() { return new Set(SAFETY_DOMAINS); }

/** The customer's own domains (DUGGANUSA_PROTECTED_DOMAINS): equal to or under them is always skipped. */
function makeCustomerSet(list) {
  const set = new Set();
  for (const d of [].concat(list || [])) {
    const v = String(d || '').trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
    if (v) set.add(v);
  }
  return set;
}

/**
 * Multi-tenant platforms: each subdomain belongs to a different customer of the platform (abc.workers.dev,
 * site.blogspot.com). The platform itself is never an indicator, but one tenant's host on it can be: a Defender
 * DomainName or Url indicator acts on that exact host, not on the platform's other tenants.
 */
const PLATFORM_SUFFIXES = new Set([
  'azurewebsites.net','azurefd.net','azureedge.net','azurestaticapps.net','cloudapp.net','trafficmanager.net',
  'sharepoint.com','onmicrosoft.com','github.io','firebaseapp.com','web.app','appspot.com',
  'blogspot.com','cloudfront.net','pages.dev','workers.dev','r2.dev','gitlab.io','herokuapp.com',
  'vercel.app','netlify.app','onrender.com','fly.dev','wixsite.com','myshopify.com','wordpress.com','weebly.com',
  'godaddysites.com','digitaloceanspaces.com','ondigitalocean.app','notion.site','canva.site','webflow.io',
  'framer.app','framer.website','glitch.me','replit.app','repl.co','surge.sh','jimdosite.com','hs-sites.com',
  'ipfs.io','dweb.link','translate.goog','force.com','atlassian.net','zendesk.com','mcusercontent.com',
  'cloudapp.azure.com','elasticbeanstalk.com',
]);

/**
 * AWS hosts that belong to one customer: <bucket>.s3.amazonaws.com, <bucket>.s3.<region>.amazonaws.com,
 * <bucket>.s3-<region>.amazonaws.com and ec2-<ip>.<region>.compute.amazonaws.com. Service endpoints
 * (s3.us-east-1.amazonaws.com) do not match and stay protected under amazonaws.com.
 */
const AWS_TENANT_HOST = /^(?:(?!s3\.)[a-z0-9][a-z0-9.-]{1,62}\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com|ec2-\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}\.[a-z0-9-]+\.compute\.amazonaws\.com)$/;

/**
 * First labels a platform keeps for itself (login.salesforce-style hosts, raw/gist on GitHub, the platform's
 * own www/api/cdn). A host on a platform whose first label is one of these is protected, not a tenant.
 */
const PLATFORM_OWN_LABELS = new Set([
  'www', 'login', 'logon', 'signin', 'sso', 'auth', 'id', 'identity', 'accounts', 'account', 'my', 'api', 'app', 'apps',
  'portal', 'admin', 'console', 'dashboard', 'static', 'cdn', 'assets', 'media', 'img', 'images', 'files', 'raw',
  'gist', 'objects', 'codeload', 'docs', 'help', 'support', 'status', 'blog', 'mail', 'email', 'secure', 'pages',
]);

/**
 * True when host must not become an indicator:
 * - it equals a protected domain or its www. host (never block a platform, provider or DugganUSA itself);
 * - it is under a protected domain that is NOT a multi-tenant platform (login.microsoftonline.com);
 * - it is equal to or under one of the customer's own protected domains (always the whole subtree).
 */
function isSafetyListed(host, set, customer) {
  const h = String(host || '').toLowerCase().replace(/\.$/, '');
  const labels = h.split('.').filter(Boolean);
  const suffixes = labels.map((_, i) => labels.slice(i).join('.'));   // longest first
  if (customer && suffixes.some((x) => customer.has(x))) return true;
  if (AWS_TENANT_HOST.test(h)) return false;                          // one customer's S3 bucket or EC2 host
  for (let i = 0; i < suffixes.length; i++) {
    // The platform itself, or a host the platform keeps for itself (raw., login., www.): never. A tenant: allowed.
    const own = i === 0 || (i === 1 && PLATFORM_OWN_LABELS.has(labels[0]));
    if (PLATFORM_SUFFIXES.has(suffixes[i])) return own;
    if (set.has(suffixes[i])) return true;                            // a protected domain or anything under it
  }
  return false;
}

/**
 * A URL with a real path or query is matched as that exact URL (Microsoft Learn, indicator-ip-domain: full-path
 * HTTPS indicators are enforced in Edge, HTTP in any browser; they never widen to the domain). So a malware link
 * on github.com or drive.google.com is a safe indicator; a bare https://github.com/ is the domain and is not.
 */
function isDomainWideUrl(u) {
  try {
    const x = new URL(u);
    const path = x.pathname.replace(/\/{2,}/g, '/').replace(/[\/.~-]+$/, '');   // '//', '/./', '/~' collapse to nothing
    return (path === '' || path === '/') && (!x.search || x.search === '?');
  } catch { return true; }
}

/**
 * File and content hosting where one URL is one uploader's object. A full-path URL on these is used; on every
 * other protected host (sign-in, updates, mail-security link rewriters, Microsoft and Google services) a URL is
 * skipped whatever its path, because a prefix-matched block there would cut off everyone.
 */
const CONTENT_HOSTS = new Set([
  'github.com', 'gist.github.com', 'raw.githubusercontent.com', 'objects.githubusercontent.com',
  'release-assets.githubusercontent.com', 'gist.githubusercontent.com', 'codeload.github.com',
  'drive.google.com', 'docs.google.com', 'sites.google.com', 'drive.usercontent.google.com',
  'storage.googleapis.com', 'firebasestorage.googleapis.com', 'googleusercontent.com',
  'bitbucket.org', 'gitlab.com', 'dropbox.com', 'dropboxusercontent.com', 'onedrive.live.com', '1drv.ms',
  'docs.zoho.com', 'app.box.com', 'ipfs.io', 'dweb.link', 'cloudflare-ipfs.com',
]);
function isContentHost(host) {
  const labels = String(host || '').toLowerCase().split('.').filter(Boolean);
  return labels.some((_, i) => CONTENT_HOSTS.has(labels.slice(i).join('.')));
}

/** True when host equals or is under one of the customer's own protected domains. */
function isCustomerHost(host, customer) {
  if (!customer || !customer.size) return false;
  const labels = String(host || '').toLowerCase().replace(/\.$/, '').split('.').filter(Boolean);
  return labels.some((_, i) => customer.has(labels.slice(i).join('.')));
}

/** True when this candidate must not become an indicator. */
function isProtectedCandidate(c, set, customer) {
  if (BENIGN_HASHES.has(c.indicatorValue)) return true;
  if (c.indicatorType === 'DomainName') return isSafetyListed(c.indicatorValue, set, customer);
  if (c.indicatorType === 'Url') {
    let host; try { host = new URL(c.indicatorValue).hostname; } catch { return true; }
    if (isCustomerHost(host, customer)) return true;                  // the customer's own sites: never, any path
    if (!isSafetyListed(host, set, customer)) return false;           // not a protected host: use it
    return isDomainWideUrl(c.indicatorValue) || !isContentHost(host);
  }
  return false;
}

const CURATED_SOURCE = /^(research-import|manual-batch)/i;
const FIRST_PARTY_SOURCE = /^(edge-honeypot|dugganusa-|github-hunt)/i;
function sourceTier(source) {
  const s = String(source || '');
  if (CURATED_SOURCE.test(s)) return 0;
  if (FIRST_PARTY_SOURCE.test(s)) return 1;
  return 2;
}

const keyOf = (t, v) => `${t}|${String(v).toLowerCase()}`;
const clip = (s, n) => (String(s).length > n ? String(s).slice(0, n - 1) + '…' : String(s));
// Free text from the feed is third-party data: strip control characters, keep it short.
const clean = (s) => String(s || '').replace(/[\u0000-\u001f\u007f]+/g, ' ').trim();

/**
 * Choose what should exist in MDE.
 * @param {Record<string, object[]>} lanes  {ips:[...], domains:[...], urls:[...], hashes:[...]} parsed CSV rows
 * @param {{minConfidence:number, maxIndicators:number, action:string, now:number, safetySet?:Set<string>, customerSet?:Set<string>, stats?:object}} opts
 *   stats, when given, receives {safetyListed, safetySamples}.
 */
function buildDesired(lanes, opts) {
  const { minConfidence = 80, maxIndicators = 5000, action = 'Audit', now = Date.now() } = opts || {};
  const safetySet = (opts && opts.safetySet) || makeSafetySet();
  const customerSet = (opts && opts.customerSet) || makeCustomerSet();
  const stats = (opts && opts.stats) || {};
  stats.safetyListed = 0; stats.safetySamples = [];
  if (!ACTIONS.has(action)) throw new Error(`action must be one of ${[...ACTIONS].join(', ')}`);
  if (maxIndicators > MDE_TENANT_LIMIT) throw new Error(`maxIndicators ${maxIndicators} exceeds the MDE tenant limit of ${MDE_TENANT_LIMIT}`);
  const byKey = new Map();
  for (const [lane, rows] of Object.entries(lanes || {})) {
    for (const row of rows || []) {
      const c = classify(lane, row);
      if (!c) continue;
      if (isProtectedCandidate(c, safetySet, customerSet)) {
        stats.safetyListed++;
        if (stats.safetySamples.length < 10) stats.safetySamples.push(c.indicatorValue);
        continue;
      }
      const confidence = Math.min(95, Number(row.confidence));
      if (!Number.isFinite(confidence) || confidence < minConfidence) continue;
      const source = clean(row.source);
      const threat = clean(row.threat_type || row.malware_family || row.type) || 'malicious';
      const firstSeen = Date.parse(row.first_seen) || 0;
      const cand = { ...c, confidence, source, threat, family: clean(row.malware_family), firstSeen, tier: sourceTier(source) };
      const k = keyOf(c.indicatorType, c.indicatorValue);
      const prev = byKey.get(k);
      if (!prev || cand.tier < prev.tier || (cand.tier === prev.tier && cand.confidence > prev.confidence)) byKey.set(k, cand);
    }
  }
  const ranked = [...byKey.values()].sort((a, b) => (a.tier - b.tier) || (b.confidence - a.confidence)
    || (b.firstSeen - a.firstSeen) || (a.indicatorValue < b.indicatorValue ? -1 : 1));
  return ranked.slice(0, maxIndicators).map((x) => toIndicator(x, { action, now }));
}

function toIndicator(x, { action, now }) {
  const ttl = x.tier === 0 ? CURATED_TTL_DAYS : TTL_DAYS[x.indicatorType];
  const severity = x.tier === 0 || x.confidence >= 90 ? 'Medium' : 'Low';
  const what = x.family && x.family.toLowerCase() !== 'unknown' ? `${x.family} ${x.threat}` : x.threat;
  return {
    indicatorValue: x.indicatorValue,
    indicatorType: x.indicatorType,
    action,
    generateAlert: true,
    severity,
    title: clip(`${TITLE_PREFIX} ${what} ${x.indicatorValue}`, 100),
    description: clip(`DugganUSA feed indicator. Type: ${what}. Upstream source: ${x.source || 'unknown'}`
      + `${x.tier === 0 ? ' (named-campaign research)' : x.tier === 1 ? ' (DugganUSA first-party observation)' : ' (redistributed feed, labeled as such)'}`
      + `. Confidence ${x.confidence}/95. Corrections: https://analytics.dugganusa.com/updates`, 1000),
    recommendedActions: 'Check which process and user reached this indicator, then contain if it is not explained. '
      + 'Search the value in Defender Threat intelligence > Intel explorer for the full DugganUSA record.',
    application: 'DugganUSA feed sync',
    expirationTime: new Date(now + ttl * DAY_MS).toISOString(),
    _ttlDays: ttl,
  };
}

/** An existing MDE indicator is ours only if our app created it AND it carries our title prefix. */
function isOwned(ind, clientId) {
  return !!ind && String(ind.title || '').startsWith(TITLE_PREFIX)
    && (!clientId || String(ind.createdBy || '').toLowerCase() === String(clientId).toLowerCase());
}

/**
 * Compare desired vs existing (owned only) and return what to import and what to delete.
 * @param {object[]} desired   output of buildDesired
 * @param {object[]} existing  indicators returned by GET /api/indicators
 * @param {{clientId:string, now:number, allowDeletes:boolean, maxDeleteFraction:number}} opts
 */
function planReconcile(desired, existing, opts) {
  const { clientId, now = Date.now(), allowDeletes = true, maxDeleteFraction = 0.5 } = opts || {};
  const owned = (existing || []).filter((i) => isOwned(i, clientId));
  const ownedByKey = new Map(owned.map((i) => [keyOf(i.indicatorType, i.indicatorValue), i]));
  const desiredKeys = new Set(desired.map((d) => keyOf(d.indicatorType, d.indicatorValue)));
  const toImport = [];
  let unchanged = 0;
  for (const d of desired) {
    const cur = ownedByKey.get(keyOf(d.indicatorType, d.indicatorValue));
    const exp = cur ? Date.parse(cur.expirationTime) : NaN;
    const refreshBy = now + (d._ttlDays / 3) * DAY_MS;
    const stale = !cur || cur.action !== d.action || cur.severity !== d.severity
      || !Number.isFinite(exp) || exp < refreshBy;
    if (stale) toImport.push(d); else unchanged++;
  }
  // Owned but no longer wanted (dropped from the feed, below the floor, or out of budget). Expired indicators
  // drop out of GET /api/indicators on their own ("all active Indicators"); a desired one is re-imported above.
  let toDelete = owned.filter((i) => !desiredKeys.has(keyOf(i.indicatorType, i.indicatorValue)));
  const refusals = [];
  if (!allowDeletes && toDelete.length) { refusals.push(`deletes skipped: ${toDelete.length} (a feed lane failed or deletes are disabled)`); toDelete = []; }
  if (owned.length && toDelete.length / owned.length > maxDeleteFraction) {
    refusals.push(`deletes refused: ${toDelete.length} of ${owned.length} owned indicators (> ${Math.round(maxDeleteFraction * 100)}%). Rerun with --allow-mass-delete if this is intended.`);
    toDelete = [];
  }
  return { toImport, toDelete, unchanged, owned: owned.length, refusals };
}

/** The body for POST /api/indicators/import, without our private fields. */
function importBody(batch) {
  return { Indicators: batch.map(({ _ttlDays, ...rest }) => rest) };
}

function chunk(arr, n) { const out = []; for (let i = 0; i < arr.length; i += n) out.push(arr.slice(i, i + n)); return out; }

module.exports = {
  TITLE_PREFIX, MDE_TENANT_LIMIT, TTL_DAYS, CURATED_TTL_DAYS,
  parseCsv, parseCsvMeta, laneProblem, SAFETY_DOMAINS, PLATFORM_SUFFIXES, PLATFORM_OWN_LABELS, makeSafetySet, makeCustomerSet, isSafetyListed, isProtectedCandidate, CONTENT_HOSTS, classify, sourceTier, buildDesired, toIndicator, isOwned, planReconcile, importBody, chunk, isPublicIPv4,
};
