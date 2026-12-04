'use strict';
// Hermetic: every network call goes to a stub. Run: node --test integrations/defender-xdr/mde-indicator-sync/test/
const test = require('node:test');
const assert = require('node:assert/strict');
const lib = require('../lib');
const { run } = require('../sync');

const NOW = Date.parse('2026-12-02T12:00:00Z');
const DAY = 86400000;
const CLIENT = '11111111-2222-3333-4444-555555555555';

const IPS = '# DugganUSA Free Tier: real-time data.\nip,confidence,threat_type,source,first_seen\n'
  + '203.0.114.7,95,c2,manual-batch-tzrat,2026-12-01\n'        // curated, public
  + '45.156.87.91,95,scanner,edge-honeypot,2026-11-02\n'      // first-party
  + '10.1.2.3,95,c2,feed-x,2026-11-30\n'                       // private: dropped
  + '198.51.100.9,90,c2,feed-x,2026-11-30\n'                   // documentation range: dropped
  + '8.26.1.0/24,90,drop,spamhaus-drop,2026-11-30\n'           // CIDR: dropped
  + '91.92.93.94,60,scanner,feed-x,2026-11-30\n';              // below floor
const DOMAINS = 'domain,confidence,threat_type,source,first_seen\n'
  + 'evil-login.example,85,"phishing, credential",research-import-acme,2026-11-20\n'
  + '35.77.228.201,75,c2,vendor-blog/unit42,2026-11-20\n'       // IP literal in the domain lane
  + '45.156.87.91,95,scanner,edge-honeypot,2026-11-02\n'       // IP literal duplicate of the ips row
  + 'bad_label.example,90,c2,feed-x,2026-11-20\n';             // invalid hostname
const URLS = 'url,confidence,threat_type,source,first_seen\nhttp://evil-login.example/a.php,85,phishing,research-import-acme,2026-11-20\nftp://x.example/,90,x,feed-x,2026-11-20\n';
const HASHES = 'hash,type,malware_family,confidence,first_seen,source\n'
  + `${'a'.repeat(64)},sha256,TZRat,95,2026-12-01,manual-batch-tzrat\n`
  + `${'b'.repeat(40)},sha1,Mirai,82,2026-11-01,feed-malwarebazaar\n`
  + `${'c'.repeat(32)},md5,Mirai,40,2026-11-01,feed-malwarebazaar\n`;

function lanes() {
  return { ips: lib.parseCsv(IPS), domains: lib.parseCsv(DOMAINS), urls: lib.parseCsv(URLS), hashes: lib.parseCsv(HASHES) };
}

test('parseCsv skips comment preamble and honors quoted commas', () => {
  const rows = lib.parseCsv(DOMAINS);
  assert.equal(rows.length, 4);
  assert.equal(rows[0].threat_type, 'phishing, credential');
  assert.equal(lib.parseCsv(IPS)[0].ip, '203.0.114.7');
});

test('buildDesired: floor, no CIDR, no private/documentation IPs, IP literal in domain lane becomes IpAddress', () => {
  const d = lib.buildDesired(lanes(), { minConfidence: 80, maxIndicators: 100, now: NOW });
  const vals = d.map((x) => `${x.indicatorType}:${x.indicatorValue}`);
  assert.ok(vals.includes('IpAddress:203.0.114.7'));
  assert.ok(vals.includes('IpAddress:45.156.87.91'));
  assert.ok(!vals.some((v) => v.includes('10.1.2.3') || v.includes('198.51.100.9') || v.includes('/24') || v.includes('91.92.93.94')));
  assert.ok(!vals.some((v) => v.startsWith('DomainName:') && /^\D*\d+\.\d+\.\d+\.\d+$/.test(v.split(':')[1])), 'no IP literal as DomainName');
  assert.equal(vals.filter((v) => v === 'IpAddress:45.156.87.91').length, 1, 'deduplicated across lanes');
  assert.ok(!vals.includes('IpAddress:35.77.228.201'), 'conf 75 is below the floor');
  assert.ok(vals.includes('DomainName:evil-login.example'));
  assert.ok(!vals.some((v) => v.includes('bad_label')));
  assert.ok(vals.includes('Url:http://evil-login.example/a.php'));
  assert.ok(!vals.some((v) => v.startsWith('Url:ftp')));
  assert.ok(vals.includes(`FileSha256:${'a'.repeat(64)}`));
  assert.ok(vals.includes(`FileSha1:${'b'.repeat(40)}`));
  assert.ok(!vals.includes(`FileMd5:${'c'.repeat(32)}`));
});

test('buildDesired: curated first, then first-party, budget respected, Audit + alert by default', () => {
  const d = lib.buildDesired(lanes(), { minConfidence: 80, maxIndicators: 3, now: NOW });
  assert.equal(d.length, 3);
  assert.ok(d.slice(0, 3).every((x) => /manual-batch|research-import/.test(x.description)), 'curated rows fill a tight budget first');
  for (const x of d) {
    assert.equal(x.action, 'Audit');
    assert.equal(x.generateAlert, true);
    assert.ok(x.title.startsWith('DugganUSA:'));
    assert.ok(x.title.length <= 100);
  }
  const curated = d[0];
  assert.equal(Date.parse(curated.expirationTime), NOW + lib.CURATED_TTL_DAYS * DAY);
});

test('buildDesired rejects a budget above the tenant limit and unknown actions', () => {
  assert.throws(() => lib.buildDesired(lanes(), { maxIndicators: 15001 }), /15000/);
  assert.throws(() => lib.buildDesired(lanes(), { action: 'AlertAndBlock' }), /action/);
});

test('planReconcile: only touches indicators it owns; refreshes near-expiry; removes dropped ones', () => {
  const desired = lib.buildDesired(lanes(), { minConfidence: 80, maxIndicators: 100, now: NOW });
  const fresh = desired.find((x) => x.indicatorType === 'DomainName');
  const existing = [
    { id: '1', ...fresh, createdBy: CLIENT },                                                       // unchanged
    { id: '2', indicatorType: 'IpAddress', indicatorValue: '203.0.114.7', action: 'Audit', severity: 'Medium',
      title: 'DugganUSA: c2 203.0.114.7', createdBy: CLIENT, expirationTime: new Date(NOW + 5 * DAY).toISOString() }, // near expiry
    { id: '3', indicatorType: 'IpAddress', indicatorValue: '5.6.7.8', action: 'Audit', severity: 'Low',
      title: 'DugganUSA: c2 5.6.7.8', createdBy: CLIENT, expirationTime: new Date(NOW + 20 * DAY).toISOString() },  // dropped from feed
    { id: '4', indicatorType: 'IpAddress', indicatorValue: '5.6.7.9', action: 'Block', severity: 'High',
      title: 'Customer block', createdBy: CLIENT, expirationTime: null },                                     // same app, not ours by title
    { id: '5', indicatorType: 'IpAddress', indicatorValue: '5.6.7.10', action: 'Block', severity: 'High',
      title: 'DugganUSA: lookalike', createdBy: 'someone-else', expirationTime: null },                      // our title, other creator
  ];
  const p = lib.planReconcile(desired, existing, { clientId: CLIENT, now: NOW, maxDeleteFraction: 1 });
  assert.equal(p.owned, 3);
  assert.deepEqual(p.toDelete.map((x) => x.id), ['3']);
  assert.ok(p.toImport.some((x) => x.indicatorValue === '203.0.114.7'), 'near-expiry is refreshed');
  assert.ok(!p.toImport.some((x) => x.indicatorValue === fresh.indicatorValue), 'fresh is left alone');
  assert.equal(p.unchanged, 1);
});

test('planReconcile: fails closed on deletes when a lane failed or when most of the set would vanish', () => {
  const owned = Array.from({ length: 10 }, (_, i) => ({ id: String(i), indicatorType: 'IpAddress', indicatorValue: `5.6.7.${i + 1}`,
    title: 'DugganUSA: x', createdBy: CLIENT, action: 'Audit', severity: 'Low', expirationTime: new Date(NOW + 20 * DAY).toISOString() }));
  const a = lib.planReconcile([], owned, { clientId: CLIENT, now: NOW, allowDeletes: false });
  assert.equal(a.toDelete.length, 0);
  assert.match(a.refusals[0], /deletes skipped/);
  const b = lib.planReconcile([], owned, { clientId: CLIENT, now: NOW });
  assert.equal(b.toDelete.length, 0);
  assert.match(b.refusals[0], /allow-mass-delete/);
});

test('importBody strips private fields', () => {
  const d = lib.buildDesired(lanes(), { now: NOW, maxIndicators: 2 });
  const body = lib.importBody(d);
  assert.ok(Array.isArray(body.Indicators));
  assert.ok(body.Indicators.every((x) => !('_ttlDays' in x)));
});

// ---- end-to-end with a stubbed network ----
function stubNetwork({ feedStatus = 200, existing = [], deleteStatus = 204 } = {}) {
  const calls = [];
  const store = new Map(existing.map((x) => [x.id, x]));
  let nextId = 1000;
  const resp = (status, body, headers = {}) => ({
    ok: status >= 200 && status < 300, status,
    headers: { get: (h) => headers[h.toLowerCase()] ?? null },
    text: async () => (typeof body === 'string' ? body : JSON.stringify(body)),
    json: async () => (typeof body === 'string' ? JSON.parse(body) : body),
  });
  const fetch = async (url, init = {}) => {
    const u = String(url);
    calls.push({ url: u, method: init.method || 'GET', headers: init.headers || {}, body: init.body });
    if (u.startsWith('https://analytics.dugganusa.com/')) {
      if (feedStatus !== 200) return resp(feedStatus, '# UNAUTHORIZED');
      if (u.includes('/ips.csv')) return resp(200, IPS);
      if (u.includes('/domains.csv')) return resp(200, DOMAINS);
      if (u.includes('/urls.csv')) return resp(200, URLS);
      if (u.includes('/hashes.csv')) return resp(200, HASHES);
    }
    if (u.startsWith('https://login.microsoftonline.com/')) return resp(200, { access_token: 'tok', token_type: 'Bearer' });
    if (u.startsWith('https://api.security.microsoft.com/api/indicators/import')) {
      const { Indicators } = JSON.parse(init.body);
      for (const ind of Indicators) {
        const hit = [...store.values()].find((x) => x.indicatorType === ind.indicatorType && x.indicatorValue === ind.indicatorValue);
        const id = hit ? hit.id : String(nextId++);
        store.set(id, { ...ind, id, createdBy: CLIENT });
      }
      return resp(200, { value: Indicators.map((i) => ({ indicator: i.indicatorValue, isFailed: false })) });
    }
    if (u.startsWith('https://api.security.microsoft.com/api/indicators?')) {
      const skip = Number(new URL(u).searchParams.get('$skip'));
      return resp(200, { value: skip ? [] : [...store.values()].filter((x) => x.createdBy === CLIENT) });
    }
    if (u.startsWith('https://api.security.microsoft.com/api/indicators/') && init.method === 'DELETE') {
      const id = decodeURIComponent(u.split('/').pop());
      if (deleteStatus === 204) store.delete(id);
      return resp(deleteStatus, '');
    }
    throw new Error(`unexpected call ${init.method || 'GET'} ${u}`);
  };
  return { fetch, calls, store };
}

const ENV = { DUGGANUSA_API_KEY: 'k-test', AZURE_TENANT_ID: 'tenant', AZURE_CLIENT_ID: CLIENT, AZURE_CLIENT_SECRET: 's' };
const quiet = () => {};
const noSleep = async () => {};

test('dry run writes nothing to Defender and uses 4 feed queries', async () => {
  const net = stubNetwork();
  const s = await run({ argv: [], env: ENV, fetch: net.fetch, sleep: noSleep, now: NOW, log: quiet });
  assert.equal(s.mode, 'dry-run');
  assert.ok(s.toImport > 0);
  assert.equal(net.calls.filter((c) => c.method !== 'GET' && c.url.includes('api.security.microsoft.com')).length, 0);
  assert.equal(net.calls.filter((c) => c.url.startsWith('https://analytics.dugganusa.com/')).length, 4);
});

test('the DugganUSA key travels only in a header, never in a URL, and never to Microsoft', async () => {
  const net = stubNetwork();
  await run({ argv: ['--apply'], env: ENV, fetch: net.fetch, sleep: noSleep, now: NOW, log: quiet });
  for (const c of net.calls) {
    assert.ok(!c.url.includes('k-test'), `key in URL: ${c.url}`);
    assert.ok(!/api_key=/i.test(c.url));
    if (!c.url.startsWith('https://analytics.dugganusa.com/')) {
      assert.ok(!JSON.stringify(c.headers).includes('k-test'), `key sent to ${c.url}`);
      assert.ok(!String(c.body || '').includes('k-test'));
    }
  }
});

test('apply is idempotent: a second run imports nothing and deletes nothing', async () => {
  const net = stubNetwork();
  const first = await run({ argv: ['--apply'], env: ENV, fetch: net.fetch, sleep: noSleep, now: NOW, log: quiet });
  assert.equal(first.imported, first.desired);
  assert.equal(first.ownedAfter, first.desired);
  const second = await run({ argv: ['--apply'], env: ENV, fetch: net.fetch, sleep: noSleep, now: NOW + 3600000, log: quiet });
  assert.equal(second.toImport, 0);
  assert.equal(second.toDelete, 0);
});

test('a feed outage aborts before touching Defender', async () => {
  const net = stubNetwork({ feedStatus: 429 });
  const s = await run({ argv: ['--apply'], env: ENV, fetch: net.fetch, sleep: noSleep, now: NOW, log: quiet });
  assert.match(s.result, /aborted/);
  assert.equal(net.calls.filter((c) => !c.url.startsWith('https://analytics.dugganusa.com/')).length, 0);
});

test('--action Block is opt-in, needs protected domains, and is applied to every imported indicator', async () => {
  const refused = stubNetwork();
  const r = await run({ argv: ['--apply', '--action', 'Block'], env: ENV, fetch: refused.fetch, sleep: noSleep, now: NOW, log: quiet });
  assert.match(r.result, /refused: --action Block needs DUGGANUSA_PROTECTED_DOMAINS/);
  assert.equal(refused.calls.length, 0);
  const net = stubNetwork();
  await run({ argv: ['--apply', '--action', 'Block'], env: { ...ENV, DUGGANUSA_PROTECTED_DOMAINS: 'contoso.com' }, fetch: net.fetch, sleep: noSleep, now: NOW, log: quiet });
  const imports = net.calls.filter((c) => c.url.endsWith('/indicators/import'));
  assert.ok(imports.length > 0);
  for (const c of imports) for (const i of JSON.parse(c.body).Indicators) assert.equal(i.action, 'Block');
});

test('a 403 on delete is reported, not hidden', async () => {
  const stale = { id: '77', indicatorType: 'IpAddress', indicatorValue: '5.6.7.8', title: 'DugganUSA: old', createdBy: CLIENT,
    action: 'Audit', severity: 'Low', expirationTime: new Date(NOW + 20 * DAY).toISOString() };
  const net = stubNetwork({ existing: [stale], deleteStatus: 403 });
  // one owned indicator, one removal = 100%: the mass-delete rail needs the explicit flag
  const s = await run({ argv: ['--apply', '--allow-mass-delete'], env: ENV, fetch: net.fetch, sleep: noSleep, now: NOW, log: quiet });
  assert.equal(s.deleteErrors, 1);
  assert.match(s.note, /Ti.ReadWrite.All/);
});

test('missing configuration fails before any network call', async () => {
  const net = stubNetwork();
  await assert.rejects(run({ argv: [], env: {}, fetch: net.fetch, sleep: noSleep, now: NOW, log: quiet }), /missing environment/);
  assert.equal(net.calls.length, 0);
});

test('safety list: platforms, providers and our own domains are never indicators; a tenant host on a platform is', () => {
  const set = lib.makeSafetySet(), mine = lib.makeCustomerSet(['contoso.com', '*.fabrikam.net', 'contoso.sharepoint.com', 'contoso-my.sharepoint.com']);
  const never = ['microsoft.com', 'login.microsoftonline.com', 'workers.dev', 'www.blogspot.com', 'sharepoint.com',
    'raw.githubusercontent.com', 'objects.githubusercontent.com', 's3.us-east-1.amazonaws.com', 'login.force.com',
    'api.workers.dev', 's3.amazonaws.com', 'contoso.sharepoint.com', 'contoso-my.sharepoint.com',
    'portal.azure.com', 'dugganusa.com', 'docs.dugganusa.com', 'contoso.com', 'mail.contoso.com', 'x.fabrikam.net'];
  const allowed = ['phish-1.workers.dev', 'scam.blogspot.com', 'evil.sharepoint.com', 'vm1.eastus.cloudapp.azure.com',
    'evil-microsoft.com', 'microsoft.com.evil.example', 'bucket.s3.amazonaws.com', 'jsma.s3.us-west-2.amazonaws.com',
    'ec2-52-89-237-150.us-west-2.compute.amazonaws.com'];
  for (const h of never) assert.equal(lib.isSafetyListed(h, set, mine), true, h);
  for (const h of allowed) assert.equal(lib.isSafetyListed(h, set, mine), false, h);
});

test('buildDesired skips safety-listed domains, URL hosts, customer domains and the empty-file hash, and counts them', () => {
  const lanesIn = {
    domains: lib.parseCsv('domain,confidence,threat_type,source,first_seen\nlogin.microsoftonline.com,95,phish,feed-x,2026-12-01\n'
      + 'phish-1.workers.dev,95,phish,feed-x,2026-12-01\nmail.contoso.com,95,phish,feed-x,2026-12-01\n'),
    urls: lib.parseCsv('url,confidence,threat_type,source,first_seen\nhttps://www.dropbox.com/,95,phish,feed-x,2026-12-01\n'
      + 'https://github.com/bad-user/x/raw/main/stealer.exe,95,malware,feed-x,2026-12-01\nhttps://mail.contoso.com/a.php,95,phish,feed-x,2026-12-01\n'
      + 'https://ipfs.io/ipfs/QmPhish,95,phish,feed-x,2026-12-01\n'),
    hashes: lib.parseCsv(`hash,type,malware_family,confidence,first_seen,source\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855,sha256,x,95,2026-12-01,feed-x\n`),
  };
  const stats = {};
  const d = lib.buildDesired(lanesIn, { now: NOW, customerSet: lib.makeCustomerSet(['contoso.com']), stats });
  assert.deepEqual(d.map((i) => i.indicatorValue).sort(), ['https://github.com/bad-user/x/raw/main/stealer.exe', 'https://ipfs.io/ipfs/QmPhish', 'phish-1.workers.dev']);
  assert.equal(stats.safetyListed, 5);   // microsoftonline, contoso domain, bare dropbox URL, contoso URL, empty-file hash
});

test('a lane with a problem notice, a wrong header or nothing usable is failed, and removals stay off', async () => {
  assert.equal(lib.laneProblem('ips', lib.parseCsvMeta(IPS)), null);                          // free-tier preamble is fine
  assert.match(lib.laneProblem('ips', lib.parseCsvMeta('# result truncated at 5000 rows\n' + IPS.split('\n').slice(1).join('\n'))), /notice/);
  assert.match(lib.laneProblem('ips', lib.parseCsvMeta('<html>oops</html>\n')), /header/);
  assert.match(lib.laneProblem('ips', lib.parseCsvMeta('ip,confidence\n10.0.0.1,95\n')), /no usable rows/);
  assert.match(lib.laneProblem('ips', lib.parseCsvMeta('ip,confidence\n')), /empty/);
});

test('URLs on protected hosts: file-hosting paths are used; sign-in, update and rewriter URLs and bare sites never', () => {
  const S = lib.makeSafetySet(), C = lib.makeCustomerSet(['contoso.com']);
  const p = (u) => lib.isProtectedCandidate(lib.classify('urls', { url: u }), S, C);
  for (const u of ['https://raw.githubusercontent.com/a/b/main/x.ps1', 'https://github.com/a/b/raw/main/x.exe',
    'https://drive.google.com/uc?export=download&id=1', 'https://www.dropbox.com/s/abc/x.zip?dl=1',
    'https://ipfs.io/ipfs/QmX', 'https://abc.workers.dev/login']) assert.equal(p(u), false, u);
  for (const u of ['https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=x',
    'https://ddec1-0-en-ctp.trendmicro.com/wis/clicktime/v1/query?url=x', 'https://dl.google.com/chrome/install.exe',
    'https://github.com/', 'https://github.com//', 'https://github.com/./', 'https://drive.google.com/?',
    'https://mail.contoso.com/a.php', 'https://www.microsoft.com/en-us/download/x']) assert.equal(p(u), true, u);
});
