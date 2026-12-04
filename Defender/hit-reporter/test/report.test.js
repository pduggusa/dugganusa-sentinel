'use strict';
// Hermetic: every network call goes to a stub. Run: node --test integrations/defender-xdr/hit-reporter/test/
const test = require('node:test');
const assert = require('node:assert/strict');
const lib = require('../lib');
const { run } = require('../report');

const NOW = Date.parse('2026-12-02T12:00:00Z');
const H = 3600000;
const CLIENT = '11111111-2222-3333-4444-555555555555';
const KEY = 'dk_test_SECRET_abcdef0123';
const SHA = 'a'.repeat(64);

const OWNED = [
  { id: '1', indicatorType: 'IpAddress', indicatorValue: '203.0.114.7', action: 'Audit', title: 'DugganUSA: c2 203.0.114.7', createdBy: CLIENT },
  { id: '2', indicatorType: 'DomainName', indicatorValue: 'evil-login.example', action: 'Block', title: 'DugganUSA: phishing evil-login.example', createdBy: CLIENT },
  { id: '3', indicatorType: 'Url', indicatorValue: 'http://evil.example/a.php', action: 'Audit', title: 'DugganUSA: phishing http://evil.example/a.php', createdBy: CLIENT },
  { id: '4', indicatorType: 'FileSha256', indicatorValue: SHA, action: 'Block', title: 'DugganUSA: TZRat', createdBy: CLIENT },
  // Not ours: same app, customer's own title; and our title from another creator.
  { id: '5', indicatorType: 'IpAddress', indicatorValue: '198.18.0.1', action: 'Block', title: 'IT block', createdBy: CLIENT },
  { id: '6', indicatorType: 'IpAddress', indicatorValue: '192.0.2.200', action: 'Block', title: 'DugganUSA: lookalike', createdBy: 'someone-else' },
];

// An alert the way Graph returns it: full of the customer's environment.
function alert(id, { detectionSource = 'customTi', created = NOW - 2 * H, evidence } = {}) {
  return {
    id, providerAlertId: id, incidentId: '77', title: 'DugganUSA: c2 203.0.114.7', detectionSource,
    serviceSource: 'microsoftDefenderForEndpoint', createdDateTime: new Date(created).toISOString(),
    firstActivityDateTime: new Date(created - 60000).toISOString(), tenantId: 'tenant-guid',
    alertWebUrl: `https://security.microsoft.com/alerts/${id}`,
    evidence: evidence || [
      { '@odata.type': '#microsoft.graph.security.deviceEvidence', deviceDnsName: 'ceo-laptop.corp.contoso.com', hostName: 'ceo-laptop',
        ipInterfaces: ['10.0.0.5', '203.0.114.250'], loggedOnUsers: [{ accountName: 'jdoe', domainName: 'CONTOSO' }] },
      { '@odata.type': '#microsoft.graph.security.userEvidence', userAccount: { accountName: 'jdoe', userPrincipalName: 'jdoe@contoso.com' } },
      { '@odata.type': '#microsoft.graph.security.ipEvidence', ipAddress: '203.0.114.7' },
      { '@odata.type': '#microsoft.graph.security.ipEvidence', ipAddress: '10.0.0.5' },
      { '@odata.type': '#microsoft.graph.security.ipEvidence', ipAddress: '198.18.0.1' },
      { '@odata.type': '#microsoft.graph.security.ipEvidence', ipAddress: '192.0.2.200' },
      { '@odata.type': '#microsoft.graph.security.urlEvidence', url: 'https://login.evil-login.example/owa?user=jdoe@contoso.com' },
      { '@odata.type': '#microsoft.graph.security.urlEvidence', url: 'https://intranet.contoso.com/' },
      { '@odata.type': '#microsoft.graph.security.processEvidence', imageFile: { sha256: SHA.toUpperCase(), fileName: 'payroll.exe', filePath: 'C:\\Users\\jdoe\\Downloads' },
        userAccount: { accountName: 'jdoe' }, processCommandLine: 'payroll.exe --user jdoe@contoso.com' },
    ],
  };
}

const ALERTS = [
  alert('da1'),
  alert('da2', { detectionSource: 'antivirus' }),                    // not ours: Microsoft's own detection
  alert('da3', { created: NOW - 72 * H }),                           // outside the window
  alert('da4', { evidence: [{ '@odata.type': '#microsoft.graph.security.urlEvidence', url: 'http://evil.example/a.php' }] }),
];

function stub({ alerts = ALERTS, owned = OWNED, hitStatus = 200, nextLink = null, alertStatus = 200 } = {}) {
  const calls = [];
  const resp = (status, body, headers = {}) => ({
    ok: status >= 200 && status < 300, status, headers: { get: (h) => headers[h.toLowerCase()] ?? null },
    text: async () => JSON.stringify(body), json: async () => body,
  });
  const fetch = async (url, init = {}) => {
    const u = String(url);
    calls.push({ url: u, method: init.method || 'GET', headers: init.headers || {}, body: init.body });
    if (u.startsWith('https://login.microsoftonline.com/')) return resp(200, { access_token: String(init.body).includes('graph.microsoft.com') ? 'graph-tok' : 'mde-tok' });
    if (u.startsWith('https://api.security.microsoft.com/api/indicators?')) return resp(200, { value: owned.filter((i) => i.createdBy === CLIENT) });
    if (u.startsWith('https://graph.microsoft.com/v1.0/security/alerts_v2')) {
      if (alertStatus !== 200) return resp(alertStatus, {});
      return resp(200, { value: alerts, ...(nextLink && !u.includes('page2') ? { '@odata.nextLink': nextLink } : {}) });
    }
    if (u === 'https://analytics.dugganusa.com/api/v1/feed/hit') return resp(hitStatus, { success: true, accepted: 3, resolved: 3, unresolved: 0, write_status: 'confirmed' });
    throw new Error(`unexpected call ${u}`);
  };
  return { fetch, calls };
}

const ENV = { DUGGANUSA_API_KEY: KEY, AZURE_TENANT_ID: 'tenant', AZURE_CLIENT_ID: CLIENT, AZURE_CLIENT_SECRET: 's', DUGGANUSA_REPORT_HITS: '1' };
const quiet = () => {};
const noSleep = async () => {};
const posts = (calls) => calls.filter((c) => c.method === 'POST' && c.url.startsWith('https://analytics.dugganusa.com/'));

test('off by default: no network call at all without DUGGANUSA_REPORT_HITS=1', async () => {
  const net = stub();
  const { DUGGANUSA_REPORT_HITS, ...env } = ENV;
  const s = await run({ argv: [], env, fetch: net.fetch, now: NOW, log: quiet });
  assert.match(s.result, /disabled/);
  assert.equal(net.calls.length, 0);
});

test('sends only our indicators that fired, with only the six contract fields', async () => {
  const net = stub();
  const s = await run({ argv: [], env: ENV, fetch: net.fetch, sleep: noSleep, now: NOW, log: quiet });
  assert.equal(s.result, 'sent');
  const p = posts(net.calls);
  assert.equal(p.length, 1, 'one batched POST');
  const body = JSON.parse(p[0].body);
  assert.deepEqual(Object.keys(body).sort(), ['consumer_kind', 'hits']);
  assert.equal(body.consumer_kind, 'defender');
  const vals = body.hits.map((h) => h.indicator).sort();
  assert.deepEqual(vals, ['203.0.114.7', SHA, 'evil-login.example', 'http://evil.example/a.php'].sort());
  for (const h of body.hits) assert.deepEqual(Object.keys(h).sort(), ['action', 'count', 'direction', 'event_id', 'indicator', 'ts']);
  const byVal = Object.fromEntries(body.hits.map((h) => [h.indicator, h]));
  assert.equal(byVal['203.0.114.7'].action, 'alerted');            // Audit indicator
  assert.equal(byVal['evil-login.example'].action, 'blocked');    // Block indicator
  assert.equal(byVal['evil-login.example'].direction, 'outbound');
});

test('no victim data: device, user, internal IP, mail address, path, title, alert id, tenant never leave', async () => {
  const net = stub();
  await run({ argv: [], env: ENV, fetch: net.fetch, sleep: noSleep, now: NOW, log: quiet });
  const raw = posts(net.calls)[0].body;
  for (const s of ['ceo-laptop', 'contoso', 'jdoe', '10.0.0.5', '203.0.114.250', 'payroll', 'Downloads', 'da1', 'da4', 'tenant-guid',
    '198.18.0.1', '192.0.2.200', 'owa', 'DugganUSA: c2']) {
    assert.ok(!raw.includes(s), `leaked ${s}`);
  }
  const body = JSON.parse(raw);
  for (const h of body.hits) for (const k of Object.keys(h)) assert.ok(!lib.BANNED_FIELDS.includes(k.toLowerCase()), `banned field ${k}`);
});

test('only customTi / customDetection alerts inside the window count', () => {
  const b = lib.buildHits(ALERTS, OWNED, { now: NOW, lookbackMs: 26 * H });
  assert.equal(b.alertsScanned, 4);
  assert.equal(b.alertsMatched, 2);   // da1 and da4; da2 is antivirus, da3 is too old
});

test('cap: never more than the configured max, never more than the server limit', () => {
  const many = Array.from({ length: 1500 }, (_, i) => ({ id: `o${i}`, indicatorType: 'IpAddress', indicatorValue: `203.0.${Math.floor(i / 250)}.${i % 250}`,
    action: 'Audit', title: 'DugganUSA: x', createdBy: CLIENT }));
  const alerts = many.map((o, i) => alert(`a${i}`, { evidence: [{ '@odata.type': '#microsoft.graph.security.ipEvidence', ipAddress: o.indicatorValue }] }));
  const b = lib.buildHits(alerts, many, { now: NOW, max: 5000 });
  assert.equal(b.hits.length, 1000);
  assert.equal(b.capped, 500);
  assert.equal(lib.buildHits(alerts, many, { now: NOW, max: 10 }).hits.length, 10);
});

test('the gate refuses foreign fields, unowned values and wrong consumer kinds', () => {
  const good = { consumer_kind: 'defender', hits: [lib.toHit({ value: '203.0.114.7', kind: 'ip', mdeAction: 'Audit', detectionSource: 'customTi', alertId: 'x', ts: NOW })] };
  assert.ok(lib.assertCleanBody(good, OWNED));
  assert.throws(() => lib.assertCleanBody({ ...good, zone: 'contoso.com' }, OWNED), /not allowed/);
  assert.throws(() => lib.assertCleanBody({ consumer_kind: 'defender', hits: [{ ...good.hits[0], user: 'jdoe' }] }, OWNED), /not allowed/);
  assert.throws(() => lib.assertCleanBody({ consumer_kind: 'defender', hits: [{ ...good.hits[0], indicator: '10.0.0.5' }] }, OWNED), /not one of our/);
  assert.throws(() => lib.assertCleanBody({ consumer_kind: 'defender', hits: [{ ...good.hits[0], indicator: '198.18.0.1' }] }, OWNED), /not one of our/);
  assert.throws(() => lib.assertCleanBody({ ...good, consumer_kind: 'sentinel' }, OWNED), /consumer_kind/);
});

test('the key goes only to analytics.dugganusa.com, only in a header, never in a URL or to Microsoft', async () => {
  const net = stub();
  const logs = [];
  await run({ argv: [], env: ENV, fetch: net.fetch, sleep: noSleep, now: NOW, log: (m) => logs.push(m) });
  for (const c of net.calls) {
    assert.ok(!c.url.includes(KEY), `key in URL ${c.url}`);
    assert.ok(!/api_key=/i.test(c.url));
    const carriesKey = JSON.stringify(c.headers).includes(KEY) || String(c.body || '').includes(KEY);
    if (c.url === 'https://analytics.dugganusa.com/api/v1/feed/hit') assert.equal(c.headers.Authorization, `Bearer ${KEY}`);
    else assert.ok(!carriesKey, `key sent to ${c.url}`);
  }
  assert.ok(!logs.join('\n').includes(KEY), 'key in logs');
});

test('no key or URL can be given on the command line', async () => {
  const net = stub();
  for (const argv of [['--key', KEY], ['--api-key=' + KEY], ['--url', 'https://evil.example']]) {
    await assert.rejects(run({ argv, env: ENV, fetch: net.fetch, now: NOW, log: quiet }), /unknown argument/);
  }
  assert.equal(net.calls.length, 0);
});

test('a nextLink pointing off Graph is not followed (the bearer token stays with Microsoft)', async () => {
  const net = stub({ nextLink: 'https://attacker.example/steal?page2' });
  const s = await run({ argv: [], env: ENV, fetch: net.fetch, sleep: noSleep, now: NOW, log: quiet });
  assert.ok(!net.calls.some((c) => c.url.startsWith('https://attacker.example')));
  assert.equal(s.alertsIncomplete, true);
});

test('--dry-run shows the body and sends nothing', async () => {
  const net = stub();
  const s = await run({ argv: ['--dry-run'], env: ENV, fetch: net.fetch, sleep: noSleep, now: NOW, log: quiet });
  assert.equal(posts(net.calls).length, 0);
  assert.equal(s.wouldSend.consumer_kind, 'defender');
  assert.ok(s.wouldSend.hits.length > 0);
});

test('event ids are stable across runs (server dedupes the daily overlap) and reveal nothing', () => {
  const a = lib.buildHits(ALERTS, OWNED, { now: NOW });
  const b = lib.buildHits(ALERTS, OWNED, { now: NOW + H });
  assert.deepEqual(a.hits.map((h) => h.event_id).sort(), b.hits.map((h) => h.event_id).sort());
  for (const h of a.hits) assert.match(h.event_id, /^[a-f0-9]{64}$/);
});

test('a failed alert read sends nothing it did not read, and says so', async () => {
  const net = stub({ alertStatus: 403 });
  const s = await run({ argv: [], env: ENV, fetch: net.fetch, sleep: noSleep, now: NOW, log: quiet });
  assert.equal(s.alertsIncomplete, true);
  assert.equal(posts(net.calls).length, 0);
});
