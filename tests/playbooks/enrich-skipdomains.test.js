'use strict';
// DUSA-Enrich-Incident SkipDomains check (1.9.1).
//
// 1.9.0 compared only a value's last two labels with SkipDomains, so a subdomain of a 3-label entry
// (internal.contoso.com) or of a country-code entry (contoso.co.uk) was still looked up. This test
// EVALUATES THE SHIPPED TEMPLATE'S OWN EXPRESSIONS with a small interpreter for the Logic Apps functions
// they use: the SkipDomains normalization, the per-value For_each_skip_check, the Filter_values where
// clause and the DUSA-dom: group-key check. It also checks the fail-closed wiring and that no Terminate
// runs after a Skipped step. The 1.9.0 clause is kept below as a control that must leak.
//
// The interpreter does not prove that Azure accepts every function name: a live run is still needed
// after a template change (az deployment group validate does not check expression function names).
//
// Hermetic, no network. Run from the repo root: node --test tests/
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('path');
const fs = require('fs');

// ---------- a minimal Logic Apps expression interpreter (only what these actions use) ----------
function parse(src) {
  let i = 0;
  const ws = () => { while (i < src.length && /\s/.test(src[i])) i++; };
  function value() {
    ws();
    if (src[i] === "'") {
      let s = ''; i++;
      for (;;) {
        if (i >= src.length) throw new Error('unterminated string');
        if (src[i] === "'") { if (src[i + 1] === "'") { s += "'"; i += 2; continue; } i++; break; }
        s += src[i++];
      }
      return { lit: s };
    }
    const num = /^-?\d+(\.\d+)?/.exec(src.slice(i));
    if (num) { i += num[0].length; return { lit: Number(num[0]) }; }
    const id = /^[A-Za-z_][A-Za-z0-9_]*/.exec(src.slice(i));
    if (!id) throw new Error(`unexpected '${src.slice(i, i + 20)}' at ${i}`);
    i += id[0].length; ws();
    if (id[0] === 'true' || id[0] === 'false' || id[0] === 'null') return { lit: id[0] === 'null' ? null : id[0] === 'true' };
    if (src[i] !== '(') throw new Error(`expected ( after ${id[0]}`);
    i++; const args = []; ws();
    if (src[i] === ')') i++;
    else for (;;) { args.push(value()); ws(); if (src[i] === ',') { i++; continue; } if (src[i] === ')') { i++; break; } throw new Error(`expected , or ) at ${i}`); }
    let node = { fn: id[0], args };
    for (;;) { // accessors: ?['x'] or ['x']
      ws();
      const m = /^\??\[\s*'([^']*)'\s*\]/.exec(src.slice(i));
      if (!m) break;
      i += m[0].length; node = { get: m[1], of: node };
    }
    return node;
  }
  const v = value(); ws();
  if (i !== src.length) throw new Error(`trailing input at ${i}`);
  return v;
}
const arr = (x) => { if (!Array.isArray(x)) throw new Error(`expected array, got ${JSON.stringify(x)}`); return x; };
const FN = {
  if: (c, a, b) => (c ? a : b), not: (a) => !a, and: (...a) => a.every(Boolean), or: (...a) => a.some(Boolean),
  equals: (a, b) => JSON.stringify(a) === JSON.stringify(b), greater: (a, b) => a > b,
  empty: (x) => x == null || (typeof x === 'string' || Array.isArray(x) ? x.length === 0 : typeof x === 'object' ? Object.keys(x).length === 0 : false),
  contains: (c, v) => (Array.isArray(c) ? c.some((x) => JSON.stringify(x) === JSON.stringify(v)) : typeof c === 'string' ? c.includes(v) : c && typeof c === 'object' ? Object.prototype.hasOwnProperty.call(c, v) : false),
  createArray: (...a) => a,
  split: (s, d) => String(s).split(d), join: (a, d) => arr(a).join(d),
  take: (a, n) => (typeof a === 'string' ? a.slice(0, n) : arr(a).slice(0, n)),
  skip: (a, n) => (typeof a === 'string' ? a.slice(n) : arr(a).slice(n)),
  length: (a) => (typeof a === 'string' ? a.length : arr(a).length),
  max: (...a) => Math.max(...a), sub: (a, b) => a - b,
  intersection: (a, b) => { const B = arr(b).map((x) => JSON.stringify(x)); return [...new Set(arr(a).map((x) => JSON.stringify(x)))].filter((x) => B.includes(x)).map((x) => JSON.parse(x)); },
  startsWith: (s, p) => String(s).toLowerCase().startsWith(String(p).toLowerCase()), // Logic Apps: case-insensitive
  endsWith: (s, p) => String(s).toLowerCase().endsWith(String(p).toLowerCase()),
  toLower: (s) => String(s).toLowerCase(), trim: (s) => String(s).trim(),
  replace: (s, a, b) => String(s).split(a).join(b), // Logic Apps: case-sensitive, every occurrence
  string: (x) => (typeof x === 'string' ? x : JSON.stringify(x)), concat: (...a) => a.join(''),
  substring: (s, start, len) => { s = String(s); if (start > s.length || (len !== undefined && start + len > s.length)) throw new Error('substring out of range'); return len === undefined ? s.slice(start) : s.substr(start, len); },
};
function evaluate(node, ctx) {
  if ('lit' in node) return node.lit;
  if ('get' in node) { const o = evaluate(node.of, ctx); return o == null ? null : (o[node.get] === undefined ? null : o[node.get]); }
  if (node.fn === 'item') return ctx.item;
  if (node.fn === 'body') return ctx.body[evaluate(node.args[0], ctx)];
  if (node.fn === 'parameters') return ctx.parameters[evaluate(node.args[0], ctx)];
  if (node.fn === 'items') return ctx.items[evaluate(node.args[0], ctx)];
  if (node.fn === 'variables') return ctx.variables[evaluate(node.args[0], ctx)];
  const f = FN[node.fn];
  if (!f) throw new Error(`function ${node.fn} not implemented in this checker`);
  if (node.fn === 'if') return evaluate(node.args[0], ctx) ? evaluate(node.args[1], ctx) : evaluate(node.args[2], ctx);
  return f(...node.args.map((a) => evaluate(a, ctx)));
}
const expr = (s) => parse(String(s).replace(/^@/, ''));

// ---------- load the shipped template ----------
const tplPath = path.resolve(__dirname, '..', '..', 'Solution', 'Playbooks', 'dugganusa-enrich-incident', 'azuredeploy.json');
const tpl = JSON.parse(fs.readFileSync(tplPath, 'utf8'));
const wf = tpl.resources.find((r) => String(r.type).startsWith('Microsoft.Logic'));
const A = wf.properties.definition.actions;
const CA = A.Condition_any.actions;
const LOOP = A.For_each_skip_check;
const KLOOP = CA.For_each_key_skip_check;
const P_NORM_K = expr(A.Select_normalized.inputs.select.k);
const P_NORM_V = expr(A.Select_normalized.inputs.select.v);
const P_SEL1 = expr(A.Select_skip_domains.inputs.select);
const P_SEL2 = expr(A.Select_skip_trailing.inputs.select);
const P_NONEMPTY = expr(A.Filter_skip_domains.inputs.where);
const P_ENTRY = expr(LOOP.actions.Filter_skip_entry.inputs.where);
const P_APPEND = expr(LOOP.actions.Condition_skip_hit.actions.Append_skip_hit.inputs.value);
const P_VALUES = expr(A.Filter_values.inputs.where);
const P_KEY_ENTRY = expr(KLOOP.actions.Filter_key_skip_entry.inputs.where);
const P_KEY_APPEND = expr(KLOOP.actions.Condition_key_skip_hit.actions.Append_key_skip_hit.inputs.value);
const P_KEYS = expr(CA.Filter_keys.inputs.where);
const KCOND = KLOOP.actions.Condition_key_skip_hit.expression;
// An If action's condition object: {and|or: [...]}, {greater|equals|...: [a, b]}; operands are '@expr' strings or literals.
function cond(c, ctx) {
  const [[op, args]] = Object.entries(c);
  if (op === 'and') return args.every((x) => cond(x, ctx));
  if (op === 'or') return args.some((x) => cond(x, ctx));
  if (op === 'not') return !cond(args, ctx);
  const val = (a) => (typeof a === 'string' && a.startsWith('@') ? evaluate(expr(a), ctx) : a);
  const f = FN[op]; if (!f) throw new Error(`condition ${op} not implemented`);
  return f(...args.map(val));
}

function normalized(skip) {
  const s1 = skip.map((item) => evaluate(P_SEL1, { item, parameters: { SkipDomains: skip }, body: {} }));
  const s2 = s1.map((item) => evaluate(P_SEL2, { item, body: {} }));
  return s2.filter((item) => evaluate(P_NONEMPTY, { item, body: {} }));
}
// Select_normalized over the raw Select_values rows.
const normValues = (rows) => rows.map((item) => ({ k: evaluate(P_NORM_K, { item, body: {} }), v: evaluate(P_NORM_V, { item, body: {} }) }));
// For_each_skip_check, run the way Logic Apps runs it: sequentially over body('Select_normalized').
function skipHits(candidates, skip) {
  const entries = normalized(skip); const hits = [];
  for (const c of candidates) {
    const items = { For_each_skip_check: c };
    const matched = entries.filter((item) => evaluate(P_ENTRY, { item, items, body: {} }));
    if (matched.length > 0) hits.push(evaluate(P_APPEND, { items, body: {} }));
  }
  return hits;
}
// Filter_values over the candidates, with SkipHits as the loop left it. Returns the values looked up.
function lookedUp(raw, skip) {
  const candidates = normValues(raw);
  const variables = { SkipHits: skipHits(candidates, skip) };
  return candidates.filter((item) => evaluate(P_VALUES, { item, variables, parameters: { SkipDomains: skip }, body: {} })).map((c) => c.v);
}
const withheld = (v, skip) => lookedUp([{ k: 'domain', v }], skip).length === 0;
// For_each_key_skip_check then Filter_keys over a list of group keys.
function keptKeys(keys, skip) {
  const entries = normalized(skip); const hits = [];
  for (const key of keys) {
    const items = { For_each_key_skip_check: key };
    const matched = entries.filter((item) => evaluate(P_KEY_ENTRY, { item, items, body: {} }));
    if (cond(KCOND, { items, body: { Filter_key_skip_entry: matched } })) hits.push(evaluate(P_KEY_APPEND, { items, body: {} }));
  }
  return keys.filter((item) => evaluate(P_KEYS, { item, variables: { SkipKeyHits: hits }, parameters: { SkipDomains: skip }, body: {} }));
}
const lbl = (n, p) => Array.from({ length: n }, (_, i) => `${p}${i}`).join('.');
const labels = (s) => s.split('.').length;

test('template wiring: Select_values -> Select_normalized -> normalize -> For_each_skip_check -> Filter_values -> Condition_any', () => {
  assert.deepEqual(A.Select_normalized.runAfter, { Select_values: ['Succeeded'] });
  assert.equal(A.Select_normalized.inputs.from, "@body('Select_values')");
  assert.deepEqual(A.Select_skip_domains.runAfter, { Select_normalized: ['Succeeded'] });
  assert.deepEqual(A.Select_skip_trailing.runAfter, { Select_skip_domains: ['Succeeded'] });
  assert.deepEqual(A.Filter_skip_domains.runAfter, { Select_skip_trailing: ['Succeeded'] });
  assert.deepEqual(A.For_each_skip_check.runAfter, { Filter_skip_domains: ['Succeeded'] });
  assert.deepEqual(A.Filter_values.runAfter, { For_each_skip_check: ['Succeeded'] });
  assert.deepEqual(A.Condition_any.runAfter, { Compose_values: ['Succeeded'] });
  assert.equal(LOOP.foreach, "@body('Select_normalized')", 'the skip check reads the normalized values');
  assert.equal(A.Filter_values.inputs.from, "@body('Select_normalized')", 'the lookup list is built from the same normalized values');
  assert.equal(A.Select_kept.inputs.from, "@body('Filter_values')");
  assert.equal(LOOP.runtimeConfiguration.concurrency.repetitions, 1);
  assert.equal(LOOP.actions.Filter_skip_entry.inputs.from, "@body('Filter_skip_domains')");
  assert.equal(A.Select_skip_domains.inputs.from, "@parameters('SkipDomains')");
  assert.ok(A.Filter_values.inputs.where.includes("not(contains(variables('SkipHits'), item()?['v']))"));
  assert.ok(!A.Filter_values.inputs.where.includes("parameters('SkipDomains')"), 'the raw, un-normalized list is no longer compared');
  assert.ok(!/join\(skip\(split/.test(A.Filter_values.inputs.where), 'no last-two-labels clause left');
  // SkipHits / SkipKeyHits are initialized at the top level, before anything reads them.
  for (const [init, name] of [['Init_skip_hits', 'SkipHits'], ['Init_skip_key_hits', 'SkipKeyHits']]) {
    assert.equal(A[init].type, 'InitializeVariable');
    assert.equal(A[init].inputs.variables[0].name, name);
  }
});

test('fail closed: every step from the trigger to Condition_any runs only after its predecessor Succeeded; a failure posts the honest comment and terminates Failed', () => {
  let cur = 'Condition_any'; const seen = [];
  while (Object.keys(A[cur].runAfter || {}).length) {
    assert.equal(Object.keys(A[cur].runAfter).length, 1, `${cur} has one predecessor`);
    const [[prev, st]] = Object.entries(A[cur].runAfter);
    assert.deepEqual(st, ['Succeeded'], `${cur} runs after ${prev} on ${st}`);
    seen.push(cur); cur = prev;
  }
  for (const k of ['Init_skip_hits', 'Select_values', 'Select_normalized', 'Filter_skip_domains', 'For_each_skip_check', 'Filter_values', 'Compose_values']) assert.ok(seen.includes(k), `${k} is on the path to Condition_any`);
  assert.equal(cur, 'Init_rows');
  assert.deepEqual(A.Comment_filter_failed.runAfter, { Compose_values: ['Failed', 'Skipped', 'TimedOut'] });
  assert.match(A.Comment_filter_failed.inputs.body.message, /nothing looked up/);
  assert.match(A.Comment_filter_failed.inputs.body.message, /nothing was sent to DugganUSA/);
  assert.equal(A.Terminate_filter_failed.type, 'Terminate');
  assert.equal(A.Terminate_filter_failed.inputs.runStatus, 'Failed');
  assert.deepEqual(Object.keys(A.Terminate_filter_failed.runAfter), ['Comment_filter_failed']);
  // Nothing that sends to DugganUSA lives outside Condition_any.
  const topHttp = Object.entries(A).filter(([, v]) => v.type === 'Http').map(([k]) => k);
  assert.deepEqual(topHttp, []);
  // The key check sits between Select_tags and Filter_keys.
  assert.deepEqual(KLOOP.runAfter, { Select_tags: ['Succeeded'] });
  assert.deepEqual(CA.Filter_keys.runAfter, { For_each_key_skip_check: ['Succeeded'] });
  assert.equal(KLOOP.runtimeConfiguration.concurrency.repetitions, 1);
});

test('no Terminate runs after a Skipped step (AI Pack 0.1.1 bug: the fail-closed terminate ended every healthy run)', () => {
  const found = [];
  (function walk(o) {
    if (!o || typeof o !== 'object') return;
    for (const [k, v] of Object.entries(o)) {
      if (v && typeof v === 'object' && v.type === 'Terminate') found.push([k, v.runAfter || {}]);
      walk(v);
    }
  })(tpl);
  assert.ok(found.length >= 1, 'template has a Terminate action');
  for (const [name, ra] of found) {
    for (const [pred, states] of Object.entries(ra)) assert.ok(!states.includes('Skipped'), `${name} runs after ${pred} Skipped: it would end healthy runs`);
  }
});

test('every expression in the workflow is under the 8,192-character Logic Apps limit', () => {
  const walk = (o) => (typeof o === 'string' ? [o] : o && typeof o === 'object' ? Object.values(o).flatMap(walk) : []);
  const longest = Math.max(...walk(wf.properties.definition).filter((s) => s.startsWith('@')).map((s) => s.length));
  assert.ok(longest < 8192, `longest expression ${longest}`);
});

test('exact match, and a look-alike sibling is NOT withheld (notcontoso.com vs contoso.com)', () => {
  const S = ['contoso.com'];
  for (const v of ['contoso.com', 'mail.contoso.com', 'a.b.c.contoso.com']) assert.ok(withheld(v, S), v);
  for (const v of ['notcontoso.com', 'contoso.com.evil.net', 'contoso.co']) assert.ok(!withheld(v, S), v);
});

test('3-label entry: subdomains withheld (the 1.9.0 leak); the parent and siblings are not', () => {
  const S = ['internal.contoso.com'];
  for (const v of ['internal.contoso.com', 'vpn.internal.contoso.com', 'x.y.internal.contoso.com']) assert.ok(withheld(v, S), v);
  for (const v of ['contoso.com', 'other.contoso.com', 'notinternal.contoso.com']) assert.ok(!withheld(v, S), v);
});

test('ccTLD entry: contoso.co.uk covers its subdomains, not the rest of .co.uk', () => {
  const S = ['contoso.co.uk'];
  for (const v of ['contoso.co.uk', 'shop.contoso.co.uk', 'a.b.contoso.co.uk']) assert.ok(withheld(v, S), v);
  for (const v of ['evil.co.uk', 'co.uk', 'contoso.co.uk.evil.net']) assert.ok(!withheld(v, S), v);
});

test('entries are normalized: case, spaces, leading *. or ., trailing .; empty entries ignored', () => {
  for (const e of ['.Contoso.COM', '*.contoso.com', 'contoso.com.', '  contoso.com  ', 'CONTOSO.COM']) {
    assert.ok(withheld('mail.contoso.com', [e]), JSON.stringify(e));
    assert.ok(withheld('contoso.com', [e]), JSON.stringify(e));
  }
  assert.deepEqual(normalized(['', ' ', '.', '*.']), [], 'empty entries vanish instead of matching everything');
  assert.ok(!withheld('github.com', ['', '.', '*.']));
});

test('depth-free: 15-, 16- and 32-label values, a 14-label entry, a leading-dot uppercase entry', () => {
  const v15 = `${lbl(12, 'l')}.internal.contoso.com`; assert.equal(labels(v15), 15);
  assert.ok(withheld(v15, ['internal.contoso.com']), '15-label value, 3-label entry');
  const v16 = `${lbl(13, 'a')}.contoso.co.uk`; assert.equal(labels(v16), 16);
  assert.ok(withheld(v16, ['contoso.co.uk']), '16-label value, ccTLD entry');
  const v32 = `${lbl(30, 'l')}.contoso.com`; assert.equal(labels(v32), 32);
  assert.ok(withheld(v32, ['contoso.com']), '32-label value, 2-label entry');
  const e14 = `${lbl(12, 'e')}.contoso.com`; assert.equal(labels(e14), 14);
  assert.ok(withheld(e14, [e14]), '14-label entry, exact');
  assert.ok(withheld(`x.y.${e14}`, [e14]), '14-label entry covers its subdomains');
  assert.ok(withheld(v15, ['.INTERNAL.Contoso.com']), 'leading dot + uppercase entry');
  assert.ok(!withheld(`${lbl(12, 'l')}.contoso.com`, ['internal.contoso.com']), 'deep sibling is not withheld');
});

test('a mixed batch: only matching domains withheld; IPs and hashes are never compared with SkipDomains', () => {
  const H = 'a'.repeat(64);
  const cands = [
    { k: 'domain', v: 'a.internal.contoso.com' }, { k: 'domain', v: 'contoso.com' }, { k: 'domain', v: 'shop.contoso.co.uk' },
    { k: 'ip', v: '203.0.113.9' }, { k: 'domain', v: 'github.com' }, { k: 'hash', v: H }, { k: 'ip', v: '10.1.2.3' },
  ];
  const S = ['internal.contoso.com', '*.Contoso.co.uk.'];
  assert.deepEqual(skipHits(normValues(cands), S), ['a.internal.contoso.com', 'shop.contoso.co.uk']);
  assert.deepEqual(lookedUp(cands, S), ['contoso.com', '203.0.113.9', 'github.com', H], 'private IP still dropped by the existing rules');
  assert.ok(lookedUp([{ k: 'ip', v: '93.184.216.34' }], ['216.34']).length === 1, 'an IP is not matched against a SkipDomains entry');
});

test('values are normalized like entries: trailing dot, uppercase, spaces cannot slip past SkipDomains', () => {
  const S = ['internal.contoso.com'];
  for (const v of ['vpn.internal.contoso.com.', 'VPN.Internal.Contoso.COM.', '  vpn.internal.contoso.com  ', ' VPN.internal.contoso.com. ', 'internal.contoso.com.'])
    assert.ok(withheld(v, S), JSON.stringify(v));
  // What is looked up is the normalized value, and a non-matching name still goes out.
  assert.deepEqual(lookedUp([{ k: 'domain', v: ' GitHub.com. ' }], S), ['github.com']);
  assert.deepEqual(lookedUp([{ k: 'ip', v: ' 203.0.113.9 ' }], S), ['203.0.113.9']);
  assert.ok(withheld('.', []), 'a lone dot is empty after normalizing and dropped');
});

test('fail closed on malformed domains: still malformed after one trailing dot is removed means withheld', () => {
  for (const v of ['a.contoso.com..', 'vpn.internal.contoso.com..', 'a..contoso.com', '.a.contoso.com', '..', ' . ']) {
    assert.ok(withheld(v, []), `${JSON.stringify(v)} with no SkipDomains`);
    assert.ok(withheld(v, ['internal.contoso.com']), `${JSON.stringify(v)} with SkipDomains`);
  }
  assert.ok(withheld('printer.local.', []), 'built-in suffix checked on the normalized value');
  assert.ok(withheld('PRINTER.Local. ', []));
  assert.ok(withheld('host.corp.', []));
  // Controls: ordinary names still go out, one trailing dot is fine.
  assert.deepEqual(lookedUp([{ k: 'domain', v: 'evil.example' }], []), ['evil.example']);
  assert.deepEqual(lookedUp([{ k: 'domain', v: 'evil.example.' }], ['contoso.com']), ['evil.example']);
  assert.deepEqual(lookedUp([{ k: 'ip', v: '203.0.113.9' }], []), ['203.0.113.9']);
});

test('the existing built-in rules still hold (.local, .corp, reverse DNS, no dot)', () => {
  for (const v of ['printer.local', 'host.corp', '4.3.2.1.in-addr.arpa', 'localhost']) assert.ok(withheld(v, []), v);
  assert.ok(!withheld('github.com', []));
});

test('DUSA-dom: group keys follow the same rule; other keys are untouched', () => {
  const keys = ['DUSA-dom:contoso.co.uk', 'DUSA-dom:notcontoso.co.uk', 'DUSA-dom:vpn.internal.contoso.com', 'DUSA-dom:contoso.com',
    'DUSA-net:203.0.113.0/24', 'DUSA-net:8.8.8.0/24', 'DUSA-fam:contoso.co.uk', '', 'DUSA-dom:'];
  assert.deepEqual(keptKeys(keys, ['contoso.co.uk', '.Internal.Contoso.com']),
    ['DUSA-dom:notcontoso.co.uk', 'DUSA-dom:contoso.com', 'DUSA-net:203.0.113.0/24', 'DUSA-fam:contoso.co.uk']);
  assert.deepEqual(keptKeys(['DUSA-dom:contoso.com'], []), ['DUSA-dom:contoso.com']);
  assert.deepEqual(keptKeys(['DUSA-dom:vpn.internal.contoso.com.', 'DUSA-dom:Shop.Contoso.CO.UK.', 'DUSA-dom: contoso.co.uk '], ['internal.contoso.com', 'contoso.co.uk']), [],
    'trailing-dot, uppercase and space-padded DUSA-dom: keys are covered');
  assert.deepEqual(keptKeys(['DUSA-dom:a.contoso.com..', 'DUSA-dom:a..contoso.com', 'DUSA-dom:.a.contoso.com', 'DUSA-dom:evil.example', 'DUSA-dom:evil.example.', 'DUSA-net:203.0.113.0/24'], []),
    ['DUSA-dom:evil.example', 'DUSA-dom:evil.example.', 'DUSA-net:203.0.113.0/24'], 'malformed DUSA-dom: keys never become tags');
});

test('CONTROL: the 1.9.0 clause leaks 3-label and ccTLD subdomains (so this test can see the bug)', () => {
  const OLD = "equals(length(intersection(createArray(concat('.', join(skip(split(item()?['v'], '.'), max(sub(length(split(item()?['v'], '.')), 2), 0)), '.')), item()?['v']), parameters('SkipDomains'))), 0)";
  const NEW = "not(contains(variables('SkipHits'), item()?['v']))";
  const W = A.Filter_values.inputs.where;
  assert.ok(W.includes(NEW), 'located the new clause');
  const oldWhere = parse(W.replace(NEW, OLD).replace(/^@/, ''));
  const oldKeeps = (v, S) => evaluate(oldWhere, { item: { k: 'domain', v }, variables: {}, parameters: { SkipDomains: S }, body: {} });
  assert.equal(oldKeeps('vpn.internal.contoso.com', ['internal.contoso.com']), true, '1.9.0 looked this up');
  assert.equal(oldKeeps('shop.contoso.co.uk', ['.contoso.co.uk']), true, '1.9.0 looked this up');
  assert.equal(oldKeeps('mail.contoso.com', ['.contoso.com']), false, '1.9.0 did catch the 2-label case');
  assert.equal(withheld('vpn.internal.contoso.com', ['internal.contoso.com']), true);
  assert.equal(withheld('shop.contoso.co.uk', ['.contoso.co.uk']), true);
});
