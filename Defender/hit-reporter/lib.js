'use strict';
/**
 * Pure logic for the Defender -> DugganUSA hit reporter. No I/O here.
 *
 * What it answers: which of OUR indicators (the custom indicators mde-indicator-sync loaded) actually fired
 * in this tenant. What it sends: the indicator value, action, direction, a timestamp, and a one-way event id.
 *
 * The privacy rule is structural, not a filter of bad fields: a value is sent only if it is byte-for-byte
 * one of the indicators this tenant's sync loaded from the DugganUSA feed (owned set). Device names, users,
 * internal IPs, mail addresses, file paths, alert titles and ids never enter the payload, because the payload
 * is built from the owned value, not copied from the alert. The alert id only feeds a SHA-256 for the
 * server's idempotency key. assertCleanBody() is a second, independent gate on the finished body.
 *
 * Graph facts (Learn, read 2026-12-02): GET /security/alerts_v2 needs SecurityAlert.Read.All (application);
 * $filter works on createdDateTime and serviceSource but NOT detectionSource, so detectionSource is checked
 * here; detectionSource 'customTi' = custom threat intelligence (our custom indicators), 'customDetection' =
 * custom detection rules. Evidence types used: ipEvidence.ipAddress, urlEvidence.url,
 * fileEvidence.fileDetails.sha256/sha1, processEvidence.imageFile.sha256/sha1.
 */
const crypto = require('crypto');

const HIT_FIELDS = ['indicator', 'action', 'direction', 'count', 'ts', 'event_id'];
const BODY_FIELDS = ['consumer_kind', 'hits'];
// Mirrors BANNED_FIELDS in microservices/analytics-dashboard/routes/api/v1/feed-hit.js (the server drops them too).
const BANNED_FIELDS = ['src_ip', 'source_ip', 'srcip', 'victim', 'victim_ip', 'asset', 'target', 'internal_ip', 'host',
  'dst', 'dest', 'destination', 'client_ip', 'user', 'username', 'email'];
const SERVER_MAX_HITS = 1000;
const REPORTED_SOURCES = new Set(['customTi', 'customDetection']);
const TITLE_PREFIX = 'DugganUSA:';

const sha256 = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');

/** Owned MDE indicators -> lookup tables. `owned` = GET /api/indicators rows filtered by createdBy + title prefix. */
function indexOwned(owned) {
  const byType = { IpAddress: new Map(), Url: new Map(), DomainName: new Map(), File: new Map() };
  for (const i of owned || []) {
    if (!i || !String(i.title || '').startsWith(TITLE_PREFIX)) continue;
    const v = String(i.indicatorValue || '');
    if (!v) continue;
    const t = String(i.indicatorType || '');
    const slot = t.startsWith('File') ? byType.File : byType[t];
    if (slot) slot.set(v.toLowerCase(), { value: v, action: String(i.action || 'Audit') });
  }
  return byType;
}

function hostOf(u) {
  try { return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(u) ? u : `http://${u}`).hostname.toLowerCase(); } catch { return ''; }
}

/** Which owned indicators does this alert's evidence name? Returns [{value, kind, mdeAction}]. */
function matchAlert(alert, idx) {
  const found = new Map();
  const add = (o, kind) => { if (o) found.set(`${kind}|${o.value}`, { value: o.value, kind, mdeAction: o.action }); };
  for (const ev of (alert && Array.isArray(alert.evidence)) ? alert.evidence : []) {
    const type = String((ev && ev['@odata.type']) || '');
    if (type.endsWith('.ipEvidence')) add(idx.IpAddress.get(String(ev.ipAddress || '').toLowerCase()), 'ip');
    else if (type.endsWith('.urlEvidence')) {
      const url = String(ev.url || '');
      add(idx.Url.get(url.toLowerCase()), 'url');
      const h = hostOf(url);
      if (h) {
        // A domain indicator covers its subdomains: walk up the labels.
        const labels = h.split('.');
        for (let i = 0; i < labels.length - 1; i++) add(idx.DomainName.get(labels.slice(i).join('.')), 'domain');
      }
    } else if (type.endsWith('.fileEvidence') || type.endsWith('.processEvidence')) {
      const f = type.endsWith('.fileEvidence') ? ev.fileDetails : ev.imageFile;
      for (const h of [f && f.sha256, f && f.sha1]) if (h) add(idx.File.get(String(h).toLowerCase()), 'file');
    }
  }
  return [...found.values()];
}

/** Exactly the six allowed fields, built from scratch. Nothing from the alert is copied. */
function toHit({ value, kind, mdeAction, detectionSource, alertId, ts }) {
  const action = detectionSource === 'customTi' && /^(Block|Warn|BlockAndRemediate)$/i.test(mdeAction) ? 'blocked' : 'alerted';
  const direction = kind === 'url' || kind === 'domain' ? 'outbound' : 'unknown';
  return {
    indicator: value,
    action,
    direction,
    count: 1,
    ts,
    event_id: sha256(`defender|${alertId}|${value.toLowerCase()}`),
  };
}

/**
 * Alerts -> hits. Only alerts from our custom indicators or custom detections, created inside the window.
 * @returns {{hits:object[], alertsScanned:number, alertsMatched:number, capped:number}}
 */
function buildHits(alerts, owned, { now = Date.now(), lookbackMs = 26 * 3600000, max = 500 } = {}) {
  const idx = indexOwned(owned);
  const since = now - lookbackMs;
  const byEvent = new Map();
  let alertsScanned = 0, alertsMatched = 0;
  for (const a of alerts || []) {
    alertsScanned++;
    if (!a || !REPORTED_SOURCES.has(a.detectionSource)) continue;
    const ts = Date.parse(a.firstActivityDateTime || a.createdDateTime);
    if (!Number.isFinite(ts) || ts < since || ts > now + 60000) continue;
    const m = matchAlert(a, idx);
    if (!m.length) continue;
    alertsMatched++;
    for (const x of m) {
      const h = toHit({ ...x, detectionSource: a.detectionSource, alertId: String(a.id || ''), ts });
      byEvent.set(h.event_id, h);
    }
  }
  const all = [...byEvent.values()].sort((a, b) => b.ts - a.ts);
  const cap = Math.min(max, SERVER_MAX_HITS);
  return { hits: all.slice(0, cap), alertsScanned, alertsMatched, capped: Math.max(0, all.length - cap) };
}

/** Independent last gate. Throws unless the body is exactly the contract and every value is owned. */
function assertCleanBody(body, owned) {
  const ownedValues = new Set((owned || []).filter((i) => String(i.title || '').startsWith(TITLE_PREFIX)).map((i) => String(i.indicatorValue)));
  for (const k of Object.keys(body || {})) if (!BODY_FIELDS.includes(k)) throw new Error(`hit body field not allowed: ${k}`);
  if (body.consumer_kind !== 'defender') throw new Error('consumer_kind must be defender');
  if (!Array.isArray(body.hits) || body.hits.length > SERVER_MAX_HITS) throw new Error('hits must be an array of at most 1000');
  for (const h of body.hits) {
    for (const k of Object.keys(h)) {
      if (!HIT_FIELDS.includes(k)) throw new Error(`hit field not allowed: ${k}`);
      if (BANNED_FIELDS.includes(k.toLowerCase())) throw new Error(`banned field: ${k}`);
    }
    if (!ownedValues.has(h.indicator)) throw new Error('hit indicator is not one of our loaded indicators');
    if (!['blocked', 'alerted', 'observed'].includes(h.action)) throw new Error('bad action');
    if (!['inbound', 'outbound', 'unknown'].includes(h.direction)) throw new Error('bad direction');
    if (!Number.isFinite(h.ts) || !/^[a-f0-9]{64}$/.test(h.event_id)) throw new Error('bad ts or event_id');
  }
  return true;
}

module.exports = { HIT_FIELDS, BODY_FIELDS, BANNED_FIELDS, REPORTED_SOURCES, indexOwned, matchAlert, toHit, buildHits, assertCleanBody, sha256 };
