// Hermetic: the shipped "DUSA - enrich new incidents" rule must run on EVERY new case,
// so a new DugganUSA analytic rule (content hub update, custom rule) is enriched with no edit.
// 2026-12-13: our own workspace used hand-scoped rules instead and missed the NemesIIS rule (case 94).
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const t = require('../../Solution/Playbooks/dugganusa-enrich-incident/azuredeploy.json');

test('shipped enrich automation rule has no conditions (all new incidents)', () => {
  const r = t.resources.find((x) => x.type === 'Microsoft.SecurityInsights/automationRules');
  assert.ok(r, 'automation rule shipped');
  assert.strictEqual(r.properties.triggeringLogic.triggersWhen, 'Created');
  assert.deepStrictEqual(r.properties.triggeringLogic.conditions, []);
  assert.strictEqual(t.parameters.CreateAutomationRule.defaultValue, true);
  assert.strictEqual(t.parameters.Mode.defaultValue, 'tag-only', 'default never raises severity');
});
