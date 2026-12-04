#!/usr/bin/env node
// Builds the Microsoft Graph v1.0 detectionRule bodies (POST /security/rules/detectionRules) from the hunting .kql
// files, so a rule never drifts from the query it was reviewed as. Comment lines are dropped and the lookback is set
// to 4h: Defender gives a 1-hour custom detection a fixed 4-hour lookback on Defender data (Learn, custom-detection-rules).
// Usage: node build.js   (writes the two JSON files next to this script; no network)
'use strict';
const fs = require('fs');
const path = require('path');
const HUNT = path.join(__dirname, '..', 'hunting', 'with-sentinel');

function ruleQuery(file) {
  const kql = fs.readFileSync(path.join(HUNT, file), 'utf8');
  const out = kql.split('\n').filter((l) => !/^\s*\/\//.test(l))
    .map((l) => l.replace(/\s*\/\/ .*$/, ''))           // trailing comments
    .join('\n').replace(/let lookback = 1d;/, 'let lookback = 4h;').trim();
  if (!/let lookback = 4h;/.test(out)) throw new Error(`${file}: lookback line not found`);
  return out;
}

const RECOMMEND = 'Open the indicator in Threat intelligence > Intel explorer (search the value) to read its description and source report. '
  + 'Confirm the connection or message on the device or mailbox, then contain if it is not explained. The DugganUSA confidence is a dial, not a verdict: '
  + 'raise confidence_floor in the rule query if this indicator type is noisy for you.';

const rules = [
  {
    file: 'dugganusa-ip-network-connections.rule.json',
    body: {
      '@odata.type': '#microsoft.graph.security.detectionRule',
      id: 'dugganusa-ip-network-connections',
      displayName: 'DugganUSA - device connected to a DugganUSA IP indicator',
      description: 'A device connected to, or accepted a connection from, an active DugganUSA IPv4/IPv6 indicator at or above the confidence floor (default 80). Needs Defender for Endpoint P2 and a Sentinel workspace onboarded to the Defender portal that receives the DugganUSA TAXII feed.',
      status: 'enabled',
      queryCondition: { queryText: ruleQuery('01-dugganusa-ip-network-connections.kql') },
      schedule: { frequency: 'PT1H' },
      detectionAction: {
        alertTemplate: {
          title: 'DugganUSA: connection to a known-bad IP',
          description: 'A device connected to an IP address listed in the DugganUSA threat-intelligence feed. The custom details carry the indicator name, confidence and STIX id.',
          severity: 'medium',
          recommendedActions: RECOMMEND,
          customDetails: { Confidence: 'Confidence', IndicatorName: 'IndicatorName', IndicatorStixId: 'IndicatorStixId', RemotePort: 'RemotePort' },
          entityMappings: {
            hosts: [{ deviceIdColumn: 'DeviceId', nameColumn: 'DeviceName' }],
            ips: [{ addressColumn: 'RemoteIP' }],
          },
          tactics: [{ tactic: 'CommandAndControl', techniques: [{ technique: 'T1071' }] }],
        },
      },
    },
  },
  {
    file: 'dugganusa-email-urls-and-clicks.rule.json',
    body: {
      '@odata.type': '#microsoft.graph.security.detectionRule',
      id: 'dugganusa-email-urls-and-clicks',
      displayName: 'DugganUSA - mail carried a DugganUSA indicator',
      description: 'An email carried a URL or domain in the DugganUSA feed, or came from a DugganUSA sender domain or IP. Click-through outcome from Safe Links is included. Needs Defender for Office 365 and a Sentinel workspace onboarded to the Defender portal that receives the DugganUSA TAXII feed.',
      status: 'enabled',
      queryCondition: { queryText: ruleQuery('04-dugganusa-email-urls-and-clicks.kql') },
      schedule: { frequency: 'PT1H' },
      detectionAction: {
        alertTemplate: {
          title: 'DugganUSA: email matched a known-bad indicator',
          description: 'A message matched an indicator in the DugganUSA threat-intelligence feed (URL in the body, or the sender domain or IP). ClickedThrough > 0 means a recipient went past the Safe Links warning.',
          severity: 'medium',
          recommendedActions: RECOMMEND + ' For mail: check DeliveryLocation; purge the message from other mailboxes if it was delivered.',
          customDetails: { Confidence: 'Confidence', MatchedOn: 'MatchedOn', IndicatorStixId: 'IndicatorStixId', ClickedThrough: 'ClickedThrough' },
          entityMappings: {
            mailMessages: [{ networkMessageIdColumn: 'NetworkMessageId', recipientColumn: 'RecipientEmailAddress', senderColumn: 'SenderFromAddress', subjectColumn: 'Subject' }],
            urls: [{ addressColumn: 'Url' }],
          },
          tactics: [{ tactic: 'InitialAccess', techniques: [{ technique: 'T1566' }] }],
        },
      },
    },
  },
];

for (const r of rules) fs.writeFileSync(path.join(__dirname, r.file), JSON.stringify(r.body, null, 2) + '\n');
console.log(`wrote ${rules.map((r) => r.file).join(', ')}`);
