# Prompts for Security Copilot and other assistants

Plain-English prompts to paste into Microsoft Security Copilot, Microsoft 365 Copilot, GitHub Copilot, Claude or ChatGPT to work with DugganUSA indicators and the enrich playbook's tags in Sentinel and Defender.

**Be clear about what these are.** They are prompts, not a Security Copilot plugin: DugganUSA does not ship one. Whether Security Copilot can answer them depends on which Microsoft plugins and data your tenant has turned on. We have not tested them in Security Copilot. An assistant that cannot read your data (GitHub Copilot, Claude, ChatGPT) can still turn each one into KQL for you to run in **Advanced hunting**; the facts each prompt relies on are listed so it gets the names right.

## Facts the assistant needs

- Indicators: table `ThreatIntelIndicators` (never `ThreatIntelligenceIndicator`). DugganUSA rows: `SourceSystem has "DugganUSA"` or `tostring(Data.created_by_ref) == "identity--f4a8c3d2-1b9e-4f7a-8c2d-9e3f5b6a7c8d"`. Latest row per `Id` over 14 days; active = `IsActive`, not `IsDeleted`, `ValidUntil` in the future.
- Confidence: default threshold 80, never above 95.
- Enrich playbook tags on incidents: `DUSA:observed` (our sensors), `DUSA:curated` (our research, tied to a family or actor), `DUSA:feed` (a public list we carry, named at its source), `DUSA:reference-only` (named in public PoC code or research, not a detection), `DUSA:block-coverage` (a range we carry covers it, no exact record), `DUSA:adjacent-only` (its /24 or domain is held, it is not), `DUSA:not-held` (no record), `DUSA:unknown` (lookup failed: look again).
- **`unknown` and `not-held` never mean clean.** Never close or downgrade an incident on our verdict.

## Prompts

1. "Show incidents from the last 24 hours tagged DUSA:observed or DUSA:curated. For each, summarize who the attacker is from the DugganUSA enrichment comment (family or actor, confidence, lanes) and which of our users, devices or mailboxes are involved."
2. "List incidents from the last 7 days tagged DUSA:unknown. These lookups failed; group them by indicator so I can look them up again. Do not treat any of them as clean."
3. "Which incidents this week were raised to High by the comment 'DUSA: severity raised to High from'? Give the original severity, the indicator and the reason in the comment."
4. "Using ThreatIntelIndicators, how many active DugganUSA indicators do we hold by type, how many are at confidence 80 or above, and when did the DugganUSA TAXII connector last write a row? Flag it if that was more than 48 hours ago."
5. "Did any device connect to, or accept a connection from, an active DugganUSA IP indicator with confidence 80 or higher in the last 24 hours? Show device, process, account and the indicator's name and description."
6. "Did any email in the last 24 hours carry a URL or domain that is an active DugganUSA indicator at confidence 80 or above, or come from a DugganUSA sender domain or IP? Did anyone click through?"
7. "Was there any sign-in to our Microsoft accounts in the last 7 days from an active DugganUSA IP indicator, other than ones rejected for a bad password, locked account or unknown user? List successes and MFA stops first."
8. "For this IP / domain / hash: is it a DugganUSA indicator in ThreatIntelIndicators? Show its confidence, valid-until date, tags, description and external references, and say plainly if we hold no record (that is not the same as safe)."
9. "Explain the DugganUSA enrichment comment on incident <number> in plain words for my manager: what each verdict means, how sure DugganUSA is, and what we still need to check ourselves."
10. "Which of our analytics rules, workbooks or saved queries still read the old ThreatIntelligenceIndicator table? List them so I can switch them to ThreatIntelIndicators."
11. "Draft a custom detection rule from the DugganUSA IP connections hunt: hourly, Medium severity, category Command and control, technique T1071, Device = DeviceId, IP = RemoteIP, no automated actions."

The queries behind 4 to 7 are published at https://docs.dugganusa.com/siem/defender-xdr/ (5, 6) and in this repo's `Solution/Analytic Rules/azuredeploy.json` (7). Prefer those over a freshly generated query.
