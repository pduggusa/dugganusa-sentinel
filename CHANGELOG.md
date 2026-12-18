# Changelog

All notable changes to the DugganUSA Microsoft Sentinel Connector are documented here.

## [1.17.0] - 2026-12-18

### Added: the ARTEX operator's signs from Infrawatch (Content hub solution 3.3.2)
Infrawatch's December 11 report on the ARTEX operator that reached 81 US government web servers through NemesIIS (CVE-2026-142748) published signs our rules did not look for. They do now. Every string below is copied from its Appendix A.
- **NemesIIS request shape 1.2.0** (IIS logs) also raises a case for the exploit harness's User-Agent `nemesiis-cve-2026-142748-poc`, for any request to a web shell named `g` plus 10 hex characters `.aspx` or ending `.q7x`, and for `.aspx`, `.ashx` or `.q7x` requests sent with exactly `Mozilla/5.0 (Windows NT 10.0; Win64; x64)` and nothing after it (the string the operator's shell-calling scripts send; real browsers add more). The case lists which sign fired.
- **ARTEX or NemesIIS marker 1.2.0** also matches `NEMESIIS-R`, `NEMESIIS-EXEC` and `NEMESIIS-FILE`.
- **NemesIIS follow-on artifacts 1.1.0** also finds those web shell files being written, the operator's logs in a Temp folder (`drv####.log`, `tdrv####.log`, `mrsx####.logs`, `mrsx.log`, `sysout4400.txt`), its tools by name (`mrsx.exe`, `tdrv2.exe`, `ps64.exe`, `svc64.exe`, and `d.exe` started by the IIS worker) and the six file hashes Infrawatch published.
- Not added, because Infrawatch does not state them: where the tools were dropped, and any `web.config` change. The `X-NemesIIS` response header and response-body markers are not in IIS logs, so no rule can see them there.
- Checked before release: the queries parse, they ran over seven days of our own Defender data with no matches, and each new pattern was tested against examples it must catch and must not (a real browser User-Agent, a short `g12345.aspx`, an ordinary `debug.log`). Azure template validation passed.
- To get it: Content hub shows an update once Microsoft publishes 3.3.2; until then, redeploy from this repo's Content hub button. Existing rules keep their IDs and update in place.

## [1.16.2] - 2026-12-14

### Fixed: case text, read from the queue
- **Related-cases comments use portal case numbers.** `DUSA-Enrich-Incident` listed related cases, the "last time" case, the confirmed-malicious case and the severity-raise note by Sentinel's internal `IncidentNumber`. In the unified Defender portal that number can differ from the one shown (`ProviderIncidentId`), so "#46" could point at a different, real case. The comment now shows the portal's number.
- **Pattern case titles in plain words.** "DUSA: repeating case pattern on DUSA-net:1.2.3.0/24" now reads "DUSA: repeating case pattern on the network 1.2.3.0/24 (4 cases, information only)". Grouping still uses the internal key.
- **Edge Shield second-surface cases lead with what to do.** The text opens with the action (or "nothing urgent"), then what happened. The opening one-liner is gone.

## [1.16.1] - 2026-12-14

### Fixed: repeating case pattern, from our own case 95
- **Pattern cases lead with what to do.** The text now reads in working order: what to do ("3 still open: start with the oldest open one", or "All are closed. Nothing to do"), the next step, the cases, what they share in plain words ("the network 45.138.12.0/24"), what your team decided before, then why it matters. The opening one-liners ("A familiar name.", "Same neighborhood, different door.") are gone.
- **Portal case numbers.** Case numbers, including in quoted closing notes, are the ones the Defender portal shows (`ProviderIncidentId`), not Sentinel's internal `IncidentNumber`, which differ in the unified portal. A pattern case had listed "#95" while being case 95 itself.
- **One pattern case per set of cases.** Keys that name exactly the same cases raise one pattern case ("also the network ..."), not one per key. In our workspace four pattern cases for one event became one.
- **Closed on creation (new parameter `CloseOnCreate`, default `true`).** An automation rule closes each pattern case as soon as it is created (classification Undetermined, with a comment). It records the pattern without sitting in your queue; the cases it lists are untouched.
- **Edge canary behaviours are never families.** `source_exposure`, `cloud_creds`, `data_theft`, `webshell_hunt` and `webshell` describe what a scanner tried, not who it is. `DUSA-Enrich-Incident` no longer writes them as `DUSA-fam:` labels and the pattern rule no longer groups cases by them.

## [1.16.0] - 2026-12-13

### Added: indicator labels in every hunt
- Every DugganUSA indicator now says how we know it ([indicator labels 1.1](https://docs.dugganusa.com/reference/indicator-labels/), CC BY 4.0). It arrives as a STIX 2.1 property extension (`extension-definition--fcd19ca0-463f-48cd-850e-446e7431aa23`) plus a `dusa-provenance:<lane>` tag.
- The Defender hunting queries (01 to 05), the Solution hunting queries (IOC match, retro hunt, new C2) and the two Defender XDR custom detections return `Provenance` and `Origin` columns. Each has two settings at the top: `lanes`, the lanes to keep (observed, curated, feed, reference-only, unknown, unlabelled), and `skip_shared_egress`, which ignores addresses many people share. **Nothing is filtered by default**, so results are unchanged until you choose.
- "What arrived" splits your DugganUSA indicators by provenance lane.
- Indicators imported before the labels read `unlabelled`, which means unknown, never clean. Unchanged indicators are not re-sent (no ingestion burst), so the labelled share grows as indicators update.
- The Content hub package (`ContentHub/`, 3.3.1) picks this up in its next build.

## [1.15.0] - 2026-12-13

### Changed
- Content hub solution 3.3.1. The NemesIIS request-shape rule now also matches the quote and line-terminator encodings Elastic's rule covers (U+2029, NEL, CR, LF, full-width quotes, %u forms). Tested: all 13 real exploit requests from our edge, 4 of 4 new encoding variants (the 3.3.0 rule caught none of them), 0 of 7 cookieless-session look-alikes.
- The ARTEX marker rule adds the signs CrowdStrike published: artx or artex as a command-line parameter, art18- comments, and the C:\ProgramData\artx5v\ directory. Each is limited to the position it appears in, so product names and words like "art" do not fire (6 of 6 synthetic hits, 0 of 5 look-alikes). Our own tenant has no Defender for Endpoint devices, so there is no false-positive count from real process data yet.
- The two matching Defender XDR custom detections were regenerated with the Sentinel-to-XDR migration toolkit (11 of 11 valid).

## [1.14.0] - 2026-12-13

### Added — the Content hub solution, installable now
- `ContentHub/` holds the **DugganUSA Threat Intelligence 3.3.0** Content hub package (mainTemplate.json and createUiDefinition.json, built with Microsoft's V3.1 tool), with a Deploy to Azure button in the README, so nobody has to wait for Microsoft's review of Azure/Azure-Sentinel PR #15880.
- Five NemesIIS (CVE-2026-142748) and ARTEX analytic rules, from behaviors published by Microsoft Threat Intelligence, eSentire and Huntress: the exploit request shape in IIS logs, ARTEX and NemesIIS command-line markers, the IIS worker process running discovery commands, the IIS worker process searching for ASP.NET machine keys or secrets, and follow-on persistence and ransomware-loader artifacts.
- 11 Microsoft Defender XDR custom detections converted from the analytic rules (installed only when selected, disabled by default).

### Changed
- The working-credential and failed-sign-in digest rules are split into one rule per sign-in table (interactive and non-interactive), so a workspace without one table still runs the other.

## [1.13.0] - 2026-12-08

### Added — email when a case is worth a look
- `Solution/Notifications/azuredeploy.json` (**DUSA - case worth a look**): one email per new open case at Medium or High (or High only). Edge-only probes (Low) and `DUSA-test` cases never email. An Azure Monitor alert on your own SecurityIncident table: no consent step, nothing sent to DugganUSA. DugganUSA's own workspace runs this template.

## [1.12.2] - 2026-12-07

### Added — no customer gets stuck
- README **Trying DUSA out, and removing it**: our templates never create, connect or delete a workspace; how to remove every DUSA piece by name without touching the workspace; and the safe order for deleting a workspace made only to try DUSA (disconnect in the Defender portal, remove Sentinel, permanent delete). Skipping that order leaves the deleted workspace listed in the Defender portal for 14 days and Workbooks fails with "Fail to fetch permissions"; we did exactly that in our own tenant during the 1.12.1 test.
- The report workbook's deployment output and the README now say where to open it (Sentinel > Workbooks > My workbooks > DUSA - DugganUSA report).

## [1.12.1] - 2026-12-07

### Fixed — first installs failed with the default settings
Found by installing 1.9.1 into a fresh test workspace with the defaults, then upgrading to 1.12.0, the way a new customer would. Both bugs were in every version up to 1.12.0; our own workspace never showed them because it was set up by hand first.
- **`DUSA-Report-Feed-Hit` failed on every fresh install** ("The API connection 'azuresentinel' is not configured to support managed identity"). Its Sentinel connection now uses managed identity, like the enrich playbook's.
- **`DUSA-Enrich-Incident` failed when `SentinelServicePrincipalObjectId` was left empty** (the default): the automation rule needs Microsoft Sentinel's permission on the resource group, and its absence failed the whole deployment. The playbook now always installs; the automation rule is created when you give Sentinel's ID or set the new **`SentinelCanRunPlaybooksHere=true`** (permission already granted in Automation > Manage playbook permissions). Otherwise the deployment output names the one step left.

### Upgrading
Press Deploy to Azure again on the same resource group with the same names. Pieces are updated in place; nothing is duplicated (checked: 1.9.1 to 1.12.1 left one of each playbook, connection, rule and workbook). Redeploying with Sentinel's ID a second time also succeeds.

## [1.12.0] - 2026-12-07

### Added — customer report
- **DUSA - DugganUSA report** workbook now ships with the Deploy to Azure path (`Solution/Workbooks/azuredeploy.json`); before this it existed only in the Content hub submission, so template customers had no report.
- The 30-day lookback now answers each indicator: outcome (signed in / reached you with no case / case raised / blocked at your edge), what it is in plain words, where it showed up, and what to do. It now reads website surfaces (Edge Shield, Azure Front Door, Application Gateway, App Service, IIS), where most feed addresses arrive first; in DugganUSA's workspace every match was there. The older lookback tiles and tables read the same surfaces, so the report agrees with itself (before this they showed 0 while the new section showed 171).
- New **Cases** section: every case DugganUSA raised or enriched, open and closed, with classification, time to close and the team's closing note. `DUSA-test` cases are excluded.

## [1.11.0] - 2026-12-07

### Added — DUSA + Edge Shield: one visitor, two surfaces
- New analytic rule **DUSA - Edge Shield address on another surface** (`Solution/Analytic Rules/dusa-edge-shield-second-surface.json`) and hunting query (`Solution/Hunting Queries/dugganusa-edge-shield-second-surface.kql`, 7 days). One case per address that Edge Shield blocked or trapped at your website and that also appears in Entra sign-ins, Microsoft 365, Azure, endpoints, firewalls or email. High when a sign-in from it succeeded, otherwise Medium; never from a single edge reading. The case tells the story in plain words and says what to do. Checked in DugganUSA's workspace: 0 cases on real data over 30 days (no edge attacker reached another surface), and a synthetic sign-in from a real edge-blocked address produced Medium (failed) and High (succeeded) as designed.

### Verified — evidence snapshot end to end
- 1.10.0's evidence snapshot ran on a live case in DugganUSA's workspace: enrichment, related cases, then the snapshot with 1,139 Edge Shield rows. The test case was labeled `DUSA-test` and closed.

## [1.10.0] - 2026-12-07

Redeploy the enrich playbook and the repeating case pattern rule to pick these up. Saved parameter files keep working: `EvidenceRows` defaults to 25.

### Added — evidence snapshot in every real case
- `DUSA-Enrich-Incident` writes a fourth comment, **DUSA - evidence snapshot**: the log rows in your own workspace that name an indicator DugganUSA holds in this case, from 24 hours before the first activity to 1 hour after the last. Searched, whichever you have: SigninLogs, AADNonInteractiveUserSignInLogs, DeviceNetworkEvents, CommonSecurityLog, OfficeActivity, AzureActivity, EmailEvents and Edge Shield decisions (`DugganUSAEdgeDecisions_CL`). Copied into the case so the record outlives your log retention. Every cell is HTML-escaped and cut at 300 characters. Not-held, unknown, adjacent-only and block-coverage indicators never search your logs. New parameter `EvidenceRows` (default 25, at most 50, 0 = off). Cases labeled `DUSA-test` are skipped. Read with the playbook's Log Analytics Reader identity; nothing is sent to DugganUSA. Checked live in DugganUSA's workspace: one held address returned 1,139 Edge Shield rows in its window.

### Changed — the repeating case pattern query explains itself
- `Solution/Analytic Rules/dusa-repeating-case-pattern.json` (the rule and its 30-day hunting query) and `Solution/Hunting Queries/dugganusa-repeating-case-pattern.kql` now carry a plain comment on every block: what each setting does, why resolvers, behaviors and reserved names never become keys, where keys come from, and what each output column is for. Comments only: the same query, the same results (checked side by side in a live workspace). Nothing to redeploy unless you want the comments in your copy.

### Added — every pattern case explains itself
- The repeating case pattern case now says, in plain words: what its key means (a shared /24, registered domain, family or tool, and how strong that evidence is), who the actor is (from the DugganUSA threat-actor records already in your `ThreatIntelObjects`, when there is one), what your team decided on the closed cases (counts, plus your two latest closing notes), and what to do next. The same text is in the case's custom details (`WhatItMeans`, `Who`, `Before`, `Next`). Works without `ThreatIntelObjects` (no "Who" line). Checked live in DugganUSA's workspace.

### Fixed — test cases never form a pattern
- Cases carrying the exact label `DUSA-test` are left out of the repeating case pattern rule and hunting query. Our own enrich-playbook test cases had formed four patterns in DugganUSA's workspace. Add the label `DUSA-test` to any test case and it is skipped. A label, not a title match: titles can carry text from the alert, which an attacker may influence, so a title match could hide a real case.

## [1.9.1] - 2026-12-06

Two fixes. Nothing to change in saved parameter files; redeploy the playbooks and re-save any hunting query or rule you copied by hand.

### Fixed — revoked indicators never match
- On 2026-12-06 we revoked 429 indicators, among them `www.microsoft.com` and `privacy.microsoft.com`. A revoked indicator stays in `ThreatIntelIndicators` with `IsActive` false. Our queries only checked `IsDeleted`, so they still matched those rows.
- These now keep only `IsActive == true` (after taking the latest row per indicator): `Solution/Playbooks/dugganusa-first-look/azuredeploy.json`, `Solution/Playbooks/dugganusa-report-hit/azuredeploy.json`, `Solution/Analytic Rules/dusa-repeating-case-pattern.json`, and the hunting queries `dugganusa-ioc-match.kql`, `dugganusa-new-c2.kql` and `dugganusa-repeating-case-pattern.kql`, plus the copies of ioc-match and new-c2 that the connector template installs (`Solution/Data Connectors/dugganusa-taxii-connector.json`).
- Queries that only count what arrived (what-arrived, the readiness check, card 02) still count every row, and now say that revoked rows show `IsActive` false. AGENTS.md and the Defender README say the same for anyone writing their own hunt.

### Fixed — SkipDomains covers subdomains at any depth, and fails closed
- In 1.9.0 `DUSA-Enrich-Incident` compared only the last two parts of a name with `SkipDomains`. An entry like `internal.contoso.com` or `contoso.co.uk` did not cover `vpn.internal.contoso.com` or `shop.contoso.co.uk`, so those were looked up.
- Now each entry covers the name itself and every subdomain under it, however deep (`contoso.com` covers `a.b.mail.contoso.com`, not `notcontoso.com`). Entries ignore case, spaces, a leading `*.` or `.`, and a trailing `.`; blank entries are dropped. Names from the incident get the same clean-up (case, spaces, one trailing `.`), so `vpn.internal.contoso.com.` is caught too. A name that is still malformed after that (two trailing dots, `..` inside, a leading dot) is never looked up, and the built-in internal suffixes (`.local`, `.corp` and the rest) are checked on the cleaned-up name, so `printer.local.` stays home. The same rules keep those domains out of the `DUSA-dom:` labels.
- If the check cannot finish, the playbook looks nothing up, sends nothing to DugganUSA, writes "nothing looked up" on the incident, and the run ends as Failed.
- New: `node --test tests/` runs the template's own SkipDomains expressions against these cases, with no network.

### Fixed — the Tooling group label never reached related cases
- In 1.9.0 the step that collects matched tools for related cases (`Append_tool_info`) failed on every run: Logic Apps cannot append a whole list in one step. The comment still showed the Tooling column, but `DUSA-tool:` labels were never used to find related cases. It now adds one tool at a time. Found running 1.9.1 live in our own workspace.

### Changed
- `User-Agent` is now `DUSA-Enrich-Incident/1.9.1` and `DUSA-Report-Hit/1.9.1`.

## [1.9.0] - 2026-12-06

The core pack stays fixed logic; AI moves to the optional DUSA AI Pack for Pro and Enterprise. **Breaking:** `DUSA-Enrich-Incident` no longer takes the Azure OpenAI parameters: drop them from saved parameter files before redeploying.

### Fixed — privacy
- **`dugganusa-report-hit` sent every IP and URL entity on the incident, not only DugganUSA indicators.** In 1.8.0 and every earlier version, `Select_IP_hits` and `Select_URL_hits` mapped all results of *Entities - Get IPs* and *Entities - Get URLs* into `hits` and posted them to `/api/v1/feed/hit`. That could include customer-internal addresses and full URLs with their paths and any tokens in them. The README, START-HERE and AGENTS.md said "the matched indicator value only"; that was wrong, and is corrected.
- From 1.9.0 the playbook first runs one Log Analytics query in the customer's own workspace (its managed identity, Log Analytics Reader) against `ThreatIntelIndicators`, limited to DugganUSA indicators (Source containing `FeedSourceName`, default `DugganUSA`, or the DugganUSA STIX identity; last `IndicatorLookbackDays`, default 30). It keeps only exact matches: an IP equal to an IP indicator's value, a URL equal to a URL indicator character for character. Private, loopback, link-local, CGNAT, documentation, multicast and reserved addresses, IPv6 ULA and link-local, and public DNS resolvers (IPv4 and IPv6, compared as addresses) are dropped unconditionally, also as URL hosts (bracketed IPv6 included). What is sent is the indicator as the feed spells it. No match, or a failed query: nothing is sent.
- **If you deployed report-hit at 1.8.0 or earlier: redeploy it** (new required parameter `WorkspaceName`; pass `PlaybookName=DugganUSA-Report-Feed-Hit` if that is your playbook's name), or disable the Logic App. If a sent URL may have carried a token, rotate it.

### Fixed
- **Key Vault Secrets User was always created** by the enrich and report-hit templates, even with `GrantResponderRole=false`, so a deployer without the right to assign roles still failed. It now follows `GrantResponderRole` like the other role assignments. With `false`, an admin grants the playbook's managed identity Key Vault Secrets User on the secret (plus, for enrich, Microsoft Sentinel Responder on the resource group and Log Analytics Reader on the workspace; for report-hit, Log Analytics Reader on the workspace). report-hit gains the `GrantResponderRole` parameter (default true) for this.
- **Wrong attribution IDs in docs.** START-HERE and the First-Look and repeating-pattern `EnableUsageAttribution` descriptions named `pid-d1e6…` for First Look and `pid-fe74…` for the repeating-pattern rule. The templates deploy `pid-644f456e-c57f-4471-ab1d-d6f590ef813c` (First Look) and `pid-85e1db46-d8f1-4a44-ac1c-da9a13e4e6dc` (repeating case pattern). The 1.8.0 entry below said adoption "is counted separately": Microsoft counts it, but does not share attribution records or counts with partners, so DugganUSA cannot see them. README and START-HERE now say so.

### Added
- Every HTTP call a playbook makes to DugganUSA carries a `User-Agent`: `DUSA-Enrich-Incident/1.9.0` (correlate lookups) and `DUSA-Report-Hit/1.9.0` (hit reports). `DUSA-First-Look` makes no call to DugganUSA. README: new section **What we see**.

## [1.8.0] - 2026-12-06

### Added
- **Related cases, open and closed** (`DUSA-Enrich-Incident`). After the enrichment comment the playbook searches your own workspace (one Log Analytics query, `SecurityIncident` and `SecurityAlert`) and writes a second comment, **DUSA - related cases (open and closed)**. It leads with "We've seen this before: this is what we did last time" and shows, for the most useful earlier case (a closed true positive first, otherwise the latest closed): who closed it and when, the classification and reason, the closing note, the last comment a person wrote (playbook comments skipped), its tasks, or "Closed with no note" when there is neither. Then a decision line ("Previously confirmed malicious: case #N (date)", or "Closed as benign/false positive N times, latest #N by owner on date") and a table of up to 10 other related cases. With none: "No related cases in the last N days". Analyst text is HTML-escaped and cut at 300 characters. The comment states how many days the workspace actually keeps.
- **Group labels** on each incident for indicators DugganUSA holds: `DUSA-net:<a.b.c.0/24>`, `DUSA-dom:<registrable domain>`, `DUSA-fam:<family or actor>`, `DUSA-tool:<tool>` (request-fingerprint matches only, never a self-declared user agent). Deduplicated, at most 15, existing labels kept, `SkipDomains` never become keys. Written in `tag-only` and `tag-and-raise`.
- Day one works: cases closed before the install have no labels, so related cases are also found from their alerts' entities (same indicator, same /24, same registrable domain).
- New parameter `RelatedLookbackDays` (default 90; 0 turns related cases off). With `GrantResponderRole=true` the template grants the playbook **Log Analytics Reader** on the workspace. A failed search is written as "could not search" with the HTTP status, never as "no related cases".
- `tag-and-raise`: a related case closed as a true positive raises severity one step (never above High), with a comment naming the case. Nothing closes or downgrades a case. `AutoCloseOnPriorBenign` was considered and left out on purpose: a /24 or domain closed as benign three times can still carry an attack the fourth time.
- **DUSA - repeating case pattern**: a daily Informational analytic rule (`Solution/Analytic Rules/dusa-repeating-case-pattern.json`) over the last 14 days of cases, open and closed, grouped by DUSA key (from labels and from alert entities that hold a DugganUSA indicator). One incident per key shared by 3 or more cases, with case numbers, statuses, closed and true-positive counts and first and last dates; the same key within 7 days joins the open incident. Hunting query of the same name over 30 days (`Solution/Hunting Queries/dugganusa-repeating-case-pattern.kql`).
- **DUSA-First-Look** (`Solution/Playbooks/dugganusa-first-look/azuredeploy.json`): a run-once Logic App that matches DugganUSA indicators already in `ThreatIntelIndicators` against the workspace's existing logs (CEF, ASIM network and DNS, Defender for Endpoint network events, Windows DNS, Entra ID sign-ins, links in mail, Safe Links clicks) and opens one Informational case with the answer per table ("not connected: no answer", never clean), the top indicators with first and last seen, the devices and users involved, and the days actually covered. `SkipTables` keeps Basic and Auxiliary tables (billed per GB scanned) out. Delete it after reading the case.
- Docs: set workspace retention to 90 days, free with Microsoft Sentinel on the Analytics tier (README, START-HERE, card 04).
- **Why related, in plain words.** Each related case gets one sentence built from what linked it, strongest first: same address (with what DugganUSA saw it do at the edge), same toolkit (and how many request paths matched), same family or actor, same /24, same domain. New *Link* and *Why related* columns; the "We've seen this before" header names the earlier case and the reason.
- **Optional AI summary** (off by default): `AzureOpenAIEndpoint`, `AzureOpenAIDeployment`, `AzureOpenAIAccountName`. A third comment, *DUSA - analyst summary (AI, advisory only — grounded in this case's structured data; verify before acting)*, from the customer's own Azure OpenAI deployment at temperature 0 and at most 250 output tokens. The model gets one Logic Apps-built JSON object between `<data>` tags, marked as untrusted data, with structured fields only (verdicts, counts, dates, case numbers, enum statuses, classifications, reasons and link kinds); no titles, closing notes, comments or descriptions, so attacker-influenced text never reaches it. It says "insufficient history" when there is none, and its next step must be one of five fixed choices (a "close as benign" step must name a related case closed as benign or false positive), validated in the playbook; anything else is dropped. Cognitive Services OpenAI User is granted only when those parameters are set. Nothing goes to DugganUSA.
- `docs/assistant/defender-only-graph.md`: design (not built) for the same related-case logic on Defender XDR without Sentinel, through Microsoft Graph v1.0 (`/security/incidents`, `/security/runHuntingQuery`, `/security/incidents/{id}/comments`, `customTags`).

- Usage attribution IDs per feature: DUSA-First-Look and the repeating-pattern rule have their own, and a separate marker deploys only when the AI summary is configured, so adoption of each is counted separately. Nothing is sent to DugganUSA; Microsoft counts the deployment name.

### Fixed (found in the first live test, before release)
- Cases were linked through indicators DugganUSA does not hold: `9.9.9.9` and `test.invalid` (both not-held) linked unrelated test cases. Exact-indicator links now require a held verdict in this case, and public DNS resolvers, private, loopback and link-local addresses and reserved names (.invalid, .test, .example, .localhost) never link cases, in the playbook or the repeating-pattern rule.
- `DUSA-fam:config_probe` was written as a family. Behaviors are not families: `config_probe`, `*_probe`, `*_scan`, `scanner`, `brute_force`, `recon`, `botnet`, `c2`, `phishing`, `malware`, `unknown` and `generic` never become family keys, and existing labels like that are ignored when matching and grouping.
- The AI call sent `max_tokens`, which current models (measured: gpt-5.4-mini, api-version 2024-10-21) reject with HTTP 400. It now sends `max_completion_tokens` (800, leaving room for the model's hidden reasoning tokens).
- Related-case rows repeated the full edge description on every row. Rows now show the short link ("Same address X"); the full description appears once, in the header.

## [1.7.0] - 2026-12-06

### Added
- `DUSA-Enrich-Incident`: two new columns in the incident comment. **What it did**: what an IP did at DugganUSA's edge (canary and block counts, paths, user agents, time range). **Tooling**: whether its requests match the request fingerprint of a public tool or exploit repository (exploit path, same request set as another address, or a self-declared user agent); a path every scanner probes never counts as a match, so "No repo match (N shared-recon paths)" is the common answer. The playbook asks for them with `&behavior=1`; both cells are blank for domains, hashes, Free keys and servers that predate them, never an error.
- `DUSA-Enrich-Incident` creates its automation rule, **DUSA - enrich new incidents** (incident created, no conditions, run the playbook). New parameters: `WorkspaceName` (required), `CreateAutomationRule` (default true) and `SentinelServicePrincipalObjectId` (optional: with `GrantResponderRole`, grants Microsoft Sentinel Automation Contributor on the resource group to Sentinel's own account; empty means grant it in the portal). Mode still defaults to `tag-only`. If you already made a rule by hand, deploy with `CreateAutomationRule=false` or delete one of them.
- **Everything the templates create is named with DUSA**, so a search for "DUSA" in Automation, Analytics and Logic Apps finds it: analytic rules and hunting queries are now "DUSA - ..." (display names); the report-hit playbook defaults to `DUSA-Report-Feed-Hit`; the TAXII connection's friendly name is a new `friendlyName` parameter, default `DUSA-DugganUSA`. Old names still work: pass `PlaybookName=DugganUSA-Report-Feed-Hit` or `friendlyName=DugganUSA` to keep what you have. Resource names that are GUIDs or already deployed (analytic rule IDs, saved-search IDs like `dugganusa-what-arrived`) are unchanged, so a redeploy updates in place rather than duplicating.
- Microsoft partner usage attribution in all four Deploy to Azure templates (one empty `Microsoft.Resources/deployments` named `pid-<GUID>` each, per Microsoft Learn). It deploys nothing and sends DugganUSA no data. Turn it off with `EnableUsageAttribution=false`. Disclosure in README and START-HERE.
- `docs/START-HERE.md`: one page with every template in setup order (TAXII connector, analytic rules, enrich playbook and its automation rule, report-hit playbook, Defender for Endpoint sync, Exchange TABL sync), the licence each needs and a one-line check. Linked first in the README.
- Free keys now work with the enrich playbook: the verdict for up to 25 lookups a day (other columns blank). Pro fills every column. Docs and portal text updated (card 04, README, AGENTS.md).
- Feed pulls are their own allowance: every key, Free included, gets 24 pulls a day per TAXII collection or CSV file, separate from its queries. Hourly TAXII polling now fits a free key; the connector form no longer labels the schedules "free key" and "paid key". `Defender/README.md` tier table rewritten for it, and Path C notes `types=url,domain-name,file,email-addr` for anyone syncing mail from the STIX bundle.
- `Tools/Test-DugganUSAReadiness.ps1`: a read-only "am I ready?" check for PowerShell 7 and Windows PowerShell 5.1. It checks sign-in and subscription, the workspace and its region, that Sentinel is on, your roles on the resource group (including group and inherited roles), an existing DugganUSA TAXII connection, DugganUSA rows in `ThreatIntelIndicators` in the last 7 days, the optional Key Vault secret (metadata only), and the feed plus your key (masked prompt, one query). It changes nothing and always exits 0. Docs: https://docs.dugganusa.com/siem/am-i-ready/
- `Defender/`: the DugganUSA pack for Microsoft Defender XDR, now public. `mde-indicator-sync` (Defender for Endpoint and Defender for Business custom indicators: dry run by default, alert only unless you choose block, changes only indicators it created), `exchange-tabl-sync` (Exchange Online Tenant Allow/Block List), advanced hunting queries with and without Sentinel, two custom detection rules, and an opt-in `hit-reporter` that sends back only which DugganUSA indicators fired. Verified 2026-12-04 against the real Defender for Endpoint API in our own tenant: 4,996 indicators loaded and read back, and a test indicator raised a CustomerTI alert on an onboarded device. Docs: https://docs.dugganusa.com/siem/defender-xdr/
- `Defender/mde-indicator-sync`: never-indicator list (the same protected domains as the Exchange sync: providers, CDNs, link rewriters, shared hosting and DugganUSA; one tenant's host on a shared platform is still used), `DUGGANUSA_PROTECTED_DOMAINS` for your own domains (required for Warn and Block), and a feed list with a truncation or quota notice, wrong columns or nothing usable now counts as failed, so removals stay off that run.
- `Defender/mde-indicator-sync`: hosts a shared platform keeps for itself (raw.githubusercontent.com, login/www/api hosts, AWS service endpoints) are protected; one customer's S3 bucket or EC2 host is still used. Add your own `<tenant>.sharepoint.com`, `<tenant>-my.sharepoint.com` and `<tenant>.onmicrosoft.com` to `DUGGANUSA_PROTECTED_DOMAINS`.
- `Defender/mde-indicator-sync`: a URL with a path on a protected site (a malware download on github.com, drive.google.com or ipfs.io) is used again: Defender matches it as that exact URL and never widens it to the domain. A URL that amounts to the whole site, and every URL on your own protected domains, is still skipped.
- `Defender/mde-indicator-sync`: full-path URLs on protected hosts are used only on file-hosting sites (GitHub, Google Drive and Storage, Dropbox, OneDrive, Bitbucket, GitLab, Box, Zoho Docs, IPFS); on sign-in, update and link-rewriter hosts a URL is skipped whatever its path. Paths like `//` or `/./` count as the whole site.
- `docs/reference-architecture.png`: how Sentinel, Defender for Endpoint and Exchange Online each take the feed inside your tenant.

## [1.6.3] - 2026-12-03

### Documentation
- Deploy to Azure button for the `DUSA-Enrich-Incident` playbook in the README, plus a plain-words walkthrough at https://docs.dugganusa.com/siem/enrich-incidents/.
- Clearer descriptions for every playbook parameter in the portal form. No change to what the playbook does.
- README: the Content hub solution is submitted as Azure/Azure-Sentinel PR #15880 (5 analytic rules, 8 hunting queries, workbook), waiting for review.

## [1.6.2] - 2026-12-03

### Added
- **Leaked-secret detection.** New analytic rule "DugganUSA - key-shaped secret written to your logs" (hourly) and a 30-day sweep hunting query. They cover AWS, GitHub, Slack, Stripe, Anthropic, OpenAI, Google, npm, Azure storage keys and SAS, PEM private keys, DugganUSA keys, JWTs and bearer tokens, across 15 common tables. Alerts carry a SHA-256 fingerprint and a short hint, never the secret. There is one incident per secret, severity depends on the type, and each alert links to the issuer's rotation page.

### Security
- enrich-incident runs the private-address checks on every value, including a URL whose host is an IP literal (`http://10.0.0.5/...` was sent in 1.6.1), and drops IPv4-mapped IPv6 and bracketed hosts. IPv6 ULA checks apply only to values containing a colon, so domains such as `fdic.gov` are not dropped.
- Both playbooks get **Key Vault Secrets User on their one secret**, not on the whole vault.

## [1.6.1] - 2026-12-03

### Security
- **Both playbooks now read the DugganUSA key from your Key Vault with their managed identity.** 1.6.0 (enrich-incident) and every earlier report-hit stored the key as the default value of a workflow parameter. Anyone with read access to the Logic App could see it in the definition and in its saved versions, and 1.6.0 also recorded it in run history. Found in our own test deployment before any announcement. **If you deployed either playbook before 1.6.1, rotate the key (DugganUSA dashboard or email support@dugganusa.com) and redeploy.** Deleting and recreating the Logic App removes the old versions and runs that still hold it.
- The HTTP actions that carry the key mark their inputs (and the Key Vault read, its outputs) as secure, so the key is not kept in run history.
- enrich-incident sends less: only the host of a URL entity (never its path, query string or fragment), and it no longer sends 172.16.0.0/12, 100.64.0.0/10, IPv6 ULA, single-label names, internal suffixes, or domains you list in the new `SkipDomains` parameter. Tested against 21 synthetic entities: tokens in URLs, user:password@host, private and reserved ranges, internal names, and accounts and hosts that must never be sent.

### Fixed
- Sign-in rules fail closed. The digest now counts ONLY result codes known to mean the credential was rejected (50126, 50053, 50034, 50056, 50057, 50064, 50128, 50059). Every other outcome alerts at High: success, a password accepted and then stopped by MFA, Conditional Access or an interruption (keep me signed in, password reset, device authentication, expired password), and any unrecognized code. In 1.6.0 those interruptions were excluded from both rules, so a working credential could go unalerted. The digest also lost its 50-row cap, which let a large spray push other addresses out.

## [1.6.0] - 2026-12-03

### Added
- `DUSA-Enrich-Incident` playbook (`Solution/Playbooks/dugganusa-enrich-incident`). On incident creation it looks up each IP, URL, file-hash and DNS-domain entity in the DugganUSA indicator graph and writes one comment (verdict, confidence, family or actor, lanes, neighbors, first and last seen). It tags the incident `DUSA:<verdict>`, and in `tag-and-raise` mode raises severity to High on DugganUSA observed or curated evidence at or above a confidence floor. It never lowers severity or closes an incident, a failed lookup reads `unknown`, never clean, and only indicator values are sent. Verified in DugganUSA's own workspace.
- `Solution/Analytic Rules/azuredeploy.json`: "working credential used from a DugganUSA IP indicator" (High: success, or password accepted at MFA) and "daily digest of failed sign-ins" (Informational, one alert a day, sign-in interruptions excluded), plus the 30-day retro-hunt hunting query (`Solution/Hunting Queries/dugganusa-retro-hunt.kql`). Generated from the Content hub solution YAML. Deployed and enabled in DugganUSA's own workspace.

## [1.5.0] - 2026-12-03

### Added
- `createUiDefinition.json` for the Deploy to Azure button. The workspace is now a dropdown of the Log Analytics workspaces in the chosen resource group that the signed-in account can read, instead of a free-text name that failed with `ResourceNotFound` on a typo. The form warns when the resource group has no readable workspace and when Sentinel is not enabled on the chosen one, masks the API key and checks its shape, and offers the polling options as a labeled dropdown. The template itself is unchanged, so CLI deployments work as before.

## [1.4.1] - 2026-12-02

### Changed
- Connector friendly name is now `DugganUSA` everywhere (was `DugganUSA-STIX-Feed`), matching the docs and the Content hub solution in preparation. Queries in the docs match either name, so existing connectors keep working.
- README: polling options are OnceADay or OnceAnHour (the template never offered 1/6/12/24 h); choose OnceADay on a free key (10 queries/day); "shares nothing back" now names the opt-in report-hit playbook; the Tor query is not listed as installed (it needs a watchlist the template does not create); pricing link fixed.

## [1.4.0] - 2026-10-19

### Fixed (found by deploying into DugganUSA's own Sentinel workspace)
- Template API root/collection: `/api/v1/stix-feed/taxii2` + `dugganusa-threats` returned 404 for `{root}/collections/{id}/objects/`, so one-click deployments imported nothing. Now `/api/v1/taxii/` + `dugganusa-threat-intel`. The old path is served server-side too, so connectors set up by hand with the old values keep working. (No connector was ever created from the old template: see the next item.)
- `dugganusa-ioc-match.kql` and `dugganusa-new-c2.kql` read `ThreatIntelligenceIndicator`, which Sentinel no longer populates for TAXII indicators (0 rows; new-c2 also failed with a semantic error). Rewritten on `ThreatIntelIndicators`; both matched synthetic rows built from live indicators.
- `dugganusa-tor-relay-match.kql` used `externaldata()` against an endpoint that now requires a key (silent 0 rows). Now reads a watchlist.
- The Deploy to Azure template itself failed ("Connector kind 'ThreatIntelligenceTaxii' is not supported in api-version '2020-01-01'"). Rewritten on Microsoft.SecurityInsights/dataConnectors (workspace scope), workspace id resolved automatically, polling OnceADay / 7-day import by default (free-tier safe), and the hunting queries installed as saved searches in the same deployment.
- New hunting query `dugganusa-what-arrived.kql`: indicators by type, newest arrival, max confidence.
- README: CLI example no longer puts the key on the command line; table name and endpoint corrected.

## [1.3.1] - 2026-09-29

### Changed
- Refreshed corpus figures from the live `/api/v1/search/stats` (1.9M+ IOCs, ~68M documents across 70 indexes).
- Removed the retired "275+ consumers in 46 countries" line. It counted blocked, User-Agent-less scrapers as consumers, so we stopped quoting it on 2026-05-30.

## [1.3.0] - 2026-06-30

### Added
- **Feed-efficacy hit reporting (liveness loop)** — new playbook `Solution/Playbooks/dugganusa-report-hit/azuredeploy.json` (Logic App, ARM). On a Microsoft Sentinel incident it extracts IP and URL indicator entities and POSTs them to `POST /api/v1/feed/hit` (`consumer_kind: 'sentinel'`), closing the Liveness validation axis (`/api/v1/feed-efficacy`). Feed key is a `securestring` parameter; the Sentinel connection uses managed identity.
- **Privacy contract:** the playbook maps ONLY indicator entity values (IP `Address` / URL `Url`) into the report — never Account, Host, Mailbox, or any victim-side entity. (The platform also drops any victim-side field server-side.)

## [1.2.1] - 2026-06-30

### Added
- Documented the fourth live validation axis — Liveness (`/api/v1/feed-efficacy`) — alongside novelty, timeliness, and accuracy. Consumers can opt in to report hits via `POST /api/v1/feed/hit` (privacy-preserving — only the matched indicator is sent, never victim data).

### Changed
- Refreshed IOC corpus copy to 1.5M+ IOCs (~1.57M live).
- Reworded the Timeliness validation bullet to point at the live kev-lead ledger instead of a fixed "~31 days ahead" average (the live ledger is the source of truth).

## [1.2.0] - 2026-06-27

### Added
- Documented the three live, no-auth, durable feed-validation endpoints — novelty (`/api/v1/feed-uniqueness`), timeliness (`/api/v1/kev-lead`), and accuracy (`/api/v1/spamhaus-validation`) — for independent SecOps verification. Each response carries a `source` field (`live` | `durable` | `baseline`).
- Noted new feed depth: OSV malicious-package feeds (npm + PyPI) and daily GitHub Hunt detections.

### Changed
- **TAXII feed is now API-key-enforced.** The `apiKey` ARM parameter is now required (no longer defaulted to blank); anonymous requests return `401` and unregistered keys return `429`. Removed all "blank for free tier" / "works without one" copy.
- Corrected feed metadata to 1.10M+ IOCs (was 1,080,000+).
- Bumped ARM template `contentVersion` to 1.2.0.0.

## [1.1.0]

- TAXII 2.1 data connector, KQL hunting queries (IOC match, new C2, Tor relay match), one-click Azure deploy.
