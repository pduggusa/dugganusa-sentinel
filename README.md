# DugganUSA Microsoft Sentinel Connector
<!-- dugganusa:unified-message -->
> **DugganUSA** turns scattered public threat reporting into feeds and pre-install checks a small team can use in minutes. It cites its sources, says what it does not know, and corrects itself in public.
>
> **Free API key:** <https://analytics.dugganusa.com/stix/register>. One key covers the feed, the API, the MCP servers, Edge Shield and the Checks Action. Questions: <https://docs.dugganusa.com/faq/>
<!-- /dugganusa:unified-message -->

**Start here:** [docs/START-HERE.md](docs/START-HERE.md): every Deploy to Azure template in setup order, the licence each needs, and a one-line check that it worked.

**Docs:** https://docs.dugganusa.com/siem/sentinel/

**AI assistants** (Copilot, Security Copilot, Claude, ChatGPT): read [AGENTS.md](AGENTS.md) and the task cards in [docs/assistant/](docs/assistant/README.md) before helping with an install.

**You do you. I do me. We share contexts.**

Your Sentinel workspace keeps its data. The connector pulls the DugganUSA Feed over TAXII 2.1 and shares nothing back unless you deploy the optional `dugganusa-report-hit` playbook. From 1.9.0 that playbook sends only values that exactly match a DugganUSA indicator in your own workspace; **versions up to 1.8.0 sent every IP and URL on the incident, so redeploy it** (see [Reporting hits](#reporting-hits-liveness-axis)). What reaches us from any playbook: [What we see](#what-we-see).

**Ingest the DugganUSA Feed into Microsoft Sentinel via TAXII 2.1. One-click deploy.** Corpus size: [live counts](https://analytics.dugganusa.com/api/v1/search/stats).

**Not sure you're ready?** Run the 2-minute read-only check, [`Tools/Test-DugganUSAReadiness.ps1`](Tools/Test-DugganUSAReadiness.ps1): Sentinel on, your roles, an existing connection, indicators arriving, Key Vault, and your key. It changes nothing. Walkthrough: [docs.dugganusa.com/siem/am-i-ready](https://docs.dugganusa.com/siem/am-i-ready/).

**Set workspace retention to 90 days.** It is free with Microsoft Sentinel (Analytics tier; ingestion still bills, and longer than 90 days is charged): **Settings > Workspace settings > Usage and estimated costs > Data retention**. Many workspaces sit at 30 days, and the first look and related cases can only see what you keep. Source: [Sentinel billing](https://learn.microsoft.com/en-us/azure/sentinel/billing).

## Deploy (one step, two inputs)

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fpduggusa%2Fdugganusa-sentinel%2Fmain%2FSolution%2FData%2520Connectors%2Fdugganusa-taxii-connector.json/createUIDefinitionUri/https%3A%2F%2Fraw.githubusercontent.com%2Fpduggusa%2Fdugganusa-sentinel%2Fmain%2FSolution%2FData%2520Connectors%2FcreateUiDefinition.json)

You need a workspace with Microsoft Sentinel enabled and a DugganUSA API key ([free](https://analytics.dugganusa.com/stix/register)). Pick the workspace's resource group, pick the workspace from the list, paste the key. That's it. The deployment creates:

- the **Threat intelligence - TAXII** connector for our feed, polling **once a day** and importing the **last 7 days** by default (hourly also fits a free key: each poll is one of 24 feed pulls a day for the collection, separate from your queries);
- three hunting queries under **Hunting**: *What arrived (feed health)*, *IOC match (firewall and proxy logs)* and *New C2 in the last 6 hours*.

After the first poll, open **Hunting** and run **DUSA - What arrived (feed health)**. It counts indicators by type with their newest arrival and highest confidence (never above 95).

Prefer the CLI? The key is a `securestring`, so the CLI prompts for it instead of taking it on the command line:

```bash
az deployment group create \
  --resource-group YOUR_RG \
  --template-file "Solution/Data Connectors/dugganusa-taxii-connector.json" \
  --parameters workspaceName=YOUR_WORKSPACE
```

## Microsoft partner usage attribution

These templates include Microsoft's partner usage attribution: it tells Microsoft that resources were deployed from a DugganUSA template, so Microsoft can credit us. Microsoft does not share these attribution records or counts with partners: DugganUSA cannot see who deployed a template or how many times, and we do not receive your usage data. It is one empty deployment in your resource group named `pid-<GUID>`; it creates nothing and costs nothing. To turn it off, deploy with `EnableUsageAttribution=false` (every template has the parameter), or delete the `pid-...` deployment from the template before you deploy.

Microsoft's notice, as Microsoft words it: "When you deploy this template, Microsoft can identify the installation of DugganUSA LLC software with the deployed Azure resources. Microsoft can correlate these resources used to support the software. Microsoft collects this information to provide the best experiences with their products and to operate their business. The data is collected and governed by Microsoft's privacy policies, located at https://www.microsoft.com/trustcenter." ([Microsoft Learn: Azure customer usage attribution](https://learn.microsoft.com/en-us/partner-center/marketplace-offers/azure-partner-customer-usage-attribution))

## Microsoft Sentinel Content hub solution: install it now (3.3.1)

Microsoft merged version 3.2.2 of the **DugganUSA Threat Intelligence** solution into its Azure-Sentinel repository on December 16, 2026 ([PR #15880](https://github.com/Azure/Azure-Sentinel/pull/15880)). It has been live in [Microsoft Marketplace](https://marketplace.microsoft.com/en-us/product/dugganusa.azure-sentinel-solution-dugganusa) since December 17, 2026; a search inside the Sentinel Content hub may not show it yet. The package here is newer, 3.3.1, and adds the NemesIIS and ARTEX rules, which 3.2.2 does not have. The 3.3 package is built with Microsoft's own V3.1 packaging tool; version 3.3.0 passed its template checks (arm-ttk: 50 passed, 0 failed). You can install 3.3.1 into your Sentinel workspace from here, today:

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fpduggusa%2Fdugganusa-sentinel%2Fmain%2FContentHub%2FmainTemplate.json/createUIDefinitionUri/https%3A%2F%2Fraw.githubusercontent.com%2Fpduggusa%2Fdugganusa-sentinel%2Fmain%2FContentHub%2FcreateUiDefinition.json)

**Free, no key needed for the NemesIIS rules.** The five NemesIIS and ARTEX rules read only your own logs (IIS logs and Defender for Endpoint telemetry). They do not use our feed and need no DugganUSA account: install the solution and enable them. If they help, the indicator rules and the feed are there when you want them ([free API key](https://analytics.dugganusa.com/stix/register)).

What it installs:

- **12 analytic rules**: IP and domain indicators in ASIM network sessions and DNS; working credentials and failed sign-ins from DugganUSA IP indicators (one rule per sign-in table, interactive and non-interactive); key-shaped secrets written to your logs; and **five NemesIIS (CVE-2026-142748) and ARTEX rules**: the exploit request shape in IIS logs (W3CIISLog), ARTEX and NemesIIS markers in command lines, the IIS worker process running discovery commands, the IIS worker process searching for ASP.NET machine keys or secrets, and follow-on persistence and ransomware-loader artifacts.
- **11 Microsoft Defender XDR custom detections**, converted from those rules with Microsoft's Sentinel-to-XDR migration toolkit. They install only when you select **Custom detections** in Content selection, and they install disabled. The key-shaped secret rule stays Sentinel-only.
- **8 hunting queries**, a workbook and the connector page.

The NemesIIS and ARTEX rules are built from behaviors published by Microsoft Threat Intelligence, eSentire and Huntress in December 2026; credit for the findings is theirs. The four post-exploitation rules need Microsoft Defender for Endpoint process and file telemetry. The request-shape rule needs IIS logs collected by the Azure Monitor Agent.

How we tested them: every rule ran in Advanced Hunting in our own Defender tenant. Each rule was then fed synthetic attack rows, where it fired, and look-alike harmless rows, where it stayed quiet. The IIS request-shape rule caught all 13 real NemesIIS exploit requests our edge blocked on December 10 to 12 (as received, decoded, and as IIS logs non-ASCII characters), and none of the legitimate cookieless-session URLs we gave it. One of our own devices was onboarded for the separate indicator-alert test described below, but Advanced Hunting in our tenant held no device process or file events when we checked on December 16, 2026. So the process and file rules have not run against real endpoint activity yet.

The rule and detection files are in [`ContentHub/analytic-rules`](ContentHub/analytic-rules) and [`ContentHub/xdr-detections`](ContentHub/xdr-detections) if you would rather copy one in by hand.

## What's New in 1.4.0 (2026-10-19): verified in a real Sentinel workspace

We deployed this connector into our own Microsoft Sentinel workspace and checked what actually arrived. It found real defects, now fixed:

- **The template's API root returned 404 for indicators.** Sentinel requests `{API root}/collections/{id}/objects/`; with the old values that path did not exist, so a one-click deployment imported nothing. The template now uses `https://analytics.dugganusa.com/api/v1/taxii/` and collection `dugganusa-threat-intel`. If you set up a connector by hand with the old values (`/api/v1/stix-feed/taxii2`, `dugganusa-threats`), it keeps working: the old path now serves the same objects.
- **Hunting queries read the wrong table.** Sentinel writes TAXII indicators to `ThreatIntelIndicators`; the older `ThreatIntelligenceIndicator` table stays empty for them, so `dugganusa-ioc-match` found nothing and `dugganusa-new-c2` failed to run. Both are rewritten and were tested against our live indicators.
- **The Tor query used `externaldata()` against a URL that now requires a key**, so it silently returned nothing. It now reads a Sentinel watchlist you fill from the keyed API.
- **The one-click deployment itself failed.** Azure routed the old connector resource to a 2020 API version that rejects the TAXII connector kind. The template now uses the current resource type, fills in the workspace id itself, defaults to once-a-day polling and a 7-day import (free-tier safe), and installs the hunting queries in the same step.
- **On our side of the feed:** invalid STIX ids, confidence values of 100 and `ip:port` values in IPv4 indicators were fixed in what we serve. Details: [analytics.dugganusa.com/updates](https://analytics.dugganusa.com/updates).

## What's New in 1.3.0

**The liveness loop is now wired** — new Logic App playbook `dugganusa-report-hit` reports matched indicator entities back to the feed-efficacy axis. See [Reporting hits (liveness axis)](#reporting-hits-liveness-axis) below.

The DugganUSA feed now exposes **four live, no-auth validation endpoints** so your SecOps team can independently verify feed quality before operationalizing it. They are durable across our platform deploys and each response carries a `source` field (`live` | `durable` | `baseline`):

- **Novelty** — [`/api/v1/feed-uniqueness`](https://analytics.dugganusa.com/api/v1/feed-uniqueness): how much of our independently sourced data is not already in ThreatFox, so you can see what this feed adds beside the feeds you already run.
- **Timeliness** — [`/api/v1/kev-lead`](https://analytics.dugganusa.com/api/v1/kev-lead): a live ledger of when each exploited CVE entered our corpus next to its CISA KEV listing date, with receipts, including the ones we had no record of.
- **Accuracy** — [`/api/v1/spamhaus-validation`](https://analytics.dugganusa.com/api/v1/spamhaus-validation): Spamhaus independently corroborates our first-hand contributions.
- **Liveness** — [`/api/v1/feed-efficacy`](https://analytics.dugganusa.com/api/v1/feed-efficacy): opt-in consumer reports of when our indicators actually fire on real traffic — proof the feed is operationally live, not just large.

As a feed consumer, you can report hits to the liveness axis with the included `dugganusa-report-hit` playbook (see below) — only values that are DugganUSA indicators are sent, never victim data. (Correction: versions up to 1.8.0 sent every IP and URL entity on the incident, not only matched indicators. Fixed in 1.9.0; redeploy.)

Feed depth also grew with **OSV malicious-package feeds (npm + PyPI)** and **daily GitHub Hunt detections**, drawn from 15 external feed sources plus our own first-hand telemetry.

> **Important:** the TAXII feed is now **API-key-enforced**. Anonymous requests return `401`; unregistered keys return `429`. The free tier is a **free registered key** — [register here](https://analytics.dugganusa.com/stix/register) before deploying.

## Sentinel and Defender together

![Reference architecture: the DugganUSA feed reaches Microsoft Sentinel through the TAXII connector, Defender for Endpoint through a custom-indicator sync, and Exchange Online through the Tenant Allow/Block List, all running inside the customer tenant](docs/reference-architecture.png)

All three paths are in this repo: Path A in `Solution/`, Paths B (Defender for Endpoint custom indicators) and C (Exchange Online Tenant Allow/Block List) in [`Defender/`](Defender/). On 2026-12-04 the Path B sync loaded 4,996 indicators in alert-only mode through the real Defender for Endpoint API, read them back, and a test indicator raised a DugganUSA-titled alert (detection source CustomerTI) on an onboarded device about 11 minutes after it was created. Guide: [docs.dugganusa.com/siem/defender-xdr](https://docs.dugganusa.com/siem/defender-xdr/).

## What It Does

- Connects Sentinel to the DugganUSA TAXII 2.1 endpoint (friendly name `DUSA-DugganUSA`; pass `friendlyName=DugganUSA` to keep the pre-1.7.0 name)
- Polls once a day (default) or once an hour; those are the two values the template accepts. Both fit a free key: every key gets 24 feed pulls a day per collection, separate from its daily queries
- Populates the `ThreatIntelIndicators` table (Sentinel's current threat-intelligence table). Indicators carry `ValidUntil` and expire on their own: IPs and URLs 30 days, domains 60, file hashes 120, re-sent while they stay listed
- Microsoft's built-in TI-map analytic rules can use them; filter on `Confidence` for your threshold
- Installs three hunting queries (below)

## TAXII 2.1 Endpoint

```
API root:   https://analytics.dugganusa.com/api/v1/taxii/
Collection: dugganusa-threat-intel
Auth:       any username, your API key as the password (registered key required)
```

Manual setup in the portal (Content hub > Threat Intelligence > data connector **Threat intelligence - TAXII**) takes the same values. The friendly name accepts letters, digits, `-` and `_` only.

## Included Hunting Queries

The template installs these three under **Hunting**:

- `dugganusa-what-arrived.kql`: indicators by type, newest arrival and highest confidence (feed health)
- `dugganusa-ioc-match.kql`: firewall and proxy logs (CommonSecurityLog) against DugganUSA IPs and domains, with a confidence floor you set (default 80)
- `dugganusa-new-c2.kql`: connections to command-and-control IPs that arrived in the last 6 hours

The ioc-match and new-c2 queries were run in our own workspace on 2026-10-19 and matched synthetic log rows built from our live indicators.

Not installed by the template: `dugganusa-tor-relay-match.kql` matches connections to or from Tor exit relays. It reads a Sentinel watchlist named `DugganUSA_TorRelays` that the template does **not** create; build and refresh it yourself as the comment at the top of the file describes, then run the query by hand.

## DUSA case automation: enrich every incident (1.6.0)

**DUSA for Defender** ("DUSA for Microsoft Defender") is the DugganUSA feed plus the automation that makes it cheaper to work an incident. The playbook **`Solution/Playbooks/dugganusa-enrich-incident/azuredeploy.json`** (`DUSA-Enrich-Incident`) runs when an incident is created. It does this for any incident, not just ours:

1. It reads the incident's IP, URL, file-hash and DNS-domain entities. Private addresses are skipped. It never reads accounts, hosts or mailboxes, and never sends them.
2. It looks up each value in the DugganUSA indicator graph (`/api/v1/search/correlate`, up to 10 per incident by default).
3. It writes **one comment** with a row per indicator: verdict, confidence, family or actor, source lanes, same-/24 or same-domain neighbors, first and last seen.
4. It tags the incident `DUSA:<verdict>`, so automation rules, queues and workbooks can filter on our verdict, and adds group keys (`DUSA-net:`, `DUSA-dom:`, `DUSA-fam:`, `DUSA-tool:`) that link it to related cases (see below).
5. In `tag-and-raise` mode, it raises severity to **High** only when an indicator is DugganUSA **observed** (our sensors) or **curated** (our research) at or above the confidence floor (default 80), and says why in a comment. It **never lowers severity and never closes an incident.**
6. It writes one more comment, **DUSA - related cases (open and closed)**: what was done last time this came up, and the other cases it is linked to (1.8.0, below).
7. It writes an **evidence snapshot** (1.10.0): the log rows in your own workspace that name an indicator DugganUSA holds in this case (sign-ins, device network events, firewall logs, Office, Azure activity, email and Edge Shield decisions, whichever you have), from 24 hours before the first activity to 1 hour after the last, copied into the case so the record outlives your log retention. `EvidenceRows` sets how many (default 25, at most 50, 0 = off). It reads your workspace only and sends nothing to DugganUSA. Cases labeled `DUSA-test` are skipped.

| Verdict | Meaning |
|---|---|
| `observed` | Seen by DugganUSA sensors (edge, honeypot) |
| `curated` | DugganUSA research, attributed to a family or actor |
| `feed` | A public list we redistribute, named at its source |
| `reference-only` | Named in public proof-of-concept code or vendor research: a reference, not a detection |
| `block-coverage` | A range we carry covers it; no exact record |
| `adjacent-only` | Not held, but its /24 or registrable domain is |
| `not-held` | No record |
| `unknown` | The lookup failed or was incomplete. **Never read it as clean.** |

### Deploy the playbook

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fpduggusa%2Fdugganusa-sentinel%2Fmain%2FSolution%2FPlaybooks%2Fdugganusa-enrich-incident%2Fazuredeploy.json)

Before you click: put your DugganUSA key in a Key Vault (Azure RBAC permission model) in the resource group you will deploy to. In the form, pick that resource group, type the vault's name, and leave the DugganUSAKey field empty. Then attach the playbook with an automation rule (below). Plain-words walkthrough: https://docs.dugganusa.com/siem/enrich-incidents/

Modes: `comment-only`, `tag-only` (default), `tag-and-raise`. A **Free** key gets the verdict for up to 25 lookups a day (the other columns stay blank); a **Pro** key fills every column, including *What it did* (what an IP did at our edge) and *Tooling* (whether its requests match a public tool or exploit repository; shared recon paths never count as a match).

The playbook reads your key from **your own Key Vault** with its managed identity, so the key is never in the workflow definition or its run history. Use a vault in the same resource group with **Azure RBAC** enabled. With `GrantResponderRole=true` (default) the template grants the playbook **Key Vault Secrets User** on that one secret; with `false`, grant it yourself. Pass `DugganUSAKey` once to have the deployment write the secret, or leave it out if `SecretName` already exists.

```bash
az deployment group create -g <rg-with-your-workspace> \
  --template-file "Solution/Playbooks/dugganusa-enrich-incident/azuredeploy.json" \
  --parameters WorkspaceName=<your-workspace> KeyVaultName=<your-rbac-vault> Mode=tag-only \
  SentinelServicePrincipalObjectId=$(az ad sp show --id 98785600-1bb7-4fb9-b9fa-19afe2c8a360 --query id -o tsv)
# first time only, to store the key: add DugganUSAKey=@key.txt
```

**What leaves your tenant:** public IP addresses, file hashes, and domain names (for a URL, only its host: never its path, query string or fragment). These are never sent: private and reserved addresses (RFC 1918, loopback, link-local, 100.64.0.0/10, IPv6 ULA and link-local), single-label names, internal suffixes (.local, .internal, .lan, .corp, .home.arpa, .localdomain, reverse DNS), and anything you list in `SkipDomains` (your own domains; from 1.9.1 each entry also covers every subdomain under it, at any depth). Accounts, hosts and mailboxes are never read.

The deployment also creates the automation rule **DUSA - enrich new incidents** (trigger **When incident is created**, no conditions, action **Run playbook > DUSA-Enrich-Incident**); set `CreateAutomationRule=false` to attach it yourself. Sentinel needs the **Microsoft Sentinel Automation Contributor** role on the playbook's resource group: the template grants it when you pass `SentinelServicePrincipalObjectId` (the object ID of the **Azure Security Insights** service principal, looked up in the CLI line above); otherwise grant it in **Automation > Manage playbook permissions**. The template gives the playbook's managed identity **Microsoft Sentinel Responder** on the same resource group so it can comment and tag; set `GrantResponderRole=false` if you assign roles yourself. With `false` the template creates **no** role assignments (from 1.9.0 that includes the Key Vault one), so an admin grants the playbook's managed identity: **Microsoft Sentinel Responder** on the resource group, **Log Analytics Reader** on the workspace (related cases), and **Key Vault Secrets User** on the key's secret (without it the playbook cannot read its key). Logic Apps bills each run (Consumption plan); the automation rule does not run anything else. If Sentinel already has this permission on the resource group (you used **Manage playbook permissions** before), leave `SentinelServicePrincipalObjectId` empty: granting it twice fails the deployment with `RoleAssignmentExists`. Look Sentinel up by its app ID `98785600-1bb7-4fb9-b9fa-19afe2c8a360`, not by name: several apps in a tenant can be called "Azure Security Insights".

Verified 2026-12-03 in DugganUSA's own workspace on a test incident with an observed IP, a curated domain, a not-held IP, a crafted URL and a private address. The private address was skipped and the crafted URL was HTML-escaped. The comment, all three tags and the Low to High raise were read back through the Sentinel API.

### Related cases: "We've seen this before" (1.8.0)

After the enrichment comment, the playbook searches **your own workspace** for other cases, **open and closed**, that are linked to this one, and writes a second comment, **DUSA - related cases (open and closed)**:

- **What we did last time.** For the most useful earlier case (a closed true positive first, otherwise the most recently closed one): its title, who closed it and when, the classification and reason, the closing note, the last comment a person wrote (comments from playbooks are skipped) and its tasks. Analyst text is shown as written, cut at 300 characters. If the case was closed with no note and no comment, it says so: that gap is worth knowing.
- **The decision line.** "Previously confirmed malicious: case #N (date)" if a related case was closed as a true positive. "Closed as benign/false positive N times, latest #N by *owner* on *date*" if every related closed case was benign or a false positive and there are at least two.
- **Why each case is related, in one plain sentence**, strongest link first: *Same address 101.36.104.239, which DugganUSA saw at its edge: 14 canary + 2 blocked, 10 paths (.env\*, .aws, /pricing)...*; *Same toolkit (name), matched on N request paths*; *Same family or actor (Flax Typhoon)*; *Same /24 neighborhood 101.36.104.0/24: a different address in the same network block*; *Same site example.org: a different name under the same registered domain*. The header says it too: "Case #18 is linked to this one: same address ...".
- **A table of the other related cases** (up to 10, strongest link first): number, title, status, classification, closed date, owner, created date, the link and why.
- **No related cases?** One line says so, with the number of days searched. That is an answer, not silence.

**How cases are linked.** Two cases are related when they share an indicator **that DugganUSA holds in this case** (an IP, domain or hash whose verdict is not `not-held` or `unknown`), or a group key. Public DNS resolvers (1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4, 9.9.9.9, 149.112.112.112, 208.67.222.222, 208.67.220.220), private, loopback and link-local addresses and reserved names (.invalid, .test, .example, .localhost) never link cases. Family keys come only from real family or actor names: behaviors such as `config_probe`, anything ending `_probe` or `_scan`, `scanner`, `recon`, `c2` or `botnet` never become keys. The playbook writes group keys as labels on each case, for indicators DugganUSA holds: `DUSA-net:<a.b.c.0/24>` (an IPv4 network), `DUSA-dom:<domain>`, `DUSA-fam:<family or actor>` and `DUSA-tool:<tool>` (a request fingerprint match, never a self-declared user agent). Your own domains (`SkipDomains`) never become keys. Cases closed **before you installed the playbook** have no labels, so the search also reads their alerts' entities and works out the /24 and domain itself. You get answers on day one.

**What it costs.** One Log Analytics query per new incident, against your own `SecurityIncident` and `SecurityAlert` tables (Analytics-tier queries cost nothing). No new data is ingested and nothing is sent to DugganUSA. Set `RelatedLookbackDays` (default 90) to change how far back it looks, or 0 to turn it off. The template gives the playbook **Log Analytics Reader** on the workspace (with `GrantResponderRole=true`). If the query fails, the comment says "could not search" with the HTTP status: unknown, never "no related cases".

**AI summary: moved to the DUSA AI Pack.** The optional AI summary that shipped in 1.8.0 is no longer part of this core pack. The AI summary and AI analyst are part of the DUSA AI Pack, available to Pro and Enterprise customers (https://docs.dugganusa.com/defender-sentinel/plans/). They use your **own** Azure OpenAI deployment and are advisory only. This playbook no longer has the `AzureOpenAIEndpoint`, `AzureOpenAIDeployment` or `AzureOpenAIAccountName` parameters: drop them from saved parameter files before redeploying. Without the AI Pack, the plain sentences above are the summary.

**It never closes a case.** In `tag-and-raise` mode, a related case closed as a true positive raises this case's severity **one step** (Informational to Low, Low to Medium, Medium to High, never above High), with a comment naming the earlier case. It never lowers severity. We did not build auto-close on earlier benign verdicts: a /24 or a domain that was benign three times can still carry an attack the fourth time, and a closed case nobody reads is worse than a noisy one.

**How far back it can see.** Only as far as your workspace keeps incidents. Many workspaces keep 30 days. With Microsoft Sentinel, keeping Analytics-tier data **90 days costs nothing extra** (ingestion still bills, and longer than 90 days is charged): **Settings > Workspace settings > Usage and estimated costs > Data retention**. Sources: [Sentinel billing](https://learn.microsoft.com/en-us/azure/sentinel/billing), [table tiers and retention](https://learn.microsoft.com/en-us/azure/sentinel/manage-table-tiers-retention). The comment says how many days it actually covered.

### Repeating case pattern (1.8.0)

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fpduggusa%2Fdugganusa-sentinel%2Fmain%2FSolution%2FAnalytic%2520Rules%2Fdusa-repeating-case-pattern.json)

`Solution/Analytic Rules/dusa-repeating-case-pattern.json` installs one analytic rule, **DUSA - repeating case pattern** (Informational, once a day), and a hunting query of the same name (also `Solution/Hunting Queries/dugganusa-repeating-case-pattern.kql`). The rule groups the last 14 days of cases, open and closed, by what they share: a /24 or domain that holds a DugganUSA indicator and appears in their alerts, or a family or tool label from the enrich playbook. A key shared by **3 or more cases** raises one incident listing the case numbers with their status and classification, how many are closed, and the first and last dates. The same key on later days joins that incident for 7 days instead of opening a new one each day. 14 days is the longest a scheduled rule can look back; the hunting query looks back 30 (edit it for 90). It works without the enrich playbook; with it, family and tool keys are added. One scheduled query a day, no new ingestion.

### DUSA + Edge Shield: one visitor, two surfaces (1.11.0)

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fpduggusa%2Fdugganusa-sentinel%2Fmain%2FSolution%2FAnalytic%2520Rules%2Fdusa-edge-shield-second-surface.json)

`Solution/Analytic Rules/dusa-edge-shield-second-surface.json` installs **DUSA - Edge Shield address on another surface** (hourly, over the last day) and a 7-day hunting query of the same name. It raises one case per address that [Edge Shield](https://docs.dugganusa.com/) blocked or trapped at your website **and** that also shows up on another surface you log: Entra sign-ins, Microsoft 365, Azure, endpoints, firewalls or email. A single edge reading never raises a case. **High** when a sign-in from that address succeeded, otherwise **Medium**. The case says in plain words what the address tried at your website, where it showed up next, and what to do. It needs Edge Shield decisions in this workspace (`DugganUSAEdgeDecisions_CL`); missing tables are skipped, so without them it finds nothing rather than failing. Reads your own logs only; nothing is sent to DugganUSA.

### First look: what your logs already held (1.8.0)

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fpduggusa%2Fdugganusa-sentinel%2Fmain%2FSolution%2FPlaybooks%2Fdugganusa-first-look%2Fazuredeploy.json)

`Solution/Playbooks/dugganusa-first-look/azuredeploy.json` (`DUSA-First-Look`) runs **once**, about 10 minutes after you deploy it (it waits for its roles to apply). It matches the DugganUSA indicators already in `ThreatIntelIndicators` (confidence 80 or higher by default) against the logs your workspace already holds, and opens **one Informational case, "DUSA - first look: what the last 90 days already held"**:

- one answer per table: firewalls and proxies (`CommonSecurityLog`), ASIM network sessions and DNS, Defender for Endpoint network events, Windows DNS, Entra ID sign-ins (interactive and non-interactive), links in mail and Safe Links clicks. A table that is not connected or has no rows says **"no answer"**, never clean;
- the top 20 matched indicators with confidence, name, event count, first and last seen;
- the devices and users involved (top 20 each);
- how many days your workspace actually keeps, so a 30-day workspace is never described as 90.

Matches are exact (an IP address, a domain name, a full URL) and use today's list, so an indicator may not have been listed on the day it appears in your logs. Analytics-tier queries cost nothing; a table on the **Basic or Auxiliary** plan is billed per GB scanned, so list those in `SkipTables` (they are reported as skipped). The query has about two minutes; if it times out, the case says so: skip your largest table or lower `LookbackDays` and run it again (**Logic app > Run trigger**). The Logic App would run again in 12 months and update the same case: **delete it once you have read the case.**

```bash
az deployment group create -g <rg-with-your-workspace> \
  --template-file "Solution/Playbooks/dugganusa-first-look/azuredeploy.json" \
  --parameters WorkspaceName=<your-workspace>
```

### Less noise from sign-ins, and a day-one retro-hunt

`Solution/Analytic Rules/azuredeploy.json` installs two analytic rules and one hunting query into your workspace (one parameter: the workspace name):

- **DUSA - working credential used from a DugganUSA IP indicator** (High, hourly). It fires on every sign-in outcome from a listed address except a rejected credential. That covers a success, a password accepted and then stopped by MFA, Conditional Access or an interruption, and any result code it does not recognize: when in doubt, it alerts (fail closed).
- **DUSA - daily digest of failed sign-ins from DugganUSA IP indicators** (Informational, once a day, one alert, no row cap). It counts only the result codes that mean the credential was rejected: 50126 (bad username or password), 50053 (locked out), 50034 (no such user), 50056 (no password), 50057 (disabled), 50064 (credential validation failed) and 50128/50059 (no such tenant). The two rules use the same list, so every attempt from a listed address lands in exactly one of them.
- **DUSA - retro-hunt** (hunting query, also at `Solution/Hunting Queries/dugganusa-retro-hunt.kql`). It checks which active DugganUSA IP and domain indicators already appear in the last 30 days of your sign-ins, Defender for Endpoint network events, email URLs and clicks, Windows DNS, CEF firewalls, Microsoft 365 activity and Azure activity. Tables you do not have are skipped. Run it once after connecting, then monthly.

All three require the TAXII connector above; the sign-in rules also need Entra ID sign-in logs in the workspace. Deploying this replaces the older "sign-in attempt" rule from the Content hub solution draft, which alerted on every failure. Disable that one if you have it.

### Secrets leaked into your logs

The same template installs **DUSA - key-shaped secret written to your logs** (hourly) and the hunting query **DUSA - key-shaped secrets already in your logs (30-day sweep)** (also `Solution/Hunting Queries/dugganusa-leaked-secret-sweep.kql`). Run the sweep once on install.

They look for keys and tokens in recognized formats in the tables where they usually end up: Azure diagnostics, Syslog, Windows and Defender process command lines, CEF firewall logs, Azure activity, Application Insights, Functions, App Service, Container Apps, AKS and IIS. The formats are AWS access keys, GitHub tokens, Slack tokens, Stripe live keys, Anthropic, OpenAI and Google API keys, npm tokens, Azure storage account keys and SAS signatures, PEM private keys, DugganUSA keys, JWTs and opaque bearer tokens.

- **The alert never contains the secret.** Alerts are copied to email, Teams and ticketing, so copying the secret would leak it again. You get the type, the tables and columns, a hint (at most one sixth of the value, capped at 8 characters) and a **fingerprint**: the first 16 hex characters of the SHA-256 of the exact value. Check a key you hold with `printf %s "$KEY" | shasum -a 256 | cut -c1-16`.
- **One incident per secret.** Repeat sightings of the same fingerprint within 7 days join the same incident.
- **Severity by type:** High for keys and private keys, Medium for JWTs, bearer tokens, SAS signatures and Slack tokens. Each alert carries a `RotateAt` link to the issuer's rotation page.
- Tables you do not have are skipped. Documented example keys (such as AWS's `...EXAMPLE` keys) are ignored.

Why it exists: on 2026-12-03 our own 1.6.0 playbook wrote a DugganUSA key into its Logic App definition. We caught it in testing and rotated the key, then built the detection. Sweeping our own container and diagnostics logs (3.1 million lines over 30 days) found no secrets. A synthetic test confirmed the rule finds every one of these formats, and that none of the 16 test alerts, their incidents or their entities carried a secret or any fragment of one beyond the hint.

## Customer report: DUSA - DugganUSA report (1.12.0)

One Microsoft Sentinel workbook for the report you hand to a manager, an auditor or your client. Deploy it with **Deploy to Azure** on `Solution/Workbooks/azuredeploy.json` (one input: your workspace name) or `az deployment group create -g <rg> --template-file Solution/Workbooks/azuredeploy.json --parameters WorkspaceName=<workspace>`. It reads only your workspace and sends nothing. **To open it:** Microsoft Sentinel (Defender portal or Azure portal) > pick your workspace > Threat management > **Workbooks** > **My workbooks** > **DUSA - DugganUSA report**. Pick a time range (30 days by default); **Export** or **Print** gives a PDF.

- **What the feed delivered:** active indicators by type and confidence.
- **The 30-day lookback, with an answer for each indicator.** Every active DugganUSA IP and domain is re-read against your logs, so an address listed this week is found in last month's logs, before anything could alert on it. Each one gets an outcome: **signed in** (act now), **reached you with no case** (review: nothing alerted), **case raised** (open or closed), or **blocked at your edge**. Each row also says what the indicator is in plain words and what to do. Surfaces read: Entra sign-ins, endpoints, email, DNS, firewalls, Microsoft 365, Azure activity, Azure Front Door, Application Gateway, App Service, IIS and DugganUSA Edge Shield.
- **Cases:** every case a DugganUSA rule raised or the enrich playbook labeled, open **and closed**, with how it was closed, the time to close and your team's closing note. Test cases (label `DUSA-test`) are left out.
- **Your website edge:** what Edge Shield blocked, where it came from and what it was after (if you run Edge Shield).

DugganUSA's own workspace, 30 days to 2026-12-07, at the default match floor of 80: 171 feed indicators reached us (of 335 addresses in our logs), 161 were stopped at the website edge, 10 became cases, none got past the edge; 14 cases (9 open, 5 closed: 4 benign, 1 false positive), median 0.8 hours to close.

## Email when a case is worth a look (1.13.0)

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fpduggusa%2Fdugganusa-sentinel%2Fmain%2FSolution%2FNotifications%2Fazuredeploy.json)

`Solution/Notifications/azuredeploy.json` emails you once per **new, open case at Medium or High** severity (or High only). Inputs: your workspace name and an email address (a shared mailbox or list for a team). It is an Azure Monitor alert on your own `SecurityIncident` table, so there is no sign-in, connector or consent step, and nothing is sent to DugganUSA.

- **What does not email:** probes stopped at your website edge are Low by design, and cases labelled `DUSA-test` are skipped. You get the cases that need a person, not the noise.
- **When:** checked every 15 minutes; one email per case, never repeated.
- **First email:** Azure sends a one-time "you were added to an action group" email when you deploy.
- **Cost:** one Azure Monitor log alert rule at a 15-minute frequency (see Azure Monitor pricing; small). Removing it: delete the alert rule **DUSA - case worth a look** and the action group **DUSA-notify**.
- **Checked:** DugganUSA's own workspace runs this exact template; a Medium test case emailed within 20 minutes.

## Trying DUSA out, and removing it

**Our templates never create, connect or delete a workspace.** They add named pieces to the workspace you choose, and that is all.

**To remove DUSA, delete the pieces, never the workspace.** Everything we add is named `DUSA` or `dugganusa`:
- Logic Apps `DUSA-Enrich-Incident`, `DUSA-Report-Feed-Hit`, `DUSA-First-Look`, and their API connections `azuresentinel-DUSA-*`
- Automation rule **DUSA - enrich new incidents**; analytic rules starting **DUSA -**
- Saved searches (Logs > Queries) starting **DUSA -**; workbook **DUSA - DugganUSA report**
- Alert rule **DUSA - case worth a look** and action group **DUSA-notify**, if you deployed the email
- The DugganUSA threat intelligence (TAXII) data connector, and the Key Vault secret `dugganusa-api-key` if you let a playbook write it
Role assignments made for the playbooks stay behind as "Identity not found" entries under the resource group's (and Key Vault's) Access control (IAM) once the Logic Apps are gone: remove them there. Indicators already imported expire on their own valid-until dates.

**If you made a workspace only to try DUSA**, remove it in this order, or the Defender portal keeps listing it for 14 days and pages such as Workbooks fail with "Fail to fetch permissions" (it happened to us on 2026-12-07):
1. Defender portal > System > Settings > Microsoft Sentinel > Workspaces: **disconnect** the test workspace (check your real workspace is still primary).
2. Remove Microsoft Sentinel from the test workspace.
3. Delete the workspace with **permanent delete** (Azure portal: "Delete the workspace permanently"; CLI: `az monitor log-analytics workspace delete --force true`), then its resource group.
If you already deleted it and see that error: switch the Sentinel workspace picker to your real workspace; to clear it for good, recover the workspace, then do steps 1 to 3.

## Reporting hits (liveness axis)

The playbook **`Solution/Playbooks/dugganusa-report-hit/azuredeploy.json`** (`DUSA-Report-Feed-Hit`, opt-in) closes the **Liveness** axis. Deploy it as a Microsoft Sentinel automation playbook (Logic App), then attach it to an analytics rule (or run it on-demand from an incident). It reports which **DugganUSA indicators** appeared in the incident to `POST /api/v1/feed/hit` (`consumer_kind: sentinel`).

```bash
az deployment group create \
  --resource-group YOUR_RG \
  --template-file "Solution/Playbooks/dugganusa-report-hit/azuredeploy.json" \
  --parameters WorkspaceName=<your-workspace> KeyVaultName=<your-rbac-vault>
# first time only, to store the key: add DugganUSAKey=@key.txt
```

**What it sends (1.9.0).** Before anything leaves your tenant, the playbook runs **one Log Analytics query in your own workspace** with its managed identity and keeps only the incident's IP and URL entity values that **exactly** match a DugganUSA indicator in `ThreatIntelIndicators` (Source containing `FeedSourceName`, default `DugganUSA`, or the DugganUSA STIX identity; last `IndicatorLookbackDays`, default 30):

- an IP is sent only if it equals the value of a DugganUSA IP indicator;
- a URL is sent only if it equals a DugganUSA URL indicator character for character. A URL with a different path, query string or token is never sent, and URL hosts are not sent on their own;
- private, loopback, link-local, CGNAT (100.64.0.0/10), documentation, multicast and reserved addresses, IPv6 ULA and link-local, and public DNS resolvers (Cloudflare, Google, Quad9, OpenDNS; IPv4 and IPv6, compared as addresses) are dropped unconditionally, also when they are a URL's host (bracketed IPv6 included);
- the value sent is the indicator as it appears in the DugganUSA feed, plus `action: alerted`, `direction: inbound`, `count: 1`. Accounts, hosts, mailboxes, files and every other entity are never read.

If nothing matches, or the query fails, **nothing is sent**. The workspace query is an Analytics-tier query (free) and runs only on incidents that have IP or URL entities.

**Versions up to 1.8.0 sent every IP and URL entity on the incident**, not only DugganUSA indicators: customer-internal addresses and full URLs, including paths and any tokens in them, could reach us. If you deployed report-hit at 1.8.0 or earlier, **redeploy it now** (add `WorkspaceName`; pass `PlaybookName=DugganUSA-Report-Feed-Hit` if that is what you deployed), or disable the Logic App. If you believe a sensitive URL was sent, rotate any token it carried and contact help@dugganusa.com. You can read your reports back with `GET https://analytics.dugganusa.com/api/v1/feed/hit/mine` and your key.

**Roles.** With `GrantResponderRole=true` (default; same name as in the enrich playbook) the template grants the playbook's managed identity **Log Analytics Reader** on the workspace and **Key Vault Secrets User** on the one secret. With `false` it creates no role assignments: an admin grants both by hand. Without Log Analytics Reader the query fails and nothing is reported.

As of 1.6.1 the key is read from your Key Vault (`KeyVaultName`, `SecretName`) with the playbook's managed identity, the same way as the enrich playbook. Earlier versions stored it in the workflow definition, where anyone with read access to the Logic App could see it. **If you deployed report-hit before 1.6.1, rotate that key and redeploy.**

As of 1.7.0 the default Logic App name is `DUSA-Report-Feed-Hit`. If you deployed before 1.7.0, pass `PlaybookName=DugganUSA-Report-Feed-Hit` so the redeploy updates your existing playbook instead of creating a second one.

## What we see

Everything that reaches DugganUSA from this pack, and nothing else:

- **The TAXII connector** pulls the feed with your key. We see your key's requests, as for any feed client.
- **`DUSA-Enrich-Incident`** sends one lookup per indicator: a public IP, a domain (for a URL, only its host) or a file hash, with your key and the header `User-Agent: DUSA-Enrich-Incident/1.10.0`.
- **`DUSA-Report-Feed-Hit`** (opt-in) sends only values that exactly match a DugganUSA indicator (above), with your key and `User-Agent: DUSA-Report-Hit/1.9.1`.
- **`DUSA-First-Look`**, the analytic rules, the repeating-pattern rule and the related-cases search make **no** calls to DugganUSA. They read only your workspace.

The `User-Agent` names the playbook and its version, so we can count how many calls each playbook version makes (our own adoption numbers). It carries nothing about your tenant. We need it because Microsoft's partner usage attribution (the `pid-` deployments) is not shared with partners: we cannot see who deployed a template or how many times.

## Free API Key

A registered key is required — the feed rejects anonymous requests. Register a free key (10 queries a day, 25 enrichment lookups a day, and 24 feed pulls a day per TAXII collection or CSV file; [pricing](https://analytics.dugganusa.com/pricing)) at [analytics.dugganusa.com/stix/register](https://analytics.dugganusa.com/stix/register).

## Part of the DugganUSA Ecosystem

- [VS Code Extension](https://marketplace.visualstudio.com/items?itemName=DugganUSALLC.dugganusa-threat-intel)
- [Splunk TA](https://github.com/pduggusa/dugganusa-splunk)
- [CLI Tool](https://github.com/pduggusa/dugganusa-cli)
- [GitHub Action](https://github.com/pduggusa/dugganusa-action)
- [Chrome Extension](https://github.com/pduggusa/dugganusa-chrome)
- [Slack Bot](https://github.com/pduggusa/dugganusa-slack)
- [STIX Feed](https://analytics.dugganusa.com/api/v1/stix-feed)
- [dugganusa.com](https://www.dugganusa.com)

## License

MIT — [DugganUSA LLC](https://www.dugganusa.com)

---

<!-- DUGGANUSA-FAMILY-FOOTER-V1 -->
## DugganUSA Defender Family

Same DugganUSA Feed, surfaced wherever you live. Open source, MIT licensed, receipts on every repo.

| Plugin | Surface |
|---|---|
| [dugganusa-scanner-core](https://github.com/pduggusa/dugganusa-scanner-core) | Core IOC scanning engine |
| [dugganusa-vscode](https://github.com/pduggusa/dugganusa-vscode) | VS Code extension |
| [dugganusa-splunk](https://github.com/pduggusa/dugganusa-splunk) | Splunk Technology Add-on |
| [dugganusa-slack](https://github.com/pduggusa/dugganusa-slack) | Slack bot |
| [dugganusa-raycast](https://github.com/pduggusa/dugganusa-raycast) | Raycast extension |
| **dugganusa-sentinel** _(this repo)_ | Microsoft Sentinel TAXII connector |
| [dugganusa-obsidian](https://github.com/pduggusa/dugganusa-obsidian) | Obsidian plugin |
| [dugganusa-nvim](https://github.com/pduggusa/dugganusa-nvim) | Neovim plugin |
| [dugganusa-elastic](https://github.com/pduggusa/dugganusa-elastic) | Elastic / OpenSearch integration |
| [dugganusa-edge-shield](https://github.com/pduggusa/dugganusa-edge-shield) | Cloudflare Worker |
| [dugganusa-cli](https://github.com/pduggusa/dugganusa-cli) | CLI scanner |
| [dugganusa-chrome](https://github.com/pduggusa/dugganusa-chrome) | Chrome extension |
| [dugganusa-action](https://github.com/pduggusa/dugganusa-action) | GitHub Action |
| [dredd-mcp](https://github.com/pduggusa/dredd-mcp) | Dredd: pre-flight MCP security |

Backed by the [DugganUSA Feed](https://analytics.dugganusa.com/stix). Numbers are live: [/api/v1/search/stats](https://analytics.dugganusa.com/api/v1/search/stats). Pricing: [analytics.dugganusa.com/pricing](https://analytics.dugganusa.com/pricing). Contact: help@dugganusa.com.

_Threat intelligence you can check._
