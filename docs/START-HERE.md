# Start here

Everything in this pack, in the order to set it up. Do the first row, check it worked, then move down. Each row
stands on its own: skip any you do not need. Not sure you are ready? Run the read-only check first:
[`Tools/Test-DugganUSAReadiness.ps1`](../Tools/Test-DugganUSAReadiness.ps1) (it changes nothing).

You need a DugganUSA API key for every row: [register free](https://analytics.dugganusa.com/stix/register). A free key
gets 10 queries, 25 enrichment lookups and 24 feed pulls per feed file or TAXII collection a day; Pro fills in the rest.
Live numbers: [pricing](https://analytics.dugganusa.com/pricing).

Everything the templates create is named **DUSA**: search "DUSA" in Automation, Analytics and Logic Apps to find it.

**Before row 1: set workspace retention to 90 days.** It is free with Microsoft Sentinel (Analytics tier; ingestion still
bills, and longer than 90 days is charged): **Settings > Workspace settings > Usage and estimated costs > Data retention**.
Many workspaces sit at the 30-day default, and rows 4 and 5 can only look back as far as you keep data.
Sources: [Sentinel billing](https://learn.microsoft.com/en-us/azure/sentinel/billing),
[table tiers and retention](https://learn.microsoft.com/en-us/azure/sentinel/manage-table-tiers-retention).

| # | What | Deploy | Microsoft licence you need | How to check it worked |
|---|---|---|---|---|
| 1 | **TAXII connector**: our indicators in `ThreatIntelIndicators`, plus three hunting queries | [Deploy to Azure](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fpduggusa%2Fdugganusa-sentinel%2Fmain%2FSolution%2FData%2520Connectors%2Fdugganusa-taxii-connector.json/createUIDefinitionUri/https%3A%2F%2Fraw.githubusercontent.com%2Fpduggusa%2Fdugganusa-sentinel%2Fmain%2FSolution%2FData%2520Connectors%2FcreateUiDefinition.json) | Microsoft Sentinel on a Log Analytics workspace (ingestion billed by Microsoft) | After the first poll, **Hunting > DUSA - What arrived (feed health)** returns rows by indicator type |
| 2 | **Analytic rules**: sign-ins from our IP indicators, a 30-day retro-hunt, leaked-secret detection | [Deploy to Azure](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fpduggusa%2Fdugganusa-sentinel%2Fmain%2FSolution%2FAnalytic%2520Rules%2Fazuredeploy.json) | Sentinel, plus the Microsoft Entra ID connector with sign-in logs (exporting sign-in logs needs Entra ID P1 or P2) | **Analytics > Active rules**, search DUSA: three rules, enabled |
| 3 | **Enrich playbook + automation rule**: a comment and `DUSA:<verdict>` tags on every new incident, plus a second comment, *DUSA - related cases (open and closed)*: what was done last time, from your own closed cases | [Deploy to Azure](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fpduggusa%2Fdugganusa-sentinel%2Fmain%2FSolution%2FPlaybooks%2Fdugganusa-enrich-incident%2Fazuredeploy.json) ([steps](assistant/04-deploy-the-enrich-playbook.md)) | Sentinel, Logic Apps (Consumption, billed per run), a Key Vault on Azure RBAC | **Automation > Automation rules** lists *DUSA - enrich new incidents*, and the next incident with an IP, domain, URL or hash gets a comment starting *DUSA enrichment* and one starting *DUSA - related cases* |
| 4 | **First look** (run once): which of our indicators your logs already held, as one Informational case | [Deploy to Azure](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fpduggusa%2Fdugganusa-sentinel%2Fmain%2FSolution%2FPlaybooks%2Fdugganusa-first-look%2Fazuredeploy.json) | Sentinel, Logic Apps (Consumption, one run) | About 10 minutes later, **Incidents** has *DUSA - first look: what the last 90 days already held*. Then delete the **DUSA-First-Look** Logic App |
| 5 | **Repeating case pattern**: one Informational incident a day per /24, domain, family or tool shared by 3 or more cases | [Deploy to Azure](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fpduggusa%2Fdugganusa-sentinel%2Fmain%2FSolution%2FAnalytic%2520Rules%2Fdusa-repeating-case-pattern.json) | Sentinel | **Analytics > Active rules**, search DUSA: *DUSA - repeating case pattern*, enabled |
| 6 | **Report-hit playbook** (optional): tells us which of our indicators fired. From 1.8.1 it first checks each IP and URL on the incident against DugganUSA indicators in your own workspace (one Log Analytics query) and sends only exact matches; private and reserved addresses never leave. **Up to 1.8.0 it sent every IP and URL entity on the incident: redeploy.** Needs `WorkspaceName` | [Deploy to Azure](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fpduggusa%2Fdugganusa-sentinel%2Fmain%2FSolution%2FPlaybooks%2Fdugganusa-report-hit%2Fazuredeploy.json) | Sentinel, Logic Apps (Consumption) | Run it on one incident: **Logic apps > DUSA-Report-Feed-Hit > Run history** shows Succeeded |
| 7 | **Defender for Endpoint indicator sync**: our curated indicators as custom indicators (alert by default, block when you choose) | No template: a script you schedule. [Path B](../Defender/README.md#path-b-defender-for-endpoint-custom-indicators) | Defender for Endpoint P1 or P2, or Defender for Business | Defender portal **Settings > Endpoints > Indicators** lists the entries the run summary counted |
| 8 | **Exchange Online Tenant Allow/Block List sync**: our top domains, URLs and SHA-256 hashes blocked in mail | No template: a PowerShell 7 script you schedule. [Path C](../Defender/README.md#path-c-exchange-online-tenant-allowblock-list-the-free-plan) | Any Exchange Online plan, including plain Exchange Online Protection | `Get-TenantAllowBlockListItems -ListType Url -Block` lists the entries the run created |

Rows 1 to 6 are Deploy to Azure templates. Rows 7 and 8 run as scripts in your tenant, because Microsoft manages
those lists only by API (row 7) or Exchange Online PowerShell (row 8).

Rows 3 to 5 read only your own workspace for related cases and the first look; nothing about them is sent to DugganUSA,
nothing new is ingested, and none of them ever closes a case. Cost: one query per new incident (row 3), one run (row 4),
one scheduled query a day (row 5). Analytics-tier queries are free.

## Microsoft partner usage attribution

These templates include Microsoft's partner usage attribution: it tells Microsoft that resources were deployed from
a DugganUSA template, so Microsoft can credit us. Microsoft does not share these attribution records or counts with partners: DugganUSA
cannot see who deployed a template or how many times, and we do not receive your usage data. It is one empty deployment
named `pid-<GUID>` in your resource group; it creates nothing and costs nothing. To turn it off, deploy with
`EnableUsageAttribution=false` (every template has the parameter).

| Template | Deployment name |
|---|---|
| TAXII connector | `pid-af386035-690a-49e2-a5d4-82c4527ccd16` |
| Analytic rules | `pid-fe74c0da-cee3-4600-93fe-5a5423e61145` |
| Enrich playbook (and its automation rule) | `pid-d1e6d6eb-ee9a-44ea-89c7-e438b9afb7f7` |
| First look | `pid-644f456e-c57f-4471-ab1d-d6f590ef813c` |
| Repeating case pattern | `pid-85e1db46-d8f1-4a44-ac1c-da9a13e4e6dc` |
| Report-hit playbook | `pid-cd5571d9-8c49-4560-9f4c-96f828b13966` |

Microsoft's notice, as Microsoft words it: "When you deploy this template, Microsoft can identify the installation of
DugganUSA LLC software with the deployed Azure resources. Microsoft can correlate these resources used to support the
software. Microsoft collects this information to provide the best experiences with their products and to operate
their business. The data is collected and governed by Microsoft's privacy policies, located at
https://www.microsoft.com/trustcenter."
([Microsoft Learn: Azure customer usage attribution](https://learn.microsoft.com/en-us/partner-center/marketplace-offers/azure-partner-customer-usage-attribution))

## Help

Plain-words guides: [docs.dugganusa.com/siem/sentinel](https://docs.dugganusa.com/siem/sentinel/). AI assistants
helping with an install: read [AGENTS.md](../AGENTS.md) and the [task cards](assistant/README.md). Questions:
support@dugganusa.com.
