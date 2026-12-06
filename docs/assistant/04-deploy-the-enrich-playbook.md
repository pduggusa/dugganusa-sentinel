# 04. Deploy the enrich playbook (DUSA-Enrich-Incident)

**Goal:** every new incident gets one comment (a row per IP, domain, URL host and file hash: verdict, confidence, family or actor, lanes, neighbors, what an IP did at our edge, which public tool or exploit repository its requests match, first and last seen) and `DUSA:<verdict>` tags, then (1.8.0) group labels (`DUSA-net:<a.b.c.0/24>`, `DUSA-dom:<domain>`, `DUSA-fam:<family or actor>`, `DUSA-tool:<tool>`) and a second comment, **DUSA - related cases (open and closed)**, that starts "We've seen this before: this is what we did last time" and shows the earlier case's classification, closing note, last analyst comment, tasks and who closed it. It never lowers severity and never closes an incident. Full guide: https://docs.dugganusa.com/siem/enrich-incidents/

## Before you start (checks)

- **Any key works; Pro fills every column.** A Free key gets the verdict (`observed`, `curated`, `not-held` and the rest) for up to **25 lookups a day**, separate from its 10 queries; confidence, family, neighbors, *What it did* and *Tooling* stay blank. Pro gets every column, 2,000 lookups a day.
- **Owner, or Contributor plus User Access Administrator,** on the Sentinel resource group (the template grants the playbook its roles). Without it: deploy with `GrantResponderRole=false`; the template then creates no role assignments, and an admin grants the playbook's managed identity **Microsoft Sentinel Responder** on the resource group, **Log Analytics Reader** on the workspace and **Key Vault Secrets User** on the key's secret by hand (from 1.9.0 the Key Vault role also follows `GrantResponderRole`).
- **A Key Vault in the same resource group, permission model Azure role-based access control** (**Settings > Access configuration**).
- Run the readiness check with `-KeyVaultName <vault>` ([card 01](01-connect-the-feed.md)): check 4 says whether the human can deploy the playbook; check 7 confirms the vault and a secret named `dugganusa-api-key` (it never reads the value).
- Costs: Logic Apps (Consumption) bills each run; each indicator is one query on the key (default cap 10 per incident). Related cases add one Log Analytics query per incident against the customer's own workspace (free on the Analytics tier); no new ingestion, nothing sent to DugganUSA.
- **Retention.** Related cases only see as far back as the workspace keeps `SecurityIncident` and `SecurityAlert`, often 30 days. Suggest the human set **Settings > Workspace settings > Usage and estimated costs > Data retention** to 90 days: free with Microsoft Sentinel on the Analytics tier (longer is charged). Source: https://learn.microsoft.com/en-us/azure/sentinel/billing

## Steps

1. **Key into Key Vault (the human does this).** Vault, **Objects > Secrets > Generate/Import**, name `dugganusa-api-key`, paste the key, **Create**. Writing a secret needs a role such as **Key Vault Secrets Officer** on the vault; Owner alone is not enough.
2. **Deploy:** [Deploy to Azure](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fpduggusa%2Fdugganusa-sentinel%2Fmain%2FSolution%2FPlaybooks%2Fdugganusa-enrich-incident%2Fazuredeploy.json). Resource group = the Sentinel one; **Workspace Name** = the Sentinel workspace in that resource group; **Key Vault Name** = the vault; **Secret Name** = `dugganusa-api-key`; **Duggan USA Key = leave empty**; **Mode** = `tag-only` to start (`tag-and-raise` once they trust it); **Skip Domains** = their own domains, for example `[".contoso.com","contoso.com"]` (they never become group labels either); **Related Lookback Days** = 90 (0 turns the related-cases comment off); leave the **Azure OpenAI** fields empty unless the human wants the optional AI summary from their own Azure OpenAI resource (endpoint, chat model deployment, and the resource name if it is in the same resource group); leave the rest. With **Grant Responder Role** true the template also grants the playbook **Log Analytics Reader** on the workspace, which the related-cases query needs. **Review + create**, **Create**.
   CLI: `az deployment group create -g <rg> --template-file "Solution/Playbooks/dugganusa-enrich-incident/azuredeploy.json" --parameters WorkspaceName=<workspace> KeyVaultName=<vault> Mode=tag-only SentinelServicePrincipalObjectId=$(az ad sp show --id 98785600-1bb7-4fb9-b9fa-19afe2c8a360 --query id -o tsv)`
3. **The automation rule is created for you.** The deployment adds **DUSA - enrich new incidents** (trigger **When incident is created**, no conditions, action **Run playbook > DUSA-Enrich-Incident**). Check it under **Microsoft Sentinel > Configuration > Automation > Automation rules**. Two things to know:
   - **Sentinel needs permission to run the playbook.** Its own account (the **Azure Security Insights** app) must have **Microsoft Sentinel Automation Contributor** on the playbook's resource group. If Sentinel already has this permission on the resource group (you used **Manage playbook permissions** before), leave `SentinelServicePrincipalObjectId` empty: granting it twice fails the deployment with `RoleAssignmentExists`. Look Sentinel up by its app ID `98785600-1bb7-4fb9-b9fa-19afe2c8a360`, not by name: several apps in a tenant can be called "Azure Security Insights". The template grants it when `GrantResponderRole` is true and `SentinelServicePrincipalObjectId` is set (the CLI line above looks it up). From the portal form, leave that field empty and grant it by hand: **Automation > Manage playbook permissions**, tick the resource group, **Apply** (needs Owner or User Access Administrator). The deployment's `sentinelPlaybookPermission` output says which happened.
   - **Already have a rule from an earlier version?** Deploy with `CreateAutomationRule=false`, or delete your old rule afterwards, so each incident is enriched once.

## How to verify

On the next incident with an IP, domain, URL or hash (old incidents are not processed): a comment starting **DUSA enrichment (DugganUSA for Microsoft Defender), N indicator(s)**, one or more `DUSA:` tags, `DUSA-net:`/`DUSA-dom:` labels for indicators we hold, and a comment starting **DUSA - related cases (open and closed)**. "No related cases in the last N days" is a normal answer. In `tag-and-raise`, a raised incident also has a comment starting **DUSA: severity raised to High from** (our evidence) or **DUSA: severity raised one step** (a related case was closed as a true positive).

**Day one:** cases closed before the install have no labels, and that is fine: the related-cases search also reads their alerts' entities. To see what the workspace's existing logs already held, deploy the run-once **DUSA-First-Look** playbook (`Solution/Playbooks/dugganusa-first-look/azuredeploy.json`, parameter `WorkspaceName`; list Basic or Auxiliary tables in `SkipTables`). It opens one Informational case, *DUSA - first look*, about 10 minutes later. Tell the human to delete that Logic App afterwards.

## If it fails

Azure portal **Logic apps > DUSA-Enrich-Incident > Run history**:

| You see | Fix |
|---|---|
| No runs | Rule disabled, wrong trigger, or conditions filter it out; or Sentinel lacks **Microsoft Sentinel Automation Contributor** on the resource group (step 3) |
| Every incident enriched twice | Two rules run the playbook: an older one you made by hand and **DUSA - enrich new incidents**. Delete one |
| Failed reading the key | Vault not on Azure RBAC, or secret name differs from **Secret Name** |
| Failed at comment or tag | Playbook lacks **Microsoft Sentinel Responder** on the resource group |
| Every row `unknown` | Wrong key, or today's lookups are used up (Free 25, Pro 2,000; HTTP 429 in the row). `unknown` is never clean |
| Verdicts but blank columns | A Free key: it gets the verdict only. Normal |
| *What it did* and *Tooling* blank on an IP | Our edge has not seen that address, or the server predates them. Domains and hashes never have them |
| Succeeded, no comment | No public indicator left after the private-address and `SkipDomains` filters. Normal |
| Failed, comment says *nothing looked up* | The `SkipDomains` check did not complete, so the playbook stopped before sending anything (1.9.1). Open the run history to see which step failed |
| Related cases: *could not search this workspace (HTTP 403)* | The playbook lacks **Log Analytics Reader** on the workspace (deployed with `GrantResponderRole=false`, or the role has not applied yet). Grant it; it is unknown, not "no related cases" |
| Related cases covers fewer days than asked | The workspace keeps less. The comment names the date it reaches back to; raise retention to 90 days (free with Sentinel) |
| Never closes or downgrades on earlier benign cases | By design. Do not build that automation (AGENTS.md rule 6) |
| Two cases are not linked though they share an address | The address is `not-held` or `unknown` in this case, or a public DNS resolver, private address or reserved name. Only indicators DugganUSA holds link cases. By design |
| Looking for the AI summary or the `AzureOpenAI*` parameters | Removed from this playbook in 1.9.0: drop those parameters from saved parameter files. The AI summary and AI analyst are part of the DUSA AI Pack for Pro and Enterprise customers (https://docs.dugganusa.com/defender-sentinel/plans/) |
