# 01. Connect the feed (Deploy to Azure)

**Goal:** one Threat Intelligence - TAXII connection from the customer's Sentinel workspace to the DugganUSA feed, plus three hunting queries. About ten minutes. Full guide: https://docs.dugganusa.com/siem/sentinel/

## Before you start (checks)

1. Run the read-only readiness check in Azure Cloud Shell (PowerShell). The human sets the three values:

   ```powershell
   $rg = 'rg-security'      # resource group that holds the Sentinel workspace
   $ws = 'my-sentinel-ws'   # workspace name
   $kv = ''                 # optional: Key Vault name (enrich playbook only)
   Invoke-WebRequest -Uri 'https://docs.dugganusa.com/scripts/Test-DugganUSAReadiness.ps1' -OutFile ./Test-DugganUSAReadiness.ps1 -UseBasicParsing
   ./Test-DugganUSAReadiness.ps1 -ResourceGroupName $rg -WorkspaceName $ws -KeyVaultName $kv
   ```

2. **Check 5 must not show an existing DugganUSA connection.** If it does, stop: they are already connected. Go to [card 02](02-verify-indicators-arriving.md).
3. Check 4: the human needs Microsoft Sentinel Contributor, Contributor or Owner on the resource group.
4. They need a DugganUSA API key (free: https://analytics.dugganusa.com/stix/register). Do not ask for it in chat.

## Steps

1. The human opens this link while signed in to the Azure portal: [Deploy to Azure](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2Fpduggusa%2Fdugganusa-sentinel%2Fmain%2FSolution%2FData%2520Connectors%2Fdugganusa-taxii-connector.json/createUIDefinitionUri/https%3A%2F%2Fraw.githubusercontent.com%2Fpduggusa%2Fdugganusa-sentinel%2Fmain%2FSolution%2FData%2520Connectors%2FcreateUiDefinition.json)
2. At **Do you trust the authors' code?** choose **Yes, I trust the authors** (it lets the form list workspaces).
3. **Basics** tab: Subscription; Resource group = the workspace's existing group; **Microsoft Sentinel workspace** = pick from the list; **DugganUSA API key** = the human types it into the masked field; **How often to poll** = **Once a day** (most headroom) or **Once an hour**. Both fit any key, Free included: each poll is one of 24 feed pulls a day for the collection, separate from the key's queries. Pick once a day if another tool polls the same collection with the same key.
4. **Review + create**, wait for **Validation Passed**, **Create**. Under a minute.

CLI alternative (the key is a `securestring`, so the CLI prompts for it; never pass it on the command line):

```bash
az deployment group create --resource-group YOUR_RG \
  --template-file "Solution/Data Connectors/dugganusa-taxii-connector.json" \
  --parameters workspaceName=YOUR_WORKSPACE
```

**Content hub instead?** The "DugganUSA Threat Intelligence" solution is live in [Microsoft Marketplace](https://marketplace.microsoft.com/en-us/product/dugganusa.azure-sentinel-solution-dugganusa) since December 17, 2026. Install it for the rules, hunting queries and workbook, but do not create a second connection from its connector page if this one exists.

## How to verify

Wait about 15 minutes, then run [card 02](02-verify-indicators-arriving.md). The deployment should list one `Microsoft.SecurityInsights/dataConnectors` resource and three saved searches: `dugganusa-what-arrived`, `dugganusa-ioc-match`, `dugganusa-new-c2`.

## If it fails

| Message | Do |
|---|---|
| `There are two connectors with different names and the same kind and context ID.` | Already connected; nothing changed. Verify with card 02 |
| `ResourceNotFound` naming the workspace | Workspace is not in that resource group. Use the link and pick from the list |
| Anything else | [card 07](07-troubleshooting.md) |
