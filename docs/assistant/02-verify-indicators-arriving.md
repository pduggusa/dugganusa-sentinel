# 02. Verify indicators are arriving

**Goal:** prove DugganUSA indicators are landing in `ThreatIntelIndicators` and the connector is still polling.

## Before you start (checks)

- The connection exists ([card 01](01-connect-the-feed.md)) and at least 15 minutes have passed since it was created.
- Where to run KQL: Defender portal **Investigation & response > Hunting > Advanced hunting**, or Azure portal **Microsoft Sentinel > (workspace) > General > Logs**.

## Steps

1. Count by type:

   ```kql
   ThreatIntelIndicators
   | where SourceSystem has "DugganUSA"
   | summarize count() by tostring(split(ObservableKey, ':')[0])
   ```

2. Feed health (is it still polling?): run the installed hunting query **DUSA - What arrived (feed health)** (**Microsoft Sentinel > Threat management > Hunting**, search `DugganUSA`, **Run Query**), or paste the feed-health query from https://docs.dugganusa.com/siem/defender-xdr/#feed-health and read `HoursSinceLastTaxiiWrite`.

3. Without the portal (PowerShell, read-only), list TAXII connections and count rows per source:

   ```powershell
   $sub = (Get-AzContext).Subscription.Id
   $path = "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.OperationalInsights/workspaces/$ws/providers/Microsoft.SecurityInsights/dataConnectors?api-version=2024-09-01"
   ((Invoke-AzRestMethod -Method GET -Path $path).Content | ConvertFrom-Json).value |
     Where-Object kind -eq 'ThreatIntelligenceTaxii' | ForEach-Object { $_.properties } |
     Format-Table friendlyName, taxiiServer, collectionId, pollingFrequency
   $id = (Get-AzOperationalInsightsWorkspace -ResourceGroupName $rg -Name $ws).CustomerId
   $kql = 'ThreatIntelIndicators | where TimeGenerated > ago(7d) | summarize Rows = count(), Newest = max(TimeGenerated) by SourceSystem'
   (Invoke-AzOperationalInsightsQuery -WorkspaceId $id -Query $kql).Results | Format-Table
   ```

## How to verify

- Step 1 returns one row per type (`ipv4-addr`, `domain-name`, `url`, `file` and others) with counts. Revoked indicators are counted too; they show `IsActive` false. A free key's first poll brings about 1,000 objects; any rows at all mean the connection works.
- `HoursSinceLastTaxiiWrite` under 48. Highest confidence never above 95.
- `LastUpdateMethod` "LogARepublisher" rows are Sentinel's own 7-10 day re-write, not new data from us.

## If it fails

- **Zero rows:** widen to 7 days; filter on `tostring(Data.created_by_ref) == "identity--f4a8c3d2-1b9e-4f7a-8c2d-9e3f5b6a7c8d"` in case the connection has another name; check for 401 or 429 ([card 07](07-troubleshooting.md)).
- **`HoursSinceLastTaxiiWrite` above 48:** polling stopped, almost always the key (401) or the daily quota (429).
- **Table cannot be found:** no threat intelligence has arrived in this workspace yet.
