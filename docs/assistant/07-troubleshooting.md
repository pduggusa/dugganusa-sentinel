# 07. Troubleshooting

**Goal:** find out why indicators are not arriving or a step failed, using read-only checks first.

## Before you start (checks)

1. Run the readiness check ([card 01](01-connect-the-feed.md)). Its FAIL and WARN lines name the fix.
2. Run feed health ([card 02](02-verify-indicators-arriving.md)): `HoursSinceLastTaxiiWrite` tells you when polling stopped.

## Steps: match the symptom

| Symptom | Meaning | Fix |
|---|---|---|
| HTTP **401** in connector status or a test | Key mistyped, revoked or empty | Test the key (below). Delete the DugganUSA entry on the **Threat Intelligence - TAXII** connector page, deploy again; the human retypes the key |
| HTTP **429** | A daily allowance is used up: 24 polls of the collection (another tool polling it with the same key, or retries), or the key's queries. The body names which |  Redeploy with **OnceADay** (delete the existing entry first), give the other tool its own key, or move to Pro. Resets daily. Not a broken key |
| `There are two connectors with different names and the same kind and context ID.` | A DugganUSA connection already exists | Already connected; nothing changed. To change key or polling, delete the existing entry first, then deploy |
| **Zero rows** after 24 hours | First poll did not complete, or the query filters the wrong thing | Widen to 7 days; filter on `created_by_ref` (card 02); test the key; check the legacy `ThreatIntelligenceIndicator` table (older workspaces may still write there) |
| Indicators stopped after some days | Key or quota changed | Feed health for the last write, then 401/429 above |
| `ResourceNotFound` naming the workspace | Workspace not in the chosen resource group | Use the Deploy to Azure link and pick from the list |
| `Failed to resolve table ... 'ThreatIntelIndicators'` in Defender | Workspace not onboarded to Defender, or wrong tenant | **Setup & configuration > Settings > Microsoft Sentinel**, or run in Sentinel Logs |

**Test the key** (PowerShell 7 / Cloud Shell; typing is hidden; uses one query):

```powershell
$key = Read-Host -AsSecureString -Prompt 'API key (hidden)'
$cred = [pscredential]::new('sentinel', $key)
$url = 'https://analytics.dugganusa.com/api/v1/taxii/collections/dugganusa-threat-intel/objects/?limit=1'
(Invoke-WebRequest $url -Authentication Basic -Credential $cred -Headers @{ Accept = 'application/taxii+json;version=2.1' } -SkipHttpErrorCheck).StatusCode
Remove-Variable key, cred
```

`200` = good. `401` = wrong or expired key. `429` = today's queries used up. Listing collections needs no key: `Invoke-RestMethod https://analytics.dugganusa.com/api/v1/taxii/collections/ -Headers @{ Accept = 'application/taxii+json;version=2.1' }`.

## How to verify

Card 02's count query returns rows and feed health shows `HoursSinceLastTaxiiWrite` under 48.

## If it fails

Email butterbot@dugganusa.com with the deployment's **correlation ID** and what you saw. **Never include the key.** Enrich playbook problems: the table in [card 04](04-deploy-the-enrich-playbook.md). Defender query problems: [card 05](05-hunt-in-defender-xdr.md).
