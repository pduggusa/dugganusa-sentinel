# 08. Moving Sentinel to the Defender portal

**Goal:** keep the DugganUSA feed, rules and playbook working as Sentinel moves from the Azure portal to the Microsoft Defender portal (security.microsoft.com). Microsoft: after **March 31, 2027**, Sentinel is no longer supported in the Azure portal. Full page: https://docs.dugganusa.com/siem/sentinel-to-defender-portal/

## Before you start (checks)

- **Do not reconnect the feed.** The TAXII connection is saved on the Log Analytics workspace, not on a portal page; moving portals does not touch it. A second copy is refused with the duplicate-connector message.
- If the workspace is not in the Defender portal yet: **Setup & configuration > Settings > Microsoft Sentinel**.
- Private Link note: if the workspace blocks public query access, Advanced hunting cannot see Sentinel data.

## Steps: where things went

| Azure portal (Sentinel) | Defender portal |
|---|---|
| Data connectors | **Setup & configuration > Data management > Data & connectors**, **Connectors** tab, **Classic connectors - Microsoft Sentinel** |
| Threat intelligence | **Threat intelligence > Intel explorer** (filter **Source** = `DugganUSA`) |
| Logs | **Investigation & response > Advanced hunting** |
| Hunting | **Investigation & response > Hunts** |
| Analytics | **Investigation & response > Detection > Analytics** |
| Incidents | **Investigation & response > Incidents & alerts > Incidents** |
| Automation | **Microsoft Sentinel > Configuration > Automation** |
| Workbooks | **Dashboards & reports > Workbooks** |
| Workspace manager | Not available |

## How to verify (three checks after the move)

1. **Indicators still arrive:** run feed health in Advanced hunting ([card 02](02-verify-indicators-arriving.md)); `HoursSinceLastTaxiiWrite` under 48.
2. **No old table:** search the customer's analytics rules, workbooks and saved queries for `ThreatIntelligenceIndicator` (singular) and switch them to `ThreatIntelIndicators`. The old table stopped getting new data after July 31, 2025.
3. **Alerts still reach them:** every analytics rule they care about has **incident creation turned on** (alert-only rules are invisible in Defender), and no automation rule matches on incident **title** or **Description** (Defender merges incidents). Match on the analytics rule name instead. The `DUSA enrich` automation rule moves with the workspace.

## If it fails

- Feed health empty or stale: [card 07](07-troubleshooting.md).
- Running a playbook by hand on an alert or entity is not supported in the Defender portal; use the automation rule.
- Bookmarks are under **Hunts**, not Advanced hunting.
