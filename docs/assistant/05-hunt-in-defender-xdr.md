# 05. Hunt in Defender XDR and make custom detections

**Goal:** match DugganUSA indicators against device and mail telemetry in advanced hunting, then turn a hunt into an hourly custom detection. Full queries and wizard values: https://docs.dugganusa.com/siem/defender-xdr/

## Before you start (checks)

| Need | Check |
|---|---|
| Feed in Sentinel | [card 02](02-verify-indicators-arriving.md) returns rows |
| Sentinel workspace onboarded to the Defender portal | Left menu at security.microsoft.com has **Microsoft Sentinel**; if not, **Setup & configuration > Settings > Microsoft Sentinel** |
| Defender for Endpoint **Plan 2** or Microsoft 365 E5 (device queries) | Advanced hunting schema lists `DeviceNetworkEvents`. Plan 1, Defender for Business and Business Premium do not include advanced hunting |
| Defender for Office 365 (email query) | Schema lists `EmailEvents`; clicks need Safe Links (Plan 1 or 2) and the **Email & collaboration metadata (read)** permission |
| Microsoft Sentinel Contributor | Needed to save a custom detection that reads a Sentinel table |

These queries read what the connector already imported: zero DugganUSA API calls.

## Steps

1. **Investigation & response > Hunting > Advanced hunting**, **+**, **Query mode**, time range **Last 24 hours**.
2. Run **Feed health** first (it should always return rows), then the query that fits their data: **IP connections**, **Domains and URLs**, **File hashes**, **Email and clicks**. Copy them from the docs page above; each has `confidence_floor` (80), `lookback` (1d) and `dugganusa_identity` (leave it) at the top.
3. To alert: run the query without errors, then **Create detection rule** (older tenants: **Manage rules > Create custom detection**). For IP connections: Frequency **Every hour**, Severity **Medium**, Category **Command and control**, technique T1071; **Impacted entities** Device = `DeviceId`, related evidence IP = `RemoteIP`. For email: Category **Initial access**, T1566; Mailbox = `RecipientEmailAddress`, Mail message = `NetworkMessageId`, URL = `Url`.
4. **Automated actions: leave all off** to start.

## How to verify

- **No results is the normal, good outcome** for the device and email queries: nothing matched at the floor in the last day. It is not proof of "clean".
- The rule appears under **Investigation & response > Hunting > Custom detection rules** as **Enabled**; after the first hour, **Last run status** shows success. Do not make a device contact an indicator to test it.
- Read why we list a match: copy the value into **Threat intelligence > Intel explorer** and open the DugganUSA indicator (Description, Tags, External references). Defender's entity pages show only Microsoft's intel, not ours.

## If it fails

| Message | Do |
|---|---|
| `Failed to resolve ... 'ThreatIntelIndicators'` | Workspace not onboarded to Defender, or wrong tenant |
| `Failed to resolve ... 'DeviceNetworkEvents'` / `'EmailEvents'` | License lacks that data; use the queries for the data they have |
| Feed health empty, or `HoursSinceLastTaxiiWrite` > 48 | Fix the connector: [card 07](07-troubleshooting.md) |
| Create custom detection unavailable | Run the query unmodified (it returns `Timestamp`, `ReportId`, `DeviceId`/`NetworkMessageId`); check roles |

The device and email queries pass syntax and schema checks but had not been run against live device and mail telemetry as of 2026-12-02. If one errors, report it to butterbot@dugganusa.com.

**Not available yet:** the Defender for Endpoint custom-indicators sync (for tenants without Sentinel) is built but not published. Do not set it up as if it exists.
