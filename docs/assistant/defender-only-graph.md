# Design: related cases for Defender XDR without Sentinel (Microsoft Graph)

**Status: design only. No template yet.** The Sentinel playbook (`DUSA-Enrich-Incident`) is built and tested; this page
describes the same behavior for a customer who has Microsoft Defender XDR but no Sentinel workspace. Do not offer it
to a customer as working until a template ships and is tested in a real tenant.

## What it would do

The same three things as the Sentinel playbook, on Defender XDR incidents:

1. Look up the incident's public IPs, domains, URL hosts and file hashes with the DugganUSA correlate API (unchanged).
2. Find related incidents, open and closed, that share an indicator DugganUSA holds, a /24 or a domain, and say why
   in one plain sentence each, strongest first (same address, same toolkit, same family, same /24, same domain).
3. Post the result as an incident comment, and the group keys as incident tags.

## Microsoft Graph calls (all v1.0, checked against Microsoft Learn on 2026-12-06)

| Step | Call | Least-privileged application permission |
|---|---|---|
| Find new incidents | `GET https://graph.microsoft.com/v1.0/security/incidents?$filter=createdDateTime ge {last run}&$expand=alerts&$top=50` | `SecurityIncident.Read.All` (covered by `SecurityIncident.ReadWrite.All`) |
| Related alerts by evidence | `POST https://graph.microsoft.com/v1.0/security/runHuntingQuery` with `{"Query": "...", "Timespan": "P30D"}` | `ThreatHunting.Read.All` |
| Status, classification, owner, closing note, comments of each related incident | `GET https://graph.microsoft.com/v1.0/security/incidents/{id}` (`classification`, `determination`, `status`, `assignedTo`, `resolvingComment`, `comments`) | `SecurityIncident.Read.All` |
| Map an alert to its incident | `GET https://graph.microsoft.com/v1.0/security/alerts_v2/{alertId}` (`incidentId`) | `SecurityAlert.Read.All` |
| Write the comment | `POST https://graph.microsoft.com/v1.0/security/incidents/{id}/comments` with `{"@odata.type": "microsoft.graph.security.alertComment", "comment": "..."}` | `SecurityIncident.ReadWrite.All` |
| Write group keys | `PATCH https://graph.microsoft.com/v1.0/security/incidents/{id}` with `{"customTags": [...]}` | `SecurityIncident.ReadWrite.All` |
| Raise severity one step (tag-and-raise only) | `PATCH .../security/incidents/{id}` with `{"severity": "medium"}` etc. | `SecurityIncident.ReadWrite.All` |

References: [Create comment for incident](https://learn.microsoft.com/en-us/graph/api/security-incident-post-comments?view=graph-rest-1.0),
[Update incident](https://learn.microsoft.com/en-us/graph/api/security-incident-update?view=graph-rest-1.0),
[runHuntingQuery](https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery?view=graph-rest-1.0).

Notes that change the design:

- **There is no incident-created trigger without Sentinel.** The Logic App runs on a schedule (every 10 to 15 minutes)
  and keeps the last `createdDateTime` it processed in a small state store (a storage table, or a tag on the incident:
  `DUSA:enriched`, checked before work, so a rerun never comments twice).
- **`customTags` is replaced, not appended.** Read the incident, merge our keys into its existing tags, then PATCH the
  whole list. Never drop a tag someone else set.
- **Comments are plain text.** The Sentinel comment is HTML; the Defender comment should be plain sentences, one per
  related case. Escape nothing, but cut each analyst quote at 300 characters as the Sentinel version does.
- **Advanced hunting keeps 30 days.** `Timespan` defaults to 30 days, and Defender XDR keeps advanced-hunting data for
  30 days, so the related-cases window is 30 days here, not 90. Say so in the comment ("covers 30 days").
- **Advanced hunting has quotas** (calls per minute and per hour, rows per query, run time). One hunting query per new
  incident stays well inside them for a small tenant; check the current limits on Microsoft Learn before scaling.
- **Granting Graph app roles is a tenant-admin step, not an ARM step.** A Logic App's managed identity gets
  `SecurityIncident.ReadWrite.All` and `ThreatHunting.Read.All` through an app role assignment on the Microsoft Graph
  service principal (Privileged Role Administrator or Global Administrator, admin consent). The template can create
  the Logic App; the human runs the grant, for example:
  `az rest --method POST --uri https://graph.microsoft.com/v1.0/servicePrincipals/{graphSpId}/appRoleAssignedTo --body '{"principalId":"{logicAppPrincipalId}","resourceId":"{graphSpId}","appRoleId":"{roleId}"}'`
  (look up `graphSpId` with app ID `00000003-0000-0000-c000-000000000000` and each `appRoleId` by its value).

## The related-cases hunting query (advanced hunting, not Sentinel)

Same logic as the Sentinel version, over `AlertEvidence` and `AlertInfo`. The playbook passes in, as base64 JSON, the
values DugganUSA holds for this incident (`vals`) and its group keys (`keys`), exactly as the Sentinel playbook does.

```kql
let vals = todynamic(base64_decode_tostring("<held values>"));
let keys = todynamic(base64_decode_tostring("<DUSA-net / DUSA-dom keys>"));
let resolvers = dynamic(["1.1.1.1","1.0.0.1","8.8.8.8","8.8.4.4","9.9.9.9","149.112.112.112","208.67.222.222","208.67.220.220"]);
AlertEvidence
| where Timestamp > ago(30d)
| extend Ip = RemoteIP, D = tolower(coalesce(tostring(parse_url(RemoteUrl).Host), RemoteUrl)), H = tolower(SHA256)
| extend V = tolower(coalesce(Ip, D, H))
| where isnotempty(V) and V !in (resolvers) and not(isnotnull(parse_ipv4(Ip)) and ipv4_is_private(Ip))
| extend Net = iff(isnotnull(parse_ipv4(Ip)), strcat("DUSA-net:", format_ipv4_mask(Ip, 24)), "")
| extend Dom = iff(D contains ".", strcat("DUSA-dom:", D), "")   // the Sentinel version reduces D to its registrable domain
| extend M = case(V in (vals), V, Net in (keys), Net, Dom in (keys), Dom, "")
| where isnotempty(M)
| join kind=inner (AlertInfo | where Timestamp > ago(30d) | project AlertId, Title, Severity) on AlertId
| summarize Matched = make_set(M, 5), Title = any(Title) by AlertId
| take 200
```

Checked 2026-12-06 in DugganUSA's own tenant through advanced hunting (read-only): it runs, and with
`101.36.104.239` as the held value it returned the four test alerts that share it.

Then for each `AlertId`: `GET /security/alerts_v2/{id}` for `incidentId`, drop the current incident, and
`GET /security/incidents/{incidentId}` for status, classification, determination, `assignedTo`, `resolvingComment`
and `comments` (skip comments that start with "DUSA"). The "why related" sentence, the strength order, the
"Previously confirmed malicious" and "Closed as benign/false positive N times" lines, and the one-step raise in
tag-and-raise are built the same way as in the Sentinel playbook. It never closes an incident.

Group keys from family and tool (`DUSA-fam:`, `DUSA-tool:`) come only from our tags on earlier incidents, so they
start working after the first incidents are enriched; address, /24 and domain links work on day one.

## Still to verify before building

- Whether `customTags` written through Graph are visible and filterable in the Defender portal incident queue
  (expected yes; check in a tenant).
- Whether Defender renders line breaks in a Graph comment.
- The `AlertEvidence` column names for URL and DNS evidence in the customer's tenant (`RemoteUrl`, and
  `AdditionalFields` for some evidence types).
