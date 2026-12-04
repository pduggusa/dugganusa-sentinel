# 03. Tune the confidence threshold

**Goal:** choose how sure an indicator must be before it alerts or raises an incident. Default **80**. Our confidence is capped at **95**, so a threshold above 95 matches nothing.

## Before you start (checks)

- Indicators are arriving ([card 02](02-verify-indicators-arriving.md)).
- See what each floor would keep. Paste into Advanced hunting or Logs:

  ```kql
  ThreatIntelIndicators
  | where TimeGenerated > ago(14d)
  | where SourceSystem has "DugganUSA" or tostring(Data.created_by_ref) == "identity--f4a8c3d2-1b9e-4f7a-8c2d-9e3f5b6a7c8d"
  | summarize arg_max(TimeGenerated, *) by Id
  | where IsActive == true and IsDeleted == false and (isempty(ValidUntil) or ValidUntil > now())
  | summarize Active = count(), AtOrAbove70 = countif(Confidence >= 70), AtOrAbove80 = countif(Confidence >= 80),
      AtOrAbove90 = countif(Confidence >= 90) by IndicatorType = tostring(split(ObservableKey, ":")[0])
  ```

## Steps

The threshold lives in each place that uses the indicators. Change the ones the customer uses:

| Where | Setting | How |
|---|---|---|
| Our hunting queries, Defender XDR queries, retro-hunt | `let confidence_floor = 80;` at the top | Edit the number and re-run (or re-save the custom detection rule) |
| Our analytic rules (sign-in rules, Content hub rules) | `confidence_floor` in the rule query | **Analytics**, open the rule, **Edit**, change the number in the query, **Save** |
| `DUSA-Enrich-Incident` playbook | `SeverityConfidenceFloor` (default 80) | Redeploy with the new value. Only affects `tag-and-raise` severity raises |
| Microsoft's built-in TI-map rules | none of ours | Add `| where Confidence >= 80` (or your number) to the rule query |

Lower means broader coverage and more alerts; higher means fewer, surer matches. Change one step at a time (for example 80 to 70) and watch a week of alerts before moving again.

## How to verify

Re-run the edited query or wait for the rule's next run; the result counts should move in the direction you expect. For rules, **Last run status** shows success.

## If it fails

- A rule stopped matching anything: check the floor is 95 or below.
- Too many alerts at 80: raise it, or keep the alert severity low rather than turning on automated actions. Confidence is a dial, not a verdict.
- Ingestion rules (Intel explorer) can drop indicators as they arrive, but our docs only show conditions on **Source** and **tags**, not confidence. Set the threshold in the queries and rules instead: https://docs.dugganusa.com/siem/defender-threat-intelligence/
