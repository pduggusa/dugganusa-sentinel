# 06. MSPs: many clients, many workspaces

**Goal:** put the DugganUSA feed into each managed client's Sentinel workspace without breaking the rules on licensing, keys or duplicates.

## What our docs say today

- **One Enterprise subscription covers an MSP's own stack and every client it manages.** Pro covers the MSP's own internal stack only. Source: https://docs.dugganusa.com/account/plans/ and https://docs.dugganusa.com/siem/best-threat-intel-feed-for-microsoft-defender/. Current prices: https://analytics.dugganusa.com/pricing.
- The connection is a **Threat Intelligence - TAXII** connector saved **on a workspace**. Each client workspace needs its own connection, and each workspace can hold only one DugganUSA connection.
- A key's daily quota is shared by everything that uses it (Free 10, Pro 2,000, Enterprise 50,000 queries a day). A full poll of 10,000 objects costs 100 queries; an `added_after` poll costs less.

## Before you start (checks)

For **each** client workspace:

1. Run the readiness check against it ([card 01](01-connect-the-feed.md)) while signed in with access to that client's subscription.
2. Check 5 must show no existing DugganUSA connection. If one exists, skip that workspace.
3. Count the workspaces you will connect and how often each polls, and check the total fits the key's daily quota.

## Steps

Per client workspace, repeat [card 01](01-connect-the-feed.md): open the Deploy to Azure link, pick that client's subscription, resource group and workspace, the human types the key into the masked field, choose the polling frequency, **Create**. Then [card 02](02-verify-indicators-arriving.md) for that workspace. Add the enrich playbook ([card 04](04-deploy-the-enrich-playbook.md)) per client only if wanted: it needs a Key Vault and roles in each client's resource group.

## Not yet documented

Do not invent these. Tell the human they are not yet documented by DugganUSA and to ask butterbot@dugganusa.com:

- Deploying through **Azure Lighthouse** or any cross-tenant delegated pattern.
- Whether to use one key for every client or a separate key per client, and how to get extra keys under one Enterprise subscription.
- Central multi-workspace management. (Microsoft's own **Workspace manager** is listed as not available in the Defender portal.)
- Per-client reporting or billing breakdowns.

## How to verify

Run the card 02 count query in each client workspace. Every connected workspace shows DugganUSA rows; none shows two DugganUSA connections.

## If it fails

- `There are two connectors with different names and the same kind and context ID.`: that workspace is already connected.
- HTTP 429 across several clients: the shared key ran out of daily queries. Poll less often or check the plan's quota.
- Anything else: [card 07](07-troubleshooting.md).
