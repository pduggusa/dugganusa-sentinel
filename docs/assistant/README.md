# Task cards for AI assistants

Short cards an AI assistant (GitHub Copilot, Microsoft 365 Copilot, Security Copilot, Claude, ChatGPT) can follow to set up and run the DugganUSA feed in Microsoft Sentinel and Defender for a customer. Each card is one job: **Goal / Before you start (checks) / Steps / How to verify / If it fails.** Read [`AGENTS.md`](../../AGENTS.md) first for the hard rules.

| Card | Job |
|---|---|
| [01-connect-the-feed.md](01-connect-the-feed.md) | Connect the TAXII feed with Deploy to Azure (and what to do about the Content hub) |
| [02-verify-indicators-arriving.md](02-verify-indicators-arriving.md) | Prove indicators are arriving and polling has not stopped |
| [03-tune-the-confidence-threshold.md](03-tune-the-confidence-threshold.md) | Choose the confidence floor (default 80, capped 95) |
| [04-deploy-the-enrich-playbook.md](04-deploy-the-enrich-playbook.md) | Comment and tag every new incident, related cases open and closed, day-one first look (any key; Pro fills every column; Key Vault) |
| [05-hunt-in-defender-xdr.md](05-hunt-in-defender-xdr.md) | Advanced hunting and custom detections on devices and mail |
| [06-msp-many-tenants.md](06-msp-many-tenants.md) | MSPs: one Enterprise subscription, one connection per client workspace |
| [07-troubleshooting.md](07-troubleshooting.md) | 401, 429, duplicate connector, zero rows |
| [08-moving-to-the-defender-portal.md](08-moving-to-the-defender-portal.md) | Sentinel's move to the Defender portal |
| [defender-only-graph.md](defender-only-graph.md) | Design only, not built: related cases on Defender XDR without Sentinel (Microsoft Graph) |
| [security-copilot-prompts.md](security-copilot-prompts.md) | Paste-ready prompts (not a plugin) |

Facts in these cards come from the docs at https://docs.dugganusa.com/siem/. If a card and the docs disagree, the docs win; tell us at butterbot@dugganusa.com.
