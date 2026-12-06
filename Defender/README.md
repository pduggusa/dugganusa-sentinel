# DugganUSA threat intelligence in Microsoft Defender XDR

Put the DugganUSA feed to work in the Microsoft Defender portal: our indicators in **Threat intelligence**,
hunting queries for **advanced hunting**, ready-made **custom detection rules**, and a sync that loads our
highest-confidence indicators into **Defender for Endpoint custom indicators**.

Everything here runs in your tenant. Your Microsoft credentials never reach us. Your DugganUSA key goes only to
`analytics.dugganusa.com`, always in a request header, never in a URL.

## How it fits together

![Reference architecture: the DugganUSA feed reaches Microsoft Sentinel through the TAXII connector, Defender for Endpoint through mde-indicator-sync, and Exchange Online through the Tenant Allow/Block List sync, all running inside the customer tenant](../docs/reference-architecture.png)

Verified end to end on 2026-12-04 in our own tenant: 4,996 indicators synced to Defender for Endpoint in alert-only mode and read back, and a test indicator raised a DugganUSA-titled alert (detection source CustomerTI) on an onboarded macOS device about 11 minutes after it was created.

## Pick your path

| You have | Use | What you get |
|---|---|---|
| Microsoft Sentinel, onboarded to the Defender portal | **Path A**: the TAXII connector, then the queries in `hunting/with-sentinel/` and the rules in `custom-detections/` | Our indicators in Threat intelligence > Intel explorer, hunting across endpoint, email and DNS, alerts in your incident queue |
| Defender for Endpoint or Defender for Business, no Sentinel | **Path B**: `mde-indicator-sync/`, plus `hunting/standalone/` if you have advanced hunting | Our curated, high-confidence indicators as custom indicators: alert by default, block when you choose |
| Exchange Online only (any plan, including plain Exchange Online Protection) | **Path C**: `exchange-tabl-sync/` | Our highest-confidence domains, URLs and SHA-256 hashes as Tenant Allow/Block List blocks in mail |

Paths A and B combine well: A for visibility and hunting, B for enforcement on devices.

## Which Microsoft plan does what (Microsoft Learn, read 2026-12-02)

| Capability | Plan |
|---|---|
| Custom indicators (IP, URL, domain, file hash) by API | Defender for Endpoint P1 or P2, Defender for Business (standalone or in Microsoft 365 Business Premium) |
| Advanced hunting and custom detection rules on device data | Defender for Endpoint **P2** (or E5). Not P1, not Defender for Business |
| Email tables in advanced hunting (EmailEvents, EmailUrlInfo); Safe Links clicks (UrlClickEvents) | Defender for Office 365; clicks need Safe Links (Plan 1 or 2) |
| Our indicators in Threat intelligence > Intel explorer and the `ThreatIntelIndicators` table | Microsoft Sentinel workspace onboarded to the Defender portal |
| Tenant Allow/Block List for mail | Any Exchange Online tenant (500 URL blocks without Defender for Office 365; 1,000 with Plan 1; 10,000 with Plan 2) |
| Microsoft Defender Antivirus on its own (device not onboarded to Defender for Endpoint/Business) | No custom indicators: there is no path for our feed here |

Sentinel ingestion is billed by Microsoft, including the automatic re-write of active indicators every 7 to 10
days. New workspaces get a 31-day trial of up to 10 GB a day.

## Your DugganUSA tier

Feed pulls are their own allowance (from 2026-12-06): every key, Free included, gets **24 pulls a day per TAXII
collection or CSV file**, separate from its queries (Free 10 a day, Pro 2,000). A TAXII poll is one pull (its later
pages are free); each CSV file a sync downloads is one pull of that file. Live numbers:
[/api/v1/billing/prices](https://analytics.dugganusa.com/api/v1/billing/prices).

| Path | Free key | Pro |
|---|---|---|
| TAXII connector (Path A) | Works, once a day or once an hour; the first import completes over several days | Hourly polling, full feed |
| Hunting queries and custom detections | Nothing extra: they read what the connector imported | same |
| MDE custom indicator sync (Path B) | Works: 4 CSV files per run, up to hourly | Past 24 a file, a pull uses a query |
| Exchange TABL sync (Path C) | Works: 3 CSV files per run, up to hourly | same |
| B and C on one key | They share the domains, URLs and hashes files: run each every 2 hours at most, or use two keys | Fine |
| Hit reporting (optional, below) | Works: one report per run | same |
| A with B or C on one key | Works: TAXII and the CSV files are separate allowances | Fine |

Register at [analytics.dugganusa.com/stix/register](https://analytics.dugganusa.com/stix/register). Plans:
[analytics.dugganusa.com/pricing](https://analytics.dugganusa.com/pricing).

## Path A: Sentinel in the Defender portal

1. Connect the feed: [Microsoft Sentinel quickstart](https://docs.dugganusa.com/siem/sentinel/). The
   friendly name you choose becomes the Source in Intel explorer (our template uses `DUSA-DugganUSA`, `DugganUSA` before 1.7.0; any name containing
   "DugganUSA" works with these queries, and they also match our STIX identity if you rename it).
2. Check it in **Threat intelligence > Intel explorer**: filter Source to your friendly name, or search a value.
   Each indicator shows its type, pattern, tags, threat type, confidence (we cap at 95) and valid from/until.
3. Tune it with **ingestion rules** (Intel explorer > Ingestion rules): drop what you do not want (for example the
   `anonymization` tor-exit rows), extend Valid until, or add tags. Rules apply to connector-ingested
   indicators and take up to 15 minutes. Confidence is also your dial in every query here (`confidence_floor`, default 80).
4. Hunt: paste a query from `hunting/with-sentinel/` into **Advanced hunting**.

| File | Finds | Tables |
|---|---|---|
| `01-dugganusa-ip-network-connections.kql` | Devices that connected to, or accepted a connection from, our IPs | DeviceNetworkEvents |
| `02-dugganusa-domain-url-network.kql` | Devices that reached our domains (and subdomains) or URLs | DeviceNetworkEvents |
| `03-dugganusa-dns-queries.kql` | Devices that resolved our domains (check the DNS field first; see the file) | DeviceEvents |
| `04-dugganusa-email-urls-and-clicks.kql` | Mail carrying our URLs/domains or from our sender domains/IPs, and who clicked | EmailEvents, EmailUrlInfo, UrlClickEvents |
| `05-dugganusa-file-hashes.kql` | Files and processes matching our hashes (SHA-256, SHA-1, MD5) | DeviceFileEvents, DeviceProcessEvents |
| `06-dugganusa-feed-health.kql` | Is the feed arriving; active counts by type; expiring soon | ThreatIntelIndicators |

5. Alert: create the two custom detection rules in `custom-detections/` (IP connections; email). Either paste
   the query into **Create detection rule** in advanced hunting, or POST the JSON to Microsoft Graph
   `https://graph.microsoft.com/v1.0/security/rules/detectionRules` with an app that has
   `CustomDetection.ReadWrite.All`. They run hourly; Defender then looks back 4 hours. Both read a Sentinel table,
   so the creator also needs the Sentinel Contributor role. `node custom-detections/build.js` regenerates the JSON
   from the `.kql` files if you change a query.

Four of these queries also ship in the DugganUSA Content hub solution as Sentinel hunting queries.

**From an alert to our evidence.** Defender's entity pages show Microsoft's threat intelligence only. To see our
record for an IP, domain, URL or file in an alert, search the value in **Intel explorer** (or run
`ThreatIntelIndicators | where ObservableValue == "<value>"` in advanced hunting) and read the indicator's
description and references. A row with `IsActive` false is one we revoked: it no longer counts as ours. Named-campaign indicators link the vendor report they came from.

## Path B: Defender for Endpoint custom indicators

`mde-indicator-sync/sync.js` (Node 18 or later, no dependencies) pulls our four CSV lists and keeps a bounded,
high-confidence set of them as custom indicators.

- **What it picks:** confidence 80 or higher; named-campaign research first, then DugganUSA first-party
  observations, then everything else; newest first; up to 5,000 by default (`DUGGANUSA_MAX_INDICATORS`). Defender
  allows 15,000 active indicators per tenant in total, shared with your own, and the limit cannot be raised.
- **What it skips:** CIDR ranges (Defender has none), private and reserved IPs, malformed domains, non-HTTP URLs.
- **Never-indicator list:** the same protected list as the Exchange sync (Microsoft, Google, Apple, Amazon and other
  providers, CDNs, mail-security link rewriters, shared hosting and DugganUSA's own domains). A domain equal to or
  under one of them is skipped, and so is a URL that amounts to the whole site (`https://github.com/`). On file-hosting
  sites (GitHub, Google Drive and Storage, Dropbox, OneDrive, Bitbucket, GitLab, Box, Zoho Docs, IPFS gateways) a
  URL with a path, such as one malware download, is still used: Defender matches it as that URL (full path in Edge
  for HTTPS, any browser for HTTP). On every other protected host (sign-in, updates, link rewriters) a URL is
  skipped whatever its path. One customer's host
  on a shared platform (`something.workers.dev`, `site.blogspot.com`) is still used: a Defender domain indicator
  acts on that host, not on the platform. Add your own domains with `DUGGANUSA_PROTECTED_DOMAINS=contoso.com,contoso.net`;
  those are skipped with every subdomain. Include your own Microsoft 365 hosts too (`contoso.sharepoint.com`,
  `contoso-my.sharepoint.com`, `contoso.onmicrosoft.com`): the sync cannot read them, and other tenants' hosts on
  sharepoint.com are not protected. The run summary reports `safetyListSkipped` and up to 10 samples.
- **Action:** `Audit` with an alert by default. Audit alerts carry the indicator's own title ("DugganUSA: ...") and
  severity. Choose `--action Block` (or `Warn`) to enforce; it refuses to run until `DUGGANUSA_PROTECTED_DOMAINS` is set; Microsoft raises only generic informational alerts for
  Block and Warn, so watch `hunting/standalone/11-...` for blocks.
- **Expiry:** IPs and URLs 30 days, domains 60, hashes 120, named-campaign research 90; re-extended on each run
  while we still list the indicator. Anything we stop listing is removed on the next run.
- **Safe by construction:** dry run unless `--apply`. It only touches indicators its own app created **and** whose
  title starts with `DugganUSA:`. If a feed list fails to download, carries a notice such as truncation or quota, has the wrong columns or nothing usable, it adds but never removes; it refuses to remove
  more than half of its indicators in one run unless you pass `--allow-mass-delete`. After writing, it reads the
  list back and reports the count.

Setup:

1. In Entra ID, register an app. Under **API permissions > APIs my organization uses > WindowsDefenderATP**, add
   the **application** permission **Ti.ReadWrite** ("Read and write Indicators": the app sees and changes only the
   indicators it created) and grant admin consent. Create a client secret or, better, use your platform's secret store.
   Microsoft's Delete Indicator page lists only `Ti.ReadWrite.All`; if removals come back 403, either grant
   `Ti.ReadWrite.All` (which exposes all indicators to the app) or remove stale entries in
   **Settings > Endpoints > Indicators**. The sync reports 403s by count.
2. In the Defender portal, **Settings > Endpoints > Advanced features**: turn on **Custom network indicators** and
   **Allow or block file**. Network protection must be in block mode for IP/URL/domain indicators outside Microsoft
   Edge, Defender Antivirus must be in active mode, and blocking a domain in Chrome or Firefox needs QUIC and
   Encrypted Client Hello turned off. Policies take up to 48 hours to reach devices, usually under 2.
3. Set the environment (never on the command line): `DUGGANUSA_API_KEY`, `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`,
   `AZURE_CLIENT_SECRET`. Optional: `DUGGANUSA_MIN_CONFIDENCE` (80), `DUGGANUSA_MAX_INDICATORS` (5000),
   `DUGGANUSA_ACTION` (Audit), `DUGGANUSA_DAYS` (7).
4. `node sync.js` to see the plan, then `node sync.js --apply`. Schedule it once a day (GitHub Actions, an Azure
   Function or Automation runbook, or cron). Keep the JSON summary it prints: advanced hunting cannot list custom
   indicators, so that summary is your record of what is loaded.
5. Tests: `node --test mde-indicator-sync/test/` (no network; Microsoft and DugganUSA are both stubbed).

Without Sentinel, `externaldata()` cannot read our lists: it has no way to send a request header, and putting a key
in a URL leaks it into query history. Use the sync (enforcement and alerts) or the TAXII connector (hunting).

## Path C: Exchange Online Tenant Allow/Block List (the free plan)

`exchange-tabl-sync/` puts our feed into your mail filtering with nothing more than Exchange Online Protection:
no Sentinel, no Defender for Endpoint, no Defender for Office 365. Mail carrying a blocked URL is quarantined
as high confidence phishing; an attachment with a blocked SHA-256 is quarantined as malware (Learn, Tenant
Allow/Block List pages). It runs in your tenant under PowerShell 7, because Microsoft manages this list only
through Exchange Online PowerShell (it is not in Microsoft Graph).

**What it pulls.** Three CSV files (domains, URLs, hashes), one feed pull each. If you build your own mail sync
on the STIX 2.1 bundle (`/api/v1/stix-feed`) instead, add `types=url,domain-name,file,email-addr`: the server then
leaves out the IP, network-traffic and certificate indicators mail cannot use, before it builds the response (in a
7-day bundle at confidence 80, about 2,500 of about 29,000 indicators). Keep your
own type check too; an older server ignores the parameter.

**What it picks.** Our domains, URLs and SHA-256 file hashes at confidence 80 or higher (`-MinConfidence`),
highest confidence first, then most recent. Domains become URL entries: Microsoft's URL entry `evil.example`
blocks the domain, its subdomains and every path under it. The IP list itself is not used (it takes IPv6 only and
rejects mail at the edge); IP lanes are for Path B or your firewall. A public IPv4 address that arrives in our
domain list becomes a URL entry, which Microsoft accepts.

**It never widens an indicator.** A URL with a query string is skipped, not shortened (`site.example/?p=1337` must not
become a block of the whole site, and a redirector link must not become a block of every link through it). A URL row
never becomes a bare-host entry. No value is ever a public suffix (`co.uk`, `com.au`, `github.io`): the host must be a
registrable domain or longer, and never the parent of a public suffix (`kawasaki.jp` sits above the `*.kawasaki.jp`
suffixes) unless an exception rule makes it registrable, checked against a bundled Public Suffix List snapshot (`public_suffix_list.dat`,
publicsuffix.org version 2026-12-01, fetched 2026-12-02, MPL-2.0; ICANN and private sections; refresh it by downloading
the list and converting IDN rules to punycode, as its header says). If the snapshot is missing, no domain or URL is
written, nothing is removed, and the run is marked DEGRADED with the reason.

**How much fits.** Microsoft caps block entries per list, and the cap counts your own entries too:

| Your plan | URL blocks | File blocks | Domain/address blocks | `-Plan` |
|---|---|---|---|---|
| Exchange Online Protection only | 500 | 500 | 500 | `EOP` (default) |
| Defender for Office 365 Plan 1 | 1,000 | 1,000 | 1,000 | `MDOP1` |
| Defender for Office 365 Plan 2 | 10,000 | 10,000 | 10,000 | `MDOP2` |

The sync uses at most *cap minus your own block entries minus a reserve* (`-Reserve`, default 25) per list, so
you can always add your own. Everything that did not fit is counted in the run summary (`over-capacity`), with
every other reason something was skipped.

**What it never does.**
- **Never touches your entries.** It creates entries whose Notes read `DugganUSA: feed-sync <id> | <threat> | conf
  <n>`, where `<id>` is derived from your app's id. It changes or removes only entries carrying exactly that tag,
  and re-reads the list immediately before removing, skipping anything whose tag changed since it planned. A value
  you already block is left as yours. Anything under a value you have **allowed** (the same host, its subdomains,
  paths under an allowed path, wildcard and `~` forms included) is skipped, and so is a bare-domain block that would
  cover a host you allowed, because in this list a block beats an allow and we will not override you.
- **Never blocks a safety-listed domain**, whatever the feed carries: Microsoft, Google, Apple, Amazon, GitHub,
  Cloudflare, `cloud.microsoft`, mail link rewriters (Proofpoint `urldefense`, Mimecast, Barracuda, Trend Micro and
  others), translation proxies (`translate.goog`), the big shared-hosting and app platforms, our own domains, your
  accepted domains, and anything you add with `-ProtectedDomains` or `-SafetyListPath`. A subdomain of a listed domain is
  skipped too. This is deliberately conservative: a phishing page hosted on a shared platform is skipped rather
  than risk blocking the platform.
- **Never takes a wildcard from the feed.** Values with `*` or `~`, credentials, non-HTTP schemes or private
  addresses are rejected, so a malformed feed row cannot become a top-level-domain block.
- **Never removes anything in a degraded run.** If any of the three lists fails, comes back empty or announces an
  error or truncation, the run adds what fits in free space and removes nothing. If it cannot read your Tenant
  Allow/Block List, it writes nothing at all. More than half of its own entries disappearing in one run is refused
  unless you pass `-AllowMassDelete`.
- **Never blocks outbound mail unless you ask.** A domain block on the *Domains & addresses* list also stops your
  users from sending mail **to** that domain (Learn). So domains go to the URL list by default; add
  `-IncludeSenderDomains` if you also want sender blocks.

**Expiry.** Entries expire after 30 days (`-ExpirationDays`, at most 90, Microsoft's maximum). Each run extends
entries we still list when a third of their life is left; entries we stop listing are removed on the next healthy
run, or simply expire.

**Your key.** The DugganUSA key is read from the environment (`DUGGANUSA_API_KEY`), PowerShell SecretStore
(`-KeySource SecretStore`) or Azure Key Vault (`-KeySource KeyVault -KeyVaultName <vault>`). It is never a script
parameter, is sent only to `analytics.dugganusa.com` in an `Authorization` header, and is redacted from all output.

### Setup (about 20 minutes, once)

1. **Register an app.** Entra admin center > App registrations > New registration, single tenant, name
   `DugganUSA TABL Sync`. Note the **Application (client) ID**.
2. **Give it Exchange app-only access.** API permissions > Add a permission > APIs my organization uses >
   **Office 365 Exchange Online** > Application permissions > **Exchange.ManageAsApp** > Add, then **Grant admin
   consent**. Revoke the default Microsoft Graph User.Read consent. Do **not** assign the app an Entra role
   (Exchange Administrator or Security Administrator would give it far more than it needs).
3. **Give it a certificate.** Create one (self-signed is fine; Exchange needs a CSP key, not CNG, per Learn):
   on Windows, `New-SelfSignedCertificate -Subject "CN=DugganUSA TABL Sync" -CertStoreLocation Cert:\CurrentUser\My
   -KeySpec KeyExchange -NotAfter (Get-Date).AddYears(1)`; or create it in Azure Key Vault (Certificates >
   Generate). Upload the public `.cer` under the app's Certificates & secrets. No client secret is needed.
4. **Give it the minimum role.** Note the app's **Object ID under Enterprise applications** (not the one under
   App registrations). As an Exchange admin:
   ```powershell
   Connect-ExchangeOnline -UserPrincipalName you@yourdomain.com
   ./exchange-tabl-sync/Setup-DugganUSATablApp.ps1 -AppId <client id> -ServicePrincipalObjectId <enterprise app object id>
   ./exchange-tabl-sync/Setup-DugganUSATablApp.ps1 -AppId <client id> -ServicePrincipalObjectId <enterprise app object id> -Apply
   ```
   For each cmdlet the sync runs (the four `*-TenantAllowBlockListItems` cmdlets and read-only `Get-AcceptedDomain`)
   it finds the parent role (**Tenant AllowBlockList Manager** for the TABL cmdlets; the narrowest role for
   `Get-AcceptedDomain`), creates a custom child role that keeps **only** those cmdlets, verifies what is left, and
   puts the roles in a role group whose only member is the app. The app can then read and change the Tenant
   Allow/Block List and read your accepted domains, and nothing else: no mailboxes, no transport rules, no users.
   Rerunning it over an older setup removes any broader role already on the group and checks that only the child
   roles remain. Rollback: `Remove-RoleGroup "DugganUSA TABL Sync (app-only)"`, then `Remove-ManagementRole "DugganUSA TABL Sync - *"`.
5. **Store your DugganUSA key** where the job runs: an environment secret, SecretStore
   (`Set-Secret -Name DugganUSA-API-Key`), or a Key Vault secret named `DugganUSA-API-Key`.
6. **Dry run** (writes nothing; prints the plan as JSON):
   ```powershell
   Install-Module ExchangeOnlineManagement -Scope CurrentUser    # 3.x
   ./exchange-tabl-sync/Sync-DugganUSATabl.ps1 -Organization yourtenant.onmicrosoft.com -AppId <client id> `
     -CertificateThumbprint <thumbprint> -ProtectedDomains yourdomain.com
   ```
   If your accepted domains cannot be read (setup step 4 not done) and you gave no `-ProtectedDomains`, the dry run
   warns and `-Apply` refuses to write. On Linux or in Azure Automation use `-CertificateKeyVaultName <vault> -CertificateName <cert name>` instead of
   the thumbprint (the job's managed identity needs Get on that vault's secrets).
7. **Apply** with the same command plus `-Apply`, and `-Plan MDOP1` or `-Plan MDOP2` if you have Defender for Office
   365. Schedule it once a day (Azure Automation runbook, a scheduled task, or a CI job). Keep the JSON it prints:
   it is your record of what was loaded and why anything was skipped.
8. Tests: `pwsh -NoProfile -File exchange-tabl-sync/test/TablSync.Tests.ps1` (no network; Exchange and DugganUSA
   are stubbed; three tests run the real `Sync-DugganUSATabl.ps1` against a stand-in Exchange module). The
   independent review's proof tests are in `test/review-TablSync.Tests.ps1`.

Entries take effect within 5 minutes (Learn). To see them: Defender portal > Email & collaboration > Policies &
rules > Threat policies > Tenant Allow/Block Lists, and search for `DugganUSA:` in Notes.

## Optional: tell DugganUSA which of its indicators were useful

Off by default. When you turn it on, your tenant tells us which of **our** indicators actually fired: the
indicator value (one we published), whether it was blocked or alerted, the direction and the time. **No data about
your environment is sent**: no device names, users, internal addresses, mail addresses, file paths, alert titles
or alert ids. We use it to measure which indicators are live, retire dead ones and keep the feed short. You can
read your own reports back with `GET https://analytics.dugganusa.com/api/v1/feed/hit/mine` and your key.

How that is guaranteed, not just promised: a value is sent only if it is exactly one of the entries your own sync
loaded from our feed, and the report is built from that value, never copied from the alert. A final check refuses
to send anything with a field outside `indicator, action, direction, count, ts, event_id`, or a value you did not
get from us. The `event_id` is a SHA-256 hash used only so a re-sent report is counted once.

- **Mail (Path C):** add `-ReportHits` to the TABL sync. Microsoft records a *Last used date* on each entry when it
  is used in filtering (Learn); the sync reports our entries whose last-used date falls in the last 26 hours. No
  extra permission. A dry run shows what would be sent.
- **Devices (Path B):** `hit-reporter/report.js` (Node 18+, no dependencies), run after `mde-indicator-sync` with the
  same app and environment. It reads Defender alerts raised by our custom indicators (and custom detections that
  name one) through Microsoft Graph. Add the Graph **application** permission **SecurityAlert.Read.All** to the app
  and grant consent (Learn lists it as the least-privileged permission for listing alerts; it can read all
  alerts, which is why this is opt-in). Then:
  ```bash
  DUGGANUSA_REPORT_HITS=1 node hit-reporter/report.js --dry-run   # prints exactly what would be sent
  DUGGANUSA_REPORT_HITS=1 node hit-reporter/report.js
  ```
  Without `DUGGANUSA_REPORT_HITS=1` it exits without reading or sending anything. At most 500 hits per run
  (`DUGGANUSA_HIT_MAX`, server maximum 1,000), one request. Tests: `node --test hit-reporter/test/`.

We also run a Tenant Allow/Block List sync on our own Microsoft 365 tenant; Path C is the customer version of it.

## Honest limits

- Defender's entity pages, threat analytics and the Microsoft Defender Threat Intelligence Analytics rule use
  Microsoft's intelligence only. Our indicators show in Intel explorer, advanced hunting and your own rules.
- `03-dugganusa-dns-queries.kql` reads a DNS field Microsoft does not document on Learn; check it in your tenant.
- `hunting/standalone/12-...` attributes alerts by title, which works for Audit indicators only.
- Known feed issue (December 2026): a small number of IP addresses (about 0.3% of the collection) arrive as
  domain-name indicators. They match nothing in DNS. `06-dugganusa-feed-health.kql` counts them so you can see the
  fix land; corrections are published at [analytics.dugganusa.com/updates](https://analytics.dugganusa.com/updates).
- Indicators from third-party feeds we redistribute say so in their source. Confidence is a dial for you to set, not
  a verdict, and never exceeds 95.

