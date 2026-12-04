<#
  DugganUSA feed -> Exchange Online Tenant Allow/Block List (TABL). Logic module.

  Everything that decides WHAT to write lives here and is testable without Microsoft or DugganUSA:
  every network or Exchange call goes through the $Deps hashtable (see New-DugganUSATablDeps in
  Sync-DugganUSATabl.ps1 for the real ones, and test/TablSync.Tests.ps1 for the stubs).

  Microsoft facts this is built on (Microsoft Learn, read 2026-12-02; page dates in README.md):
    - Block entries per list (URL, Domains & addresses, Files): 500 without Defender for Office 365,
      1,000 with Plan 1, 10,000 with Plan 2. The cap counts EVERY block entry in the list, the
      customer's own included.
    - URL entry max 250 characters; file entry = SHA-256, max 64 characters.
    - Block entries expire after 30 days by default; a specific date can be at most 90 days out.
    - TABL is not in Microsoft Graph; only Exchange Online PowerShell manages it.
    - Block entries take precedence over allow entries. So we never add a block for a value the
      customer has explicitly allowed: that would silently override their decision.
    - A Sender (domain) block ALSO stops the customer's users from sending mail TO that domain.
      Sender blocks are therefore opt-in (-IncludeSenderDomains). Domains go to the URL list.

  Design rules (each has a test):
    1. Owned-only. An entry is ours only if its Notes start with "DugganUSA: feed-sync <marker>",
       where <marker> is derived from the app id that runs the sync. We never modify or remove any
       other entry, and we re-check ownership immediately before every Set/Remove.
    2. Fail closed. If any feed lane errors, is empty or looks incomplete, NOTHING is removed from
       any list in that run. If any TABL read fails, nothing is written at all.
    3. Safety list. Values on or under a protected domain (major platforms, shared hosting, our own
       domains, the customer's own domains) are never written, whatever the feed says.
    4. Capacity. We take the highest-confidence, most recent subset that fits the plan's cap minus
       the customer's own entries minus a reserve, and report what was skipped and why.
    5. The DugganUSA key travels only in an Authorization header to analytics.dugganusa.com. It is
       never in a URL, never a script parameter, and is redacted from every log line.
#>

Set-StrictMode -Version Latest

$script:FeedBase   = 'https://analytics.dugganusa.com/api/v1/stix-feed'
$script:HitUrl     = 'https://analytics.dugganusa.com/api/v1/feed/hit'
$script:NotePrefix = 'DugganUSA:'
$script:UserAgent  = 'dugganusa-exchange-tabl-sync/1.0'
$script:ListTypes  = @('Url', 'FileHash', 'Sender')

# Block-entry caps per list (Learn, tenant-allow-block-list-{urls,files,email-spoof}-configure, read 2026-12-02).
$script:PlanLimits = @{
  EOP   = @{ Url = 500;   Sender = 500;   FileHash = 500 }
  MDOP1 = @{ Url = 1000;  Sender = 1000;  FileHash = 1000 }
  MDOP2 = @{ Url = 10000; Sender = 10000; FileHash = 10000 }
}

# Never blocked, whatever the feed carries: a value equal to or under any of these is skipped.
# Major platforms and shared hosting (blocking the platform would block everyone on it), mail and
# identity providers, CDNs, and DugganUSA's own domains. The customer adds their own with
# -ProtectedDomains / -SafetyListPath, and their accepted domains are added when readable.
$script:BuiltInSafetyDomains = @(
  # Microsoft
  'microsoft.com','office.com','office.net','office365.com','microsoftonline.com','microsoftonline-p.com','live.com',
  'outlook.com','hotmail.com','msn.com','windows.com','windows.net','windowsupdate.com','azure.com','azure.net',
  'azureedge.net','azurewebsites.net','azurefd.net','cloudapp.net','sharepoint.com','sharepointonline.com',
  'onmicrosoft.com','onedrive.com','1drv.ms','skype.com','bing.com','msauth.net','msftauth.net','aka.ms',
  'microsoftstore.com','xbox.com','visualstudio.com','dynamics.com','powerbi.com','teams.microsoft.com',
  'safelinks.protection.outlook.com','linkedin.com','github.com','githubusercontent.com','github.io','githubassets.com',
  # Google
  'google.com','googleapis.com','gstatic.com','gmail.com','googlemail.com','googleusercontent.com','googlevideo.com',
  'youtube.com','ytimg.com','goo.gl','g.co','firebaseapp.com','web.app','appspot.com','blogspot.com','withgoogle.com',
  # Apple, Amazon, Meta, others in every mailbox
  'apple.com','icloud.com','me.com','amazon.com','amazonaws.com','cloudfront.net','awsstatic.com',
  'facebook.com','fbcdn.net','instagram.com','whatsapp.com','whatsapp.net','twitter.com','x.com','t.co',
  'yahoo.com','aol.com','proton.me','protonmail.com','zoom.us','slack.com','salesforce.com','force.com',
  'dropbox.com','dropboxusercontent.com','box.com','docusign.com','docusign.net','adobe.com','paypal.com',
  'wikipedia.org','mozilla.org','mozilla.net','zendesk.com','atlassian.net','atlassian.com','notion.so',
  # CDNs and shared hosting / app platforms
  'cloudflare.com','cloudflare.net','pages.dev','workers.dev','r2.dev','akamai.net','akamaihd.net','akamaized.net',
  'edgekey.net','edgesuite.net','fastly.net','fastly.com','gitlab.com','gitlab.io','bitbucket.org','herokuapp.com',
  'vercel.app','netlify.app','netlify.com','onrender.com','fly.dev','wixsite.com','wix.com','squarespace.com',
  'shopify.com','myshopify.com','wordpress.com','wp.com','medium.com','weebly.com','godaddysites.com',
  'digitaloceanspaces.com','ondigitalocean.app','sendgrid.net','mailchimp.com','list-manage.com','mcusercontent.com',
  'digicert.com','letsencrypt.org','sectigo.com',
  # Microsoft's newer shared namespaces
  'cloud.microsoft','microsoft365.com','office.net','live.net','msecnd.net','trafficmanager.net','static.microsoft',
  # Mail-security link rewriters and gateways: every protected link in the customer's mail passes through these
  'urldefense.com','urldefense.proofpoint.com','proofpoint.com','pphosted.com','mimecast.com','mimecastprotect.com',
  'cudasvc.com','barracudanetworks.com','trendmicro.com','sophos.com','cisco.com','messagelabs.com','symanteccloud.com',
  'avanan.click','checkpoint.com','fireeye.com','trellix.com','forcepoint.net','zscaler.net','zscaler.com',
  'safelinks.protection.office365.us',
  # Translation proxies and AMP caches (they re-serve any site under their own host)
  'translate.goog','ampproject.org','ampproject.net',
  # More shared platforms and form/site builders
  'notion.site','canva.com','canva.site','webflow.io','framer.app','framer.website','glitch.me','replit.app','repl.co',
  'surge.sh','jimdo.com','jimdosite.com','typeform.com','jotform.com','hubspot.com','hs-sites.com','zoho.com',
  'zohopublic.com','sharepoint-df.com','ipfs.io','dweb.link','cloudflare-ipfs.com','azurestaticapps.net',
  # DugganUSA
  'dugganusa.com','aipmsec.com'
)

# SHA-256 values that are never malware: the empty file. A block on it would quarantine any message
# carrying an empty attachment.
$script:BenignHashes = @('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')

# --------------------------------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------------------------------

function Get-DugganUSAOwnerMarker {
  <# 8 hex characters of SHA-256(app id). Ties our Notes tag to the app that runs this sync, so a
     second install, a hand-made "DugganUSA:" note or our own older tooling is never treated as ours. #>
  param([Parameter(Mandatory)][string] $AppId)
  $bytes = [System.Text.Encoding]::UTF8.GetBytes($AppId.Trim().ToLowerInvariant())
  $hash  = [System.Security.Cryptography.SHA256]::HashData($bytes)
  return ([System.BitConverter]::ToString($hash) -replace '-', '').Substring(0, 8).ToLowerInvariant()
}

function Get-DugganUSAOwnerTag { param([Parameter(Mandatory)][string] $Marker) return "$script:NotePrefix feed-sync $Marker" }

function Test-DugganUSAOwnedEntry {
  <# Ours only when Notes is exactly our tag, or our tag followed by " | ". Case-sensitive. #>
  param($Entry, [Parameter(Mandatory)][string] $Marker)
  if ($null -eq $Entry) { return $false }
  $notesProp = $Entry.PSObject.Properties['Notes']
  if (-not $notesProp -or $null -eq $notesProp.Value) { return $false }
  $n = [string] $notesProp.Value
  $tag = Get-DugganUSAOwnerTag -Marker $Marker
  return ($n -ceq $tag) -or $n.StartsWith("$tag |", [System.StringComparison]::Ordinal)
}

function New-DugganUSANotes {
  <# Feed text is third-party data: keep only a short, plain-character threat label. #>
  param([string] $Marker, [string] $Threat, [int] $Confidence)
  $label = ([string] $Threat) -replace '[^A-Za-z0-9 _.-]', ' ' -replace '\s+', ' '
  $label = $label.Trim()
  if ($label.Length -gt 40) { $label = $label.Substring(0, 40).Trim() }
  if (-not $label) { $label = 'malicious' }
  return "$(Get-DugganUSAOwnerTag -Marker $Marker) | $label | conf $Confidence"
}

function Protect-DugganUSASecret {
  <# Replace every occurrence of the key in a string. Used on every log line and error message. #>
  param([string] $Text, [string] $Secret)
  if ([string]::IsNullOrEmpty($Text) -or [string]::IsNullOrEmpty($Secret)) { return $Text }
  return $Text.Replace($Secret, '[redacted]')
}

function Test-DugganUSAPublicIPv4 {
  param([string] $Ip)
  if ($Ip -notmatch '^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$') { return $false }
  $o = 1..4 | ForEach-Object { [int] $Matches[$_] }
  if ($o | Where-Object { $_ -gt 255 }) { return $false }
  $a = $o[0]; $b = $o[1]; $c = $o[2]
  if ($a -eq 0 -or $a -eq 10 -or $a -eq 127 -or $a -ge 224) { return $false }
  if ($a -eq 169 -and $b -eq 254) { return $false }
  if ($a -eq 172 -and $b -ge 16 -and $b -le 31) { return $false }
  if ($a -eq 192 -and $b -eq 168) { return $false }
  if ($a -eq 100 -and $b -ge 64 -and $b -le 127) { return $false }
  if ($a -eq 192 -and $b -eq 0 -and ($c -eq 0 -or $c -eq 2)) { return $false }
  if ($a -eq 198 -and ($b -eq 18 -or $b -eq 19)) { return $false }
  if ($a -eq 198 -and $b -eq 51 -and $c -eq 100) { return $false }
  if ($a -eq 203 -and $b -eq 0 -and $c -eq 113) { return $false }
  return $true
}

# Public Suffix List snapshot (public_suffix_list.dat next to this file; source, version and licence in its header).
# A value is written only if its host is a registrable domain or longer: never a public suffix itself
# (co.uk, com.au, github.io...), because a URL entry for a suffix blocks every site under it.
$script:PslRules = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$script:PslWildcards = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$script:PslExceptions = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$script:PslLoaded = $false
$pslPath = Join-Path $PSScriptRoot 'public_suffix_list.dat'
if (Test-Path -LiteralPath $pslPath) {
  foreach ($line in [System.IO.File]::ReadLines($pslPath)) {
    $r = $line.Trim()
    if (-not $r -or $r.StartsWith('//')) { continue }
    if ($r.StartsWith('!')) { [void] $script:PslExceptions.Add($r.Substring(1)) }
    elseif ($r.StartsWith('*.')) { [void] $script:PslWildcards.Add($r.Substring(2)) }
    else { [void] $script:PslRules.Add($r) }
  }
  $script:PslLoaded = $script:PslRules.Count -gt 1000
}
# Every name that has a public-suffix rule strictly below it (or, for a wildcard rule *.x, x itself). A URL entry
# for such a name covers unrelated registrants beneath it (kawasaki.jp parents the *.kawasaki.jp suffixes), so it
# is never written unless an exception rule (!city.kawasaki.jp) makes that exact name registrable.
$script:PslParents = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($r in @($script:PslRules) + @($script:PslWildcards)) {
  $parts = $r.Split('.')
  for ($i = 1; $i -lt $parts.Count; $i++) { [void] $script:PslParents.Add(($parts[$i..($parts.Count - 1)] -join '.')) }
}
foreach ($w in $script:PslWildcards) { [void] $script:PslParents.Add($w) }

function Get-DugganUSAPublicSuffix {
  <# The public suffix of a host per the PSL algorithm (longest match; wildcard and exception rules;
     the implicit "*" rule makes an unlisted TLD a suffix). #>
  param([string] $HostName)
  $labels = ([string] $HostName).Trim().TrimEnd('.').ToLowerInvariant().Split('.')
  $n = $labels.Count
  for ($i = 0; $i -lt $n; $i++) {
    $cand = $labels[$i..($n - 1)] -join '.'
    if ($script:PslExceptions.Contains($cand)) { return ($labels[($i + 1)..($n - 1)] -join '.') }
    if ($script:PslRules.Contains($cand)) { return $cand }
    if ($i + 1 -lt $n -and $script:PslWildcards.Contains(($labels[($i + 1)..($n - 1)] -join '.'))) { return $cand }
  }
  return $labels[$n - 1]
}

function Test-DugganUSARegistrableOrLonger {
  <# True only when the host has at least one label left of its public suffix. Fails closed when the
     snapshot is missing: then nothing passes. #>
  param([string] $HostName)
  if (-not $script:PslLoaded) { return $false }
  $h = ([string] $HostName).Trim().TrimEnd('.').ToLowerInvariant()
  $suffix = Get-DugganUSAPublicSuffix $h
  if (-not ($h.Length -gt $suffix.Length -and $h.EndsWith(".$suffix"))) { return $false }
  if ($script:PslParents.Contains($h) -and -not $script:PslExceptions.Contains($h)) { return $false }
  return $true
}

$script:HostRe = '^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$'

function New-DugganUSASafetySet {
  param([string[]] $Extra)
  $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
  foreach ($d in @($script:BuiltInSafetyDomains) + @($Extra | Where-Object { $_ })) {
    $v = ([string] $d).Trim().TrimEnd('.').ToLowerInvariant()
    if ($v -and -not $v.StartsWith('#')) { [void] $set.Add($v) }
  }
  return ,$set
}

function Test-DugganUSASafetyListed {
  <# True when the host equals a protected domain or is a subdomain of one. #>
  param([string] $HostName, [System.Collections.Generic.HashSet[string]] $SafetySet)
  $h = ([string] $HostName).Trim().TrimEnd('.').ToLowerInvariant()
  if (-not $h) { return $false }
  $labels = $h.Split('.')
  for ($i = 0; $i -lt $labels.Count; $i++) {
    if ($SafetySet.Contains(($labels[$i..($labels.Count - 1)] -join '.'))) { return $true }
  }
  return $false
}

function ConvertTo-DugganUSATablUrl {
  <#
    Feed URL -> a value the TABL URL list accepts, or a rejection reason.
    Learn's URL syntax: no scheme, no port, no credentials, no quotes, max 250 characters, wildcards
    only in specific positions. We never let a feed value carry a wildcard or tilde: a hostile or
    malformed feed row like "*.com/*" must not become a top-level-domain block.
  #>
  param([string] $Raw)
  $s = ([string] $Raw).Trim()
  if (-not $s) { return @{ Reason = 'invalid' } }
  if ($s -match '[\s''"*~\\<>^`{}|]' -or $s -match '[^\x21-\x7e]') { return @{ Reason = 'invalid' } }
  if ($s -match '^([a-zA-Z][a-zA-Z0-9+.-]*)://') {
    if ($Matches[1].ToLowerInvariant() -notin @('http', 'https')) { return @{ Reason = 'invalid' } }
    $s = $s.Substring($Matches[0].Length)
  }
  # Never widen. A query string addresses a resource that the path alone does not: stripping it would turn one
  # page on a (often compromised, legitimate) site, or one link through a redirector, into a block of every
  # page under that path. So a URL with a query is skipped, not shortened. A fragment never reaches the
  # server, so dropping it does not widen the request.
  $s = ($s -split '#', 2)[0]
  if ($s.Contains('?')) { return @{ Reason = 'query-would-widen' } }
  $slash = $s.IndexOf('/')
  $authority = if ($slash -ge 0) { $s.Substring(0, $slash) } else { $s }
  $path = if ($slash -ge 0) { $s.Substring($slash) } else { '' }
  if ($authority -match '@' -or $authority.StartsWith('[')) { return @{ Reason = 'invalid' } }
  $hostPart = $authority
  if ($authority -match '^(.+):(\d{1,5})$') { $hostPart = $Matches[1] }
  if ($hostPart -match ':') { return @{ Reason = 'invalid' } }
  $hostPart = $hostPart.TrimEnd('.').ToLowerInvariant()
  if ($hostPart -match '^\d{1,3}(\.\d{1,3}){3}$') {
    if (-not (Test-DugganUSAPublicIPv4 $hostPart)) { return @{ Reason = 'private-ip' } }
  } elseif ($hostPart -notmatch $script:HostRe) { return @{ Reason = 'invalid' } }
  $path = $path.TrimEnd('/')
  # A URL row never becomes a bare-host entry (that would block the whole site and its subdomains).
  if (-not $path) { return @{ Reason = 'url-would-widen' } }
  if ($hostPart -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -and -not (Test-DugganUSARegistrableOrLonger $hostPart)) { return @{ Reason = 'public-suffix' } }
  $value = $hostPart + $path
  if ($value.Length -gt 250) { return @{ Reason = 'too-long' } }
  return @{ Value = $value; Host = $hostPart }
}

function ConvertTo-DugganUSATablDomain {
  param([string] $Raw)
  $d = ([string] $Raw).Trim().TrimEnd('.').ToLowerInvariant()
  if ($d -match '^\d{1,3}(\.\d{1,3}){3}$') {
    if (Test-DugganUSAPublicIPv4 $d) { return @{ Value = $d; Host = $d; IsIp = $true } }
    return @{ Reason = 'private-ip' }
  }
  if ($d -match '[*~]' -or $d -notmatch $script:HostRe) { return @{ Reason = 'invalid' } }
  if (-not (Test-DugganUSARegistrableOrLonger $d)) { return @{ Reason = 'public-suffix' } }
  return @{ Value = $d; Host = $d; IsIp = $false }
}

function ConvertFrom-DugganUSACsv {
  <# CSV text -> rows. Leading '#' comment lines are returned separately (they can announce trouble). #>
  param([string] $Text)
  $lines = ([string] $Text) -split "`r?`n"
  $comments = @($lines | Where-Object { $_.StartsWith('#') })
  $body = @($lines | Where-Object { -not $_.StartsWith('#') -and $_.Trim() })
  if ($body.Count -eq 0) { return @{ Rows = @(); Comments = $comments; Header = @() } }
  $header = @(($body[0] -split ',') | ForEach-Object { $_.Trim().Trim('"').ToLowerInvariant() })
  $rows = @($body | ConvertFrom-Csv)
  return @{ Rows = $rows; Comments = $comments; Header = $header }
}

function Get-DugganUSARowValue {
  param($Row, [string] $Name)
  $p = $Row.PSObject.Properties[$Name]
  if ($p) { return [string] $p.Value }
  return ''
}

# --------------------------------------------------------------------------------------------------
# Feed
# --------------------------------------------------------------------------------------------------

$script:LaneColumns = @{ domains = 'domain'; urls = 'url'; hashes = 'hash' }

function Get-DugganUSAFeed {
  <#
    Pull the three mail-relevant lanes: 3 queries per run (Free is 10 a day). No retry on 429: a
    retry would only burn more of the daily allowance. One retry on a 5xx or a network error.
    A lane is FAILED when: non-2xx, network error, no data rows, the expected column is missing,
    or a comment line announces an error, truncation or quota problem.
  #>
  param([hashtable] $Config, [hashtable] $Deps)
  $lanes = @{}; $failed = [System.Collections.Generic.List[string]]::new(); $queries = 0
  $headers = @{ Authorization = "Bearer $($Config.FeedKey)"; Accept = 'text/csv'; 'User-Agent' = $script:UserAgent }
  foreach ($lane in @('domains', 'urls', 'hashes')) {
    $uri = "$script:FeedBase/$lane.csv?days=$([int] $Config.Days)"
    $resp = $null; $err = $null
    for ($attempt = 1; $attempt -le 2; $attempt++) {
      $queries++
      try { $resp = & $Deps.HttpGet $uri $headers; $err = $null } catch { $resp = $null; $err = $_.Exception.Message }
      if ($resp -and [int] $resp.StatusCode -lt 500) { break }
    }
    if (-not $resp) { $failed.Add("$lane=error: $(Protect-DugganUSASecret $err $Config.FeedKey)"); continue }
    $code = [int] $resp.StatusCode
    if ($code -lt 200 -or $code -ge 300) { $failed.Add("$lane=HTTP $code"); continue }
    $parsed = ConvertFrom-DugganUSACsv -Text ([string] $resp.Content)
    $bad = @($parsed.Comments | Where-Object { $_ -match '(?i)truncat|partial|incomplete|error|unauthori|quota|rate.?limit|exceeded' })
    if ($bad.Count) {
      $said = Protect-DugganUSASecret $bad[0] $Config.FeedKey
      $failed.Add("$lane=incomplete (feed says: $($said.Substring(0, [Math]::Min(80, $said.Length))))"); continue
    }
    if ($parsed.Header -notcontains $script:LaneColumns[$lane] -or $parsed.Header -notcontains 'confidence') { $failed.Add("$lane=unexpected columns"); continue }
    if ($parsed.Rows.Count -eq 0) { $failed.Add("$lane=empty"); continue }   # the corpus is never empty
    $lanes[$lane] = $parsed.Rows
  }
  return @{ Lanes = $lanes; Failed = @($failed); Queries = $queries }
}

# --------------------------------------------------------------------------------------------------
# Desired state
# --------------------------------------------------------------------------------------------------

function Add-DugganUSASkip { param([hashtable] $Skipped, [string] $Reason) $Skipped[$Reason] = 1 + [int] ($Skipped[$Reason]) }

function Get-DugganUSADesired {
  <#
    Feed rows -> ranked candidates per TABL list.
      Url list      <- url lane (normalized) + domain lane (a URL entry "evil.example" blocks the
                       domain, its subdomains and every path under it; Learn's URL scenarios)
      FileHash list <- SHA-256 values from the hash lane
      Sender list   <- domain lane, only with -IncludeSenderDomains (it also blocks outbound mail)
    Ranking: confidence (capped at 95) high to low, then first_seen newest first, then value.
  #>
  param([hashtable] $Lanes, [int] $MinConfidence, [System.Collections.Generic.HashSet[string]] $SafetySet, [switch] $IncludeSenderDomains)
  $skipped = @{}; $safetySamples = [System.Collections.Generic.List[string]]::new()
  $pools = @{ Url = @{}; FileHash = @{}; Sender = @{} }

  $offer = {
    param($list, $value, $conf, $first, $threat)
    $pool = $pools[$list]
    $k = $value.ToLowerInvariant()
    $prev = $pool[$k]
    if ($null -eq $prev -or $conf -gt $prev.Confidence -or ($conf -eq $prev.Confidence -and $first -gt $prev.FirstSeen)) {
      if ($null -ne $prev) { Add-DugganUSASkip $skipped 'duplicate' }
      $pool[$k] = [pscustomobject]@{ Value = $value; Confidence = $conf; FirstSeen = $first; Threat = $threat }
    } else { Add-DugganUSASkip $skipped 'duplicate' }
  }

  foreach ($lane in @('urls', 'domains', 'hashes')) {
    if (-not $Lanes.ContainsKey($lane)) { continue }
    foreach ($row in $Lanes[$lane]) {
      $c = 0.0
      if (-not [double]::TryParse((Get-DugganUSARowValue $row 'confidence'), [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref] $c)) { Add-DugganUSASkip $skipped 'no-confidence'; continue }
      $conf = [int] [Math]::Min(95, [Math]::Floor($c))
      if ($conf -lt $MinConfidence) { Add-DugganUSASkip $skipped 'below-confidence-floor'; continue }
      $first = [datetime]::MinValue
      [void] [datetime]::TryParse((Get-DugganUSARowValue $row 'first_seen'), [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal, [ref] $first)
      $threat = Get-DugganUSARowValue $row 'threat_type'
      if (-not $threat) { $threat = Get-DugganUSARowValue $row 'malware_family' }

      if ($lane -eq 'hashes') {
        $h = (Get-DugganUSARowValue $row 'hash').Trim().ToLowerInvariant()
        if ($h -notmatch '^[a-f0-9]{64}$') { Add-DugganUSASkip $skipped 'not-sha256'; continue }
        if ($script:BenignHashes -contains $h) { Add-DugganUSASkip $skipped 'safety-list'; if ($safetySamples.Count -lt 10) { $safetySamples.Add($h) }; continue }
        & $offer 'FileHash' $h $conf $first $threat
        continue
      }
      $n = if ($lane -eq 'urls') { ConvertTo-DugganUSATablUrl (Get-DugganUSARowValue $row 'url') } else { ConvertTo-DugganUSATablDomain (Get-DugganUSARowValue $row 'domain') }
      if ($n.ContainsKey('Reason')) { Add-DugganUSASkip $skipped $n.Reason; continue }
      if (Test-DugganUSASafetyListed -HostName $n.Host -SafetySet $SafetySet) {
        Add-DugganUSASkip $skipped 'safety-list'
        if ($safetySamples.Count -lt 10) { $safetySamples.Add($n.Value) }
        continue
      }
      & $offer 'Url' $n.Value $conf $first $threat
      if ($lane -eq 'domains' -and $IncludeSenderDomains -and -not $n.IsIp) {
        & $offer 'Sender' $n.Value $conf $first $threat
      }
    }
  }
  $ranked = @{}
  foreach ($list in $script:ListTypes) {
    $ranked[$list] = @($pools[$list].Values | Sort-Object -Property @{ Expression = 'Confidence'; Descending = $true },
      @{ Expression = 'FirstSeen'; Descending = $true }, @{ Expression = 'Value'; Descending = $false })
  }
  return @{ Ranked = $ranked; Skipped = $skipped; SafetySamples = @($safetySamples) }
}

# --------------------------------------------------------------------------------------------------
# Plan
# --------------------------------------------------------------------------------------------------

function ConvertTo-DugganUSAAllowRule {
  <# A customer allow value -> {Host, Path, Exact}. Wildcard and tilde forms (*.x, ~x, ~x~, x/*) are read as
     covering the host, its subdomains and everything under the path. Hashes stay exact. #>
  param([string] $Value)
  $v = ([string] $Value).Trim().ToLowerInvariant()
  if (-not $v) { return $null }
  if ($v -match '^[a-f0-9]{64}$') { return @{ Exact = $v } }
  $v = $v -replace '^[a-z][a-z0-9+.-]*://', ''
  $v = $v.TrimStart('~').TrimEnd('~')
  if ($v.StartsWith('*.')) { $v = $v.Substring(2) }
  $v = ($v -replace '/\*$', '').TrimEnd('/')
  if ($v.Contains('@')) { $v = $v.Substring($v.LastIndexOf('@') + 1) }     # sender allow for an address: cover its domain
  $slash = $v.IndexOf('/')
  $h = if ($slash -ge 0) { $v.Substring(0, $slash) } else { $v }
  $p = if ($slash -ge 0) { $v.Substring($slash) } else { '' }
  if (-not $h -or $h -match '\*') { return @{ Exact = $v } }
  return @{ Host = $h; Path = $p }
}

function Test-DugganUSAAllowCovers {
  <# True when a block for $Value would override any customer allow (blocks beat allows in TABL):
       - the value sits under an allowed host (same host or a subdomain) and under the allowed path; or
       - the value is a bare host and an allowed host sits under it (our block would cover their allow). #>
  param([string] $Value, [object[]] $Rules)
  $v = ([string] $Value).ToLowerInvariant()
  $slash = $v.IndexOf('/')
  $vh = if ($slash -ge 0) { $v.Substring(0, $slash) } else { $v }
  $vp = if ($slash -ge 0) { $v.Substring($slash) } else { '' }
  foreach ($r in @($Rules)) {
    if ($r.ContainsKey('Exact')) { if ($r.Exact -eq $v) { return $true }; continue }
    $underHost = ($vh -eq $r.Host) -or $vh.EndsWith(".$($r.Host)")
    if ($underHost -and (-not $r.Path -or $vp -eq $r.Path -or $vp.StartsWith("$($r.Path)/"))) { return $true }
    if (-not $vp -and (($r.Host -eq $vh) -or $r.Host.EndsWith(".$vh"))) { return $true }
  }
  return $false
}

function Get-DugganUSAListPlan {
  <#
    Reconcile one list. Inputs are the list's current Block and Allow entries.
    Only entries that pass Test-DugganUSAOwnedEntry can be refreshed or removed.
  #>
  param(
    [string] $ListType, [object[]] $Ranked, [object[]] $Blocks, [object[]] $Allows, [string] $Marker,
    [int] $Limit, [int] $Reserve, [int] $MaxEntries, [bool] $AllowRemovals, [double] $MaxDeleteFraction,
    [datetime] $Now, [int] $ExpirationDays
  )
  $cmp = [StringComparer]::OrdinalIgnoreCase
  # An empty pipeline can arrive as $null; never let a $null stand in for an entry or a candidate.
  $Ranked = @($Ranked | Where-Object { $null -ne $_ })
  $Blocks = @($Blocks | Where-Object { $null -ne $_ })
  $Allows = @($Allows | Where-Object { $null -ne $_ })
  $owned   = @($Blocks | Where-Object { Test-DugganUSAOwnedEntry -Entry $_ -Marker $Marker })
  $foreign = @($Blocks | Where-Object { -not (Test-DugganUSAOwnedEntry -Entry $_ -Marker $Marker) })
  $foreignVals = [System.Collections.Generic.HashSet[string]]::new($cmp)
  foreach ($e in $foreign) { [void] $foreignVals.Add([string] $e.Value) }
  $allowRules = @($Allows | ForEach-Object { ConvertTo-DugganUSAAllowRule ([string] $_.Value) } | Where-Object { $_ })

  $notes = [System.Collections.Generic.List[string]]::new()
  $skipped = @{}
  $budget = [Math]::Max(0, [Math]::Min($MaxEntries, $Limit - $foreign.Count - $Reserve))
  $eligible = [System.Collections.Generic.List[object]]::new()
  foreach ($c in @($Ranked)) {
    if (Test-DugganUSAAllowCovers -Value $c.Value -Rules $allowRules) { Add-DugganUSASkip $skipped 'you-allowed-it'; continue }
    if ($foreignVals.Contains($c.Value)) { Add-DugganUSASkip $skipped 'you-already-block-it'; continue }
    $eligible.Add($c)
  }
  $desired = @($eligible | Select-Object -First $budget)
  if ($eligible.Count -gt $desired.Count) { $skipped['over-capacity'] = $eligible.Count - $desired.Count }

  $desiredSet = [System.Collections.Generic.HashSet[string]]::new($cmp)
  foreach ($d in $desired) { [void] $desiredSet.Add($d.Value) }
  $ownedByVal = @{}
  foreach ($o in $owned) { $ownedByVal[([string] $o.Value).ToLowerInvariant()] = $o }

  $toRemove = @($owned | Where-Object { -not $desiredSet.Contains([string] $_.Value) })
  if ($toRemove.Count -and -not $AllowRemovals) {
    $notes.Add("removals skipped: $($toRemove.Count) (a feed lane failed or was incomplete; nothing is removed in a degraded run)")
    $toRemove = @()
  }
  if ($owned.Count -and ($toRemove.Count / $owned.Count) -gt $MaxDeleteFraction) {
    $notes.Add("removals refused: $($toRemove.Count) of $($owned.Count) owned entries (> $([int]($MaxDeleteFraction * 100))%). Rerun with -AllowMassDelete if this is intended.")
    $toRemove = @()
  }

  $free = $Limit - $Reserve - $foreign.Count - ($owned.Count - $toRemove.Count)
  $toAdd = @($desired | Where-Object { -not $ownedByVal.ContainsKey($_.Value.ToLowerInvariant()) })
  if ($toAdd.Count -gt [Math]::Max(0, $free)) {
    $cut = $toAdd.Count - [Math]::Max(0, $free)
    $skipped['no-free-slot'] = $cut
    $toAdd = @($toAdd | Select-Object -First ([Math]::Max(0, $free)))
  }

  $refreshBy = $Now.AddDays($ExpirationDays / 3.0)
  $toRefresh = @($owned | Where-Object {
      $desiredSet.Contains([string] $_.Value) -and $(
        $p = $_.PSObject.Properties['ExpirationDate']
        if (-not $p -or $null -eq $p.Value) { $true } else { ([datetime] $p.Value).ToUniversalTime() -lt $refreshBy }
      )
    })

  return [pscustomobject]@{
    ListType = $ListType; Limit = $Limit; Budget = $budget; Owned = $owned.Count; Foreign = $foreign.Count
    Desired = $desired; ToAdd = $toAdd; ToRemove = $toRemove; ToRefresh = $toRefresh
    Skipped = $skipped; Notes = @($notes); OwnedEntries = $owned
  }
}

# --------------------------------------------------------------------------------------------------
# Hits (opt-in): which of OUR entries Exchange actually used
# --------------------------------------------------------------------------------------------------

function Get-DugganUSAExchangeHits {
  <#
    From owned entries only: value + LastUsedDate. Nothing else about the tenant is read or sent.
    The value is one we wrote from the DugganUSA feed, so it is our published indicator by construction.
  #>
  param([hashtable] $OwnedByList, [datetime] $Since, [int] $Max = 500)
  $hits = [System.Collections.Generic.List[object]]::new()
  foreach ($list in $OwnedByList.Keys) {
    foreach ($e in @($OwnedByList[$list])) {
      $p = $e.PSObject.Properties['LastUsedDate']
      if (-not $p -or $null -eq $p.Value) { continue }
      $used = ([datetime] $p.Value).ToUniversalTime()
      if ($used -lt $Since.ToUniversalTime()) { continue }
      $value = [string] $e.Value
      $ts = [int64] ([DateTimeOffset]::new($used)).ToUnixTimeMilliseconds()
      $idBytes = [System.Text.Encoding]::UTF8.GetBytes("exchange|$list|$($value.ToLowerInvariant())|$ts")
      $eventId = ([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData($idBytes)) -replace '-', '').ToLowerInvariant()
      $hits.Add([ordered]@{
          indicator = $value
          action    = 'blocked'
          direction = $(if ($list -eq 'Sender') { 'unknown' } else { 'inbound' })
          count     = 1
          ts        = $ts
          event_id  = $eventId
        })
    }
  }
  $sorted = @($hits | Sort-Object { $_.ts } -Descending)
  return @{ Hits = @($sorted | Select-Object -First $Max); Capped = [Math]::Max(0, $sorted.Count - $Max) }
}

$script:HitFields  = @('indicator', 'action', 'direction', 'count', 'ts', 'event_id')
$script:BodyFields = @('consumer_kind', 'hits')

function Assert-DugganUSAHitBody {
  <# The last gate before anything leaves the tenant: only whitelisted fields, only owned values. #>
  param([System.Collections.IDictionary] $Body, [System.Collections.Generic.HashSet[string]] $OwnedValues)
  foreach ($k in $Body.Keys) { if ($script:BodyFields -notcontains $k) { throw "hit body carries a field that is not allowed: $k" } }
  if ($Body.consumer_kind -ne 'exchange') { throw 'consumer_kind must be exchange' }
  foreach ($h in @($Body.hits)) {
    foreach ($k in $h.Keys) { if ($script:HitFields -notcontains $k) { throw "hit carries a field that is not allowed: $k" } }
    if (-not $OwnedValues.Contains([string] $h.indicator)) { throw 'hit indicator is not an entry this sync owns' }
    if ($h.action -notin @('blocked', 'alerted', 'observed')) { throw 'bad action' }
    if ($h.direction -notin @('inbound', 'outbound', 'unknown')) { throw 'bad direction' }
  }
}

# --------------------------------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------------------------------

function Invoke-DugganUSATablSync {
  <#
    $Config keys: FeedKey, AppId, Plan, MinConfidence, Days, ExpirationDays, Reserve, Max (hashtable per list,
                  0 = plan limit), IncludeSenderDomains, ExtraSafetyDomains, Apply, AllowMassDelete,
                  ReportHits, HitLookbackHours, HitMax, Now
    $Deps keys:   HttpGet($uri,$headers), HttpPost($uri,$headers,$jsonBody), GetItems($listType,$action),
                  NewItems($listType,$entries,$expiration,$notes), SetItems($listType,$ids,$expiration),
                  RemoveItems($listType,$ids), Log($message)
  #>
  param([Parameter(Mandatory)][hashtable] $Config, [Parameter(Mandatory)][hashtable] $Deps)

  # Every optional key gets a default here, so a caller that omits one (the real entry script never sets Now)
  # cannot trip StrictMode. The caller's hashtable is not modified.
  $defaults = @{ FeedKey = $null; AppId = ''; Plan = 'EOP'; MinConfidence = 80; Days = 7; ExpirationDays = 30; Reserve = 25
                 Max = @{}; IncludeSenderDomains = $false; ExtraSafetyDomains = @(); Apply = $false; AllowMassDelete = $false
                 ReportHits = $false; HitLookbackHours = 26; HitMax = 500; Now = $null }
  $cfg = @{}
  foreach ($k in $defaults.Keys) { $cfg[$k] = if ($Config.ContainsKey($k) -and $null -ne $Config[$k]) { $Config[$k] } else { $defaults[$k] } }
  foreach ($l in $script:ListTypes) { if (-not $cfg.Max.ContainsKey($l)) { $cfg.Max = @{} + $cfg.Max; $cfg.Max[$l] = 0 } }
  $Config = $cfg

  $key = [string] $Config.FeedKey
  $log = { param($m) & $Deps.Log (Protect-DugganUSASecret ([string] $m) $key) }
  if ([string]::IsNullOrWhiteSpace($key)) { throw 'No DugganUSA key. Set it in the environment, SecretStore or Key Vault (see README).' }
  $now = if ($Config.Now) { ([datetime] $Config.Now).ToUniversalTime() } else { [datetime]::UtcNow }
  $exp = [int] $Config.ExpirationDays
  if ($exp -lt 1 -or $exp -gt 90) { throw 'ExpirationDays must be 1 to 90 (Microsoft allows block entries at most 90 days out).' }
  if (-not $script:PlanLimits.ContainsKey([string] $Config.Plan)) { throw 'Plan must be EOP, MDOP1 or MDOP2.' }
  $limits = $script:PlanLimits[[string] $Config.Plan]
  $marker = Get-DugganUSAOwnerMarker -AppId ([string] $Config.AppId)
  $apply = [bool] $Config.Apply

  $summary = [ordered]@{
    mode = $(if ($apply) { 'apply' } else { 'dry-run' }); plan = $Config.Plan; ownerTag = (Get-DugganUSAOwnerTag $marker)
    startedAt = $now.ToString('o'); feedQueries = 0; feedLanes = @{}; feedFailures = @(); degraded = $false
    lists = [ordered]@{}; skipped = @{}; safetyListSamples = @(); result = ''
  }

  # 1. Feed
  $feed = Get-DugganUSAFeed -Config $Config -Deps $Deps
  $summary.feedQueries = $feed.Queries
  foreach ($k in $feed.Lanes.Keys) { $summary.feedLanes[$k] = @($feed.Lanes[$k]).Count }
  $summary.feedFailures = @($feed.Failed)
  $summary.degraded = $feed.Failed.Count -gt 0
  if ($feed.Lanes.Count -eq 0) {
    $summary.result = 'aborted: no feed lane could be read (check the key and the daily query allowance). Exchange was not touched.'
    & $log $summary.result
    return $summary
  }

  # The Public Suffix List snapshot is what keeps a domain or URL value from covering a whole suffix. Without it
  # no domain or URL can be validated, so none is written; that must be visible, and nothing is removed.
  if (-not $script:PslLoaded) {
    $summary.degraded = $true
    $summary.feedFailures = @($summary.feedFailures) + 'public_suffix_list.dat missing or unreadable: no domain or URL entry can be validated, so none is written and nothing is removed (restore the file next to the module)'
    & $log 'DEGRADED: public_suffix_list.dat missing; domain and URL entries skipped, removals off'
  }

  # 2. Desired
  $safety = New-DugganUSASafetySet -Extra @($Config.ExtraSafetyDomains)
  $want = Get-DugganUSADesired -Lanes $feed.Lanes -MinConfidence ([int] $Config.MinConfidence) -SafetySet $safety -IncludeSenderDomains:([bool] $Config.IncludeSenderDomains)
  $summary.skipped = $want.Skipped
  $summary.safetyListSamples = $want.SafetySamples

  # 3. Read every list first. Any read failure = no writes at all (we cannot prove ownership or capacity).
  $current = @{}
  try {
    foreach ($list in $script:ListTypes) {
      $current[$list] = @{ Block = @(& $Deps.GetItems $list 'Block'); Allow = @(& $Deps.GetItems $list 'Allow') }
    }
  } catch {
    $summary.result = "aborted: reading the Tenant Allow/Block List failed ($(Protect-DugganUSASecret $_.Exception.Message $key)). Nothing was written."
    & $log $summary.result
    return $summary
  }

  # 4. Plan
  $plans = @{}
  foreach ($list in $script:ListTypes) {
    $max = [int] ($Config.Max[$list]); if ($max -le 0 -or $max -gt $limits[$list]) { $max = $limits[$list] }
    $ranked = if ($list -eq 'Sender' -and -not $Config.IncludeSenderDomains) { @() } else { $want.Ranked[$list] }
    $plans[$list] = Get-DugganUSAListPlan -ListType $list -Ranked $ranked -Blocks $current[$list].Block -Allows $current[$list].Allow `
      -Marker $marker -Limit $limits[$list] -Reserve ([int] $Config.Reserve) -MaxEntries $max -AllowRemovals (-not $summary.degraded) `
      -MaxDeleteFraction $(if ($Config.AllowMassDelete) { 1.0 } else { 0.5 }) -Now $now -ExpirationDays $exp
    $p = $plans[$list]
    $summary.lists[$list] = [ordered]@{
      cap = $p.Limit; yourEntries = $p.Foreign; ownedBefore = $p.Owned; budget = $p.Budget; desired = @($p.Desired).Count
      toAdd = @($p.ToAdd).Count; toRefresh = @($p.ToRefresh).Count; toRemove = @($p.ToRemove).Count
      skipped = $p.Skipped; notes = $p.Notes; sampleAdds = @($p.ToAdd | Select-Object -First 5 | ForEach-Object { $_.Value })
    }
  }

  # 5. Apply
  if ($apply) {
    $expiry = $now.AddDays($exp)
    foreach ($list in $script:ListTypes) {
      $p = $plans[$list]; $s = $summary.lists[$list]
      $s.removed = 0; $s.added = 0; $s.rejected = 0; $s.refreshed = 0; $s.errors = @()

      # Remove first (frees capacity). Re-read the list NOW and re-check each entry as it is at this moment:
      # an entry an admin re-tagged or changed since the planning read is no longer ours and is skipped.
      $ids = @()
      if (@($p.ToRemove).Count) {
        $fresh = @{}
        try { foreach ($e in @(& $Deps.GetItems $list 'Block')) { if ($e) { $fresh[[string] $e.Identity] = $e } } }
        catch { $s.errors += "pre-remove read failed, nothing removed: $(Protect-DugganUSASecret $_.Exception.Message $key)"; $fresh = $null }
        if ($null -ne $fresh) {
          foreach ($o in @($p.ToRemove)) {
            $cur = $fresh[[string] $o.Identity]
            if ($cur -and (Test-DugganUSAOwnedEntry -Entry $cur -Marker $marker) -and ([string] $cur.Value -eq [string] $o.Value)) { $ids += [string] $o.Identity }
            else { $s.notes += "not removed (changed since planning, or gone): $([string] $o.Value)" }
          }
        }
      }
      for ($i = 0; $i -lt $ids.Count; $i += 20) {
        $batch = @($ids[$i..([Math]::Min($i + 19, $ids.Count - 1))])
        try { & $Deps.RemoveItems $list $batch; $s.removed += $batch.Count } catch { $s.errors += "remove: $(Protect-DugganUSASecret $_.Exception.Message $key)" }
      }

      # Add in batches of 20 (the portal's per-add maximum); on a batch failure fall back to one at a time
      # so one entry TABL rejects cannot sink the rest. "List is full" stops the list.
      $byThreat = @{}
      foreach ($c in @($p.ToAdd)) {
        $n = New-DugganUSANotes -Marker $marker -Threat $c.Threat -Confidence $c.Confidence
        if (-not $byThreat.ContainsKey($n)) { $byThreat[$n] = [System.Collections.Generic.List[string]]::new() }
        $byThreat[$n].Add($c.Value)
      }
      $full = $false
      foreach ($n in $byThreat.Keys) {
        if ($full) { break }
        $vals = @($byThreat[$n])
        for ($i = 0; $i -lt $vals.Count -and -not $full; $i += 20) {
          $batch = @($vals[$i..([Math]::Min($i + 19, $vals.Count - 1))])
          try { & $Deps.NewItems $list $batch $expiry $n; $s.added += $batch.Count }
          catch {
            if ($_.Exception.Message -match 'List is full') { $full = $true; break }
            foreach ($one in $batch) {
              try { & $Deps.NewItems $list @($one) $expiry $n; $s.added++ }
              catch { if ($_.Exception.Message -match 'List is full') { $full = $true; break }; $s.rejected++ }
            }
          }
        }
      }
      if ($full) { $s.notes += 'stopped: Microsoft reported the list is full' }

      # Refresh expiry on owned entries we still list.
      $rids = @($p.ToRefresh | Where-Object { Test-DugganUSAOwnedEntry -Entry $_ -Marker $marker } | ForEach-Object { [string] $_.Identity })
      for ($i = 0; $i -lt $rids.Count; $i += 20) {
        $batch = @($rids[$i..([Math]::Min($i + 19, $rids.Count - 1))])
        try { & $Deps.SetItems $list $batch $expiry; $s.refreshed += $batch.Count } catch { $s.errors += "refresh: $(Protect-DugganUSASecret $_.Exception.Message $key)" }
      }
    }

    # 6. Read back: a write is not done until it is read back.
    foreach ($list in $script:ListTypes) {
      $s = $summary.lists[$list]; $p = $plans[$list]
      try {
        $after = @(& $Deps.GetItems $list 'Block')
        $ownedAfter = @($after | Where-Object { Test-DugganUSAOwnedEntry -Entry $_ -Marker $marker })
        $afterVals = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($e in $ownedAfter) { [void] $afterVals.Add([string] $e.Value) }
        $s.ownedAfter = $ownedAfter.Count
        $s.addedButNotFound = @($p.ToAdd | Where-Object { -not $afterVals.Contains($_.Value) }).Count
        $s.removedButStillThere = @($p.ToRemove | Where-Object { $afterVals.Contains([string] $_.Value) }).Count
        $current[$list].Block = $after
      } catch { $s.readBack = "failed: $(Protect-DugganUSASecret $_.Exception.Message $key)" }
    }
  }

  # 7. Hits (opt-in). Sent only with -Apply; a dry run shows what would be sent.
  if ($Config.ReportHits) {
    $ownedByList = @{}; $ownedVals = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($list in $script:ListTypes) {
      $ownedByList[$list] = @($current[$list].Block | Where-Object { Test-DugganUSAOwnedEntry -Entry $_ -Marker $marker })
      foreach ($e in $ownedByList[$list]) { [void] $ownedVals.Add([string] $e.Value) }
    }
    $lookback = [int] $(if ($Config.HitLookbackHours) { $Config.HitLookbackHours } else { 26 })
    $hitMax = [int] $(if ($Config.HitMax) { [Math]::Min(1000, [int] $Config.HitMax) } else { 500 })
    $h = Get-DugganUSAExchangeHits -OwnedByList $ownedByList -Since $now.AddHours(-$lookback) -Max $hitMax
    $body = [ordered]@{ consumer_kind = 'exchange'; hits = @($h.Hits) }
    Assert-DugganUSAHitBody -Body $body -OwnedValues $ownedVals
    $summary.hits = [ordered]@{ found = @($h.Hits).Count; capped = $h.Capped; sent = $false }
    if (@($h.Hits).Count -and $apply) {
      $json = $body | ConvertTo-Json -Depth 5 -Compress
      $hdr = @{ Authorization = "Bearer $key"; 'Content-Type' = 'application/json'; 'User-Agent' = $script:UserAgent }
      try {
        $r = & $Deps.HttpPost $script:HitUrl $hdr $json
        $summary.hits.sent = ([int] $r.StatusCode -ge 200 -and [int] $r.StatusCode -lt 300)
        $summary.hits.status = [int] $r.StatusCode
      } catch { $summary.hits.error = Protect-DugganUSASecret $_.Exception.Message $key }
    } elseif (@($h.Hits).Count) {
      $summary.hits.wouldSend = @($h.Hits | Select-Object -First 5 | ForEach-Object { $_.indicator })
    }
  }

  $summary.result = if ($apply) { 'applied' } else { 'dry-run: nothing written. Rerun with -Apply.' }
  if ($summary.degraded) { $summary.result += ' DEGRADED: ' + $(if ($script:PslLoaded) { 'a feed lane failed' } else { 'the public suffix list is missing' }) + ', so nothing was removed.' }
  & $log ("done: " + $summary.result)
  return $summary
}

Export-ModuleMember -Function Get-DugganUSAPublicSuffix, Test-DugganUSARegistrableOrLonger, ConvertTo-DugganUSAAllowRule,
  Test-DugganUSAAllowCovers, Get-DugganUSAOwnerMarker, Get-DugganUSAOwnerTag, Test-DugganUSAOwnedEntry, New-DugganUSANotes,
  Protect-DugganUSASecret, Test-DugganUSAPublicIPv4, New-DugganUSASafetySet, Test-DugganUSASafetyListed,
  ConvertTo-DugganUSATablUrl, ConvertTo-DugganUSATablDomain, ConvertFrom-DugganUSACsv, Get-DugganUSAFeed,
  Get-DugganUSADesired, Get-DugganUSAListPlan, Get-DugganUSAExchangeHits, Assert-DugganUSAHitBody, Invoke-DugganUSATablSync
