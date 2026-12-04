<#
  Adversarial review findings (2026-12-02, commit d6fa1fd17). Each test FAILS on that commit.
  Run:  pwsh -NoProfile -File integrations/defender-xdr/exchange-tabl-sync/test/review-TablSync.Tests.ps1
  Exit code = number of failed tests. Hermetic: no Microsoft, no DugganUSA.
#>
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$ModPath = Join-Path $PSScriptRoot '..' 'DugganUSA.TablSync.psm1'
Import-Module $ModPath -Force

$script:passed = 0; $script:failed = 0
function It([string] $Name, [scriptblock] $Body) {
  try { & $Body; $script:passed++; Write-Host "ok - $Name" }
  catch { $script:failed++; Write-Host "not ok - $Name`n    $($_.Exception.Message)" -ForegroundColor Red }
}
function Assert([bool] $Cond, [string] $Msg) { if (-not $Cond) { throw "assertion failed: $Msg" } }

$APPID  = '11111111-2222-3333-4444-555555555555'
$TAG    = Get-DugganUSAOwnerTag -Marker (Get-DugganUSAOwnerMarker -AppId $APPID)
$NOW    = [datetime]::Parse('2026-12-02T12:00:00Z').ToUniversalTime()
$GOOD_HASHES = "hash,type,malware_family,confidence,first_seen,source`n$('a' * 64),sha256,X,95,2026-12-01,x"

function Want([string] $Domains = "domain,confidence,threat_type,first_seen", [string] $Urls = "url,confidence,threat_type,first_seen") {
  $lanes = @{ domains = (ConvertFrom-DugganUSACsv $Domains).Rows; urls = (ConvertFrom-DugganUSACsv $Urls).Rows }
  $w = Get-DugganUSADesired -Lanes $lanes -MinConfidence 80 -SafetySet (New-DugganUSASafetySet)
  return @($w.Ranked.Url | ForEach-Object { $_.Value })
}

# R1 HIGH: a public suffix passes HostRe and becomes a TABL URL entry that blocks every site under it.
It 'R1 a public-suffix row (co.uk, com.au, gov.uk) is never written' {
  $v = @(Want "domain,confidence,threat_type,first_seen`nco.uk,95,c2,2026-11-30`ncom.au,95,c2,2026-11-30`ngov.uk,95,c2,2026-11-30`nevil.co.uk,95,c2,2026-11-30" `
            "url,confidence,threat_type,first_seen`nhttps://com.br/,95,phishing,2026-11-30")
  Assert (@($v | Where-Object { $_ -ne 'evil.co.uk' }).Count -eq 0) "wanted public suffixes: $($v -join ', ')"
  Assert ($v -contains 'evil.co.uk') 'a registrable domain under a public suffix must still be blocked' 
}

# R2 HIGH: query stripping turns a single phishing page on a compromised legit site into a block of the
# whole site (and its subdomains); and a query-addressed redirector path into a block of every link through it.
It 'R2 a URL indicator never broadens to its bare host or a shared redirector path' {
  $v = Want -Urls "url,confidence,threat_type,first_seen`nhttp://bakery-legit.example/?p=1337,90,phishing,2026-11-30`nhttps://urldefense.proofpoint.com/v2/url?u=https-3A__evil.example,90,phishing,2026-11-30"
  Assert ($v -notcontains 'bakery-legit.example') 'page ?p=1337 became a whole-site block'
  Assert ($v -notcontains 'urldefense.proofpoint.com/v2/url') 'every Proofpoint-rewritten link would be blocked'
}

# R3 MEDIUM: safety list misses current Microsoft and mail-security rewrite domains.
It 'R3 safety list covers cloud.microsoft and mail link-rewriters' {
  $s = New-DugganUSASafetySet
  foreach ($h in 'teams.cloud.microsoft', 'urldefense.com', 'urldefense.proofpoint.com', 'protect-us.mimecast.com', 'translate.goog') {
    Assert (Test-DugganUSASafetyListed $h $s) "$h not protected"
  }
}

# R4 MEDIUM: the customer's Allow is honored only on exact string match. Blocks beat allows in TABL,
# so an allow of partner.example is silently overridden for its subdomains and paths.
It 'R4 a customer allow on a parent domain (or wildcard form) suppresses our blocks under it' {
  $ranked = @([pscustomobject]@{ Value = 'login.partner.example'; Confidence = 95; FirstSeen = $NOW; Threat = 'x' },
              [pscustomobject]@{ Value = 'partner.example/invoice'; Confidence = 95; FirstSeen = $NOW; Threat = 'x' },
              [pscustomobject]@{ Value = 'cdn.vendor.example'; Confidence = 95; FirstSeen = $NOW; Threat = 'x' })
  $allows = @([pscustomobject]@{ Identity = 'a1'; Value = 'partner.example'; Notes = 'our partner'; Action = 'Allow' },
              [pscustomobject]@{ Identity = 'a2'; Value = '*.vendor.example'; Notes = 'vendor'; Action = 'Allow' })
  $p = Get-DugganUSAListPlan -ListType Url -Ranked $ranked -Blocks @() -Allows $allows -Marker (Get-DugganUSAOwnerMarker $APPID) `
       -Limit 500 -Reserve 0 -MaxEntries 500 -AllowRemovals $true -MaxDeleteFraction 0.5 -Now $NOW -ExpirationDays 30
  $add = @($p.ToAdd | ForEach-Object { $_.Value })
  Assert ($add.Count -eq 0) "would override the customer's allow with: $($add -join ', ')"
}

# Harness for the real entry point: a fake ExchangeOnlineManagement module (TABL cmdlets only, as the
# least-privilege role from Setup-DugganUSATablApp.ps1 gives) that also stubs Invoke-WebRequest.
function Invoke-SyncScript([string] $ExtraArgs) {
  $root = Join-Path ([IO.Path]::GetTempPath()) "tabl-review-$([guid]::NewGuid().ToString('N'))"
  $mod = Join-Path $root 'ExchangeOnlineManagement'; New-Item -ItemType Directory -Path $mod -Force | Out-Null
  $calls = Join-Path $root 'calls.txt'
@"
function Connect-ExchangeOnline { param([Parameter(ValueFromRemainingArguments)]`$a) }
function Disconnect-ExchangeOnline { param([Parameter(ValueFromRemainingArguments)]`$a) }
function Get-TenantAllowBlockListItems { param(`$ListType, [switch]`$Block, [switch]`$Allow, `$ErrorAction) @() }
function New-TenantAllowBlockListItems { param(`$ListType, [switch]`$Block, `$Entries, `$ExpirationDate, `$Notes, `$ErrorAction) Add-Content -LiteralPath '$calls' ("New " + (`$Entries -join ',')) }
function Set-TenantAllowBlockListItems { param([Parameter(ValueFromRemainingArguments)]`$a) }
function Remove-TenantAllowBlockListItems { param([Parameter(ValueFromRemainingArguments)]`$a) }
function Invoke-WebRequest {
  param(`$Uri, `$Headers, `$Method, `$Body, [switch]`$SkipHttpErrorCheck, `$TimeoutSec, `$MaximumRedirection)
  `$c = if (`$Uri -match 'domains') { "domain,confidence,threat_type,first_seen``ncontoso.com,95,phishing,2026-11-30``nevil.example,95,phishing,2026-11-30" }
        elseif (`$Uri -match 'urls') { "url,confidence,threat_type,first_seen``nhttp://evil.example/a,95,phishing,2026-11-30" }
        else { "hash,type,malware_family,confidence,first_seen,source``n$('a' * 64),sha256,Fam,95,2026-12-01,src" }
  [pscustomobject]@{ StatusCode = 200; Content = `$c }
}
Export-ModuleMember -Function *
"@ | Set-Content -LiteralPath (Join-Path $mod 'ExchangeOnlineManagement.psm1')
  $sync = Join-Path $PSScriptRoot '..' 'Sync-DugganUSATabl.ps1'
  $env:DUGGANUSA_API_KEY = 'dk_review_SECRET'
  $old = $env:PSModulePath; $env:PSModulePath = "$root$([IO.Path]::PathSeparator)$old"
  try { $out = pwsh -NoProfile -Command "& '$sync' -Organization contoso.onmicrosoft.com -AppId $APPID -CertificateThumbprint ABC $ExtraArgs; exit `$LASTEXITCODE" *>&1 | Out-String; $code = $LASTEXITCODE }
  finally { $env:PSModulePath = $old; Remove-Item Env:DUGGANUSA_API_KEY }
  $written = @(if (Test-Path $calls) { Get-Content $calls })
  Remove-Item -Recurse -Force $root
  return @{ Out = $out; Code = $code; Written = $written }
}

# R0 HIGH (availability): Sync-DugganUSATabl.ps1 never passes Config.Now; the module runs under
# Set-StrictMode -Version Latest, so `$Config.Now` (psm1:488) throws. Every real run dies before the feed
# is read. Fails closed (nothing written), but the shipped tool does nothing; the suite always passes Now.
It 'R0 the real entry point completes a dry run' {
  $r = Invoke-SyncScript '-ProtectedDomains contoso.com'
  Assert ($r.Code -eq 0 -and $r.Out -match 'dry-run: nothing written') "exit $($r.Code): $($r.Out.Trim())"
}

# R5 MEDIUM: with the least-privilege role, Get-AcceptedDomain is absent from the session; the script only
# warns (Sync:111) and goes on, so -Apply blocks the customer's own domain. Should refuse -Apply instead.
It 'R5 -Apply refuses to write when accepted domains are unreadable and no -ProtectedDomains given' {
  $r = Invoke-SyncScript '-Apply'
  Assert ($r.Out -match 'applied|aborted|refus') "inconclusive until R0 is fixed (script crashed): $($r.Out.Trim())"
  Assert (-not ($r.Written | Where-Object { $_ -match '(^New |,)contoso\.com(,|$)' })) "blocked the customer's own domain: $($r.Written -join ' / ')"
  Assert ($r.Written.Count -eq 0) "wrote despite unknown accepted domains: $($r.Written -join ' / ')"
}

# R6 LOW: "re-check ownership immediately before every Set/Remove" re-checks the object read minutes
# earlier, not the live entry. If the admin re-tags an entry as theirs after our read, we still delete it.
It 'R6 removal re-reads the entry and skips it if it is no longer ours' {
  $live = [pscustomobject]@{ Identity = 'id-1'; Value = 'old-ours.example'; Notes = "$TAG | phishing | conf 90"; Action = 'Block'; ExpirationDate = $NOW.AddDays(20) }
  $keep = [pscustomobject]@{ Identity = 'id-2'; Value = 'keep.example'; Notes = "$TAG | phishing | conf 90"; Action = 'Block'; ExpirationDate = $NOW.AddDays(20) }
  $st = @{ removed = @(); reads = 0 }
  $feed = @{ domains = "domain,confidence,threat_type,first_seen`nkeep.example,90,phishing,2026-11-30`nnew.example,90,phishing,2026-11-30"
             urls = "url,confidence,threat_type,first_seen`nhttp://x.example/a,90,phishing,2026-11-30"; hashes = $GOOD_HASHES }
  $deps = @{
    HttpGet = { param($u, $h) $l = ([regex]::Match($u, '/(domains|urls|hashes)\.csv')).Groups[1].Value; [pscustomobject]@{ StatusCode = 200; Content = $feed[$l] } }.GetNewClosure()
    HttpPost = { }
    GetItems = { param($l, $a)
      $st.reads++
      if ($l -eq 'Url' -and $a -eq 'Block') { @($live.PSObject.Copy(), $keep.PSObject.Copy()) } else { @() }
      if ($st.reads -eq 6) { $live.Notes = 'IT: keep this block, incident 4411' }   # admin edits after our read
    }.GetNewClosure()
    NewItems = { }; SetItems = { }
    RemoveItems = { param($l, $ids) foreach ($i in $ids) { if ($i -eq $live.Identity -and $live.Notes -notlike "$TAG*") { $st.removed += $i } } }.GetNewClosure()
    Log = { }
  }
  $cfg = @{ FeedKey = 'k'; AppId = $APPID; Plan = 'EOP'; MinConfidence = 80; Days = 7; ExpirationDays = 30; Reserve = 0
            Max = @{ Url = 0; FileHash = 0; Sender = 0 }; IncludeSenderDomains = $false; ExtraSafetyDomains = @()
            Apply = $true; AllowMassDelete = $false; ReportHits = $false; Now = $NOW }
  [void] (Invoke-DugganUSATablSync -Config $cfg -Deps $deps)
  Assert ($st.removed.Count -eq 0) "removed an entry the customer had re-tagged as theirs: $($st.removed -join ',')"
}

Write-Host "`n$script:passed passed, $script:failed failed"
exit $script:failed
