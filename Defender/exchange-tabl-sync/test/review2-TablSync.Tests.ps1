<#
  Round-2 adversarial review of 16a13f1af (fixes for R0-R6). Each test FAILS on that commit. Both LOW.
  Run:  pwsh -NoProfile -File integrations/defender-xdr/exchange-tabl-sync/test/review2-TablSync.Tests.ps1
#>
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$ModDir = Join-Path $PSScriptRoot '..'
Import-Module (Join-Path $ModDir 'DugganUSA.TablSync.psm1') -Force

$script:passed = 0; $script:failed = 0
function It([string] $Name, [scriptblock] $Body) {
  try { & $Body; $script:passed++; Write-Host "ok - $Name" }
  catch { $script:failed++; Write-Host "not ok - $Name`n    $($_.Exception.Message)" -ForegroundColor Red }
}
function Assert([bool] $Cond, [string] $Msg) { if (-not $Cond) { throw "assertion failed: $Msg" } }

# S1 LOW: a domain that sits ABOVE a wildcard public-suffix rule is "registrable" by the PSL algorithm, but a
# TABL URL entry for it covers every unrelated registrant beneath it (*.kawasaki.jp: x.kawasaki.jp is itself
# a public suffix, so y.x.kawasaki.jp are different owners). Fix: also reject a host that has a PSL rule
# (normal or wildcard) strictly below it, unless an exception rule makes it registrable.
It 'S1 a host that is the parent of a public suffix is not written' {
  Assert (-not (Test-DugganUSARegistrableOrLonger 'kawasaki.jp')) 'kawasaki.jp parents *.kawasaki.jp suffixes; a block on it covers every city site'
}

# S2 LOW: with public_suffix_list.dat missing, every domain and named-host URL is silently dropped
# ('public-suffix'), the run reports success and is not degraded; owned entries stop being refreshed and
# expire within ExpirationDays. Fail closed is right; failing SILENT is not. Fix: abort (or degraded +
# no removals) with a clear reason when $script:PslLoaded is false.
It 'S2 a missing PSL snapshot is reported, not silent' {
  $tmp = Join-Path ([IO.Path]::GetTempPath()) "tabl-r2-$([guid]::NewGuid().ToString('N'))"
  New-Item -ItemType Directory -Path $tmp | Out-Null
  Copy-Item (Join-Path $ModDir 'DugganUSA.TablSync.psm1') $tmp
  try {
    Import-Module (Join-Path $tmp 'DugganUSA.TablSync.psm1') -Force
    $feed = @{ domains = "domain,confidence,threat_type,first_seen`nevil.example,95,phishing,2026-11-30"
               urls = "url,confidence,threat_type,first_seen`nhttp://evil.example/a,95,phishing,2026-11-30"
               hashes = "hash,type,malware_family,confidence,first_seen,source`n$('a' * 64),sha256,F,95,2026-12-01,s" }
    $deps = @{ HttpGet = { param($u, $h) $l = ([regex]::Match($u, '/(domains|urls|hashes)\.csv')).Groups[1].Value; [pscustomobject]@{ StatusCode = 200; Content = $feed[$l] } }.GetNewClosure()
               HttpPost = { }; GetItems = { @() }; NewItems = { }; SetItems = { }; RemoveItems = { }; Log = { } }
    $s = Invoke-DugganUSATablSync -Config @{ FeedKey = 'k'; AppId = 'a'; Now = [datetime]'2026-12-02' } -Deps $deps
    Assert ($s.degraded -or $s.result -match '(?i)public.suffix|psl|aborted') "silent: result='$($s.result)', degraded=$($s.degraded), Url desired=$($s.lists.Url.desired)"
  } finally {
    Import-Module (Join-Path $ModDir 'DugganUSA.TablSync.psm1') -Force
    Remove-Item -Recurse -Force $tmp
  }
}

Write-Host "`n$script:passed passed, $script:failed failed"
exit $script:failed
