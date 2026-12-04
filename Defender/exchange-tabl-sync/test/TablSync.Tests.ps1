<#
  Hermetic tests for the Exchange TABL sync. No Microsoft, no DugganUSA: every call goes to a stub.
  Run:  pwsh -NoProfile -File integrations/defender-xdr/exchange-tabl-sync/test/TablSync.Tests.ps1
  Exit code = number of failed tests. No Pester dependency (a tiny harness below).
#>
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '..' 'DugganUSA.TablSync.psm1') -Force

$script:passed = 0; $script:failed = 0
function It([string] $Name, [scriptblock] $Body) {
  try { & $Body; $script:passed++; Write-Host "ok - $Name" }
  catch { $script:failed++; Write-Host "not ok - $Name`n    $($_.Exception.Message)`n$($_.ScriptStackTrace)" -ForegroundColor Red }
}
function Assert([bool] $Cond, [string] $Msg) { if (-not $Cond) { throw "assertion failed: $Msg" } }
function AssertEq($Actual, $Expected, [string] $Msg) { if ($Actual -ne $Expected) { throw "expected [$Expected] got [$Actual]: $Msg" } }

$KEY    = 'dk_test_SECRET_0123456789'
$APPID  = '11111111-2222-3333-4444-555555555555'
$MARKER = Get-DugganUSAOwnerMarker -AppId $APPID
$TAG    = Get-DugganUSAOwnerTag -Marker $MARKER
$NOW    = [datetime]::Parse('2026-12-02T12:00:00Z').ToUniversalTime()

$DOMAINS = @"
# DugganUSA feed
domain,confidence,threat_type,source,first_seen
evil-login.example,90,phishing,research-import-acme,2026-11-30
older-evil.example,90,phishing,feed-x,2026-11-01
low-conf.example,60,phishing,feed-x,2026-11-30
login.microsoftonline.com,95,phishing,feed-x,2026-11-30
mirror.github.io,95,c2,feed-x,2026-11-30
partner-co.example,95,c2,feed-x,2026-11-30
45.156.87.91,90,scanner,edge-honeypot,2026-11-02
10.1.2.3,95,c2,feed-x,2026-11-30
bad_label.example,90,c2,feed-x,2026-11-20
*.com,95,c2,hostile-row,2026-11-30
allowed-by-customer.example,92,phishing,feed-x,2026-11-30
customer-own-block.example,92,phishing,feed-x,2026-11-30
"@
$URLS = @"
url,confidence,threat_type,source,first_seen
http://evil-login.example/a.php?x=1#frag,85,phishing,research-import-acme,2026-11-20
https://cdn.evil.example:8443/payload/,88,malware,feed-x,2026-11-25
https://docs.google.com/forms/d/abc,95,phishing,feed-x,2026-11-30
ftp://files.evil.example/x,90,malware,feed-x,2026-11-30
https://user:pass@creds.evil.example/,90,phishing,feed-x,2026-11-30
https://*.evil.example/*,95,phishing,hostile-row,2026-11-30
"@
$HASHES = @"
hash,type,malware_family,confidence,first_seen,source
$('a' * 64),sha256,TZRat,95,2026-12-01,manual-batch-tzrat
$('b' * 40),sha1,Mirai,90,2026-11-01,feed-malwarebazaar
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855,sha256,empty,95,2026-12-01,feed-x
"@

function New-Tenant {
  param([object[]] $Seed = @())
  $t = @{ Url = [System.Collections.Generic.List[object]]::new(); FileHash = [System.Collections.Generic.List[object]]::new()
          Sender = [System.Collections.Generic.List[object]]::new(); NextId = 1; Calls = [System.Collections.Generic.List[object]]::new()
          Http = [System.Collections.Generic.List[object]]::new(); Logs = [System.Collections.Generic.List[string]]::new()
          FeedStatus = @{ domains = 200; urls = 200; hashes = 200 }; FeedBody = @{ domains = $DOMAINS; urls = $URLS; hashes = $HASHES }
          FailGet = $false; GetThrowsWithKey = $false; FullAt = 0 }
  foreach ($e in $Seed) { $t[$e.List].Add($e.Entry) }
  return $t
}
function New-Entry([string] $Value, [string] $Notes, [string] $Action = 'Block', $Expiration = $null, $LastUsed = $null) {
  [pscustomobject]@{ Identity = "seed-$([guid]::NewGuid().ToString('N').Substring(0,8))"; Value = $Value; Notes = $Notes; Action = $Action
                     ExpirationDate = $Expiration; LastUsedDate = $LastUsed }
}

function New-Deps($T) {
  @{
    HttpGet = {
      param($uri, $headers)
      $T.Http.Add(@{ Method = 'GET'; Uri = $uri; Headers = $headers })
      if ($T.GetThrowsWithKey) { throw "connection reset while sending Authorization: Bearer $KEY" }
      $lane = ([regex]::Match($uri, '/(domains|urls|hashes)\.csv')).Groups[1].Value
      return [pscustomobject]@{ StatusCode = $T.FeedStatus[$lane]; Content = $T.FeedBody[$lane] }
    }.GetNewClosure()
    HttpPost = {
      param($uri, $headers, $json)
      $T.Http.Add(@{ Method = 'POST'; Uri = $uri; Headers = $headers; Body = $json })
      return [pscustomobject]@{ StatusCode = 200; Content = '{"success":true}' }
    }.GetNewClosure()
    GetItems = {
      param($listType, $action)
      $T.Calls.Add("Get $listType $action")
      if ($T.FailGet) { throw 'The remote server returned an error: (500)' }
      return @($T[$listType] | Where-Object { $_.Action -eq $action })
    }.GetNewClosure()
    NewItems = {
      param($listType, $entries, $expiration, $notes)
      $T.Calls.Add("New $listType $($entries.Count)")
      foreach ($v in $entries) {
        if ($T.FullAt -gt 0 -and @($T[$listType] | Where-Object { $_.Action -eq 'Block' }).Count -ge $T.FullAt) { throw 'List is full' }
        $T[$listType].Add([pscustomobject]@{ Identity = "id-$($T.NextId)"; Value = $v; Notes = $notes; Action = 'Block'; ExpirationDate = $expiration; LastUsedDate = $null })
        $T.NextId++
      }
    }.GetNewClosure()
    SetItems = {
      param($listType, $ids, $expiration)
      $T.Calls.Add("Set $listType $($ids -join ',')")
      foreach ($e in $T[$listType]) { if ($ids -contains $e.Identity) { $e.ExpirationDate = $expiration } }
    }.GetNewClosure()
    RemoveItems = {
      param($listType, $ids)
      $T.Calls.Add("Remove $listType $($ids -join ',')")
      $keep = @($T[$listType] | Where-Object { $ids -notcontains $_.Identity })
      $T[$listType].Clear(); foreach ($e in $keep) { $T[$listType].Add($e) }
    }.GetNewClosure()
    Log = { param($m) $T.Logs.Add([string] $m) }.GetNewClosure()
  }
}

function New-Config([hashtable] $Over = @{}) {
  $c = @{ FeedKey = $KEY; AppId = $APPID; Plan = 'EOP'; MinConfidence = 80; Days = 7; ExpirationDays = 30; Reserve = 0
          Max = @{ Url = 0; FileHash = 0; Sender = 0 }; IncludeSenderDomains = $false; ExtraSafetyDomains = @('partner-co.example')
          Apply = $false; AllowMassDelete = $false; ReportHits = $false; HitLookbackHours = 26; HitMax = 500; Now = $NOW }
  foreach ($k in $Over.Keys) { $c[$k] = $Over[$k] }
  return $c
}
function Values($T, $List) { @($T[$List] | Where-Object { $_.Action -eq 'Block' } | ForEach-Object { $_.Value }) }

# ------------------------------------------------------------------ normalization and safety
It 'URL normalization: scheme, fragment and port are dropped; credentials, wildcards, non-http rejected' {
  AssertEq (ConvertTo-DugganUSATablUrl 'http://Evil-Login.example/a.php#f').Value 'evil-login.example/a.php' 'basic'
  AssertEq (ConvertTo-DugganUSATablUrl 'https://cdn.evil.example:8443/payload/').Value 'cdn.evil.example/payload' 'port + trailing slash'
  AssertEq (ConvertTo-DugganUSATablUrl 'ftp://x.example/a').Reason 'invalid' 'ftp'
  AssertEq (ConvertTo-DugganUSATablUrl 'https://u:p@x.example/').Reason 'invalid' 'userinfo'
  AssertEq (ConvertTo-DugganUSATablUrl '*.com/*').Reason 'invalid' 'wildcard'
  AssertEq (ConvertTo-DugganUSATablUrl '~contoso.com').Reason 'invalid' 'tilde'
  AssertEq (ConvertTo-DugganUSATablUrl 'http://10.0.0.5/x').Reason 'private-ip' 'private IP'
  AssertEq (ConvertTo-DugganUSATablUrl ('http://x.example/' + ('a' * 260))).Reason 'too-long' '250 char cap'
}

It 'safety list matches the domain itself and every subdomain, not lookalikes' {
  $s = New-DugganUSASafetySet -Extra @('Contoso.com')
  Assert (Test-DugganUSASafetyListed 'microsoft.com' $s) 'microsoft.com'
  Assert (Test-DugganUSASafetyListed 'login.microsoftonline.com' $s) 'subdomain'
  Assert (Test-DugganUSASafetyListed 'mail.contoso.com' $s) 'customer extra'
  Assert (Test-DugganUSASafetyListed 'www.dugganusa.com' $s) 'our own domain'
  Assert (-not (Test-DugganUSASafetyListed 'microsoft.com.evil.example' $s)) 'suffix trick'
  Assert (-not (Test-DugganUSASafetyListed 'notmicrosoft.com' $s)) 'lookalike'
}

It 'desired set: floor, safety-list deny, hostile wildcard rows, private IPs and non-SHA256 never make it' {
  $lanes = @{ domains = (ConvertFrom-DugganUSACsv $DOMAINS).Rows; urls = (ConvertFrom-DugganUSACsv $URLS).Rows; hashes = (ConvertFrom-DugganUSACsv $HASHES).Rows }
  $w = Get-DugganUSADesired -Lanes $lanes -MinConfidence 80 -SafetySet (New-DugganUSASafetySet -Extra @('partner-co.example'))
  $url = @($w.Ranked.Url | ForEach-Object { $_.Value })
  foreach ($bad in 'login.microsoftonline.com', 'mirror.github.io', 'docs.google.com/forms/d/abc', 'partner-co.example', 'low-conf.example', '10.1.2.3') {
    Assert ($url -notcontains $bad) "should not want $bad"
  }
  Assert (-not ($url | Where-Object { $_ -match '[*~]' })) 'no wildcard ever'
  Assert ($url -contains 'evil-login.example') 'domain into URL list'
  Assert ($url -contains '45.156.87.91') 'public IP literal kept'
  $h = @($w.Ranked.FileHash | ForEach-Object { $_.Value })
  AssertEq $h.Count 1 'only the real SHA-256; SHA-1 and the empty-file hash are skipped'
  Assert ($w.Skipped['safety-list'] -ge 5) "safety skips counted ($($w.Skipped['safety-list']))"
  AssertEq @($w.Ranked.Sender).Count 0 'Sender list stays empty unless -IncludeSenderDomains'
}

It 'ranking is confidence first, then most recent' {
  $lanes = @{ domains = (ConvertFrom-DugganUSACsv $DOMAINS).Rows }
  $w = Get-DugganUSADesired -Lanes $lanes -MinConfidence 80 -SafetySet (New-DugganUSASafetySet)
  $vals = @($w.Ranked.Url | ForEach-Object { $_.Value })
  Assert ([array]::IndexOf($vals, 'evil-login.example') -lt [array]::IndexOf($vals, 'older-evil.example')) 'same confidence: newer first'
  Assert ([array]::IndexOf($vals, 'allowed-by-customer.example') -lt [array]::IndexOf($vals, 'evil-login.example')) 'higher confidence first'
}

# ------------------------------------------------------------------ end to end
It 'dry run writes nothing and uses exactly 3 feed queries' {
  $t = New-Tenant; $s = Invoke-DugganUSATablSync -Config (New-Config) -Deps (New-Deps $t)
  AssertEq $s.mode 'dry-run' 'mode'
  AssertEq @($t.Calls | Where-Object { $_ -notlike 'Get *' }).Count 0 'no writes'
  AssertEq $s.feedQueries 3 'Free key: 3 of 10 daily queries'
  Assert ($s.lists.Url.toAdd -gt 0) 'plan shows adds'
}

It 'owned-only: the customer''s own entries, a lookalike note and another install''s entries are never touched' {
  $own   = New-Entry 'their-own-block.example' 'blocked by IT after phishing' 'Block'
  $look  = New-Entry 'lookalike.example' 'DugganUSA: copied by hand' 'Block'
  $other = New-Entry 'other-install.example' 'DugganUSA: feed-sync deadbeef | phishing | conf 90' 'Block'
  $ours  = New-Entry 'stale-ours.example' "$TAG | phishing | conf 90" 'Block' $NOW.AddDays(20)
  $mine2 = New-Entry 'still-listed.example' "$TAG | phishing | conf 90" 'Block' $NOW.AddDays(20)
  $t = New-Tenant -Seed @(@{ List = 'Url'; Entry = $own }, @{ List = 'Url'; Entry = $look }, @{ List = 'Url'; Entry = $other },
                          @{ List = 'Url'; Entry = $ours }, @{ List = 'Url'; Entry = $mine2 })
  $t.FeedBody.domains = $DOMAINS + "`nstill-listed.example,90,phishing,feed-x,2026-11-30"
  $s = Invoke-DugganUSATablSync -Config (New-Config @{ Apply = $true; AllowMassDelete = $true }) -Deps (New-Deps $t)
  $vals = Values $t 'Url'
  foreach ($v in 'their-own-block.example', 'lookalike.example', 'other-install.example') { Assert ($vals -contains $v) "$v must survive" }
  Assert ($vals -notcontains 'stale-ours.example') 'our stale entry removed'
  $removes = @($t.Calls | Where-Object { $_ -like 'Remove *' })
  AssertEq $removes.Count 1 'one remove call'
  Assert ($removes[0] -like "*$($ours.Identity)*") 'only our id'
  foreach ($e in $own, $look, $other) { Assert (-not ($t.Calls | Where-Object { $_ -like "*$($e.Identity)*" })) "no call names $($e.Value)" }
  AssertEq $s.lists.Url.yourEntries 3 'three entries are not ours'
}

It 'a value the customer allowed or already blocks is left to them' {
  $allow = New-Entry 'allowed-by-customer.example' 'false positive, our vendor' 'Allow'
  $block = New-Entry 'customer-own-block.example' 'ours from 2025' 'Block'
  $t = New-Tenant -Seed @(@{ List = 'Url'; Entry = $allow }, @{ List = 'Url'; Entry = $block })
  $s = Invoke-DugganUSATablSync -Config (New-Config @{ Apply = $true }) -Deps (New-Deps $t)
  $blocks = @($t.Url | Where-Object { $_.Action -eq 'Block' -and $_.Value -eq 'allowed-by-customer.example' })
  AssertEq $blocks.Count 0 'no block over a customer allow (block would win in TABL)'
  AssertEq @($t.Url | Where-Object { $_.Value -eq 'customer-own-block.example' }).Count 1 'no duplicate of their block'
  AssertEq $s.lists.Url.skipped['you-allowed-it'] 1 'reported'
  AssertEq $s.lists.Url.skipped['you-already-block-it'] 1 'reported'
}

It 'fail closed: one failed lane = nothing removed anywhere, adds still capped by free slots' {
  $ours = New-Entry 'stale-ours.example' "$TAG | phishing | conf 90" 'Block' $NOW.AddDays(20)
  $h    = New-Entry ('c' * 64) "$TAG | malware | conf 90" 'Block' $NOW.AddDays(20)
  $t = New-Tenant -Seed @(@{ List = 'Url'; Entry = $ours }, @{ List = 'FileHash'; Entry = $h })
  $t.FeedStatus.urls = 503
  $s = Invoke-DugganUSATablSync -Config (New-Config @{ Apply = $true; AllowMassDelete = $true }) -Deps (New-Deps $t)
  Assert $s.degraded 'degraded flagged'
  AssertEq @($t.Calls | Where-Object { $_ -like 'Remove *' }).Count 0 'no removals in any list'
  Assert ((Values $t 'Url') -contains 'stale-ours.example') 'stale entry kept'
  Assert ((Values $t 'FileHash') -contains ('c' * 64)) 'hash list untouched too'
  Assert ($s.result -match 'DEGRADED') 'result says so'
  Assert ($s.feedFailures[0] -match 'urls=HTTP 503') 'failure named'
}

It 'fail closed: a lane that announces truncation, an empty lane, or wrong columns counts as failed' {
  foreach ($body in "# ERROR: result truncated`ndomain,confidence`nx.example,90", "domain,confidence`n", "foo,bar`n1,2") {
    $t = New-Tenant -Seed @(@{ List = 'Url'; Entry = (New-Entry 'stale-ours.example' "$TAG | x | conf 90" 'Block' $NOW.AddDays(20)) })
    $t.FeedBody.domains = $body
    $s = Invoke-DugganUSATablSync -Config (New-Config @{ Apply = $true; AllowMassDelete = $true }) -Deps (New-Deps $t)
    Assert $s.degraded "degraded for: $body"
    AssertEq @($t.Calls | Where-Object { $_ -like 'Remove *' }).Count 0 "no removal for: $body"
  }
}

It 'fail closed: all lanes down = Exchange never touched; a TABL read failure = nothing written' {
  $t = New-Tenant; $t.FeedStatus.domains = 401; $t.FeedStatus.urls = 401; $t.FeedStatus.hashes = 401
  $s = Invoke-DugganUSATablSync -Config (New-Config @{ Apply = $true }) -Deps (New-Deps $t)
  Assert ($s.result -like 'aborted*') 'aborted'
  AssertEq $t.Calls.Count 0 'no Exchange call at all'
  $t2 = New-Tenant; $t2.FailGet = $true
  $s2 = Invoke-DugganUSATablSync -Config (New-Config @{ Apply = $true }) -Deps (New-Deps $t2)
  Assert ($s2.result -like 'aborted*') 'aborted on read failure'
  AssertEq @($t2.Calls | Where-Object { $_ -notlike 'Get *' }).Count 0 'no write after a failed read'
}

It 'mass-delete guard: more than half of our entries vanishing is refused without -AllowMassDelete' {
  $seed = 1..6 | ForEach-Object { @{ List = 'Url'; Entry = (New-Entry "gone$_.example" "$TAG | x | conf 90" 'Block' $NOW.AddDays(20)) } }
  $t = New-Tenant -Seed $seed
  $s = Invoke-DugganUSATablSync -Config (New-Config @{ Apply = $true }) -Deps (New-Deps $t)
  AssertEq @($t.Calls | Where-Object { $_ -like 'Remove *' }).Count 0 'refused'
  Assert (($s.lists.Url.notes -join ' ') -match 'AllowMassDelete') 'explains how'
}

It 'capacity: the plan cap minus the customer''s own entries minus the reserve; the rest is reported' {
  $seed = 1..495 | ForEach-Object { @{ List = 'Url'; Entry = (New-Entry "theirs$_.example" 'IT block' 'Block') } }
  $t = New-Tenant -Seed $seed
  $s = Invoke-DugganUSATablSync -Config (New-Config @{ Apply = $true; Reserve = 2 }) -Deps (New-Deps $t)
  AssertEq $s.lists.Url.budget 3 '500 - 495 - 2'
  AssertEq $s.lists.Url.added 3 'only 3 added'
  Assert ($s.lists.Url.skipped['over-capacity'] -gt 0) 'over-capacity reported'
  AssertEq @($t.Url | Where-Object { $_.Action -eq 'Block' }).Count 498 'never exceeds cap minus reserve'
  $ranked = @($s.lists.Url.sampleAdds)
  AssertEq $ranked[0] 'allowed-by-customer.example' 'highest confidence first (no allow entry in this tenant)'
}

It 'plan caps: MDOP2 raises the cap to 10,000 and a -Max above the plan is clamped' {
  $t = New-Tenant
  $s = Invoke-DugganUSATablSync -Config (New-Config @{ Plan = 'MDOP2'; Max = @{ Url = 50000; FileHash = 0; Sender = 0 } }) -Deps (New-Deps $t)
  AssertEq $s.lists.Url.cap 10000 'MDOP2 cap'
  AssertEq $s.lists.Url.budget 10000 'clamped to the plan'
  $t2 = New-Tenant
  $s2 = Invoke-DugganUSATablSync -Config (New-Config) -Deps (New-Deps $t2)
  AssertEq $s2.lists.FileHash.cap 500 'EOP cap'
}

It 'Microsoft "List is full" stops the list instead of grinding' {
  $t = New-Tenant; $t.FullAt = 2
  $s = Invoke-DugganUSATablSync -Config (New-Config @{ Apply = $true }) -Deps (New-Deps $t)
  Assert (($s.lists.Url.notes -join ' ') -match 'full') 'reported'
  AssertEq @($t.Url | Where-Object { $_.Action -eq 'Block' }).Count 2 'stopped at 2'
}

It 'apply writes Block entries with expiry and DugganUSA notes; reads back; second run is a no-op' {
  $t = New-Tenant
  $s = Invoke-DugganUSATablSync -Config (New-Config @{ Apply = $true }) -Deps (New-Deps $t)
  foreach ($e in $t.Url) {
    Assert $e.Notes.StartsWith('DugganUSA:') 'notes prefix'
    Assert (Test-DugganUSAOwnedEntry -Entry $e -Marker $MARKER) 'owned'
    AssertEq ([datetime] $e.ExpirationDate) $NOW.AddDays(30) 'expiry'
  }
  AssertEq $s.lists.Url.ownedAfter $s.lists.Url.added 'read back matches'
  AssertEq $s.lists.Url.addedButNotFound 0 'nothing missing'
  $t.Calls.Clear()
  $s2 = Invoke-DugganUSATablSync -Config (New-Config @{ Apply = $true; Now = $NOW.AddHours(1) }) -Deps (New-Deps $t)
  AssertEq @($t.Calls | Where-Object { $_ -notlike 'Get *' }).Count 0 'idempotent'
}

It 'expiry refresh touches only our entries that are still listed and near expiry' {
  $near = New-Entry 'evil-login.example' "$TAG | phishing | conf 90" 'Block' $NOW.AddDays(3)
  $t = New-Tenant -Seed @(@{ List = 'Url'; Entry = $near })
  $s = Invoke-DugganUSATablSync -Config (New-Config @{ Apply = $true }) -Deps (New-Deps $t)
  AssertEq $s.lists.Url.refreshed 1 'refreshed'
  AssertEq ([datetime] $near.ExpirationDate) $NOW.AddDays(30) 'extended'
}

It '-IncludeSenderDomains is opt-in; turning it off removes only our sender entries (with the guard)' {
  $t = New-Tenant
  $s = Invoke-DugganUSATablSync -Config (New-Config @{ Apply = $true; IncludeSenderDomains = $true }) -Deps (New-Deps $t)
  Assert ($s.lists.Sender.added -gt 0) 'senders added when opted in'
  Assert (-not ((Values $t 'Sender') | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })) 'no IP as a sender'
  $t.Sender.Add((New-Entry 'their-sender.example' 'IT' 'Block'))
  $s2 = Invoke-DugganUSATablSync -Config (New-Config @{ Apply = $true; AllowMassDelete = $true }) -Deps (New-Deps $t)
  AssertEq @(Values $t 'Sender').Count 1 'only the customer sender entry is left'
}

# ------------------------------------------------------------------ review fixes (R1, R2, R4)
It 'R1: public suffixes (ICANN and private) are never written; a registrable domain under one is' {
  foreach ($bad in 'co.uk', 'com.au', 'gov.uk', 'github.io', 'b.ck') { AssertEq (ConvertTo-DugganUSATablDomain $bad).Reason 'public-suffix' $bad }
  AssertEq (ConvertTo-DugganUSATablDomain 'evil.co.uk').Value 'evil.co.uk' 'eTLD+1 kept'
  AssertEq (ConvertTo-DugganUSATablUrl 'https://com.br/x').Reason 'public-suffix' 'URL on a suffix host'
  AssertEq (Get-DugganUSAPublicSuffix 'www.ck') 'ck' 'exception rule'
  AssertEq (Get-DugganUSAPublicSuffix 'a.b.ck') 'b.ck' 'wildcard rule'
  Assert (-not (Test-DugganUSARegistrableOrLonger 'kawasaki.jp')) 'parent of *.kawasaki.jp suffixes (S1)'
  Assert (Test-DugganUSARegistrableOrLonger 'city.kawasaki.jp') 'exception rule makes it registrable'
  Assert (Test-DugganUSARegistrableOrLonger 'evil.example') 'ordinary domain still passes'
}

It 'R2: a URL never widens: query URLs are skipped, a URL row never becomes a bare host' {
  AssertEq (ConvertTo-DugganUSATablUrl 'http://bakery-legit.example/?p=1337').Reason 'query-would-widen' 'query'
  AssertEq (ConvertTo-DugganUSATablUrl 'https://evil.example/login.php?id=1').Reason 'query-would-widen' 'query on a file'
  AssertEq (ConvertTo-DugganUSATablUrl 'https://evil.example/').Reason 'url-would-widen' 'bare host from a URL row'
  AssertEq (ConvertTo-DugganUSATablUrl 'https://evil.example').Reason 'url-would-widen' 'no path'
}

It 'R4: a customer allow covers its subdomains and paths, wildcard forms included, and a parent block over it' {
  $rules = @(ConvertTo-DugganUSAAllowRule 'partner.example'; ConvertTo-DugganUSAAllowRule '*.vendor.example'; ConvertTo-DugganUSAAllowRule '~shop.example/cart/*')
  foreach ($v in 'login.partner.example', 'partner.example/invoice', 'cdn.vendor.example', 'shop.example/cart/x') { Assert (Test-DugganUSAAllowCovers $v $rules) "$v covered" }
  Assert (Test-DugganUSAAllowCovers 'example' @(ConvertTo-DugganUSAAllowRule 'login.example')) 'bare-host block over an allowed subdomain'
  Assert (-not (Test-DugganUSAAllowCovers 'partner.example.evil.example' $rules)) 'suffix trick not covered'
  Assert (-not (Test-DugganUSAAllowCovers 'shop.example/checkout' $rules)) 'other path not covered'
}

# ------------------------------------------------------------------ the REAL entry script, end to end (R0, R5)
function Invoke-RealSync([string[]] $ScriptArgs, [string] $AcceptedDomains = '') {
  $root = Join-Path ([IO.Path]::GetTempPath()) "tabl-e2e-$([guid]::NewGuid().ToString('N'))"
  $mod = Join-Path $root 'ExchangeOnlineManagement'; New-Item -ItemType Directory -Path $mod -Force | Out-Null
  $log = Join-Path $root 'calls.txt'
  $accepted = if ($AcceptedDomains) { "function Get-AcceptedDomain { param(`$ErrorAction) '$AcceptedDomains'.Split(',') | ForEach-Object { [pscustomobject]@{ DomainName = `$_ } } }" } else { '' }
  # A stand-in ExchangeOnlineManagement module (TABL cmdlets + optional Get-AcceptedDomain) that also stubs
  # Invoke-WebRequest, so the real Sync-DugganUSATabl.ps1 runs with no network at all.
  @"
`$script:store = @{ Url = @(); FileHash = @(); Sender = @() }
function Connect-ExchangeOnline { param([Parameter(ValueFromRemainingArguments)]`$a) }
function Disconnect-ExchangeOnline { param([Parameter(ValueFromRemainingArguments)]`$a) }
$accepted
function Get-TenantAllowBlockListItems { param(`$ListType, [switch]`$Block, [switch]`$Allow, `$ErrorAction) if (`$Block) { `$script:store[`$ListType] } else { @() } }
function New-TenantAllowBlockListItems { param(`$ListType, [switch]`$Block, `$Entries, `$ExpirationDate, `$Notes, `$ErrorAction)
  foreach (`$e in `$Entries) { `$script:store[`$ListType] += [pscustomobject]@{ Identity = [guid]::NewGuid().ToString(); Value = `$e; Notes = `$Notes; Action = 'Block'; ExpirationDate = `$ExpirationDate } }
  Add-Content -LiteralPath '$log' ("New `$ListType " + (`$Entries -join ',')) }
function Set-TenantAllowBlockListItems { param([Parameter(ValueFromRemainingArguments)]`$a) Add-Content -LiteralPath '$log' 'Set' }
function Remove-TenantAllowBlockListItems { param([Parameter(ValueFromRemainingArguments)]`$a) Add-Content -LiteralPath '$log' 'Remove' }
function Invoke-WebRequest {
  param(`$Uri, `$Headers, `$Method, `$Body, [switch]`$SkipHttpErrorCheck, `$TimeoutSec, `$MaximumRedirection)
  Add-Content -LiteralPath '$log' ("HTTP `$Method `$Uri")
  `$c = if (`$Uri -match 'domains') { "domain,confidence,threat_type,first_seen``nyourco.example,95,phishing,2026-11-30``nevil.example,95,phishing,2026-11-30" }
        elseif (`$Uri -match 'urls') { "url,confidence,threat_type,first_seen``nhttp://evil.example/a,95,phishing,2026-11-30" }
        else { "hash,type,malware_family,confidence,first_seen,source``n$('a' * 64),sha256,Fam,95,2026-12-01,src" }
  [pscustomobject]@{ StatusCode = 200; Content = `$c }
}
Export-ModuleMember -Function *
"@ | Set-Content -LiteralPath (Join-Path $mod 'ExchangeOnlineManagement.psm1')
  $sync = Join-Path $PSScriptRoot '..' 'Sync-DugganUSATabl.ps1'
  $env:DUGGANUSA_API_KEY = $KEY
  $oldPath = $env:PSModulePath; $env:PSModulePath = "$root$([IO.Path]::PathSeparator)$oldPath"
  try {
    $all = @('-NoProfile', '-File', $sync, '-Organization', 'yourco.onmicrosoft.com', '-AppId', $APPID, '-CertificateThumbprint', 'ABC') + $ScriptArgs
    $out = (& pwsh @all *>&1 | Out-String); $code = $LASTEXITCODE
  } finally { $env:PSModulePath = $oldPath; Remove-Item Env:DUGGANUSA_API_KEY -ErrorAction SilentlyContinue }
  $calls = @(if (Test-Path $log) { Get-Content $log })
  Remove-Item -Recurse -Force $root
  return @{ Out = $out; Code = $code; Calls = $calls }
}

It 'R0: the real Sync-DugganUSATabl.ps1 completes a dry run (3 GETs, no writes, key not printed)' {
  $r = Invoke-RealSync @('-ProtectedDomains', 'yourco.example')
  AssertEq $r.Code 0 "exit code; output: $($r.Out)"
  Assert ($r.Out -match 'dry-run: nothing written') 'dry-run result'
  AssertEq @($r.Calls | Where-Object { $_ -like 'HTTP GET *' }).Count 3 'three feed queries'
  AssertEq @($r.Calls | Where-Object { $_ -notlike 'HTTP *' }).Count 0 'no Exchange writes'
  Assert (-not $r.Out.Contains($KEY)) 'key printed'
}

It 'R0/R5: the real script applies with accepted domains readable, and never blocks them' {
  $r = Invoke-RealSync @('-Apply') 'yourco.example'
  AssertEq $r.Code 0 "exit code; output: $($r.Out)"
  $news = @($r.Calls | Where-Object { $_ -like 'New *' })
  Assert (@($news | Where-Object { $_ -match 'evil\.example' }).Count -gt 0) "feed entries written: $($r.Calls -join ' / ')"
  AssertEq @($news | Where-Object { $_ -match 'yourco\.example' }).Count 0 'accepted domain blocked'
}

It 'R5: the real script refuses -Apply when accepted domains are unreadable and -ProtectedDomains is empty' {
  $r = Invoke-RealSync @('-Apply')
  Assert ($r.Out -match 'refusing -Apply') 'refusal message'
  AssertEq @($r.Calls | Where-Object { $_ -like 'New *' -or $_ -eq 'Remove' -or $_ -eq 'Set' }).Count 0 'nothing written'
  Assert ($r.Code -ne 0) 'non-zero exit'
}

# ------------------------------------------------------------------ the key
It 'the key travels only in the Authorization header, never in a URL' {
  $t = New-Tenant
  Invoke-DugganUSATablSync -Config (New-Config @{ Apply = $true; ReportHits = $true }) -Deps (New-Deps $t) | Out-Null
  Assert ($t.Http.Count -ge 3) 'calls made'
  foreach ($c in $t.Http) {
    Assert (-not $c.Uri.Contains($KEY)) "key in URL $($c.Uri)"
    Assert ($c.Uri -notmatch '(?i)api_key|apikey|token=') "key-like query in $($c.Uri)"
    Assert ($c.Uri.StartsWith('https://analytics.dugganusa.com/')) 'only our host'
    AssertEq $c.Headers.Authorization "Bearer $KEY" 'header'
  }
}

It 'the key never appears in logs, errors or the summary, even when an error message contains it' {
  $t = New-Tenant; $t.GetThrowsWithKey = $true
  $s = Invoke-DugganUSATablSync -Config (New-Config) -Deps (New-Deps $t)
  $all = ($t.Logs -join "`n") + ($s | ConvertTo-Json -Depth 8)
  Assert (-not $all.Contains($KEY)) 'key leaked'
  Assert ($all.Contains('[redacted]')) 'redaction happened'
}

It 'the scripts take no key on the command line and never build a key into a URL' {
  $dir = Join-Path $PSScriptRoot '..'
  foreach ($f in 'Sync-DugganUSATabl.ps1', 'Setup-DugganUSATablApp.ps1') {
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $dir $f), [ref] $null, [ref] $null)
    $names = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
    foreach ($n in $names) { Assert ($n -notmatch '^(ApiKey|Key|FeedKey|Token|Secret|ClientSecret|Password|CertificatePassword)$') "$f has parameter -$n" }
  }
  foreach ($f in Get-ChildItem $dir -Filter '*.ps*1') { Assert (-not ((Get-Content -Raw $f.FullName) -match 'api_key=')) "$($f.Name) builds api_key=" }
}

# ------------------------------------------------------------------ hit reporting
It 'hit reporting is off by default and sends nothing' {
  $used = New-Entry 'evil-login.example' "$TAG | phishing | conf 90" 'Block' $NOW.AddDays(20) $NOW.AddHours(-2)
  $t = New-Tenant -Seed @(@{ List = 'Url'; Entry = $used })
  Invoke-DugganUSATablSync -Config (New-Config @{ Apply = $true }) -Deps (New-Deps $t) | Out-Null
  AssertEq @($t.Http | Where-Object { $_.Method -eq 'POST' }).Count 0 'no POST'
}

It 'hit reporting sends only our used entries, only whitelisted fields, never tenant data' {
  $used   = New-Entry 'evil-login.example' "$TAG | phishing | conf 90" 'Block' $NOW.AddDays(20) $NOW.AddHours(-2)
  $old    = New-Entry 'older-evil.example' "$TAG | phishing | conf 90" 'Block' $NOW.AddDays(20) $NOW.AddDays(-5)
  $theirs = New-Entry 'their-own-block.example' 'IT: ceo@contoso.com reported it' 'Block' $null $NOW.AddHours(-1)
  $t = New-Tenant -Seed @(@{ List = 'Url'; Entry = $used }, @{ List = 'Url'; Entry = $old }, @{ List = 'Url'; Entry = $theirs })
  $s = Invoke-DugganUSATablSync -Config (New-Config @{ Apply = $true; ReportHits = $true }) -Deps (New-Deps $t)
  $posts = @($t.Http | Where-Object { $_.Method -eq 'POST' })
  AssertEq $posts.Count 1 'one batched POST'
  AssertEq $posts[0].Uri 'https://analytics.dugganusa.com/api/v1/feed/hit' 'fixed endpoint, no query string'
  $body = $posts[0].Body | ConvertFrom-Json -AsHashtable
  AssertEq (@($body.Keys | Sort-Object) -join ',') 'consumer_kind,hits' 'body fields'
  AssertEq $body.consumer_kind 'exchange' 'consumer kind'
  AssertEq @($body.hits).Count 1 'only the recent, owned hit'
  $hit = $body.hits[0]
  AssertEq (@($hit.Keys | Sort-Object) -join ',') 'action,count,direction,event_id,indicator,ts' 'hit fields'
  AssertEq $hit.indicator 'evil-login.example' 'value'
  AssertEq $hit.action 'blocked' 'action'
  $banned = 'src_ip', 'source_ip', 'srcip', 'victim', 'victim_ip', 'asset', 'target', 'internal_ip', 'host', 'dst', 'dest',
            'destination', 'client_ip', 'user', 'username', 'email'
  foreach ($b in $banned) { Assert (-not $posts[0].Body.ToLower().Contains("`"$b`"")) "banned field $b" }
  Assert (-not $posts[0].Body.Contains('contoso')) 'no tenant text'
  Assert (-not $posts[0].Body.Contains('their-own-block')) 'customer entry never reported'
  Assert $s.hits.sent 'sent'
}

It 'the hit gate refuses a body with a foreign field or a value we do not own' {
  $owned = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal); [void] $owned.Add('evil.example')
  $ok = [ordered]@{ consumer_kind = 'exchange'; hits = @([ordered]@{ indicator = 'evil.example'; action = 'blocked'; direction = 'inbound'; count = 1; ts = 1; event_id = 'x' }) }
  Assert-DugganUSAHitBody -Body $ok -OwnedValues $owned
  $threw = 0
  foreach ($bad in @(
      [ordered]@{ consumer_kind = 'exchange'; hits = @([ordered]@{ indicator = 'evil.example'; action = 'blocked'; direction = 'inbound'; user = 'bob' }) },
      [ordered]@{ consumer_kind = 'exchange'; hits = @([ordered]@{ indicator = '10.0.0.5'; action = 'blocked'; direction = 'inbound' }) },
      [ordered]@{ consumer_kind = 'exchange'; zone = 'contoso.com'; hits = @() })) {
    try { Assert-DugganUSAHitBody -Body $bad -OwnedValues $owned } catch { $threw++ }
  }
  AssertEq $threw 3 'all three refused'
}

It 'a dry run with -ReportHits shows what would be sent and sends nothing' {
  $used = New-Entry 'evil-login.example' "$TAG | phishing | conf 90" 'Block' $NOW.AddDays(20) $NOW.AddHours(-2)
  $t = New-Tenant -Seed @(@{ List = 'Url'; Entry = $used })
  $s = Invoke-DugganUSATablSync -Config (New-Config @{ ReportHits = $true }) -Deps (New-Deps $t)
  AssertEq @($t.Http | Where-Object { $_.Method -eq 'POST' }).Count 0 'no POST'
  AssertEq $s.hits.wouldSend[0] 'evil-login.example' 'preview'
}

Write-Host ''
Write-Host "$($script:passed) passed, $($script:failed) failed"
exit $script:failed
