<#
.SYNOPSIS
  DugganUSA feed -> your Exchange Online Tenant Allow/Block List. Works with plain Exchange Online
  Protection: no Sentinel, no Defender for Endpoint, no Defender for Office 365 needed.

.DESCRIPTION
  DRY RUN BY DEFAULT. Nothing is written unless you pass -Apply.

  Each run pulls three DugganUSA lists (domains, URLs, SHA-256 hashes: 3 of the Free key's 10 daily
  queries), keeps the highest-confidence, most recent entries that fit your plan's Tenant Allow/Block
  List capacity, and reconciles ONLY the entries this tool created (Notes start with
  "DugganUSA: feed-sync <marker>"). Your own entries are never modified or removed.

  The DugganUSA key is read from the environment (DUGGANUSA_API_KEY), PowerShell SecretStore or Azure
  Key Vault. It is never a parameter of this script, never in a URL, and is redacted from all output.

.EXAMPLE
  $env:DUGGANUSA_API_KEY = '<from your secret store>'          # or -KeySource SecretStore / KeyVault
  ./Sync-DugganUSATabl.ps1 -Organization contoso.onmicrosoft.com -AppId <app id> -CertificateThumbprint <thumb>
  ./Sync-DugganUSATabl.ps1 -Organization contoso.onmicrosoft.com -AppId <app id> -CertificateThumbprint <thumb> -Apply

.NOTES
  Requires PowerShell 7+ and ExchangeOnlineManagement 3.x. Permissions: see Setup-DugganUSATablApp.ps1
  and README.md ("Mail: Tenant Allow/Block List sync").
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [string] $Organization,          # your primary *.onmicrosoft.com domain
  [Parameter(Mandatory)] [string] $AppId,                 # the app registration's Application (client) ID

  # Certificate: one of these two.
  [string] $CertificateThumbprint,                        # Windows: cert in CurrentUser\My
  [string] $CertificateKeyVaultName,                      # Key Vault holding the PFX (any OS; Az.KeyVault)
  [string] $CertificateName = 'DugganUSA-TablSync-Cert',

  # Where the DugganUSA key lives (the key itself is never passed in).
  [ValidateSet('Env', 'SecretStore', 'KeyVault')] [string] $KeySource = 'Env',
  [string] $KeySecretName = 'DugganUSA-API-Key',
  [string] $KeyVaultName,

  [ValidateSet('EOP', 'MDOP1', 'MDOP2')] [string] $Plan = 'EOP',
  [ValidateRange(0, 95)] [int] $MinConfidence = 80,
  [ValidateRange(1, 30)] [int] $Days = 7,
  [ValidateRange(1, 90)] [int] $ExpirationDays = 30,
  [ValidateRange(0, 5000)] [int] $Reserve = 25,           # slots left free for your own entries
  [int] $MaxUrl = 0, [int] $MaxFileHash = 0, [int] $MaxSender = 0,   # 0 = the plan's cap

  [switch] $IncludeSenderDomains,                         # also block mail FROM (and TO) feed domains
  [string[]] $ProtectedDomains = @(),                     # your own domains and partners: never blocked
  [string] $SafetyListPath,                               # optional file, one domain per line
  [switch] $AllowMassDelete,
  [switch] $ReportHits,                                   # opt-in: tell DugganUSA which of its entries fired
  [ValidateRange(1, 168)] [int] $HitLookbackHours = 26,
  [switch] $Apply
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'DugganUSA.TablSync.psm1') -Force

function Get-DugganUSAKey {
  switch ($KeySource) {
    'Env' { return $env:DUGGANUSA_API_KEY }
    'SecretStore' {
      Import-Module Microsoft.PowerShell.SecretManagement -ErrorAction Stop
      return (Get-Secret -Name $KeySecretName -AsPlainText -ErrorAction Stop)
    }
    'KeyVault' {
      if (-not $KeyVaultName) { throw '-KeyVaultName is required with -KeySource KeyVault' }
      Import-Module Az.Accounts, Az.KeyVault -ErrorAction Stop
      if (-not (Get-AzContext -ErrorAction SilentlyContinue)) { Connect-AzAccount -Identity -ErrorAction Stop | Out-Null }
      return (Get-AzKeyVaultSecret -VaultName $KeyVaultName -Name $KeySecretName -AsPlainText -ErrorAction Stop)
    }
  }
}

function Get-ExchangeCertificate {
  if ($CertificateThumbprint) { return $null }
  if (-not $CertificateKeyVaultName) { throw 'Give -CertificateThumbprint (Windows) or -CertificateKeyVaultName.' }
  Import-Module Az.Accounts, Az.KeyVault -ErrorAction Stop
  if (-not (Get-AzContext -ErrorAction SilentlyContinue)) { Connect-AzAccount -Identity -ErrorAction Stop | Out-Null }
  # Key Vault serves a certificate's PFX (with private key) as a same-named secret, base64, empty password.
  $b64 = Get-AzKeyVaultSecret -VaultName $CertificateKeyVaultName -Name $CertificateName -AsPlainText -ErrorAction Stop
  $bytes = [Convert]::FromBase64String($b64)
  # EphemeralKeySet keeps the private key in memory only (never written to a key store). macOS does not support
  # it, so there the default key set is used.
  $flags = if ($IsMacOS) { [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::DefaultKeySet }
           else { [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet }
  try {
    return [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($bytes, [string] $null, $flags)
  } finally { [Array]::Clear($bytes, 0, $bytes.Length); $b64 = $null }
}

$feedKey = Get-DugganUSAKey
if ([string]::IsNullOrWhiteSpace($feedKey)) { Write-Error 'No DugganUSA key found (see README: where the key lives).'; exit 1 }

$extraSafety = [System.Collections.Generic.List[string]]::new()
foreach ($d in $ProtectedDomains) { $extraSafety.Add($d) }
if ($SafetyListPath) { foreach ($l in Get-Content -LiteralPath $SafetyListPath) { if ($l.Trim()) { $extraSafety.Add($l.Trim()) } } }

$cert = Get-ExchangeCertificate
Import-Module ExchangeOnlineManagement -ErrorAction Stop
$commands = @('Get-TenantAllowBlockListItems', 'New-TenantAllowBlockListItems', 'Set-TenantAllowBlockListItems',
  'Remove-TenantAllowBlockListItems', 'Get-AcceptedDomain')
$connect = @{ AppId = $AppId; Organization = $Organization; ShowBanner = $false; CommandName = $commands }
if ($CertificateThumbprint) { $connect.CertificateThumbprint = $CertificateThumbprint } else { $connect.Certificate = $cert }
Connect-ExchangeOnline @connect

$exit = 0
try {
  # Your accepted domains are never blocked. Setup-DugganUSATablApp.ps1 grants Get-AcceptedDomain (alone) for this.
  # If they cannot be read and you gave no -ProtectedDomains, -Apply is refused: we will not risk blocking your
  # own domain. A dry run still runs, with a warning.
  $acceptedRead = $false
  if (Get-Command Get-AcceptedDomain -ErrorAction SilentlyContinue) {
    try {
      foreach ($a in Get-AcceptedDomain -ErrorAction Stop) { $extraSafety.Add([string] $a.DomainName) }
      $acceptedRead = $true
    } catch { Write-Warning 'Get-AcceptedDomain failed.' }
  }
  if (-not $acceptedRead -and -not $ProtectedDomains) {
    $msg = 'Your accepted domains could not be read and -ProtectedDomains is empty. Rerun Setup-DugganUSATablApp.ps1 (it grants Get-AcceptedDomain) or pass -ProtectedDomains with your own mail domains.'
    if ($Apply) { throw "refusing -Apply: $msg" }
    Write-Warning $msg
  }

  $deps = @{
    HttpGet = {
      param($uri, $headers)
      Invoke-WebRequest -Uri $uri -Headers $headers -Method Get -SkipHttpErrorCheck -TimeoutSec 120 -MaximumRedirection 0
    }
    HttpPost = {
      param($uri, $headers, $json)
      Invoke-WebRequest -Uri $uri -Headers $headers -Method Post -Body $json -SkipHttpErrorCheck -TimeoutSec 60 -MaximumRedirection 0
    }
    GetItems = {
      param($listType, $action)
      if ($action -eq 'Block') { Get-TenantAllowBlockListItems -ListType $listType -Block -ErrorAction Stop }
      else { Get-TenantAllowBlockListItems -ListType $listType -Allow -ErrorAction Stop }
    }
    NewItems = {
      param($listType, $entries, $expiration, $notes)
      New-TenantAllowBlockListItems -ListType $listType -Block -Entries $entries -ExpirationDate $expiration -Notes $notes -ErrorAction Stop | Out-Null
    }
    SetItems = {
      param($listType, $ids, $expiration)
      Set-TenantAllowBlockListItems -ListType $listType -Ids $ids -ExpirationDate $expiration -ErrorAction Stop | Out-Null
    }
    RemoveItems = {
      param($listType, $ids)
      Remove-TenantAllowBlockListItems -ListType $listType -Ids $ids -ErrorAction Stop | Out-Null
    }
    Log = { param($m) Write-Host ("[{0}] {1}" -f (Get-Date -Format 'u'), $m) }
  }

  $config = @{
    FeedKey = $feedKey; AppId = $AppId; Plan = $Plan; MinConfidence = $MinConfidence; Days = $Days
    ExpirationDays = $ExpirationDays; Reserve = $Reserve
    Max = @{ Url = $MaxUrl; FileHash = $MaxFileHash; Sender = $MaxSender }
    IncludeSenderDomains = [bool] $IncludeSenderDomains; ExtraSafetyDomains = @($extraSafety)
    Apply = [bool] $Apply; AllowMassDelete = [bool] $AllowMassDelete
    ReportHits = [bool] $ReportHits; HitLookbackHours = $HitLookbackHours; HitMax = 500
  }
  $summary = Invoke-DugganUSATablSync -Config $config -Deps $deps
  # Keep this JSON: it is your record of what the sync loaded and why anything was skipped.
  Protect-DugganUSASecret ($summary | ConvertTo-Json -Depth 6) $feedKey | Write-Output
  if ([string] $summary.result -like 'aborted*') { $exit = 1 }
} catch {
  Write-Error (Protect-DugganUSASecret $_.Exception.Message $feedKey)
  $exit = 1
} finally {
  $feedKey = $null
  Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
  if ($cert) { $cert.Dispose() }
}
exit $exit
