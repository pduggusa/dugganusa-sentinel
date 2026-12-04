<#
.SYNOPSIS
  Give the DugganUSA TABL sync app the least privilege it needs in YOUR Exchange Online: a custom role
  group holding only the role that contains the four Tenant Allow/Block List cmdlets, with the app's
  service principal as its only member. No Entra directory role.

.DESCRIPTION
  Microsoft's app-only guide (Learn, "App-only authentication in Exchange Online PowerShell", read
  2026-12-02) offers two ways to authorize an app: an Entra role (Exchange Administrator, Security
  Administrator...) or a custom role group assigned to the app's service principal. The second lets
  you restrict the app to exactly the cmdlets it runs. This script does the second.

  The sync calls Get-, New-, Set- and Remove-TenantAllowBlockListItems, and Get-AcceptedDomain (read only, so it
  never blocks your own domains). For each cmdlet the script finds the role that holds it (Tenant AllowBlockList
  Manager for the four TABL cmdlets, which Learn names for adding and removing entries; the narrowest role for
  Get-AcceptedDomain), then creates a custom child role that keeps ONLY those cmdlets and verifies it. Nothing
  else: no mailbox, transport, user or policy cmdlets.

  PLAN ONLY unless you pass -Apply.

.ORDER
  1. Register the app and upload the certificate (README, steps 1-3). Grant admin consent for
     Office 365 Exchange Online > Exchange.ManageAsApp (application permission). Do NOT assign an
     Entra role to the app.
  2. Connect as an Exchange admin, interactively:  Connect-ExchangeOnline -UserPrincipalName <you>
  3. ./Setup-DugganUSATablApp.ps1 -AppId <app id> -ServicePrincipalObjectId <Enterprise application Object ID>
  4. Same with -Apply.
  5. Run Sync-DugganUSATabl.ps1 (dry run) as the app. If it reads the lists, the role works.

.PARAMETER ServicePrincipalObjectId
  The Object ID shown under Entra ID > Enterprise applications for this app. NOT the Object ID under
  App registrations (Learn calls this out: using the wrong one breaks authorization).
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)] [string] $AppId,
  [Parameter(Mandatory)] [string] $ServicePrincipalObjectId,
  [string] $RoleGroupName = 'DugganUSA TABL Sync (app-only)',
  [string] $DisplayName = 'DugganUSA TABL Sync',
  [switch] $Apply
)
$ErrorActionPreference = 'Stop'

$cmdlets = @('Get-TenantAllowBlockListItems', 'New-TenantAllowBlockListItems', 'Set-TenantAllowBlockListItems',
  'Remove-TenantAllowBlockListItems', 'Get-AcceptedDomain')   # Get-AcceptedDomain: so the sync never blocks your own domains

if (-not (Get-Command Get-ManagementRoleEntry -ErrorAction SilentlyContinue)) {
  throw 'Not connected to Exchange Online as an admin. Run Connect-ExchangeOnline -UserPrincipalName <you> first.'
}

function Get-RoleCmdlets([string] $role) {
  @(Get-ManagementRoleEntry "$role\*" -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
}

# For each cmdlet, the narrowest built-in role that holds it (Tenant AllowBlockList Manager is preferred for the four
# TABL cmdlets; Learn names it for adding and removing entries).
$size = @{}
$parentFor = [ordered]@{}
foreach ($c in $cmdlets) {
  $cands = @(Get-ManagementRoleEntry "*\$c" -ErrorAction SilentlyContinue | ForEach-Object { $_.Role.ToString() } | Sort-Object -Unique)
  if (-not $cands) { throw "No role in this tenant contains $c. Stop: check the cmdlet name and your Exchange Online plan." }
  foreach ($r in $cands) { if (-not $size.ContainsKey($r)) { $size[$r] = (Get-RoleCmdlets $r).Count } }
  $best = if ($cands -contains 'Tenant AllowBlockList Manager') { 'Tenant AllowBlockList Manager' } else { $cands | Sort-Object { $size[$_] } | Select-Object -First 1 }
  Write-Host ("{0,-34} -> {1} ({2} cmdlets)" -f $c, $best, $size[$best])
  if (-not $parentFor.Contains($best)) { $parentFor[$best] = @() }
  $parentFor[$best] += $c
}

# Least privilege, exactly: for each parent role, a custom child role that keeps ONLY the cmdlets above
# (Exchange custom roles: New-ManagementRole -Parent, then Remove-ManagementRoleEntry for everything else).
$plan = foreach ($parent in $parentFor.Keys) {
  [pscustomobject]@{ Parent = $parent; Child = "DugganUSA TABL Sync - $parent"; Keep = $parentFor[$parent]; ParentSize = $size[$parent] }
}
$roles = @($plan | ForEach-Object { $_.Child })
foreach ($x in $plan) { Write-Host ("Custom role '{0}' (child of '{1}', {2} cmdlets) keeps only: {3}" -f $x.Child, $x.Parent, $x.ParentSize, ($x.Keep -join ', ')) }

Write-Host ''
Write-Host "Role group '$RoleGroupName' would hold: $($roles -join ', ')" -ForegroundColor Cyan
Write-Host "Member: service principal for app $AppId (Enterprise application object $ServicePrincipalObjectId)"
if (-not $Apply) { Write-Host 'Plan only. Re-run with -Apply to make the change.' -ForegroundColor Yellow; return }

$sp = Get-ServicePrincipal -ErrorAction SilentlyContinue | Where-Object { $_.AppId -eq $AppId }
if (-not $sp) {
  $sp = New-ServicePrincipal -AppId $AppId -ObjectId $ServicePrincipalObjectId -DisplayName $DisplayName
  Write-Host "Created Exchange service principal $($sp.Identity)"
}
foreach ($x in $plan) {
  if (-not (Get-ManagementRole -Identity $x.Child -ErrorAction SilentlyContinue)) {
    New-ManagementRole -Name $x.Child -Parent $x.Parent | Out-Null
    Write-Host "Created custom role $($x.Child)"
  }
  foreach ($e in @(Get-ManagementRoleEntry "$($x.Child)\*")) {
    if ($x.Keep -notcontains $e.Name) { Remove-ManagementRoleEntry -Identity "$($x.Child)\$($e.Name)" -Confirm:$false }
  }
  $left = @(Get-RoleCmdlets $x.Child)
  $missing = @($x.Keep | Where-Object { $left -notcontains $_ })
  if ($missing -or $left.Count -ne $x.Keep.Count) { throw "Custom role $($x.Child) holds [$($left -join ', ')], expected [$($x.Keep -join ', ')]. Stopping." }
}
$rg = Get-RoleGroup -Identity $RoleGroupName -ErrorAction SilentlyContinue
if (-not $rg) {
  New-RoleGroup -Name $RoleGroupName -Roles $roles -Description 'Least privilege for the DugganUSA feed-to-TABL sync: Tenant Allow/Block List cmdlets only.' | Out-Null
  Write-Host "Created role group $RoleGroupName"
} else {
  foreach ($r in $roles) {
    if (-not (Get-ManagementRoleAssignment -RoleAssignee $RoleGroupName -Role $r -ErrorAction SilentlyContinue)) {
      New-ManagementRoleAssignment -SecurityGroup $RoleGroupName -Role $r | Out-Null
      Write-Host "Added role $r"
    }
  }
}
# An older (v1) setup assigned whole parent roles (e.g. Tenant AllowBlockList Manager) to this group. Remove every
# assignment that is not one of the least-privilege child roles, then verify exactly those remain.
foreach ($a in @(Get-ManagementRoleAssignment -RoleAssignee $RoleGroupName -ErrorAction SilentlyContinue)) {
  if ($roles -notcontains $a.Role.ToString()) {
    Remove-ManagementRoleAssignment -Identity $a.Identity -Confirm:$false
    Write-Host "Removed broader role $($a.Role) from $RoleGroupName"
  }
}
$assigned = @(Get-ManagementRoleAssignment -RoleAssignee $RoleGroupName | ForEach-Object { $_.Role.ToString() } | Sort-Object -Unique)
if ((@($assigned) -join '|') -ne (@($roles | Sort-Object -Unique) -join '|')) {
  throw "Role group $RoleGroupName holds [$($assigned -join ', ')], expected only [$($roles -join ', ')]. Stopping."
}
if (-not (Get-RoleGroupMember -Identity $RoleGroupName | Where-Object { $_.Identity -eq $sp.Identity -or $_.Name -eq $sp.Name })) {
  Add-RoleGroupMember -Identity $RoleGroupName -Member $sp.Identity
  Write-Host 'Added the service principal to the role group'
}
Write-Host ''
Write-Host 'Effective roles:' -ForegroundColor Green
Get-ManagementRoleAssignment -RoleAssignee $RoleGroupName | Select-Object Role, RoleAssigneeName | Format-Table -AutoSize
Write-Host "Next: run Sync-DugganUSATabl.ps1 (dry run) as the app. Rollback: Remove-RoleGroup -Identity '$RoleGroupName'"
