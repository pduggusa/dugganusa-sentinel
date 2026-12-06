<#
.SYNOPSIS
    Am I ready to install DugganUSA in Microsoft Sentinel / Defender? A read-only check.

.DESCRIPTION
    Runs eight checks and prints PASS / WARN / FAIL / SKIP for each, with one plain
    sentence saying what to do next, then a summary line: "Ready: yes / almost / no".

    WHAT IT READS
      - Your Azure sign-in (Get-AzContext) and the subscription it points at.
      - The Log Analytics workspace: that it exists, and its region.
      - Whether Microsoft Sentinel is turned on for that workspace.
      - Your role assignments on the workspace's resource group (including roles you get
        through a group, or from the subscription above it).
      - The workspace's Threat Intelligence - TAXII connections, to see if DugganUSA is
        already connected (so you do not create a duplicate).
      - A count of DugganUSA rows in the ThreatIntelIndicators table, last 7 days.
      - Optional: that your Key Vault exists and holds a secret with the name the
        DUSA-Enrich-Incident playbook expects. Metadata only: the secret's VALUE is never read.
      - Optional: that the DugganUSA TAXII server answers, and that your API key works.

    WHAT IT CHANGES
      Nothing. It makes only read requests (GET) to Azure, and one Log Analytics query.
      It does not create, update, or delete anything, and it does not switch your
      Azure subscription.

    YOUR API KEY
      The feed test asks for the key with a masked prompt (Read-Host -AsSecureString).
      It is never a parameter, never printed, never written to disk. It is sent only to
      https://analytics.dugganusa.com over HTTPS (one request, which counts as one query
      against your daily allowance) and cleared from memory right after. Use -SkipFeedTest
      to skip it.

    Works in PowerShell 7 and Windows PowerShell 5.1. Easiest place to run it: Azure
    Cloud Shell (PowerShell), where the Az modules are installed and you are signed in.

    Docs: https://docs.dugganusa.com/siem/am-i-ready/
    Corrections: butterbot@dugganusa.com

.PARAMETER ResourceGroupName
    The resource group that holds your Sentinel workspace.

.PARAMETER WorkspaceName
    The Log Analytics workspace name (the resource Name, not a display name).

.PARAMETER SubscriptionId
    Optional. The subscription the workspace is in. If your current sign-in points at a
    different one, the script tells you how to switch; it does not switch for you.

.PARAMETER KeyVaultName
    Optional. Only needed for the DUSA-Enrich-Incident playbook.

.PARAMETER SecretName
    Optional. The Key Vault secret name the playbook reads. Default: dugganusa-api-key.

.PARAMETER SkipFeedTest
    Skip the DugganUSA feed and API key test (no prompt, no request to DugganUSA).

.EXAMPLE
    ./Test-DugganUSAReadiness.ps1 -ResourceGroupName rg-security -WorkspaceName my-sentinel-ws

.EXAMPLE
    ./Test-DugganUSAReadiness.ps1 -ResourceGroupName rg-security -WorkspaceName my-sentinel-ws -KeyVaultName my-vault -SkipFeedTest
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ResourceGroupName,
    [Parameter(Mandatory = $true)][string]$WorkspaceName,
    [string]$SubscriptionId,
    [string]$KeyVaultName,
    [string]$SecretName = 'dugganusa-api-key',
    [switch]$SkipFeedTest
)

$ErrorActionPreference = 'Continue'
$script:Version = '1.0.0'
$script:Results = New-Object System.Collections.Generic.List[object]
$script:OtherRoute = $false
$TaxiiRoot = 'https://analytics.dugganusa.com/api/v1/taxii/'
$CollectionId = 'dugganusa-threat-intel'
$DugganIdentity = 'identity--f4a8c3d2-1b9e-4f7a-8c2d-9e3f5b6a7c8d'
$DocsUrl = 'https://docs.dugganusa.com/siem/am-i-ready/'

function Write-Check {
    param([string]$Status, [string]$Name, [string]$Message)
    $color = switch ($Status) {
        'PASS' { 'Green' }
        'WARN' { 'Yellow' }
        'FAIL' { 'Red' }
        default { 'Gray' }
    }
    Write-Host ('[{0}] ' -f $Status) -ForegroundColor $color -NoNewline
    Write-Host ('{0}: {1}' -f $Name, $Message)
    $script:Results.Add([pscustomobject]@{ Status = $Status; Name = $Name; Message = $Message })
}

function Invoke-ArmGet {
    # Read-only ARM GET. Returns @{ Code = <int>; Body = <object or $null> }.
    param([string]$Path)
    try {
        $r = Invoke-AzRestMethod -Method GET -Path $Path -ErrorAction Stop
        $body = $null
        if ($r.Content) { try { $body = $r.Content | ConvertFrom-Json } catch { $body = $null } }
        return @{ Code = [int]$r.StatusCode; Body = $body }
    } catch {
        return @{ Code = 0; Body = $null; Error = $_.Exception.Message }
    }
}

function Get-SignedInObjectId {
    # The signed-in user's (or service principal's) object id, read from the oid claim of
    # the ARM access token. The token stays in memory and is not printed.
    try {
        $t = Get-AzAccessToken -ErrorAction Stop -WarningAction SilentlyContinue
        $raw = $t.Token
        if ($raw -is [System.Security.SecureString]) {
            $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($raw)
            try { $raw = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($b) }
            finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
        }
        $payload = $raw.Split('.')[1].Replace('-', '+').Replace('_', '/')
        switch ($payload.Length % 4) { 2 { $payload += '==' } 3 { $payload += '=' } }
        $claims = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payload)) | ConvertFrom-Json
        $raw = $null
        return $claims.oid
    } catch {
        return $null
    }
}

Write-Host ''
Write-Host "DugganUSA readiness check $script:Version (read-only: it changes nothing)" -ForegroundColor Cyan
Write-Host "Workspace '$WorkspaceName' in resource group '$ResourceGroupName'"
Write-Host ''

$azureOk = $false
$ws = $null
$wsPath = $null
$taxiiFound = $false

# ---------------------------------------------------------------- 1. Modules and sign-in
$name = '1. Az modules and sign-in'
$wanted = 'Az.Accounts', 'Az.OperationalInsights', 'Az.Resources', 'Az.SecurityInsights'
$have = @{}
foreach ($m in $wanted) { $have[$m] = [bool](Get-Module -ListAvailable -Name $m) }
$missing = @($wanted | Where-Object { -not $have[$_] })

if (-not $have['Az.Accounts']) {
    Write-Check 'FAIL' $name 'Az.Accounts is not installed. Run: Install-Module Az -Scope CurrentUser (or use Azure Cloud Shell, where it is already installed).'
} else {
    Import-Module Az.Accounts -ErrorAction SilentlyContinue -WarningAction SilentlyContinue
    $ctx = Get-AzContext -ErrorAction SilentlyContinue
    if (-not $ctx -or -not $ctx.Account) {
        Write-Check 'FAIL' $name 'You are not signed in to Azure. Run: Connect-AzAccount, then run this script again.'
    } elseif ($SubscriptionId -and $ctx.Subscription.Id -ne $SubscriptionId) {
        Write-Check 'FAIL' $name ("You are signed in to subscription '{0}', not {1}. Run: Set-AzContext -Subscription {1}, then run this script again." -f $ctx.Subscription.Name, $SubscriptionId)
    } else {
        $azureOk = $true
        $msg = "Signed in as $($ctx.Account.Id), subscription '$($ctx.Subscription.Name)' ($($ctx.Subscription.Id))."
        $optionalMissing = @($missing | Where-Object { $_ -ne 'Az.OperationalInsights' })
        if ($missing -contains 'Az.OperationalInsights') {
            Write-Check 'WARN' $name "$msg Az.OperationalInsights is missing, so check 6 is skipped: Install-Module Az.OperationalInsights -Scope CurrentUser."
        } else {
            if ($optionalMissing.Count -gt 0) { $msg += " Not installed (optional, not needed): $($optionalMissing -join ', ')." }
            Write-Check 'PASS' $name $msg
        }
    }
}

# ---------------------------------------------------------------- 2. Workspace
$name = '2. Workspace'
if (-not $azureOk) {
    Write-Check 'SKIP' $name 'Needs a working Azure sign-in (check 1).'
} else {
    $subId = (Get-AzContext).Subscription.Id
    $wsPath = "/subscriptions/$subId/resourceGroups/$ResourceGroupName/providers/Microsoft.OperationalInsights/workspaces/$WorkspaceName"
    $r = Invoke-ArmGet "$($wsPath)?api-version=2022-10-01"
    if ($r.Code -eq 200) {
        $ws = $r.Body
        Write-Check 'PASS' $name "Found '$WorkspaceName' in region $($ws.location)."
    } elseif ($r.Code -eq 404) {
        Write-Check 'FAIL' $name "No workspace named '$WorkspaceName' in resource group '$ResourceGroupName'. Use the workspace's exact Name and its own resource group (Azure portal > Microsoft Sentinel lists both)."
    } elseif ($r.Code -eq 403) {
        Write-Check 'FAIL' $name "You cannot read '$WorkspaceName'. Ask an admin for at least Reader on resource group '$ResourceGroupName'."
    } else {
        Write-Check 'FAIL' $name "Could not read the workspace (HTTP $($r.Code)). Check the names and try again."
    }
}

# ---------------------------------------------------------------- 3. Sentinel on?
$name = '3. Microsoft Sentinel'
if (-not $ws) {
    Write-Check 'SKIP' $name 'Needs the workspace (check 2).'
} else {
    $r = Invoke-ArmGet "$wsPath/providers/Microsoft.SecurityInsights/onboardingStates/default?api-version=2024-09-01"
    $on = ($r.Code -eq 200)
    if (-not $on -and $r.Code -ne 404) {
        # Fallback: the older SecurityInsights solution on the workspace.
        $sol = Invoke-ArmGet "/subscriptions/$subId/resourceGroups/$ResourceGroupName/providers/Microsoft.OperationsManagement/solutions/SecurityInsights($WorkspaceName)?api-version=2015-11-01-preview"
        $on = ($sol.Code -eq 200)
    }
    if ($on) {
        Write-Check 'PASS' $name 'Sentinel is turned on for this workspace.'
    } elseif ($r.Code -eq 404) {
        Write-Check 'FAIL' $name 'Sentinel is not turned on for this workspace. In the Azure portal open Microsoft Sentinel > Create and add this workspace (or pick the workspace that already has it).'
    } else {
        Write-Check 'WARN' $name "Could not tell (HTTP $($r.Code)). Open Microsoft Sentinel in the Azure portal: if the workspace is listed there, Sentinel is on."
    }
}

# ---------------------------------------------------------------- 4. Roles
$name = '4. Your roles'
if (-not $azureOk) {
    Write-Check 'SKIP' $name 'Needs a working Azure sign-in (check 1).'
} else {
    $rgScope = "/subscriptions/$((Get-AzContext).Subscription.Id)/resourceGroups/$ResourceGroupName"
    $oid = Get-SignedInObjectId
    if (-not $oid) {
        Write-Check 'WARN' $name "Could not tell who you are from your sign-in. Check Access control (IAM) > View my access on '$ResourceGroupName' by hand."
    } else {
        # assignedTo() includes roles you get through groups; at a resource group scope the
        # list also includes roles inherited from the subscription and management groups.
        $filter = [uri]::EscapeDataString("assignedTo('$oid')")
        $r = Invoke-ArmGet "$rgScope/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&`$filter=$filter"
        if ($r.Code -ne 200) {
            Write-Check 'WARN' $name "Could not list your roles (HTTP $($r.Code)). Check Access control (IAM) > View my access on '$ResourceGroupName' by hand."
        } else {
            $roleNames = @()
            $defIds = @($r.Body.value | ForEach-Object { $_.properties.roleDefinitionId } | Sort-Object -Unique)
            foreach ($d in $defIds) {
                $def = Invoke-ArmGet "$($d)?api-version=2022-04-01"
                if ($def.Code -eq 200) { $roleNames += $def.Body.properties.roleName }
            }
            $has = { param($n) $roleNames -contains $n }
            $canTaxii = (& $has 'Owner') -or (& $has 'Contributor') -or (& $has 'Microsoft Sentinel Contributor')
            $canPlaybook = (& $has 'Owner') -or (& $has 'Contributor') -or (& $has 'Logic App Contributor')
            $canGrant = (& $has 'Owner') -or (& $has 'User Access Administrator') -or (& $has 'Role Based Access Control Administrator')
            $list = if ($roleNames.Count) { ($roleNames | Sort-Object -Unique) -join ', ' } else { 'none found' }
            if (-not $canTaxii) {
                if ($roleNames.Count -eq 0) {
                    Write-Check 'WARN' $name "No roles found for you on '$ResourceGroupName'. If you use Privileged Identity Management, activate your role first; otherwise ask an admin for Microsoft Sentinel Contributor there."
                } else {
                    Write-Check 'FAIL' $name "You have: $list. To connect the feed you need Microsoft Sentinel Contributor (or Contributor or Owner) on '$ResourceGroupName': ask an admin to add it."
                }
            } elseif (-not ($canPlaybook -and $canGrant)) {
                Write-Check 'WARN' $name "You have: $list. Enough to connect the feed. For the optional enrich playbook you also need Owner, or Contributor plus User Access Administrator (or set GrantResponderRole to false and have an admin grant the role)."
            } else {
                Write-Check 'PASS' $name "You have: $list. Enough to connect the feed and to deploy the enrich playbook."
            }
        }
    }
}

# ---------------------------------------------------------------- 5. Existing connection
$name = '5. Existing DugganUSA connection'
if (-not $ws) {
    Write-Check 'SKIP' $name 'Needs the workspace (check 2).'
} else {
    $r = Invoke-ArmGet "$wsPath/providers/Microsoft.SecurityInsights/dataConnectors?api-version=2024-09-01"
    if ($r.Code -ne 200) {
        Write-Check 'WARN' $name "Could not list data connectors (HTTP $($r.Code)). Look under Data connectors > Threat Intelligence - TAXII for an entry pointing at analytics.dugganusa.com before you add one."
    } else {
        $ours = @($r.Body.value | Where-Object {
                $_.kind -eq 'ThreatIntelligenceTaxii' -and (
                    "$($_.properties.taxiiServer)" -match 'dugganusa\.com' -or "$($_.properties.friendlyName)" -match 'DugganUSA')
            })
        if ($ours.Count -eq 0) {
            Write-Check 'PASS' $name 'No DugganUSA TAXII connection in this workspace, so deploying one will not create a duplicate.'
        } else {
            $taxiiFound = $true
            $c = $ours[0].properties
            $desc = "'$($c.friendlyName)', collection $($c.collectionId), polling $($c.pollingFrequency)"
            if ("$($c.taxiiServer)" -match 'stix-feed/taxii2') {
                Write-Check 'WARN' $name "Already connected ($desc) on the older API root, which still works. Do not add a second one; to move to $TaxiiRoot, delete this entry first, then deploy."
            } elseif ("$($c.pollingFrequency)" -eq 'OnceAnHour') {
                Write-Check 'WARN' $name "Already connected ($desc). Hourly polling runs past a free key's 10 queries a day and gets HTTP 429: on a free key, delete the entry and deploy again with once a day."
            } else {
                Write-Check 'PASS' $name "Already connected ($desc). Do not deploy the connection again: Sentinel would refuse it with 'There are two connectors with different names and the same kind and context ID.'"
            }
        }
    }
}

# ---------------------------------------------------------------- 6. Indicators arriving
$name = '6. DugganUSA indicators (last 7 days)'
if (-not $ws) {
    Write-Check 'SKIP' $name 'Needs the workspace (check 2).'
} elseif (-not (Get-Module -ListAvailable -Name Az.OperationalInsights)) {
    Write-Check 'SKIP' $name 'Needs Az.OperationalInsights: Install-Module Az.OperationalInsights -Scope CurrentUser.'
} else {
    Import-Module Az.OperationalInsights -ErrorAction SilentlyContinue -WarningAction SilentlyContinue
    $kql = @"
// Counts arrivals, revoked indicators too (a revoked one shows IsActive false).
ThreatIntelIndicators
| where TimeGenerated > ago(7d)
| where SourceSystem has "DugganUSA" or tostring(Data.created_by_ref) == "$DugganIdentity"
| summarize Rows = count(), Newest = max(TimeGenerated)
| extend Newest = format_datetime(Newest, 'yyyy-MM-dd HH:mm')
"@
    try {
        $q = Invoke-AzOperationalInsightsQuery -WorkspaceId $ws.properties.customerId -Query $kql -ErrorAction Stop
        $row = @($q.Results)[0]
        $rows = 0
        if ($row -and $row.Rows) { $rows = [int64]$row.Rows }
        if ($rows -gt 0 -and $taxiiFound) {
            Write-Check 'PASS' $name ("{0:N0} rows, newest {1} UTC. The feed is arriving." -f $rows, $row.Newest)
        } elseif ($rows -gt 0) {
            $script:OtherRoute = $true
            Write-Check 'PASS' $name ("{0:N0} rows, newest {1} UTC, arriving by a route other than a TAXII connection (for example an upload or another workspace setup). You already have the feed: adding a TAXII connection would bring in the same indicators twice." -f $rows, $row.Newest)
        } elseif ($taxiiFound) {
            Write-Check 'FAIL' $name 'Connected, but nothing arrived in 7 days. Usually a wrong key (401) or too many polls (429): run the feed test (check 8) and see the Sentinel troubleshooting table.'
        } else {
            Write-Check 'SKIP' $name 'No DugganUSA rows yet, which is expected before you connect. Run this again 15 minutes after you deploy.'
        }
    } catch {
        $err = $_.Exception.Message
        if ($err -match 'ThreatIntelIndicators' -or $err -match 'resolve') {
            if ($taxiiFound) {
                Write-Check 'FAIL' $name 'The ThreatIntelIndicators table does not exist yet although a connection is set up, so nothing has arrived. Run the feed test (check 8).'
            } else {
                Write-Check 'SKIP' $name 'The ThreatIntelIndicators table does not exist yet. It appears with the first threat intelligence import, so this is normal before you connect.'
            }
        } elseif ($err -match '403|Forbidden|authoriz') {
            Write-Check 'WARN' $name 'You cannot query this workspace. Ask for Log Analytics Reader (or Microsoft Sentinel Reader) to check this yourself.'
        } else {
            Write-Check 'WARN' $name "The query did not run ($err). Run it by hand in Advanced hunting; it is on the docs page."
        }
    }
}

# ---------------------------------------------------------------- 7. Key Vault
$name = '7. Key Vault for the enrich playbook'
if (-not $KeyVaultName) {
    Write-Check 'SKIP' $name 'No -KeyVaultName given. Only needed for the optional DUSA-Enrich-Incident playbook.'
} elseif (-not $azureOk) {
    Write-Check 'SKIP' $name 'Needs a working Azure sign-in (check 1).'
} else {
    $kvPath = "/subscriptions/$((Get-AzContext).Subscription.Id)/resourceGroups/$ResourceGroupName/providers/Microsoft.KeyVault/vaults/$KeyVaultName"
    $r = Invoke-ArmGet "$($kvPath)?api-version=2023-07-01"
    if ($r.Code -eq 404) {
        Write-Check 'FAIL' $name "No vault '$KeyVaultName' in '$ResourceGroupName'. The playbook needs the vault in the same resource group as the workspace."
    } elseif ($r.Code -ne 200) {
        Write-Check 'WARN' $name "Could not read vault '$KeyVaultName' (HTTP $($r.Code)). Ask for Reader on it, or check it in the portal."
    } else {
        $rbac = [bool]$r.Body.properties.enableRbacAuthorization
        # Management-plane read: returns the secret's metadata only, never its value.
        $s = Invoke-ArmGet "$kvPath/secrets/$($SecretName)?api-version=2023-07-01"
        if (-not $rbac) {
            Write-Check 'FAIL' $name "Vault '$KeyVaultName' uses access policies. The playbook needs Azure role-based access control: Settings > Access configuration."
        } elseif ($s.Code -eq 200) {
            Write-Check 'PASS' $name "Vault '$KeyVaultName' uses Azure role-based access control and holds secret '$SecretName' (value not read)."
        } elseif ($s.Code -eq 404) {
            Write-Check 'WARN' $name "Vault is ready but has no secret '$SecretName'. Add it: Objects > Secrets > Generate/Import, name $SecretName, value = your DugganUSA key."
        } else {
            Write-Check 'WARN' $name "Vault is ready; could not see its secrets (HTTP $($s.Code)). Check Objects > Secrets for '$SecretName' by hand."
        }
    }
}

# ---------------------------------------------------------------- 8. Feed and key
$name = '8. DugganUSA feed and your API key'
if ($SkipFeedTest) {
    Write-Check 'SKIP' $name 'Skipped (-SkipFeedTest).'
} else {
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
    try { Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue } catch { }
    $client = New-Object System.Net.Http.HttpClient
    $client.Timeout = [TimeSpan]::FromSeconds(60)
    $accept = 'application/taxii+json;version=2.1'
    $secure = $null
    $plain = $null
    try {
        $req = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::Get, "$($TaxiiRoot)collections/")
        [void]$req.Headers.TryAddWithoutValidation('Accept', $accept)
        $resp = $client.SendAsync($req).GetAwaiter().GetResult()
        $code = [int]$resp.StatusCode
        $body = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        if ($code -ne 200 -or $body -notmatch $CollectionId) {
            Write-Check 'FAIL' $name "The TAXII server answered HTTP $code without the '$CollectionId' collection. If your network filters outbound HTTPS, allow analytics.dugganusa.com; otherwise email butterbot@dugganusa.com."
        } else {
            Write-Host "     The feed server answers. Paste your DugganUSA API key to test it (hidden; press Enter with nothing to skip)." -ForegroundColor Gray
            $secure = Read-Host -AsSecureString -Prompt '     DugganUSA API key'
            if (-not $secure -or $secure.Length -eq 0) {
                Write-Check 'WARN' $name "The feed server answers and lists '$CollectionId'. Key not tested (no key entered)."
            } else {
                $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
                try { $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
                finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
                $basic = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("sentinel:$plain"))
                $plain = $null
                $req = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::Get, "$($TaxiiRoot)collections/$CollectionId/objects/?limit=1")
                [void]$req.Headers.TryAddWithoutValidation('Accept', $accept)
                $req.Headers.Authorization = New-Object System.Net.Http.Headers.AuthenticationHeaderValue('Basic', $basic)
                $basic = $null
                $resp = $client.SendAsync($req).GetAwaiter().GetResult()
                $code = [int]$resp.StatusCode
                $req.Dispose()
                switch ($code) {
                    200 { Write-Check 'PASS' $name 'The feed answers and your key works (this test used 1 of your daily queries).' }
                    401 { Write-Check 'FAIL' $name 'Key wrong or expired (HTTP 401). Copy it again from where you keep it, or get a new one at https://analytics.dugganusa.com/stix/register.' }
                    429 { Write-Check 'WARN' $name "Your key's daily limit is used up (HTTP 429; a free key allows 10 queries a day). Wait until tomorrow, or move to Pro. The key itself is fine." }
                    default { Write-Check 'FAIL' $name "Unexpected answer HTTP $code. Try again in a few minutes; if it repeats, email butterbot@dugganusa.com (never send the key)." }
                }
            }
        }
    } catch {
        Write-Check 'FAIL' $name "Could not reach analytics.dugganusa.com ($($_.Exception.Message)). Check your internet connection or proxy."
    } finally {
        if ($secure) { $secure.Dispose() }
        $secure = $null; $plain = $null; $basic = $null
        $client.Dispose()
    }
}

# ---------------------------------------------------------------- Summary
$fails = @($script:Results | Where-Object { $_.Status -eq 'FAIL' })
$warns = @($script:Results | Where-Object { $_.Status -eq 'WARN' })
Write-Host ''
if ($fails.Count -gt 0) {
    Write-Host 'Ready: no' -ForegroundColor Red
    Write-Host "Next step: fix '$($fails[0].Name)' first. $($fails[0].Message)"
} elseif ($warns.Count -gt 0) {
    Write-Host 'Ready: almost' -ForegroundColor Yellow
    Write-Host "Next step: read the WARN lines above ('$($warns[0].Name)' first). Then connect: https://docs.dugganusa.com/siem/sentinel/"
} elseif ($taxiiFound -or $script:OtherRoute) {
    Write-Host 'Ready: yes' -ForegroundColor Green
    Write-Host 'Next step: you are already connected. Optional extras: https://docs.dugganusa.com/siem/enrich-incidents/'
} else {
    Write-Host 'Ready: yes' -ForegroundColor Green
    Write-Host 'Next step: connect the feed with Deploy to Azure: https://docs.dugganusa.com/siem/sentinel/'
}
Write-Host "Details and what each result means: $DocsUrl"
Write-Host ''
