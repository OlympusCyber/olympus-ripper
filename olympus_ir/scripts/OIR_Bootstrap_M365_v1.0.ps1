#Requires -Modules Az.Accounts, Az.KeyVault, Microsoft.Graph.Authentication, Microsoft.Graph.Applications, Microsoft.Graph.Identity.DirectoryManagement, Microsoft.Graph.Identity.Governance
<#
  ____  _
 / __ \| |
| |  | | |_   _ _ __ ___  _ __  _   _ ___
| |  | | | | | | '_ ` _ \| '_ \| | | / __|
| |__| | | |_| | | | | | | |_) | |_| \__ \
 \____/|_|\__, |_| |_| |_| .__/ \__,_|___/
           __/ |         | |
          |___/          |_|   C Y B E R

.SYNOPSIS
    Mints (or revokes) a read-only, time-boxed Microsoft 365 app identity for an
    Olympus Incident Responder engagement, with the private key held
    non-exportable in Olympus Azure Key Vault (HSM).

.DESCRIPTION
    PROVISION
      1. Creates a self-signed certificate in Olympus Key Vault with an RSA-HSM,
         non-exportable key. Nobody, including Olympus staff, can extract it.
      2. Signs in to the client tenant with the client admin (one time).
      3. Registers app "Olympus Cyber IR | <EngagementId>" with the PUBLIC
         certificate only, and grants read-only Graph application roles.
      4. Ends the admin session. Admin credentials are not used again.
      5. Writes a JSON receipt. Upload it to Olympus IR; its SHA-256 is recorded
         in the signed custody ledger.

    REVOKE
      Deletes the app registration from the client tenant, deletes the Key Vault
      certificate, and writes a revocation receipt.

    Every use of this identity appears in the client tenant's service principal
    sign-in log and in Olympus Key Vault diagnostic logs (sign operations).

.NOTES
    Version : 1.0 (2026-12-12 18:00)
    Author  : Olympus Cyber
    Classification : CONFIDENTIAL - ATTORNEY-CLIENT PRIVILEGED
    Requires: Olympus Key Vault on the Premium tier (RSA-HSM keys).
    Client role: Global Administrator or Privileged Role Administrator plus
                 Application Administrator, for the consent step only.

.PARAMETER TenantId       Client tenant ID (GUID or primary domain)
.PARAMETER OutputDir      Receipt folder; timestamped folder created if blank
.PARAMETER EngagementId   e.g. IR-2026-ACME-001
.PARAMETER CaseName       Short client code, e.g. ACME
.PARAMETER StartDate      Engagement start (credential valid from)
.PARAMETER EndDate        Engagement end (credential expires; max 12 months)
.PARAMETER Users          Not used by this script; kept for standard parameter set
.PARAMETER OutputFormat   JSON is always written; CSV added for Both/CSV
.PARAMETER Interactive    Always interactive for the admin consent step
.PARAMETER Mode           Provision or Revoke
.PARAMETER KeyVaultName   Olympus Key Vault (Premium)
.PARAMETER AppId          Revoke only: the AppId from the provisioning receipt
.PARAMETER IncludeExchange Also grant Exchange.ManageAsApp and Global Reader
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$TenantId,
    [string]$OutputDir = "",
    [Parameter(Mandatory)][string]$EngagementId,
    [Parameter(Mandatory)][string]$CaseName,
    [datetime]$StartDate = (Get-Date),
    [datetime]$EndDate = (Get-Date).AddDays(30),
    [string[]]$Users = @(),
    [ValidateSet("CSV", "JSON", "Both")][string]$OutputFormat = "Both",
    [switch]$Interactive,
    [ValidateSet("Provision", "Revoke")][string]$Mode = "Provision",
    [Parameter(Mandatory)][string]$KeyVaultName,
    [string]$AppId = "",
    [switch]$IncludeExchange
)

$ErrorActionPreference = "Stop"
$ScriptVersion = "1.0"
$Classification = "CONFIDENTIAL - ATTORNEY-CLIENT PRIVILEGED"

# ---------------- Output directory ----------------
if (-not $OutputDir) {
    $OutputDir = Join-Path (Get-Location) ("{0}_OIR_{1}_{2}" -f $CaseName, $Mode, (Get-Date -Format "yyyyMMdd_HHmmss"))
}
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

# ---------------- Functions ----------------
function Show-OlympusBanner {
    param([string]$HuntTitle, [string]$HuntVersion, [string]$CaseRef)
    $line = "=" * 63
    Write-Host ""
    Write-Host "  $line" -ForegroundColor DarkCyan
    Write-Host "   OLYMPUS CYBER  |  $HuntTitle" -ForegroundColor White
    Write-Host "   Version $HuntVersion  |  Case $CaseRef" -ForegroundColor Gray
    Write-Host "   $Classification" -ForegroundColor Red
    Write-Host "  $line" -ForegroundColor DarkCyan
    Write-Host ""
}

$script:HuntCurrent = 0
$script:HuntTotal = if ($Mode -eq "Provision") { 6 } else { 3 }
function Show-HuntProgress {
    param([string]$HuntId, [string]$HuntName)
    $script:HuntCurrent++
    $pct = [int](($script:HuntCurrent / $script:HuntTotal) * 100)
    Write-Progress -Activity "OLYMPUS CYBER" -Status "$HuntId $HuntName" -PercentComplete $pct
    $bar = ("#" * [int]($pct / 5)) + ("-" * (20 - [int]($pct / 5)))
    Write-Host "  [$script:HuntCurrent/$script:HuntTotal] $bar $pct% | $HuntId $HuntName"
}

function Write-Verdict {
    param([string]$Step, [ValidateSet("CONFIRMED", "NOT FOUND", "PARTIAL", "NEEDS REVIEW", "RETENTION LAPSED")][string]$Verdict, [string]$Detail)
    $color = @{ "CONFIRMED" = "Green"; "NOT FOUND" = "Red"; "PARTIAL" = "Yellow"; "NEEDS REVIEW" = "Magenta"; "RETENTION LAPSED" = "DarkYellow" }[$Verdict]
    Write-Host ("        {0,-16} {1} | {2}" -f $Verdict, $Step, $Detail) -ForegroundColor $color
}

function Export-Results {
    param([System.Collections.IDictionary]$Record, [string]$Name)
    $clean = [ordered]@{}
    foreach ($key in $Record.Keys) {
        $val = $Record[$key]
        if ($null -eq $val) { $clean[$key] = "" }
        elseif ($val -is [string]) { $clean[$key] = $val -replace '[  ]', ' ' }
        else { $clean[$key] = $val }
    }
    $base = Join-Path $OutputDir ("{0}_{1}" -f $CaseName, $Name)
    $jsonPath = "$base.json"
    $clean | ConvertTo-Json -Depth 6 | Set-Content -Path $jsonPath -Encoding UTF8
    if ($OutputFormat -in @("CSV", "Both")) {
        $flat = [ordered]@{}
        foreach ($k in $clean.Keys) { $flat[$k] = if ($clean[$k] -is [array]) { $clean[$k] -join ";" } else { $clean[$k] } }
        [PSCustomObject]$flat | Export-Csv -Path "$base.csv" -NoTypeInformation -Encoding UTF8
    }
    return $jsonPath
}

# Read-only Microsoft Graph application roles
$GraphRoles = @(
    "AuditLog.Read.All", "Directory.Read.All", "Policy.Read.All",
    "IdentityRiskEvent.Read.All", "SecurityEvents.Read.All",
    "ThreatHunting.Read.All", "MailboxSettings.Read", "UserAuthenticationMethod.Read.All"
)
$GraphAppId = "00000003-0000-0000-c000-000000000000"
$ExchangeAppId = "00000002-0000-0ff1-ce00-000000000000"
$CertName = ("oir-{0}" -f $EngagementId).ToLower() -replace '[^a-z0-9-]', '-'
$ScriptHash = (Get-FileHash -Algorithm SHA256 -Path $PSCommandPath).Hash.ToLower()
$Started = (Get-Date).ToUniversalTime().ToString("o")

Show-OlympusBanner -HuntTitle "OIR Credential Ceremony: M365 $Mode" -HuntVersion $ScriptVersion -CaseRef $EngagementId

# =====================================================================
if ($Mode -eq "Provision") {
    if ($EndDate -le (Get-Date)) { throw "EndDate must be in the future." }
    $months = [Math]::Max(1, [Math]::Ceiling(($EndDate - (Get-Date)).TotalDays / 30))
    if ($months -gt 12) { throw "Engagement credentials are capped at 12 months." }

    # -- 1. Olympus Key Vault: non-exportable HSM certificate --
    Show-HuntProgress -HuntId "P1" -HuntName "Olympus Key Vault sign-in"
    Connect-AzAccount -ErrorAction Stop | Out-Null
    $olympusOperator = (Get-AzContext).Account.Id
    Write-Verdict "Key Vault sign-in" "CONFIRMED" $olympusOperator

    Show-HuntProgress -HuntId "P2" -HuntName "Create non-exportable HSM certificate"
    $policy = New-AzKeyVaultCertificatePolicy -SubjectName "CN=Olympus Cyber IR $EngagementId" `
        -IssuerName Self -ValidityInMonths $months -KeyType "RSA-HSM" -KeySize 2048 `
        -KeyNotExportable -SecretContentType "application/x-pkcs12"
    Add-AzKeyVaultCertificate -VaultName $KeyVaultName -Name $CertName -CertificatePolicy $policy | Out-Null
    do {
        Start-Sleep -Seconds 3
        $op = Get-AzKeyVaultCertificateOperation -VaultName $KeyVaultName -Name $CertName
    } while ($op.Status -eq "inProgress")
    if ($op.Status -ne "completed") { throw "Key Vault certificate creation failed: $($op.ErrorMessage)" }
    $kvCert = Get-AzKeyVaultCertificate -VaultName $KeyVaultName -Name $CertName
    $kvPolicy = Get-AzKeyVaultCertificatePolicy -VaultName $KeyVaultName -Name $CertName
    $publicCert = $kvCert.Certificate
    if ($kvPolicy.Exportable -ne $false) { throw "Key Vault reports the key as exportable. Stopping." }
    Write-Verdict "HSM key, non-exportable" "CONFIRMED" $kvCert.Thumbprint

    # -- 2. Client tenant: admin session (one time) --
    Show-HuntProgress -HuntId "P3" -HuntName "Client admin sign-in (one time)"
    Connect-MgGraph -TenantId $TenantId -Scopes @("Application.ReadWrite.All", "AppRoleAssignment.ReadWrite.All", "RoleManagement.ReadWrite.Directory") -NoWelcome
    $clientAdmin = (Get-MgContext).Account
    $org = Get-MgOrganization | Select-Object -First 1
    Write-Verdict "Client admin session" "CONFIRMED" "$clientAdmin @ $($org.DisplayName)"

    # -- 3. App registration with public certificate only --
    Show-HuntProgress -HuntId "P4" -HuntName "Register read-only app"
    $graphSp = Get-MgServicePrincipal -Filter "appId eq '$GraphAppId'"
    $access = @($GraphRoles | ForEach-Object {
            $r = $_
            $role = $graphSp.AppRoles | Where-Object { $_.Value -eq $r -and $_.AllowedMemberTypes -contains "Application" }
            if (-not $role) { throw "Graph role $r not found" }
            @{ Id = $role.Id; Type = "Role" }
        })
    $app = New-MgApplication -DisplayName "Olympus Cyber IR | $EngagementId" `
        -Notes "Olympus Cyber incident response. Read-only. Expires $($EndDate.ToString('yyyy-MM-dd')). Engagement $EngagementId." `
        -KeyCredentials @(@{
            Type = "AsymmetricX509Cert"; Usage = "Verify"; Key = $publicCert.RawData
            StartDateTime = $StartDate.ToUniversalTime(); EndDateTime = $EndDate.ToUniversalTime()
            DisplayName = "OIR $EngagementId (Key Vault HSM, non-exportable)"
        }) `
        -RequiredResourceAccess @(@{ ResourceAppId = $GraphAppId; ResourceAccess = $access })
    $sp = New-MgServicePrincipal -AppId $app.AppId -Tags @("OlympusCyberIR", $EngagementId)
    Write-Verdict "App registered" "CONFIRMED" $app.AppId

    # -- 4. Admin consent (application roles) --
    Show-HuntProgress -HuntId "P5" -HuntName "Grant read-only roles"
    $granted = @()
    foreach ($a in $access) {
        New-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id -PrincipalId $sp.Id -ResourceId $graphSp.Id -AppRoleId $a.Id | Out-Null
        $granted += ($graphSp.AppRoles | Where-Object Id -eq $a.Id).Value
    }
    $exchangeGranted = $false
    if ($IncludeExchange) {
        $exoSp = Get-MgServicePrincipal -Filter "appId eq '$ExchangeAppId'"
        $exoRole = $exoSp.AppRoles | Where-Object Value -eq "Exchange.ManageAsApp"
        New-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $sp.Id -PrincipalId $sp.Id -ResourceId $exoSp.Id -AppRoleId $exoRole.Id | Out-Null
        $gr = Get-MgDirectoryRoleTemplate | Where-Object DisplayName -eq "Global Reader"
        New-MgRoleManagementDirectoryRoleAssignment -PrincipalId $sp.Id -RoleDefinitionId $gr.Id -DirectoryScopeId "/" | Out-Null
        $exchangeGranted = $true
    }
    Write-Verdict "Roles granted" "CONFIRMED" ($granted -join ", ")

    # -- 5. End admin session --
    Show-HuntProgress -HuntId "P6" -HuntName "End admin session, write receipt"
    Disconnect-MgGraph | Out-Null
    Write-Verdict "Admin session closed" "CONFIRMED" "Admin credentials no longer required"

    $receipt = [ordered]@{
        ReceiptType        = "OIR.M365.Provision"
        SchemaVersion      = "1"
        EngagementId       = $EngagementId
        CaseName           = $CaseName
        TenantId           = $org.Id
        TenantName         = $org.DisplayName
        AppId              = $app.AppId
        AppObjectId        = $app.Id
        ServicePrincipalId = $sp.Id
        CertThumbprint     = $kvCert.Thumbprint.ToLower()
        CertNotBefore      = $publicCert.NotBefore.ToUniversalTime().ToString("o")
        CertNotAfter       = $publicCert.NotAfter.ToUniversalTime().ToString("o")
        CredentialEndUtc   = $EndDate.ToUniversalTime().ToString("o")
        KeyVaultName       = $KeyVaultName
        KeyVaultCertId     = $kvCert.Id
        KeyVaultKeyId      = $kvCert.KeyId
        KeyType            = "RSA-HSM"
        KeyExportable      = $false
        GraphRolesGranted  = $granted
        ExchangeGranted    = $exchangeGranted
        OlympusOperator    = $olympusOperator
        ClientAdmin        = $clientAdmin
        StartedUtc         = $Started
        CompletedUtc       = (Get-Date).ToUniversalTime().ToString("o")
        ScriptVersion      = $ScriptVersion
        ScriptSha256       = $ScriptHash
    }
    $path = Export-Results -Record $receipt -Name "OIR_M365_ProvisionReceipt"
}
# =====================================================================
else {
    if (-not $AppId) { throw "Revoke mode requires -AppId from the provisioning receipt." }

    Show-HuntProgress -HuntId "R1" -HuntName "Delete app from client tenant"
    Connect-MgGraph -TenantId $TenantId -Scopes @("Application.ReadWrite.All") -NoWelcome
    $clientAdmin = (Get-MgContext).Account
    $org = Get-MgOrganization | Select-Object -First 1
    $app = Get-MgApplication -Filter "appId eq '$AppId'"
    if ($app) {
        Remove-MgApplication -ApplicationId $app.Id
        Write-Verdict "App deleted" "CONFIRMED" $AppId
    } else {
        Write-Verdict "App deleted" "NEEDS REVIEW" "App $AppId not found; it may already be removed"
    }
    Disconnect-MgGraph | Out-Null

    Show-HuntProgress -HuntId "R2" -HuntName "Delete Key Vault certificate"
    Connect-AzAccount -ErrorAction Stop | Out-Null
    $olympusOperator = (Get-AzContext).Account.Id
    $kvCert = Get-AzKeyVaultCertificate -VaultName $KeyVaultName -Name $CertName -ErrorAction SilentlyContinue
    if ($kvCert) {
        Remove-AzKeyVaultCertificate -VaultName $KeyVaultName -Name $CertName -Force
        Write-Verdict "Key Vault certificate deleted" "CONFIRMED" $kvCert.Thumbprint
    } else {
        Write-Verdict "Key Vault certificate deleted" "NEEDS REVIEW" "$CertName not found"
    }

    Show-HuntProgress -HuntId "R3" -HuntName "Write revocation receipt"
    $receipt = [ordered]@{
        ReceiptType     = "OIR.M365.Revoke"
        SchemaVersion   = "1"
        EngagementId    = $EngagementId
        CaseName        = $CaseName
        TenantId        = $org.Id
        TenantName      = $org.DisplayName
        AppId           = $AppId
        AppDeleted      = [bool]$app
        CertThumbprint  = if ($kvCert) { $kvCert.Thumbprint.ToLower() } else { "" }
        KeyVaultName    = $KeyVaultName
        KeyVaultDeleted = [bool]$kvCert
        OlympusOperator = $olympusOperator
        ClientAdmin     = $clientAdmin
        StartedUtc      = $Started
        CompletedUtc    = (Get-Date).ToUniversalTime().ToString("o")
        ScriptVersion   = $ScriptVersion
        ScriptSha256    = $ScriptHash
    }
    $path = Export-Results -Record $receipt -Name "OIR_M365_RevokeReceipt"
}

$receiptHash = (Get-FileHash -Algorithm SHA256 -Path $path).Hash.ToLower()
Write-Host ""
Write-Host "  RECEIPT  $path" -ForegroundColor White
Write-Host "  SHA-256  $receiptHash" -ForegroundColor White
Write-Host "  Upload this receipt in Olympus IR > Credentials. Do not edit it." -ForegroundColor Cyan
Write-Host ""
