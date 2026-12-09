<#
.SYNOPSIS
    Creates or updates the Intune Windows OS version compliance policy from an XML settings file.

.DESCRIPTION
    Reads WindowsOSVersionPolicy.xml, then creates the compliance policy in Intune
    if it doesn't exist, or updates the build ranges if it does. It is safe to run
    again each month - it matches the policy on display name.

    AGS update the build numbers in the XML by hand (ideally N-2 months), then run this.

.PARAMETER XmlPath
    Path to the settings file. Defaults to WindowsOSVersionPolicy.xml next to the script.

.PARAMETER Force
    Carry on even if the XML has not been reviewed within ReviewWarningDays.

.EXAMPLE
    .\Set-WindowsOSVersionPolicy.ps1 -WhatIf
    Shows what would change without touching Intune.

.EXAMPLE
    .\Set-WindowsOSVersionPolicy.ps1
    Applies the XML to Intune.

.NOTES
    Needs the Microsoft.Graph.Authentication module:
        Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
    Sign-in account needs the Intune role to manage compliance policies.
    Graph permission: DeviceManagementConfiguration.ReadWrite.All
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$XmlPath = (Join-Path $PSScriptRoot 'WindowsOSVersionPolicy.xml'),
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$GraphBase = 'https://graph.microsoft.com/beta/deviceManagement'

# ---------------------------------------------------------------
# Read and check the XML
# ---------------------------------------------------------------
if (-not (Test-Path $XmlPath)) { throw "Can't find the settings file: $XmlPath" }

[xml]$Xml = Get-Content -Path $XmlPath -Raw
$Cfg = $Xml.WindowsOSVersionPolicy
if (-not $Cfg) { throw "XML doesn't look right - no <WindowsOSVersionPolicy> root element." }

$DisplayName = $Cfg.Policy.DisplayName
$Description = $Cfg.Policy.Description
if (-not $DisplayName) { throw 'DisplayName is empty in the XML.' }

# Stale check - the whole point is that this gets updated by hand every month
$Reviewed = [datetime]::MinValue
if (-not [datetime]::TryParseExact($Cfg.Policy.LastReviewed, 'yyyy-MM-dd', $null, 'None', [ref]$Reviewed)) {
    throw "LastReviewed must be yyyy-MM-dd, got '$($Cfg.Policy.LastReviewed)'."
}
$WarnDays = [int]($Cfg.Policy.ReviewWarningDays | ForEach-Object { if ($_) { $_ } else { 35 } })
$Age = ((Get-Date) - $Reviewed).Days
if ($Age -gt $WarnDays) {
    $Msg = "The XML was last reviewed $Age days ago (limit $WarnDays). The build numbers are probably out of date."
    if ($Force) { Write-Warning $Msg } else { throw "$Msg Update the XML and LastReviewed date, or re-run with -Force." }
}

# Build ranges
$Ranges = foreach ($R in $Cfg.ValidBuildRanges.Range) {
    $Low = $null; $High = $null
    if (-not [version]::TryParse($R.LowestVersion, [ref]$Low))   { throw "Bad LowestVersion '$($R.LowestVersion)' in range '$($R.Description)'." }
    if (-not [version]::TryParse($R.HighestVersion, [ref]$High)) { throw "Bad HighestVersion '$($R.HighestVersion)' in range '$($R.Description)'." }
    if ($Low -gt $High) { throw "LowestVersion is higher than HighestVersion in range '$($R.Description)'." }
    [ordered]@{
        description    = [string]$R.Description
        lowestVersion  = $R.LowestVersion
        highestVersion = $R.HighestVersion
    }
}
if (-not $Ranges) { throw 'No <Range> entries found in the XML.' }

# Non-compliance actions
$Actions = foreach ($A in $Cfg.NonComplianceActions.Action) {
    [ordered]@{
        actionType                = [string]$A.ActionType
        gracePeriodHours          = [int]$A.GracePeriodHours
        notificationTemplateId    = '00000000-0000-0000-0000-000000000000'
        notificationMessageCCList = @()
    }
}
if (-not $Actions) { throw 'No <Action> entries found in the XML.' }

Write-Host "Policy : $DisplayName"
Write-Host "Reviewed: $($Cfg.Policy.LastReviewed) ($Age days ago)"
foreach ($R in $Ranges) { Write-Host ("  {0,-30} {1}  to  {2}" -f $R.description, $R.lowestVersion, $R.highestVersion) }

# ---------------------------------------------------------------
# Connect to Graph
# ---------------------------------------------------------------
if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    throw 'Microsoft.Graph.Authentication module is missing. Run: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'
}
Import-Module Microsoft.Graph.Authentication

if (-not (Get-MgContext)) {
    Connect-MgGraph -Scopes 'DeviceManagementConfiguration.ReadWrite.All' -NoWelcome
}

# ---------------------------------------------------------------
# Does the policy already exist?
# ---------------------------------------------------------------
$Safe = $DisplayName.Replace("'", "''")
$Filter = [uri]::EscapeDataString("displayName eq '$Safe'")
$Existing = (Invoke-MgGraphRequest -Method GET -Uri "$GraphBase/deviceCompliancePolicies?`$filter=$Filter").value |
    Where-Object { $_.'@odata.type' -eq '#microsoft.graph.windows10CompliancePolicy' }

if ($Existing.Count -gt 1) { throw "More than one policy is called '$DisplayName'. Rename or remove the extras, then try again." }

# ---------------------------------------------------------------
# Create or update
# ---------------------------------------------------------------
$Body = [ordered]@{
    '@odata.type'                   = '#microsoft.graph.windows10CompliancePolicy'
    displayName                     = $DisplayName
    description                     = $Description
    validOperatingSystemBuildRanges = @($Ranges)
}

if ($Existing) {
    $PolicyId = $Existing.id
    if ($PSCmdlet.ShouldProcess($DisplayName, 'Update build ranges')) {
        Invoke-MgGraphRequest -Method PATCH -Uri "$GraphBase/deviceCompliancePolicies/$PolicyId" `
            -Body ($Body | ConvertTo-Json -Depth 10) -ContentType 'application/json' | Out-Null
        Write-Host "Updated existing policy ($PolicyId)." -ForegroundColor Green
    }
}
else {
    $Body.scheduledActionsForRule = @(
        [ordered]@{
            ruleName                      = 'PasswordRequired'
            scheduledActionConfigurations = @($Actions)
        }
    )
    if ($PSCmdlet.ShouldProcess($DisplayName, 'Create policy')) {
        $New = Invoke-MgGraphRequest -Method POST -Uri "$GraphBase/deviceCompliancePolicies" `
            -Body ($Body | ConvertTo-Json -Depth 10) -ContentType 'application/json'
        $PolicyId = $New.id
        Write-Host "Created new policy ($PolicyId)." -ForegroundColor Green

        # Assignments only on first create, so monthly runs never change who it targets
        $Assign = @()
        if ($Cfg.Assignments.AllDevices -eq 'true') {
            $Assign += @{ target = @{ '@odata.type' = '#microsoft.graph.allDevicesAssignmentTarget' } }
        }
        foreach ($G in $Cfg.Assignments.GroupId) {
            if ($G) { $Assign += @{ target = @{ '@odata.type' = '#microsoft.graph.groupAssignmentTarget'; groupId = [string]$G } } }
        }
        if ($Assign.Count -gt 0) {
            $AssignBody = @{ assignments = $Assign } | ConvertTo-Json -Depth 10
            Invoke-MgGraphRequest -Method POST -Uri "$GraphBase/deviceCompliancePolicies/$PolicyId/assign" `
                -Body $AssignBody -ContentType 'application/json' | Out-Null
            Write-Host "Assigned to $($Assign.Count) target(s)." -ForegroundColor Green
        }
        else {
            Write-Warning 'No assignments in the XML - assign the policy in the Intune portal.'
        }
    }
}
