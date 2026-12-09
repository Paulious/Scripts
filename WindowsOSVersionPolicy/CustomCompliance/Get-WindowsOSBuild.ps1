# Intune custom compliance - discovery script
# Reads the Windows build and patch revision and hands them back to Intune as JSON.
# Intune compares these values against the rules in WindowsOSVersion_ComplianceRules.json.
# Run in Intune as: system context, 64-bit PowerShell. Do not add any other output to this script.

$cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'

$build    = [int64]$cv.CurrentBuildNumber   # e.g. 26100 (24H2) or 26200 (25H2)
$revision = [int64]$cv.UBR                  # the monthly patch number, e.g. 7171

$result = @{
    OSBuildNumber = $build
    OSRevision    = $revision
    OSVersionFull = "10.0.$build.$revision"   # for reporting only, not used in a rule
}

# Must be a single line of compressed JSON
return $result | ConvertTo-Json -Compress
