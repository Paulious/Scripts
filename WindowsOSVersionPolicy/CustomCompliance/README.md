# Windows OS version - custom compliance policy

Two files, both go into Intune:

- `Get-WindowsOSBuild.ps1` - discovery script, runs on each device and reports its build and patch number
- `WindowsOSVersion_ComplianceRules.json` - the rules Intune checks that report against

## First time set up

1. Edit the JSON (see "Monthly update" below) so `OSRevision` has a real number. It ships as 0, which means everything passes.
2. Intune admin centre > Devices > Compliance > **Scripts** > Add > Windows 10 and later.
   - Upload `Get-WindowsOSBuild.ps1`
   - Run this script using the logged on credentials: **No** (runs as system)
   - Enforce script signature check: No
   - Run script in 64 bit PowerShell: **Yes**
3. Devices > Compliance > **Policies** > Create policy > Windows 10 and later > Create.
4. On the Compliance settings page open **Custom Compliance**: set it to Require, pick the script from step 2 and upload the JSON.
5. Actions for noncompliance: set a grace period (the XML example used 7 days), then assign to a pilot group first.

## Monthly update (AGS)

1. Find the Windows 11 update released 2 months ago on Microsoft Release Health. In December use the October update.
2. Take the last number of its build. For `10.0.26100.6899` that is `6899`.
3. Put it in `Operand` on the `OSRevision` rule in the JSON.
4. Intune > Compliance > Policies > the policy > Properties > Compliance settings > Edit > upload the new JSON > Review + save.

## Why two rules

24H2 is build 26100 and 25H2 is build 26200. They share the same monthly patch number, so the build rule says "24H2 or newer" and the revision rule says "has the patch from 2 months ago". Check this on a real 24H2 and a real 25H2 device before you roll out (Settings > About > OS build, or `winver`).

Devices still on 23H2 or older fail the build rule on purpose.
