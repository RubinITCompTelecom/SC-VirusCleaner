# Offline fixture. Shadow registry commands, including uninstall enumeration.
$ErrorActionPreference = 'Stop'
$detector = Join-Path (Split-Path $PSScriptRoot) 'detect-remote-access.ps1'
$tokens = $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($detector, [ref]$tokens, [ref]$errors)
if ($errors) { throw $errors[0] }
foreach ($fn in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    . ([scriptblock]::Create($fn.Extent.Text))
}
function Write-Log {}
function Get-ScInstallerScanRoots {}
function Get-NetTCPConnection {}
function Test-Path { param($LiteralPath) return $LiteralPath -like '*Installer*' -or $LiteralPath -like 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' }
function Get-ChildItem {
    param($LiteralPath)
    $script:queries++
    if ($missing) { throw 'inaccessible' }
    if ($LiteralPath -like '*Uninstall') { $names = 'blank','visible','empty' }
    else { $names = 'past','live','unrelated' }
    foreach ($name in $names) { [pscustomobject]@{ PSChildName = $name; PSPath = "$LiteralPath\$name" } }
}
function Get-ItemProperty {
    param($LiteralPath)
    switch -Wildcard ($LiteralPath) {
        '*\blank' { [pscustomobject]@{ InstallLocation = 'C:\ScreenConnect Client (blank)' } }
        '*\visible' { [pscustomobject]@{ DisplayName = 'ScreenConnect Client (live)'; SystemComponent = 1 } }
        '*\empty' { [pscustomobject]@{} }
        '*\past\InstallProperties' { [pscustomobject]@{ DisplayName = 'ScreenConnect Client (past)'; InstallDate = '20260101'; InstallSource = 'C:\cache' } }
        '*\past' { [pscustomobject]@{ ProductName = 'ScreenConnect Client (past)' } }
        '*\live*' { [pscustomobject]@{ ProductName = 'ScreenConnect Client (live)' } }
        default { [pscustomobject]@{ ProductName = 'Other' } }
    }
}
$script:queries = 0
$expired = Find-ScInstallerDatabase -Instances @() -BudgetSeconds 0
if ($script:queries -or -not $expired.Coverage.Truncated -or $expired.Coverage.Status -ne 'Partial') { throw 'Expired budget still queried registry' }
$entries = @(Get-AllUninstallEntries -Profiles @())
if ($entries.Count -ne 2 -or $entries[0].KeyName -ne 'blank') { throw 'Keep useful blank-name entries for metadata review' }
$target = @{ uninstallPatterns = @('ScreenConnect*'); pathPatterns = @() }
$result = Invoke-ScreenConnectModule -Services @() -Processes @() -UninstallEntries $entries -Events @() -Target $target -RawDir $PSScriptRoot
if ($result.Instances.Count -ne 1 -or $result.Instances[0].Identifier -ne 'live') { throw 'Blank names must not create instances' }
$warnings = @(Get-ScInstanceWarnings -Instance $result.Instances[0] -Indicators @{} -AllInstances $result.Instances)
if ($warnings.Code -notcontains 'HiddenFromProgramsList') { throw 'Hidden registration needs review' }
$db = Find-ScInstallerDatabase -Instances $result.Instances
if ($db.Coverage.Status -ne 'Complete' -or $db.Findings.Count -ne 1 -or $db.Findings[0].Kind -ne 'InstallerDatabase' -or
    $db.Findings[0].InstallDate -ne '20260101' -or $db.Findings[0].InstallSource -ne 'C:\cache') { throw 'Merge product metadata and skip the live instance' }
if ((Find-ScInstallerDatabase -MaxEntriesPerRoot 1).Coverage.Status -ne 'Partial') { throw 'Report truncated enumeration' }
$missing = $true
if ((Find-ScInstallerDatabase).Coverage.Status -ne 'Unavailable') { throw 'Report inaccessible sources' }
Write-Host 'PASS: hidden uninstall and surviving MSI records'
