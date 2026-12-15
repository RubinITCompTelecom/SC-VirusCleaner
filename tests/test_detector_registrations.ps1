# Exercise exact service matching and loaded user registry traversal without live hives.
$ErrorActionPreference = 'Stop'
$detector = Join-Path (Split-Path $PSScriptRoot) 'detect-remote-access.ps1'
$tokens = $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($detector, [ref]$tokens, [ref]$errors)
if ($errors) { throw $errors[0] }
$fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Find-ScLeftoverRegistration' }, $true)
if (-not $fn) { throw 'Missing leftover registration collector' }
. ([scriptblock]::Create($fn.Extent.Text))
function Get-ChildItem {
    param($LiteralPath, [switch]$Recurse)
    if ($blocked) { throw 'Access denied' }
    if ($LiteralPath -like '*unloaded*') { throw 'Unloaded hive was queried' }
    switch -Wildcard ($LiteralPath) {
        '*\Minimal' { $names = 'Service (old)', 'Service (old) extra', 'other' }
        '*\Network' { $names = 'Service [a]', 'Service a' }
        '*\Deployment\SideBySide\2.0' {
            if (-not $Recurse) { throw 'Nested key missed' }
            $names = 'Unrelated', 'ScreenConnect.Client'
        }
        default { throw 'Unexpected root' }
    }
    foreach ($name in $names) { [pscustomobject]@{ PSChildName = $name; PSPath = "$LiteralPath\components\$name" } }
}
$argsForScan = @{
    Instances = @([pscustomobject]@{ ServiceName = 'Service [a]' })
    Historical = @([pscustomobject]@{ ServiceName = 'Service (old)' })
    Profiles = @([pscustomobject]@{ HiveRoot = 'HKU:\fixture'; Loaded = $true })
}
$scan = Find-ScLeftoverRegistration @argsForScan
$limited = Find-ScLeftoverRegistration @argsForScan -MaxEntriesPerRoot 2
if (-not $limited.Coverage.Truncated -or $limited.Findings.Count -ne 3) { throw 'Lost later registry roots' }
if ($scan.Coverage.Status -ne 'Partial' -or $scan.Coverage.Error -notmatch 'literal' -or $scan.Findings.Count -ne 3 -or
    @($scan.Findings | Where-Object Kind -eq 'SafeBootKey').Count -ne 2 -or
    $scan.Findings.Identity -notcontains 'Service [a]' -or $scan.Findings.Identity -notcontains 'Service (old)' -or
    $scan.Findings.Kind -notcontains 'ClickOnceRegistry') { throw 'Expected exact current and historical matches plus ClickOnce' }
$scan = Find-ScLeftoverRegistration @argsForScan -MaxFindings 1
if ($scan.Coverage.Status -ne 'Partial' -or -not $scan.Coverage.Truncated -or $scan.Findings.Count -ne 1) { throw 'Missing finding cap' }
if ((Find-ScLeftoverRegistration @argsForScan -MaxEntriesPerRoot 1).Coverage.Status -ne 'Partial') { throw 'Missing entry cap' }
$argsForScan.Profiles += [pscustomobject]@{ HiveRoot = 'HKU:\unloaded'; Loaded = $false }
$scan = Find-ScLeftoverRegistration @argsForScan
if ($scan.Coverage.Status -ne 'Partial' -or $scan.Coverage.Error -notmatch '1 unloaded') { throw 'Report unloaded profiles' }
$blocked = $true
if ((Find-ScLeftoverRegistration @argsForScan).Coverage.Status -ne 'Unavailable') { throw 'Report inaccessible sources' }
Write-Host 'PASS: review-only SafeBoot and ClickOnce registry records'
