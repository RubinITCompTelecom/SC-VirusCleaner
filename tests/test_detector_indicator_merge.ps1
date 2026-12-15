# Standalone PS 5.1 fixtures for schema migration. Never write a real override.
$ErrorActionPreference = 'Stop'
$path = Join-Path (Split-Path $PSScriptRoot) 'detect-remote-access.ps1'
$ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
foreach ($name in 'Get-ScIndicators','Get-ScHexIds','Test-ScHostInList','Get-ScInstanceWarnings') {
    $fn = $ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name}, $true)
    . ([scriptblock]::Create($fn.Extent.Text))
}
$json = $ast.Find({param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$DefaultIndicatorsJson'}, $true)
. ([scriptblock]::Create($json.Extent.Text))
function Write-Log { param($Message,$Color) }
$file = [IO.Path]::GetTempFileName()
try {
    $base = @(Get-ScIndicators)[0]
    [IO.File]::WriteAllText($file, '{"rogueClientIds":["0123456789abcdef"]}')
    if (@(Get-ScIndicators $file).Count -ne 2) { throw 'Unnamed legacy list rejected' }
    [IO.File]::WriteAllText($file, '{"schema":2,"campaigns":[{"name":"Values","source":"https://example.org","relayHosts":["test.invalid"]}]}')
    $reserved = @(Get-ScIndicators $file)
    if ($reserved.Count -ne 2 -or $reserved.name -notcontains $base.name) { throw 'Dictionary key hid built-in campaign' }
    $extra = @{name='Fixture'; source='https://example.org/advisory'; asOf='2026-01-01'; rogueClientIds=@('aaaaaaaaaaaaaaaa')}
    [IO.File]::WriteAllText($file, ($extra | ConvertTo-Json))
    $legacy = @(Get-ScIndicators $file)
    if ($legacy.Count -ne 2 -or $legacy.name -notcontains $base.name) { throw 'Schema 1 dropped built-in campaign' }
    $replacement = @{name=$base.name; source='https://example.org/new'; relayHosts=@('test.invalid')}
    $override = @{schema=2; campaigns=@($replacement,$extra); shared=@{usualRelayPorts=@(444)}}
    [IO.File]::WriteAllText($file, ($override | ConvertTo-Json -Depth 6))
    $merged = @(Get-ScIndicators $file)
    if ($merged.Count -ne 2 -or $merged[0].rogueClientIds.Count -or $merged[0].relayHosts[0] -ne 'test.invalid' -or $merged[1].usualRelayPorts[0] -ne 444) { throw 'Schema 2 merge failed' }
    $inst = @{Identifier='aaaaaaaaaaaaaaaa'; RelayHost='test.invalid'; RelayPort=444; File=@{SignatureStatus='NotSigned'}}
    $warnings = @(Get-ScInstanceWarnings $inst $merged @($inst))
    if ($warnings.Count -ne 3 -or $warnings.Code -notcontains 'IocRelay' -or $warnings.Code -notcontains 'UnsignedBinary' -or
        -not ($warnings.Text -match 'Fixture')) { throw 'Campaign attribution or shared warning deduplication failed' }
    $extra.Remove('source')
    [IO.File]::WriteAllText($file, ($override | ConvertTo-Json -Depth 6))
    $fallback = @(Get-ScIndicators $file)
    if ($fallback.Count -ne 1 -or -not $fallback[0].rogueClientIds) { throw 'Uncited override must fail atomically' }
    Write-Host 'PASS: schema 1 and 2, replacement, source, shared ports and warnings'
} finally { Remove-Item -LiteralPath $file -Force }
