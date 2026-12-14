# Synthetic roots only. No assumptions about the installed client's paths.
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot
$ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $repo 'detect-remote-access.ps1'), [ref]$null, [ref]$null)
foreach ($name in 'Test-ScLocalFileAvailable','Find-ScSessionResidue') {
    $fn = $ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name}, $true)
    if (-not $fn) { throw "Missing $name" }
    . ([scriptblock]::Create($fn.Extent.Text))
}
$dir = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
$null = New-Item -ItemType Directory -Path $dir
try {
    $path = Join-Path $dir 'private&file.ps1'
    [IO.File]::WriteAllText($path,'fixture-pattern private-password')
    [IO.File]::WriteAllText((Join-Path $dir 'large.txt'),('x' * 65537) + 'fixture-pattern')
    $r = Find-ScSessionResidue -Roots @($dir) -ScriptStrings @('fixture-pattern')
    $match = @($r.Findings | Where-Object ScriptStringMatch)
    if ($r.Coverage.Status -ne 'Complete' -or $r.Findings.Count -ne 2 -or $match.Count -ne 1 -or
        $match[0].Sha256 -ne (Get-FileHash -LiteralPath $path).Hash) { throw 'Metadata or bounded match failed' }
    $large = @($r.Findings | Where-Object { $_.SizeBytes -gt 64KB })[0]
    if ($large.Sha256 -ne (Get-FileHash -LiteralPath $large.Path).Hash -or $null -ne $large.ScriptStringMatch) {
        throw 'Multi-block transfer must be fully hashed without a text scan'
    }
    if ((Find-ScSessionResidue @($dir) -MaxFindings 1).Coverage.Status -ne 'Partial') { throw 'Limit missed' }
    if ((Find-ScSessionResidue @("$dir\absent")).Coverage.Status -ne 'Unavailable') { throw 'Unavailable root missed' }
    if ((Find-ScSessionResidue @()).Coverage.Status -ne 'Unavailable') { throw 'No verified roots must not report clean' }
    $repeat = Find-ScSessionResidue @($dir, "$dir\", $dir.ToUpperInvariant())
    if ($repeat.Findings.Count -ne 2 -or $repeat.Coverage.ItemsRead -ne 2) { throw 'Duplicate roots consumed scan budget' }
    $partial = Find-ScSessionResidue @($dir, "$dir\absent")
    if ($partial.Coverage.Status -ne 'Partial' -or $partial.Findings.Count -ne 2) { throw 'Lost partial results' }
    $expired = Find-ScSessionResidue @($dir) -BudgetSeconds 0
    if (-not $expired.Coverage.Truncated -or $expired.Findings.Count) { throw 'Expired budget allowed reads' }
    if ((Find-ScSessionResidue @('.') -BudgetSeconds 1).Coverage.Status -ne 'Unavailable') { throw 'Relative root allowed' }
    $doc = @{ComputerName='Fixture'; ScreenConnect=@{Instances=@(); SessionEvidence=@{Files=$r.Findings}}}
    $json = $doc | ConvertTo-Json -Depth 10
    if ($json -match 'private-password|fixture-pattern') { throw 'File contents escaped the collector' }
    $fj = Join-Path $dir 'findings.json'
    $html = Join-Path $dir 'report.html'
    [IO.File]::WriteAllText($fj, $json)
    & (Join-Path $repo 'New-InvestigationReport.ps1') -FindingsJson $fj -OutputPath $html | Out-Null
    $text = [IO.File]::ReadAllText($html)
    if (-not $text.Contains('private&amp;file.ps1') -or -not $text.Contains($match[0].Sha256)) { throw 'Missing escaped evidence' }
    Write-Host 'PASS: local session metadata, limits, coverage, escaped report'
} finally {
    Remove-Item -LiteralPath $dir -Recurse -Force
}
