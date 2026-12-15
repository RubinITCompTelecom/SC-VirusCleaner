# Exercise the real review writer with -WhatIfOnly. The remover accepts -PlanFile,
# not -Plan. Load only its read-only validation functions, never its script body.
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
foreach ($scriptName in 'detect-remote-access.ps1','remove-screenconnect.ps1') {
    $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $repo $scriptName), [ref]$null, [ref]$null)
    $names = if ($scriptName -eq 'detect-remote-access.ps1') {
        'Get-ScIdentifier','Get-FileFacts','Invoke-ScreenConnectModule'
    } else {
        'Get-EntryPropertySafe','Get-PlanInstanceId','Expand-Env','Get-PathBinaryLeaf',
        'Get-ScreenConnectIdentity','Test-ScreenConnectInstance','Test-PlannedInstallerFile'
    }
    foreach ($name in $names) {
        $fn = $ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name}, $true)
        if (-not $fn) { throw "Missing $name" }
        . ([scriptblock]::Create($fn.Extent.Text))
    }
}
function Write-Log {}
function Get-ConnectionsForPids {}
function Get-ScInstallerScanRoots {}
function Find-ScInstallerFiles {}
function Get-DirsMatching { Get-Item -LiteralPath $primary }
function Read-Host { 'y' }
function Get-AuthenticodeSignature {
    [CmdletBinding()] param($LiteralPath)
    # The remover stringifies File. An issuer containing a directory marker
    # must never supply the missing directory evidence for gate A.
    [pscustomobject]@{
        Status = 'Valid'; StatusMessage = 'Verified'
        SignerCertificate = [pscustomobject]@{
            Subject = 'CN=Fixture'; Issuer = 'CN=Example\ScreenConnect'; Thumbprint = 'ABCD'
            NotBefore = [datetime]'2025-01-01'; NotAfter = [datetime]'2026-01-01'
        }
    }
}
function Get-RemovalView($Report, $Case) {
    $dir = Join-Path $work $Case
    $json = Join-Path $work 'findings.json'
    $Report | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $json -Encoding UTF8
    & (Join-Path $repo 'Invoke-ReviewAndRemove.ps1') -FindingsJson $json -WorkDir $dir -MinFreeGB 0 -WhatIfOnly *> $null
    $plan = Get-Content -LiteralPath (Join-Path $dir 'plan.json') -Raw | ConvertFrom-Json
    # Source hash, timestamps and review metadata necessarily differ. Compare
    # the selection, target paths, identities and actual dry-run verdicts.
    $Execute = $false
    $records = @(foreach ($item in $plan.ScreenConnectInstances) {
        [ordered]@{
            Id = Get-PlanInstanceId $item
            Service = $item.ServiceName; Image = $item.ServiceImagePath; Directory = $item.InstallDir
            Binary = $item.MainExe; Registry = $item.UninstallRegistryKey
            Verdict = Test-ScreenConnectInstance $item
        }
    })
    $files = @(foreach ($entry in $plan.ScreenConnectInstallerFiles) {
        [ordered]@{ Hash = $entry.Sha256; Check = Test-PlannedInstallerFile $entry @() }
    })
    if ($records.Count -ne 2 -or -not $records[0].Verdict.Verified -or $records[1].Verdict.Verified -or
        $files.Count -ne 1 -or $files[0].Check.Reason -ne 'AlreadyAbsent') { throw "Unexpected selection or verification in $Case" }
    [ordered]@{ Decision = $plan.Decision; Instances = $records; Installers = $files } | ConvertTo-Json -Depth 8 -Compress
}

$work = Join-Path ([IO.Path]::GetTempPath()) ('scc-guard-' + [guid]::NewGuid().ToString('N'))
$primary = Join-Path $work 'Unrelated'
$null = New-Item -ItemType Directory -Path $primary -Force
try {
    [IO.File]::WriteAllText((Join-Path $primary 'ServiceScreenConnect.exe'), 'fixture')
    $result = Invoke-ScreenConnectModule -Services @() -Processes @() -UninstallEntries @() -Events @() -Target @{pathPatterns=@('fixture')}
    $invalid = $result.Instances[0]
    $valid = @{Identifier='aaaaaaaaaaaaaaaa'; InstallDir='C:\ScreenConnect Client (aaaaaaaaaaaaaaaa)'; MainExe='C:\ScreenConnect Client (aaaaaaaaaaaaaaaa)\ServiceScreenConnect.exe'}
    $installer = @{Path=(Join-Path $work 'absent.msi'); Sha256=('ab' * 32)}
    $sc = @{Instances=@($valid,$invalid,@{Renamed=$true; Identifier='renamed'}); InstallerFiles=@($installer)}
    $report = @{ScreenConnect=$sc}
    $details = $invalid.SignatureDetails
    if ($details.SignerIssuer -ne 'CN=Example\ScreenConnect') { throw 'Missing isolated signature evidence' }
    $invalid.Remove('SignatureDetails')
    $invalid.Remove('AdditionalDirs')
    $baseline = Get-RemovalView $report 'baseline'

    $invalid['SignatureDetails'] = $details
    $invalid['AdditionalDirs'] = @('C:\ScreenConnect Client (bbbbbbbbbbbbbbbb)')
    $invalid['SystemComponent'] = 1
    $invalid['Warnings'] = @(foreach ($code in 'HiddenFromProgramsList','TamperedBinary','UnsignedBinary','SignatureNotTrusted',
        'NonConnectWiseSigner','PunycodeRelay','UnusualPort','RogueClientId','ExploitedTag','IocRelay','IocConnection') {
        @{ Code=$code; Level='High'; Text='example' }
    })
    $sc['ReviewFindings'] = @(foreach ($kind in 'InstallerDatabase','ClickOnceRegistry','SafeBootKey') {
        @{Kind=$kind; Path='C:\ScreenConnect Client (cccccccccccccccc)\ServiceScreenConnect.exe'; Identifier='cccccccccccccccc'}
    })
    $sc['ProcessLineage'] = @(@{ProcessId=123; Name='fixture.exe'})
    $sc['SessionEvidence'] = @{Files=@(@{Path=$valid.MainExe})}
    $sc['ActivityEvents'] = @(@{SessionUser='fixture'; TransferredFiles=@($valid.MainExe)})
    $installer['EmbeddedIdentitySource'] = 'DownloadUrl'
    $installer['EmbeddedRelayHost'] = 'example.invalid'
    $installer['EmbeddedPort'] = 443
    $installer['EmbeddedSessionType'] = 'Access'
    $installer['EmbeddedKeyFingerprint'] = '1111111111111111'
    if ((Get-RemovalView $report 'enriched') -cne $baseline) { throw 'Review evidence changed removal targets or dry-run verdicts' }
    Write-Host 'PASS: review-only evidence leaves removal selection and verification unchanged'
} finally {
    if ((Resolve-Path -LiteralPath $work).ProviderPath -eq [IO.Path]::GetFullPath($work)) {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}
