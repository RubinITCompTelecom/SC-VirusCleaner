# Regression and unit tests for the 3-phase ScreenConnect detection upgrades:
# - launch-string parser (&amp;, repeated c=, spaces/parens in quotes, decoy ranking, base64 +)
# - renamed service EvidenceDir config capture without setting InstallDir
# - structured 7045 Properties parsing + truncation coverage + renamed service linkage
# - installer scanner (cloud-only placeholder, UpdateConnect alias, unsigned renamed -> review,
#   revoked-cert renamed -> still eligible, Zone.Identifier ADS)
# - binary metadata sweep (sidecar DLL + skipping known instance exes)
# - downstream Renamed filtering in Gui.Core.psm1
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot

$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $repoRoot 'detect-remote-access.ps1'), [ref]$tokens, [ref]$errors)
if (@($errors).Count) { throw "detect-remote-access.ps1 does not parse: $($errors[0].Message)" }

$fnNames = @(
    'Test-AnyLike', 'Get-ScIdentifier', 'Get-ScHexIds', 'Test-ScHostInList',
    'Get-ScParamCandidate', 'Get-ScParameterPair', 'ConvertFrom-ScParamBlob',
    'Test-ScLaunchString', 'Get-ScParamBlobRank', 'Find-ScParamBlob', 'Get-LaunchExePath',
    'Get-Sha256Hex', 'Get-ConnectionsForPids', 'Get-FileFacts',
    'Test-ScLocalFileAvailable', 'Get-ScInstallerProductName', 'Test-ScInstallerFile',
    'Find-ScInstallerFiles', 'Get-ScZoneIdentifier', 'Get-ServiceInstallEvents',
    'Get-ScIndicators', 'Get-ScInstanceWarnings', 'Invoke-ScreenConnectModule',
    'Test-ScArtifactText', 'Find-ScBinaryMetadataEvidence'
)
foreach ($name in $fnNames) {
    $f = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }.GetNewClosure(), $true)
    if (-not $f) { throw "Function $name not found in detect-remote-access.ps1" }
    . ([scriptblock]::Create($f.Extent.Text))
}
foreach ($var in @('$ScKnownKeys', '$script:BlobRegex', '$DefaultIndicatorsJson')) {
    $assign = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq $var }.GetNewClosure(), $true)
    if (-not $assign) { throw "Assignment $var not found" }
    . ([scriptblock]::Create($assign.Extent.Text))
}
function Write-Log { param([string]$Message, [string]$Color) }
function Get-NetTCPConnection { [CmdletBinding()] param() return @() }
function Get-ScInstallerScanRoots { return @() }

$failures = 0
function Check {
    param([string]$Name, [bool]$Ok)
    if ($Ok) { Write-Host "PASS: $Name" } else { Write-Host "FAIL: $Name" -ForegroundColor Red; $script:failures++ }
}

$guid = '11111111-2222-3333-4444-555555555555'

# 1. Launch-string parser fixes
$xmlCfg = '<add key="a" value="?e=Access&amp;y=Guest&amp;h=relay.example.com&amp;p=8041&amp;s=' + $guid + '&amp;k=ABC+DEF/123==&amp;c=Exploited42&amp;c=Site (East)&amp;c=&amp;c=" />'
$blob = Find-ScParamBlob -Text $xmlCfg
Check 'XML-escaped &amp; launch blob is extracted' ($null -ne $blob -and (Test-ScLaunchString -Text $blob))
$map = ConvertFrom-ScParamBlob -Blob $blob
Check 'base64 + in k= is preserved (not turned into space)' ($map['k'] -eq 'ABC+DEF/123==')
Check 'trailing empty &c= does not overwrite earlier non-empty c=' ($map['c'] -eq 'Site (East)')
$pairs = @(Get-ScParameterPair -Blob $blob)
$cVals = @($pairs | Where-Object { $_.Key -eq 'c' -and $_.Value } | ForEach-Object { $_.Value })
Check 'all repeated non-empty c= values including spaces and parens are preserved' ($cVals.Count -eq 2 -and $cVals[0] -eq 'Exploited42' -and $cVals[1] -eq 'Site (East)')

$decoyPlusReal = 'http://decoy.example/path?aa=11111111111111111111&bb=22222222222222222222&cc=33333333333333333333&dd=44444444444444444444 "?e=Support&h=real.relay.net&s=' + $guid + '"'
$picked = Find-ScParamBlob -Text $decoyPlusReal
Check 'strict launch string beats longer generic decoy' ($picked -match 'real\.relay\.net')

$unquoted7045 = "Service Name: Foo Service File Name: C:\x\a.exe ?e=Access&h=relay.net&s=$guid Service Type: user mode service"
$b7045 = Test-ScLaunchString -Text $unquoted7045
Check 'unquoted 7045 does not swallow trailing event text' ($null -ne $b7045 -and $b7045 -notmatch 'Service Type')

# 2. Renamed service EvidenceDir config capture without setting InstallDir
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('scc-upg-' + [guid]::NewGuid().ToString('N'))
$renamedDir = Join-Path $tmp 'WinUpdateHelper'
$rawDir = Join-Path $tmp 'raw'
$null = New-Item -ItemType Directory -Path $renamedDir -Force
$null = New-Item -ItemType Directory -Path $rawDir -Force
try {
    $exePath = Join-Path $renamedDir 'updhelper.exe'
    [IO.File]::WriteAllBytes($exePath, [Text.Encoding]::ASCII.GetBytes('MZ test'))
    [IO.File]::WriteAllText((Join-Path $renamedDir 'updhelper.exe.config'), '<configuration><appSettings><add key="x" value="?e=Access&amp;h=cfg.relay.net&amp;s=' + $guid + '&amp;c=Exploited7&amp;c=" /></appSettings></configuration>')
    [IO.File]::WriteAllBytes((Join-Path $renamedDir 'ScreenConnect.Core.dll'), [Text.Encoding]::ASCII.GetBytes('MZ dll'))

    $svc = [pscustomobject]@{
        Name = 'WinUpdateHelper'; DisplayName = 'Windows Update Helper'
        PathName = ('"' + $exePath + '" "?e=Access&h=svc.relay.net&s=' + $guid + '&c=Exploited9&c="')
        State = 'Running'; StartMode = 'Auto'; StartName = 'LocalSystem'; ProcessId = 0; Description = ''
    }
    $target = @{ servicePatterns = @('ScreenConnect*'); pathPatterns = @(); uninstallPatterns = @(); processPatterns = @('ScreenConnect.*') }
    $ev7045 = [pscustomobject]@{
        TimeUtc = '2026-12-01 10:00:00'; RecordId = 42; ServiceName = 'WinUpdateHelper'
        ImagePath = $svc.PathName; ServiceType = 'user mode service'; StartType = 'auto start'
        AccountName = 'LocalSystem'; Message = 'Localized non-English message'
    }
    $mod = Invoke-ScreenConnectModule -Services @($svc) -Processes @() -UninstallEntries @() -Events @($ev7045) -Target $target -RawDir $rawDir
    $inst = @($mod.Instances)[0]
    Check 'renamed service keeps InstallDir empty' (-not $inst.InstallDir)
    Check 'renamed service sets EvidenceDir and captures config file' ($inst.EvidenceDir -eq $renamedDir -and @($inst.ConfigFiles).Count -eq 1 -and @($mod.RawFilesSaved).Count -eq 1)
    Check 'repeated c= maps into CustomProperties and CustomPropertyValues' ($inst.CustomProperties['Custom1'] -eq 'Exploited9' -and ($inst.CustomPropertyValues -contains 'Exploited9') -and -not $inst.UnknownParams.Contains('c'))
    Check 'localized 7045 links to renamed service via ServiceName and stays out of Historical' (@($inst.ServiceInstallEvents).Count -eq 1 -and @($mod.Historical).Count -eq 0)

    # 3. Get-ServiceInstallEvents structured Properties + truncation coverage
    function Get-WinEvent {
        param([hashtable]$FilterHashtable, [int]$MaxEvents, $ErrorAction)
        return @(1..3 | ForEach-Object {
            [pscustomobject]@{
                RecordId = $_
                TimeCreated = (Get-Date '2026-12-01T12:00:00Z').AddMinutes($_)
                Message = "msg $_"
                Properties = @(
                    [pscustomobject]@{ Value = "Svc$_" },
                    [pscustomobject]@{ Value = "C:\x\s$_.exe" },
                    [pscustomobject]@{ Value = 'user mode service' },
                    [pscustomobject]@{ Value = 'auto start' },
                    [pscustomobject]@{ Value = 'LocalSystem' }
                )
            }
        })
    }
    $evOut = @(Get-ServiceInstallEvents -MaxEvents 2)
    Check 'Get-ServiceInstallEvents parses Properties and detects truncation' ($evOut.Count -eq 2 -and $evOut[0].ServiceName -eq 'Svc1' -and $script:ServiceInstallEventCoverage.Truncated -eq $true -and $script:ServiceInstallEventCoverage.Status -eq 'Partial')

    # 4. Installer classifier rules (revoked cert eligible, unsigned renamed -> review, UpdateConnect -> review, cloud-only -> review)
    function Get-AuthenticodeSignature {
        param([string]$LiteralPath, $ErrorAction)
        switch ([IO.Path]::GetFileName($LiteralPath)) {
            'revoked-renamed.exe'  { return [pscustomobject]@{ Status = 'UnknownError'; SignerCertificate = [pscustomobject]@{ Subject = 'CN="ConnectWise, LLC"' } } }
            'unsigned-renamed.exe' { return [pscustomobject]@{ Status = 'NotSigned'; SignerCertificate = $null } }
            default                { return [pscustomobject]@{ Status = 'NotSigned'; SignerCertificate = $null } }
        }
    }
    function Get-ScInstallerProductName {
        param([string]$Path)
        switch ([IO.Path]::GetFileName($Path)) {
            'revoked-renamed.exe'  { return 'ScreenConnect Client' }
            'unsigned-renamed.exe' { return 'ScreenConnect Client' }
            default                { return '' }
        }
    }
    $revRes = Test-ScInstallerFile -Path 'C:\x\revoked-renamed.exe'
    Check 'revoked ConnectWise-signed renamed installer stays eligible (2026-11-25 policy)' ($revRes.IsInstaller -eq $true -and -not $revRes.ReviewOnly)
    $unsRes = Test-ScInstallerFile -Path 'C:\x\unsigned-renamed.exe'
    Check 'unsigned renamed file with ScreenConnect metadata goes to ReviewOnly' (-not $unsRes.IsInstaller -and $unsRes.ReviewOnly -eq $true)
    $aliRes = Test-ScInstallerFile -Path 'C:\x\UpdateConnect.ClientSetup.exe'
    Check 'UpdateConnect.ClientSetup alias alone goes to ReviewOnly' (-not $aliRes.IsInstaller -and $aliRes.ReviewOnly -eq $true)
    $cldRes = Test-ScInstallerFile -Path 'C:\x\ScreenConnect.ClientSetup.exe' -CloudOnly
    Check 'cloud-only ScreenConnect file goes to ReviewOnly without opening' (-not $cldRes.IsInstaller -and $cldRes.ReviewOnly -eq $true)

    # 5. Binary metadata sweep finds sidecar DLL on unmatched service and skips already-known instance exes
    $otherDir = Join-Path $tmp 'UnmatchedAgent'
    $null = New-Item -ItemType Directory -Path $otherDir -Force
    $otherExe = Join-Path $otherDir 'agent.exe'
    [IO.File]::WriteAllBytes($otherExe, [Text.Encoding]::ASCII.GetBytes('MZ agent'))
    [IO.File]::WriteAllBytes((Join-Path $otherDir 'ScreenConnect.Core.dll'), [Text.Encoding]::ASCII.GetBytes('MZ core'))
    $unmatchedSvc = [pscustomobject]@{ Name = 'StoppedHelper'; PathName = ('"' + $otherExe + '"') }
    $binScan = Find-ScBinaryMetadataEvidence -Services @($svc, $unmatchedSvc) -Processes @() -Instances $mod.Instances
    Check 'binary sweep catches unmatched stopped service via sidecar DLL and skips known instance exe' (@($binScan.Findings).Count -eq 1 -and @($binScan.Findings)[0].Identity -eq 'StoppedHelper')

    # 6. Gui.Core.psm1 filters Renamed out of selectable Instances into ManualReviewInstances
    Import-Module (Join-Path $repoRoot 'gui\Gui.Core.psm1') -Force
    $fJson = Join-Path $tmp 'findings.json'
    @{
        ComputerName = 'TESTPC'; GeneratedUtc = '2026-12-13 10:00:00'
        ScreenConnect = @{
            Instances = @(
                @{ Key = 'renamed:svc:WinUpdateHelper'; Renamed = $true; ServiceName = 'WinUpdateHelper'; RelayHost = 'bad.example'; MainExe = $exePath }
            )
            InstallerFiles = @()
            ReviewFindings = @(@{ Kind = 'BinaryMetadata'; Source = 'Service'; Identity = 'StoppedHelper'; Path = $otherExe })
            ActivityEvents = @()
            ParseIssues = @(); Historical = @()
        }
        OtherTargets = @()
    } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $fJson -Encoding UTF8
    $view = Get-GuiFindingsView -Path $fJson
    Check 'GUI moves Renamed instances out of selectable Instances into ManualReviewInstances' (@($view.Instances).Count -eq 0 -and @($view.ManualReviewInstances).Count -eq 1 -and $view.ReviewFindingsCount -eq 1)
} finally {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
}

if ($failures) { throw "$failures detector upgrade check(s) failed" }
Write-Host 'PASS: detector upgrades'
