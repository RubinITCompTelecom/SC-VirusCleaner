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
    'Test-ScLaunchBlob', 'Test-ScLaunchString', 'Get-ScParamBlobRank', 'Find-ScParamBlob', 'Get-LaunchExePath',
    'Get-Sha256Hex', 'Get-ConnectionsForPids', 'Get-FileFacts',
    'Test-ScLocalFileAvailable', 'Get-ScInstallerProductName', 'Test-ScInstallerFile',
    'Find-ScInstallerFiles', 'Get-ScZoneIdentifier', 'Get-ServiceInstallEvents',
    'Get-ScIndicators', 'Get-ScInstanceWarnings', 'Invoke-ScreenConnectModule',
    'Test-ScArtifactText', 'Find-ScBinaryMetadataEvidence',
    'Get-ScApplicationActivity', 'Find-ScSupportArtifacts', 'Get-ScAdditionalActivityEvents'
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

$decoyPlusReal = 'http://decoy.example/path?h=decoy.example&aa=11111111111111111111&bb=22222222222222222222&cc=33333333333333333333 "?e=Access&c=Site (East)&h=real.relay.net&s=' + $guid + '"'
$picked = Find-ScParamBlob -Text $decoyPlusReal
Check 'strict launch string with spaces/parens before h=/s= beats longer rank-2 decoy' ($picked -match 'real\.relay\.net')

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
    # One instance, two roots. Identical leaf names must not overwrite raw evidence.
    function Get-DirsMatching { param($Pattern) Get-Item -LiteralPath $Pattern }
    $primary = Join-Path $tmp 'Programs\ScreenConnect Client (0123456789abcdef)'
    $secondary = Join-Path $tmp 'Data\ScreenConnect Client (0123456789abcdef)'
    $null = New-Item -ItemType Directory -Path $primary,$secondary -Force
    [IO.File]::WriteAllText((Join-Path $primary 'user.config'), '<configuration/>')
    [IO.File]::WriteAllText((Join-Path $secondary 'user.config'), $xmlCfg)
    $fixture = @{ Services = @(); Processes = @(); UninstallEntries = @(); Events = @(); RawDir = $rawDir }
    $one = Invoke-ScreenConnectModule @fixture -Target @{ pathPatterns = @($primary) }
    $twoRoots = @{ pathPatterns = @($primary,$secondary,$secondary) }
    $two = Invoke-ScreenConnectModule @fixture -Target $twoRoots
    $both = @($two.Instances)[0]
    Check 'same id reads both configs once and parses secondary relay' (@($two.Instances).Count -eq 1 -and $both.ConfigFiles.Count -eq 2 -and $both.RelayHost -eq 'relay.example.com')
    Check 'same-name config copies survive separately' (@($two.RawFilesSaved | Sort-Object -Unique).Count -eq 2 -and [IO.File]::ReadAllText($two.RawFilesSaved[0]) -eq '<configuration/>' -and [IO.File]::ReadAllText($two.RawFilesSaved[1]) -eq $xmlCfg)
    $fields = 'Key','Identifier','Renamed','ServiceName','ServiceImagePath','MainExe','File','InstallDir','UninstallRegistryKey','Processes'
    Check 'removal inputs unchanged' (($one.Instances | Select-Object $fields | ConvertTo-Json -Compress) -ceq ($two.Instances | Select-Object $fields | ConvertTo-Json -Compress))
    $missing = Join-Path $tmp 'Absent\ScreenConnect Client (0123456789abcdef)'
    $service = @{ Name='ScreenConnect Client (0123456789abcdef)'; PathName=('"'+$missing+'\ScreenConnect.ClientService.exe"') }
    $serviceTarget = @{ pathPatterns=@($secondary); servicePatterns=@('ScreenConnect*') }
    $orphan = Invoke-ScreenConnectModule -Services @($service) -Processes @() -UninstallEntries @() -Events @() -Target $serviceTarget
    Check 'secondary config cannot supply primary binary facts' ($orphan.Instances[0].InstallDir -eq $missing -and
        $orphan.Instances[0].RelayHost -eq 'relay.example.com' -and $null -eq $orphan.Instances[0].File)
    [IO.File]::WriteAllBytes((Join-Path $secondary 'large.config'), (New-Object byte[] 1MB))
    Check 'byte budget shared across roots' ((Invoke-ScreenConnectModule @fixture -Target $twoRoots).Instances[0].ConfigFiles.Count -eq 2)
    $padding = Join-Path $primary 'a.config'
    [IO.File]::WriteAllBytes($padding, (New-Object byte[] 1MB))
    $limited = Invoke-ScreenConnectModule @fixture -Target $twoRoots
    Check 'config limit keeps user configs and records skipped files' ($limited.Instances[0].RelayHost -eq 'relay.example.com' -and $limited.ParseIssues.Issue -match 'config limit')
    Remove-Item -LiteralPath $padding
    1..24 | ForEach-Object { [IO.File]::WriteAllText((Join-Path $secondary "$_.config"), 'x') }
    Check '20 config limit shared across roots' ((Invoke-ScreenConnectModule @fixture -Target $twoRoots).Instances[0].ConfigFiles.Count -eq 20)
    $exePath = Join-Path $renamedDir 'updhelper.exe'
    [IO.File]::WriteAllBytes($exePath, [Text.Encoding]::ASCII.GetBytes('MZ test'))
    [IO.File]::WriteAllText((Join-Path $renamedDir 'updhelper.exe.config'), '<configuration><appSettings><add key="x" value="?e=Access&amp;h=cfg.relay.net&amp;s=' + $guid + '&amp;c=Exploited7&amp;c=" /></appSettings></configuration>')
    [IO.File]::WriteAllText((Join-Path $renamedDir 'unrelated.config'), '<configuration><connectionStrings><add name="db" connectionString="secret" /></connectionStrings></configuration>')
    [IO.File]::WriteAllBytes((Join-Path $renamedDir 'ScreenConnect.Core.dll'), [Text.Encoding]::ASCII.GetBytes('MZ dll'))

    $svc = [pscustomobject]@{
        Name = 'WinUpdateHelper'; DisplayName = 'Windows Update Helper'
        PathName = ('"' + $exePath + '" "?e=Access&h=svc.relay.net&s=' + $guid + '&c=Exploited9&c="')
        State = 'Running'; StartMode = 'Auto'; StartName = 'LocalSystem'; ProcessId = 0; Description = ''
    }
    $target = @{ servicePatterns = @('ScreenConnect*'); pathPatterns = @(); uninstallPatterns = @(); processPatterns = @('ScreenConnect.*') }
    # Real Windows Event 7045 logs DisplayName in Properties[0] (ServiceName).
    $ev7045 = [pscustomobject]@{
        TimeUtc = '2026-12-01 10:00:00'; RecordId = 42; ServiceName = 'Windows Update Helper'
        ImagePath = $svc.PathName; ServiceType = 'user mode service'; StartType = 'auto start'
        AccountName = 'LocalSystem'; Message = 'Localized non-English message'
    }
    $mod = Invoke-ScreenConnectModule -Services @($svc) -Processes @() -UninstallEntries @() -Events @($ev7045) -Target $target -RawDir $rawDir
    $inst = @($mod.Instances)[0]
    Check 'renamed service keeps InstallDir empty' (-not $inst.InstallDir)
    Check 'renamed service sets EvidenceDir and captures only exe/SC config (skips unrelated.config)' ($inst.EvidenceDir -eq $renamedDir -and @($inst.ConfigFiles).Count -eq 1 -and @($inst.ConfigFiles)[0].Name -eq 'updhelper.exe.config' -and @($mod.RawFilesSaved).Count -eq 1)
    Check 'repeated c= maps into CustomProperties and CustomPropertyValues' ($inst.CustomProperties['Custom1'] -eq 'Exploited9' -and ($inst.CustomPropertyValues -contains 'Exploited9') -and -not $inst.UnknownParams.Contains('c'))
    Check 'localized 7045 with DisplayName links to renamed service and stays out of Historical' (@($inst.ServiceInstallEvents).Count -eq 1 -and @($mod.Historical).Count -eq 0)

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

    # 7. Test-ScLocalFileAvailable handles $null without throwing
    Check 'Test-ScLocalFileAvailable accepts $null and returns $false' ((Test-ScLocalFileAvailable -Item $null) -eq $false)

    # 8. Get-ScZoneIdentifier parses real Zone.Identifier ADS with = in HostUrl
    $adsFile = Join-Path $tmp 'downloaded.exe'
    [IO.File]::WriteAllBytes($adsFile, [Text.Encoding]::ASCII.GetBytes('MZ ads'))
    Set-Content -LiteralPath $adsFile -Stream 'Zone.Identifier' -Value "[ZoneTransfer]`r`nZoneId=3`r`nHostUrl=https://relay.example/Bin/Setup.exe?e=Access&h=relay.example`r`nReferrerUrl=https://portal.example/" -Encoding ASCII
    $zi = Get-ScZoneIdentifier -Path $adsFile
    Check 'Get-ScZoneIdentifier reads ZoneId and HostUrl with = signs' ($zi.ZoneId -eq '3' -and $zi.HostUrl -eq 'https://relay.example/Bin/Setup.exe?e=Access&h=relay.example')

    # 9. Get-ScApplicationActivity preserves Oldest/Newest coverage timestamps
    function Get-WinEvent {
        param([string]$LogName, [string]$FilterXPath, [hashtable]$FilterHashtable, [int]$MaxEvents, $ErrorAction)
        if ($FilterXPath) {
            return @([pscustomobject]@{
                RecordId = 9001; Id = 100; ProviderName = 'ScreenConnect Client (abcd)'
                TimeCreated = (Get-Date '2026-12-05T08:30:00Z'); Message = 'Connected to relay'
            })
        }
        if ($FilterHashtable -and $FilterHashtable.Id -eq 7040) {
            return @([pscustomobject]@{
                RecordId = 7001; Id = 7040; ProviderName = 'Service Control Manager'
                TimeCreated = $null; Message = 'start type changed'
                Properties = @(
                    [pscustomobject]@{ Value = 'Different Display Name' },
                    [pscustomobject]@{ Value = 'auto start' },
                    [pscustomobject]@{ Value = 'disabled' },
                    [pscustomobject]@{ Value = 'WinUpdateHelper' }
                )
            })
        }
        return @()
    }
    $appOut = Get-ScApplicationActivity -MaxEventsPerProvider 10
    Check 'activity hint alone does not establish a session layout' ($appOut.Coverage.UnparsedSessionEvents -eq 1 -and
        $appOut.Events[0].Detail -eq 'Connected to relay' -and $appOut.Events[0].Activity -eq 'Connected' -and
        $null -eq $appOut.Events[0].SessionAction -and $null -eq $appOut.Events[0].SessionUser -and $null -eq $appOut.Events[0].TransferredFiles)
    Check 'Get-ScApplicationActivity populates OldestEventReadUtc and NewestEventReadUtc' ($appOut.Coverage.OldestEventReadUtc -eq '2026-12-05 08:30:00' -and $appOut.Coverage.NewestEventReadUtc -eq '2026-12-05 08:30:00')

    # 10. System 7040 matches via Properties[3] (internal key) and tolerates null TimeCreated
    $addOut = Get-ScAdditionalActivityEvents -Instances $mod.Instances -IsAdmin $false -MaxEvents 10
    Check 'System 7040 matches renamed service via Properties[3] and handles null TimeCreated' (@($addOut.Events | Where-Object { $_.EventId -eq 7040 }).Count -eq 1)

    # 11. Invoke-ReviewAndRemove exits 1 (not 0) when a live Renamed instance is present
    $psExe = if ($PSVersionTable.PSEdition -eq 'Core') { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'powershell.exe' }
    & $psExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $repoRoot 'Invoke-ReviewAndRemove.ps1') -FindingsJson $fJson -WorkDir (Join-Path $tmp 'wrap') | Out-Null
    Check 'Invoke-ReviewAndRemove exits 1 when live Renamed copy remains' ($LASTEXITCODE -eq 1)
} finally {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
}

if ($failures) { throw "$failures detector upgrade check(s) failed" }
Write-Host 'PASS: detector upgrades'
