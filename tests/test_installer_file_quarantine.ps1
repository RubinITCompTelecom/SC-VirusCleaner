# ScreenConnect installer files in user folders: found by detection, re-checked
# and quarantined by removal. Uses disposable folders and a throwaway HKCU key
# only; nothing on the real profiles is touched or moved.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$repo = Split-Path -Parent $PSScriptRoot
$failures = New-Object System.Collections.ArrayList
function Check { param([string]$Name, [bool]$Condition) if ($Condition) { Write-Host ('PASS: ' + $Name) } else { Write-Host ('FAIL: ' + $Name) -ForegroundColor Red; [void]$failures.Add($Name) } }

# --- 1. The shared block is byte-identical in detection and removal ----------
function Get-SharedBlock {
    param([string]$Path)
    $text = [IO.File]::ReadAllText($Path) -replace "`r`n", "`n"
    $m = [regex]::Match($text, '(?s)# --- BEGIN SHARED BLOCK: ScreenConnect installer files.*?# --- END SHARED BLOCK: ScreenConnect installer files[^\n]*')
    if (-not $m.Success) { return $null }
    return $m.Value
}
$detectBlock = Get-SharedBlock (Join-Path $repo 'detect-remote-access.ps1')
$removeBlock = Get-SharedBlock (Join-Path $repo 'remove-screenconnect.ps1')
Check 'shared installer block present in detect-remote-access.ps1' ($null -ne $detectBlock)
Check 'shared installer block present in remove-screenconnect.ps1' ($null -ne $removeBlock)
Check 'shared installer block identical in both scripts' ($null -ne $detectBlock -and $detectBlock -ceq $removeBlock)

# --- Load the removal functions under test ----------------------------------
$tokens = $null; $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $repo 'remove-screenconnect.ps1'), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'remove-screenconnect.ps1 did not parse.' }
foreach ($name in @('Test-ScLocalFileAvailable', 'Get-ScInstallerScanRoots', 'Get-ScInstallerProductName', 'Test-ScInstallerFile', 'Find-ScInstallerFiles',
                    'Test-PathContained', 'Get-Sha256File', 'Get-Sha256Hex', 'Get-PathIdentityHash', 'Get-EntryPropertySafe',
                    'Get-SafeInstanceDirectoryName', 'Get-SafeInstanceFileStem', 'Move-ToQuarantine',
                    'Test-PlannedInstallerFile', 'Invoke-InstallerFileQuarantine')) {
    $fn = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }.GetNewClosure(), $true)
    if (-not $fn) { throw ('Function not found: ' + $name) }
    . ([scriptblock]::Create($fn.Extent.Text))
}
$script:Manifest = New-Object System.Collections.ArrayList
$script:ResumeCalls = 0
$script:DeferredQuarantineInstanceIds = New-Object System.Collections.ArrayList
function Write-Log { param($Message, $Level) }
function Write-Section { param($Title) }
function Protect-QuarantinePathAcl { param($Path) }
function Set-RunOnceResume { param($InstanceId, $WorkDir) $script:ResumeCalls++; $true }
function Remove-ResumeTask { param($InstanceId) }
function Add-ManifestEntry {
    param($InstanceId, $Action, $Target, $Result, $Details, $ExitCode, $SourcePath, $DestinationPath, $SourceIdentity)
    [void]$script:Manifest.Add([pscustomobject]@{ InstanceId = $InstanceId; Action = $Action; Target = $Target; Result = $Result; Details = $Details })
}

$work = Join-Path ([IO.Path]::GetTempPath()) ('scc-installer-' + [guid]::NewGuid().ToString('N'))
$regRoot = 'HKCU:\Software\RIT-SCC-Test-' + [guid]::NewGuid().ToString('N')
$sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
$junctions = New-Object System.Collections.ArrayList
try {
    # --- Fixture: one user profile, a redirected Documents, Public ----------
    $userDir = Join-Path $work 'Users\victim'
    $public = Join-Path $work 'Users\Public'
    $outside = Join-Path $work 'Outside'
    foreach ($d in @('Downloads', 'Desktop\a\b\c', 'Documents', 'AppData\Local\Temp', 'OneDrive\Documents')) { $null = New-Item -ItemType Directory -Path (Join-Path $userDir $d) -Force }
    foreach ($d in @('Downloads', 'Desktop', 'Documents')) { $null = New-Item -ItemType Directory -Path (Join-Path $public $d) -Force }
    $null = New-Item -ItemType Directory -Path $outside -Force
    $bytes = [Text.Encoding]::ASCII.GetBytes('MZ fixture, not a real program')
    $files = @{
        Name      = Join-Path $userDir 'Downloads\ScreenConnect.ClientSetup.exe'
        Copy      = Join-Path $userDir 'Downloads\ScreenConnect.ClientSetup (1).msi'
        Deep2     = Join-Path $userDir 'Desktop\a\b\ScreenConnect.WindowsClient.exe'
        Deep3     = Join-Path $userDir 'Desktop\a\b\c\ScreenConnect.TooDeep.exe'
        Temp      = Join-Path $userDir 'AppData\Local\Temp\screenconnect.client.exe'
        Redirect  = Join-Path $userDir 'OneDrive\Documents\ConnectWise Control Setup.exe'
        Public    = Join-Path $public 'Downloads\ScreenConnect.ClientSetup.exe'
        Renamed   = Join-Path $userDir 'Downloads\invoice-4471.exe'
        Automate  = Join-Path $userDir 'Downloads\Agent_Install.exe'
        Unrelated = Join-Path $userDir 'Downloads\notes.exe'
        Text      = Join-Path $userDir 'Downloads\ScreenConnect readme.txt'
        Empty     = Join-Path $userDir 'Downloads\ScreenConnect.Empty.exe'
        Outside   = Join-Path $outside 'ScreenConnect.ClientSetup.exe'
    }
    foreach ($k in $files.Keys) { if ($k -ne 'Empty') { [IO.File]::WriteAllBytes($files[$k], $bytes) } }
    [IO.File]::WriteAllBytes($files.Empty, (New-Object byte[] 0))
    # A junction inside Downloads that leads outside the user folders.
    $junction = Join-Path $userDir 'Downloads\link-out'
    $null = New-Item -ItemType Junction -Path $junction -Target $outside
    [void]$junctions.Add($junction)

    $null = New-Item -Path ($regRoot + '\ProfileList\' + $sid) -Force
    $null = New-ItemProperty -Path ($regRoot + '\ProfileList\' + $sid) -Name ProfileImagePath -Value $userDir -PropertyType ExpandString
    $null = New-Item -Path ($regRoot + '\ProfileList\S-1-5-18') -Force
    $null = New-ItemProperty -Path ($regRoot + '\ProfileList\S-1-5-18') -Name ProfileImagePath -Value $outside -PropertyType ExpandString
    $shellPath = $regRoot + '\Hives\' + $sid + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
    $null = New-Item -Path $shellPath -Force
    $null = New-ItemProperty -Path $shellPath -Name Personal -Value '%USERPROFILE%\OneDrive\Documents' -PropertyType ExpandString
    $null = New-ItemProperty -Path $shellPath -Name Desktop -Value '\\server\share\Desktop' -PropertyType ExpandString
    $regProvider = 'Registry::HKEY_CURRENT_USER\' + $regRoot.Substring(6)

    # Signature and product-name seams: a renamed ConnectWise-signed
    # ScreenConnect client, and a ConnectWise-signed product that is NOT
    # ScreenConnect (must be left alone).
    function Get-AuthenticodeSignature {
        param([string]$LiteralPath, $ErrorAction)
        $leaf = [IO.Path]::GetFileName($LiteralPath)
        if ($leaf -in @('invoice-4471.exe', 'Agent_Install.exe')) {
            return [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN="ConnectWise, LLC", O="ConnectWise, LLC"' } }
        }
        return [pscustomobject]@{ Status = 'NotSigned'; SignerCertificate = $null }
    }
    $realProductName = ${function:Get-ScInstallerProductName}
    function Get-ScInstallerProductName {
        param([string]$Path)
        switch ([IO.Path]::GetFileName($Path)) {
            'invoice-4471.exe' { return 'ScreenConnect | ScreenConnect Client' }
            'Agent_Install.exe' { return 'ConnectWise Automate Agent' }
            default { return '' }
        }
    }

    # --- 2. Scan roots --------------------------------------------------------
    $roots = @(Get-ScInstallerScanRoots -ProfileListPath ($regProvider + '\ProfileList') -HiveRootPrefix ($regProvider + '\Hives') -PublicPath $public)
    $rootPaths = @($roots | ForEach-Object { $_.Path.ToLowerInvariant() })
    Check 'roots: user Downloads, Desktop, Documents and Temp' (($rootPaths -contains (Join-Path $userDir 'Downloads').ToLowerInvariant()) -and ($rootPaths -contains (Join-Path $userDir 'Desktop').ToLowerInvariant()) -and ($rootPaths -contains (Join-Path $userDir 'Documents').ToLowerInvariant()) -and ($rootPaths -contains (Join-Path $userDir 'AppData\Local\Temp').ToLowerInvariant()))
    Check 'roots: redirected Documents (OneDrive) from the user hive' ($rootPaths -contains (Join-Path $userDir 'OneDrive\Documents').ToLowerInvariant())
    Check 'roots: Public Downloads/Desktop/Documents' (@($roots | Where-Object { $_.Owner -eq 'Public' }).Count -eq 3)
    Check 'roots: network-share redirection is not walked' (-not ($rootPaths | Where-Object { $_ -like '\\*' }))
    Check 'roots: non-user SIDs (S-1-5-18) are skipped' (-not ($rootPaths | Where-Object { $_ -like ($outside.ToLowerInvariant() + '*') }))

    # --- 3. Finder ------------------------------------------------------------
    $found = @(Find-ScInstallerFiles -Roots $roots)
    $foundPaths = @($found | ForEach-Object { $_.Path.ToLowerInvariant() })
    foreach ($k in @('Name', 'Copy', 'Deep2', 'Temp', 'Redirect', 'Public', 'Renamed')) {
        Check ('found: ' + $k) ($foundPaths -contains $files[$k].ToLowerInvariant())
    }
    foreach ($k in @('Deep3', 'Automate', 'Unrelated', 'Text', 'Empty', 'Outside')) {
        Check ('not found: ' + $k) (-not ($foundPaths -contains $files[$k].ToLowerInvariant()))
    }
    Check 'not found: nothing reached through the junction' (-not ($foundPaths | Where-Object { $_ -like '*link-out*' }))
    Check 'finder records SHA256 and how it matched' (@($found | Where-Object { -not $_.Sha256 -or -not $_.MatchedBy }).Count -eq 0)
    $renamed = @($found | Where-Object { $_.Path -ieq $files.Renamed })[0]
    Check 'renamed file matched by signature + product name' ($null -ne $renamed -and $renamed.MatchedBy -like 'ConnectWise signature*')

    # --- 4. Removal re-check --------------------------------------------------
    function New-Entry { param([string]$Path, [string]$Sha) [pscustomobject]@{ Path = $Path; Sha256 = $Sha } }
    $nameSha = (Get-FileHash -LiteralPath $files.Name -Algorithm SHA256).Hash
    Check 'recheck: reviewed file passes' ((Test-PlannedInstallerFile -Entry (New-Entry $files.Name $nameSha) -Roots $roots).Ok)
    Check 'recheck: lower-case hash accepted' ((Test-PlannedInstallerFile -Entry (New-Entry $files.Name $nameSha.ToLowerInvariant()) -Roots $roots).Ok)
    Check 'recheck: changed file refused' (-not (Test-PlannedInstallerFile -Entry (New-Entry $files.Name ('0' * 64)) -Roots $roots).Ok)
    Check 'recheck: missing SHA256 refused' (-not (Test-PlannedInstallerFile -Entry (New-Entry $files.Name '') -Roots $roots).Ok)
    $outSha = (Get-FileHash -LiteralPath $files.Outside -Algorithm SHA256).Hash
    Check 'recheck: file outside the user folders refused' (-not (Test-PlannedInstallerFile -Entry (New-Entry $files.Outside $outSha) -Roots $roots).Ok)
    Check 'recheck: path through a junction refused' (-not (Test-PlannedInstallerFile -Entry (New-Entry (Join-Path $junction 'ScreenConnect.ClientSetup.exe') $outSha) -Roots $roots).Ok)
    $unrelSha = (Get-FileHash -LiteralPath $files.Unrelated -Algorithm SHA256).Hash
    Check 'recheck: file that is not ScreenConnect refused' (-not (Test-PlannedInstallerFile -Entry (New-Entry $files.Unrelated $unrelSha) -Roots $roots).Ok)
    $textSha = (Get-FileHash -LiteralPath $files.Text -Algorithm SHA256).Hash
    Check 'recheck: non-.exe/.msi refused' (-not (Test-PlannedInstallerFile -Entry (New-Entry $files.Text $textSha) -Roots $roots).Ok)
    $gone = Test-PlannedInstallerFile -Entry (New-Entry (Join-Path $userDir 'Downloads\ScreenConnect.Gone.exe') $nameSha) -Roots $roots
    Check 'recheck: already-gone file is AlreadyAbsent' ($gone.Ok -and $gone.Reason -eq 'AlreadyAbsent')

    # --- 5. Quarantine (execute) ----------------------------------------------
    $WorkDir = Join-Path $work 'run'
    $quarantineDir = Join-Path $WorkDir 'quarantine'
    $null = New-Item -ItemType Directory -Path $quarantineDir -Force
    $Execute = $true
    function Get-ScInstallerScanRoots { param() $roots }
    $copySha = (Get-FileHash -LiteralPath $files.Copy -Algorithm SHA256).Hash
    $entries = @((New-Entry $files.Name $nameSha), (New-Entry $files.Copy $copySha), (New-Entry $files.Outside $outSha))
    $ok = Invoke-InstallerFileQuarantine -Entries $entries
    Check 'quarantine: run reports failure when one file is refused' (-not $ok)
    Check 'quarantine: approved files moved out of Downloads' (-not (Test-Path -LiteralPath $files.Name) -and -not (Test-Path -LiteralPath $files.Copy))
    $moved = @(Get-ChildItem -LiteralPath (Join-Path $quarantineDir 'installer-files') -File -ErrorAction SilentlyContinue)
    Check 'quarantine: both files are in quarantine\installer-files (never deleted)' ($moved.Count -eq 2)
    Check 'quarantine: refused file left where it was' (Test-Path -LiteralPath $files.Outside)
    Check 'quarantine: manifest has Success for both moves' (@($script:Manifest | Where-Object { $_.Action -eq 'Quarantine' -and $_.Result -eq 'Success' }).Count -eq 2)
    Check 'quarantine: manifest has the refusal' (@($script:Manifest | Where-Object { $_.Action -eq 'InstallerFileVerification' -and $_.Result -eq 'Failed' }).Count -eq 1)

    # A file that cannot be moved now is reported, never queued for reboot.
    $script:Manifest.Clear()
    $tempSha = (Get-FileHash -LiteralPath $files.Temp -Algorithm SHA256).Hash
    $handle = [IO.File]::Open($files.Temp, 'Open', 'Read', 'Read')
    try {
        $ok = Invoke-InstallerFileQuarantine -Entries @((New-Entry $files.Temp $tempSha))
    } finally { $handle.Dispose() }
    Check 'locked file: reported as failed' ((-not $ok) -and @($script:Manifest | Where-Object { $_.Action -eq 'Quarantine' -and $_.Result -eq 'Failed' }).Count -eq 1)
    Check 'locked file: no reboot move queued' ($script:ResumeCalls -eq 0 -and $script:DeferredQuarantineInstanceIds.Count -eq 0)
    Check 'locked file: still in place' (Test-Path -LiteralPath $files.Temp)

    # Dry-run moves nothing.
    $script:Manifest.Clear()
    $Execute = $false
    $ok = Invoke-InstallerFileQuarantine -Entries @((New-Entry $files.Temp $tempSha))
    Check 'dry-run: succeeds, records DryRun, file untouched' ($ok -and (Test-Path -LiteralPath $files.Temp) -and @($script:Manifest | Where-Object { $_.Result -eq 'DryRun' }).Count -eq 1)

    # --- 6. Real product-name reader ------------------------------------------
    $exe = Join-Path $env:windir 'System32\notepad.exe'
    if (Test-Path -LiteralPath $exe) { Check 'product name: read from exe version info' ((& $realProductName -Path $exe) -match 'Microsoft|Notepad') }
    $badMsi = Join-Path $work 'broken.msi'
    [IO.File]::WriteAllBytes($badMsi, $bytes)
    Check 'product name: unreadable msi gives empty, no error' ((& $realProductName -Path $badMsi) -eq '')
    Move-Item -LiteralPath $badMsi -Destination ($badMsi + '.moved')
    Check 'product name: msi handle released (file can be moved)' (Test-Path -LiteralPath ($badMsi + '.moved'))
} finally {
    foreach ($j in $junctions) { if (Test-Path -LiteralPath $j) { [IO.Directory]::Delete($j) } }
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
    if (Test-Path -LiteralPath $regRoot) { Remove-Item -LiteralPath $regRoot -Recurse -Force }
}

if ($failures.Count -gt 0) {
    Write-Host ('FAILED: ' + $failures.Count + ' check(s)') -ForegroundColor Red
    exit 1
}
Write-Host 'PASS: installer files are found in user folders, re-checked and quarantined.'
