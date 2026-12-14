<#
  Test-ScannerProcessContracts.ps1 - CI contract for the attended scanner
  line-up (owner update 2026-09-15: restore KVRT and ESET as official
  downloads; Malwarebytes installs via winget with an official consumer
  offline-installer fallback; AdwCleaner and Defender remain removed).

  Contracts checked:
    1. Get-AVTools.ps1 stages KVRT.exe + esetonlinescanner.exe and does NOT
       stage MBSetup.exe; Malwarebytes is documented as winget-installed.
    2. Get-AVTools.ps1 uses official vendor download URLs as the ONLY source -
       no internal-share/NAS fallback (removed v1.7.22).
    3. Invoke-GUIScanner.ps1 accepts KVRT, ESET and Malwarebytes; KVRT/ESET
       are staged EXEs, Malwarebytes tries winget and falls back to the
       official Malwarebytes consumer offline installer, then launches mbam.exe.
    4. Invoke-AVUninstaller.ps1 uninstalls Malwarebytes via winget.
    5. START-HERE.bat Step 6c delegates Malwarebytes to Invoke-GUIScanner so
       the same winget + offline-installer fallback is used.

  PS 5.1 compatible. Pure ASCII, no BOM.
#>

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$repoRoot  = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$avTools   = Join-Path $repoRoot 'tools\Get-AVTools.ps1'
$guiScanner = Join-Path $repoRoot 'Invoke-GUIScanner.ps1'
$cleanup = Join-Path $repoRoot 'sc-cleanup.ps1'
$downloadDiagnostics = Join-Path $repoRoot 'Get-MalwarebytesDownloadDiagnostics.ps1'

$script:failures = @()
function Add-Failure { param([string]$Message) $script:failures += $Message }

# --- Contract 1: stager stages KVRT / ESET (not MBSetup) ------------------
Write-Host 'Section 1: Get-AVTools.ps1 stages KVRT / ESET (Malwarebytes via winget)'
if (-not (Test-Path -LiteralPath $avTools)) { Add-Failure 'Get-AVTools.ps1 missing.' }
else {
    $text = [System.IO.File]::ReadAllText($avTools)
    if ($text -notmatch 'KVRT\.exe') { Add-Failure 'Get-AVTools.ps1 does not stage KVRT.exe.' }
    if ($text -notmatch 'esetonlinescanner\.exe') { Add-Failure 'Get-AVTools.ps1 does not stage esetonlinescanner.exe.' }
    if ($text -match '\$mbPath') { Add-Failure 'Get-AVTools.ps1 still defines the MBSetup staging target - Malwarebytes must be winget-only since v1.7.3.' }
    if ($text -match 'downloads\.malwarebytes\.com') { Add-Failure 'Get-AVTools.ps1 still downloads Malwarebytes - winget-only since v1.7.3.' }
    if ($text -notmatch 'winget install -e --id Malwarebytes\.Malwarebytes') { Add-Failure 'Get-AVTools.ps1 does not document the winget install for Malwarebytes.' }
    if ($text -match 'adwcleaner\.exe') { Add-Failure 'Get-AVTools.ps1 still references adwcleaner.exe.' }
    if ($text -notmatch 'devbuilds\.s\.kaspersky-labs\.com/kvrt/latest/full/KVRT\.exe') {
        Add-Failure 'Get-AVTools.ps1 missing the official KVRT download URL.'
    }
    if ($text -notmatch 'download\.eset\.com/com/eset/tools/online_scanner/latest/esetonlinescanner\.exe') {
        Add-Failure 'Get-AVTools.ps1 missing the official ESET Online Scanner download URL.'
    }
    if ($text -notmatch '\[switch\]\$Force') { Add-Failure 'Get-AVTools.ps1 missing the -Force re-download switch (skip-existing needs an explicit override).' }
    if ($text -notmatch 'skipping download') { Add-Failure 'Get-AVTools.ps1 does not skip an already-present valid tool copy.' }
    if ($text -notmatch 'corrupt/partial') { Add-Failure 'Get-AVTools.ps1 does not re-download corrupt/partial (under 1 MB) copies.' }
    if ($text -notmatch '1048576') { Add-Failure 'Get-AVTools.ps1 missing the 1 MB sanity threshold constant.' }
    if ($text -notmatch 'CORRUPT \(under 1 MB') { Add-Failure 'Get-AVTools.ps1 -Verify does not flag under-1-MB copies as corrupt.' }
    if ($text -notmatch 'function Test-PeExecutable') { Add-Failure 'Get-AVTools.ps1 missing the PE-header validity check (Test-PeExecutable) - a broken-but-big download would be skipped as "already present".' }
    if ($text -notmatch 'not a valid executable') { Add-Failure 'Get-AVTools.ps1 does not report corrupt PE files as such (not a valid executable).' }
    if ($text -match '10\\.0\\.0\\.5') { Add-Failure 'Get-AVTools.ps1 still contains the internal-share/NAS path - the fallback was removed in v1.7.22 (official URLs only).' }
    if ($text -match 'InternalShare') { Add-Failure 'Get-AVTools.ps1 still defines an InternalShare parameter - the NAS fallback was removed in v1.7.22.' }
    if ($text -notmatch '\$part = \$Dest \+ ''\.part''') { Add-Failure 'Get-AVTools.ps1 does not download to a .part staging file (atomic swap needed so a partial download cannot poison the staged exe).' }
    if ($text -notmatch 'Move-Item -LiteralPath \$part -Destination \$Dest') { Add-Failure 'Get-AVTools.ps1 does not atomically swap the .part file into place after the size check.' }
    if ($text -match 'Remove-Item -LiteralPath \$Dest') { Add-Failure 'Get-AVTools.ps1 deletes the destination BEFORE the download - a failed fetch leaves nothing staged (must keep the old file until a verified replacement exists).' }

    # BITS progress regression: use a fake async BITS job so this stays a
    # deterministic, network-free behavior test. The real code must render an
    # actual PowerShell progress record even though the IWR fallback remains
    # globally suppressed for throughput.
    # Start at the stall-limit variable so Test-BitsStall (used by the loop) is loaded too.
    $start = $text.IndexOf('$script:BitsStallSeconds')
    $end = $text.IndexOf('function Get-DownloadFile {', $start)
    if ($start -lt 0 -or $end -le $start) {
        Add-Failure 'Get-AVTools.ps1 BITS download helper cannot be isolated for the progress probe.'
    } else {
        $script:progressEvents = @()
        $script:fakeBitsIndex = 0
        $script:fakeBitsStates = @(
            (New-Object PSObject -Property @{ JobId = 'fake-bits-job'; JobState = 'Transferring'; TotalBytes = [int64](10 * 1MB); BytesTransferred = [int64]0 }),
            (New-Object PSObject -Property @{ JobId = 'fake-bits-job'; JobState = 'Transferring'; TotalBytes = [int64](10 * 1MB); BytesTransferred = [int64](5 * 1MB) }),
            (New-Object PSObject -Property @{ JobId = 'fake-bits-job'; JobState = 'Transferred'; TotalBytes = [int64](10 * 1MB); BytesTransferred = [int64](10 * 1MB) })
        )
        function Start-BitsTransfer {
            [CmdletBinding()]
            param([string]$Source, [string]$Destination, [string]$DisplayName, [switch]$Asynchronous)
            return (New-Object PSObject -Property @{ JobId = 'fake-bits-job' })
        }
        function Get-BitsTransfer {
            [CmdletBinding()]
            param([string]$JobId)
            $state = $script:fakeBitsStates[[Math]::Min($script:fakeBitsIndex, $script:fakeBitsStates.Count - 1)]
            $script:fakeBitsIndex++
            return $state
        }
        function Complete-BitsTransfer {
            [CmdletBinding()]
            param($BitsJob)
        }
        function Start-Sleep {
            param([int]$Seconds)
        }
        function Say {
            param([string]$Message, [string]$Color = 'Gray')
        }
        function Write-Progress {
            [CmdletBinding()]
            param([string]$Activity, [string]$Status, [int]$PercentComplete, [switch]$Completed)
            $script:progressEvents += (New-Object PSObject -Property @{
                Activity = $Activity
                Status = $Status
                PercentComplete = $PercentComplete
                Completed = [bool]$Completed
                HasPercent = $PSBoundParameters.ContainsKey('PercentComplete')
            })
        }
        $env:OS = 'Windows_NT'
        $Quiet = $false
        $ProgressPreference = 'SilentlyContinue'
        . ([scriptblock]::Create($text.Substring($start, $end - $start)))
        try {
            Start-DownloadFast -Url 'https://example.invalid/tool.exe' -OutFile 'C:\\fake-tool.part' -Label 'fake-tool.exe'
        } catch {
            Add-Failure ("Get-AVTools.ps1 fake BITS progress probe threw: " + $_.Exception.Message)
        }
        if ($ProgressPreference -ne 'SilentlyContinue') {
            Add-Failure 'Get-AVTools.ps1 BITS path did not restore the suppressed IWR progress preference.'
        }
        $percentEvents = @($script:progressEvents | Where-Object { $_.HasPercent })
        $completedEvents = @($script:progressEvents | Where-Object { $_.Completed })
        if ($percentEvents.Count -eq 0 -or -not ($percentEvents.PercentComplete -contains 0) -or -not ($percentEvents.PercentComplete -contains 100)) {
            Add-Failure 'Get-AVTools.ps1 BITS path does not emit visible 0%-to-100% Write-Progress updates.'
        }
        if ($completedEvents.Count -eq 0) {
            Add-Failure 'Get-AVTools.ps1 BITS path does not clear its progress bar with Write-Progress -Completed.'
        }
    }
    if ($script:failures.Count -eq 0) { Write-Host '  OK Get-AVTools.ps1: KVRT/ESET official downloads, Malwarebytes winget-only, skip-existing staging.' }
}

# --- Contract 2: GUI scanner accepts exactly the attended scanner set -------
Write-Host 'Section 2: Invoke-GUIScanner.ps1 scanner set'
if (-not (Test-Path -LiteralPath $guiScanner)) { Add-Failure 'Invoke-GUIScanner.ps1 missing.' }
else {
    $text = [System.IO.File]::ReadAllText($guiScanner)
    if ($text -notmatch "ValidateSet\('KVRT', 'ESET', 'Malwarebytes'\)") {
        Add-Failure 'Invoke-GUIScanner.ps1 ValidateSet is not KVRT/ESET/Malwarebytes.'
    }
    if ($text -match "'AdwCleaner'|adwcleaner\.exe") {
        Add-Failure 'Invoke-GUIScanner.ps1 still references AdwCleaner.'
    }
    if ($text -notmatch "'KVRT'\s*=\s*'KVRT\.exe'") { Add-Failure 'Invoke-GUIScanner.ps1 missing KVRT tool mapping.' }
    if ($text -notmatch "'ESET'\s*=\s*'esetonlinescanner\.exe'") { Add-Failure 'Invoke-GUIScanner.ps1 missing ESET tool mapping.' }
    if ($text -match "'Malwarebytes'\s*=\s*'MBSetup\.exe'") { Add-Failure 'Invoke-GUIScanner.ps1 still maps Malwarebytes to MBSetup.exe - winget-only since v1.7.3.' }
    if ($text -notmatch "'Malwarebytes'\s*=\s*'Malwarebytes\.Malwarebytes'") { Add-Failure 'Invoke-GUIScanner.ps1 missing Malwarebytes winget package id.' }
    if ($text -notmatch "'install', '-e', '--id'") { Add-Failure 'Invoke-GUIScanner.ps1 does not run winget install -e --id for Malwarebytes.' }
    if ($text -notmatch 'UAC is DISABLED on this machine') { Add-Failure 'Invoke-GUIScanner.ps1 does not warn when UAC is disabled - KVRT/ESET commonly exit immediately without UAC elevation semantics.' }
    if ($text -notmatch 'reparent') { Add-Failure 'Invoke-GUIScanner.ps1 missing the reparenting fallback in the launcher hand-off check - the extracted child of a dead launcher can be missed, causing a false ExitedEarly.' }
    if ($text -notmatch 'accept-package-agreements') { Add-Failure 'Invoke-GUIScanner.ps1 does not pass --accept-package-agreements to winget - the Malwarebytes install would stall on an agreement prompt.' }
    if ($text -notmatch 'wingetViaCmd') { Add-Failure 'Invoke-GUIScanner.ps1 missing the winget alias-via-cmd launch (WindowsApps stub crashes Start-Process).' }
    if ($text -notmatch 'Start-Process returned no process handle') { Add-Failure 'Invoke-GUIScanner.ps1 missing the null-process guard after Start-Process.' }
    if ($text -notmatch "'Malwarebytes\\Anti-Malware\\mbam\.exe'") { Add-Failure 'Invoke-GUIScanner.ps1 does not launch the Malwarebytes GUI (mbam.exe) after a successful winget install.' }
    if ($text -notmatch '\$\{env:ProgramFiles\(x86\)\}') { Add-Failure 'Invoke-GUIScanner.ps1 missing the braced ${env:ProgramFiles(x86)} mbam.exe lookup (PS 5.1-safe).' }
    if ($text -notmatch 'function Invoke-MalwarebytesOfflineFallback') { Add-Failure 'Invoke-GUIScanner.ps1 is missing the official Malwarebytes offline fallback function.' }
    if ($text -notmatch 'downloads\.malwarebytes\.com/file/mb5_offline') { Add-Failure 'Invoke-GUIScanner.ps1 is missing the official Malwarebytes consumer offline fallback URL.' }
    if ($text -notmatch 'MalwarebytesOfflineSetup\.exe') { Add-Failure 'Invoke-GUIScanner.ps1 does not stage the fallback installer under a stable executable name.' }
    if ($text -notmatch '\$part = \$installer \+ ''\.part''') { Add-Failure 'Invoke-GUIScanner.ps1 does not use an atomic .part download for the Malwarebytes fallback.' }
    if ($text -notmatch 'FallbackUsed') { Add-Failure 'Invoke-GUIScanner.ps1 does not record fallback usage in the scanner result.' }
    if ($text -notmatch '\$fallbackRequested -or \$installFailed -or \$launchFailed') { Add-Failure 'Invoke-GUIScanner.ps1 does not fall back after winget absence, install failure, or GUI launch failure.' }
    if ($text -notmatch 'Malwarebytes winget launch failed') { Add-Failure 'Invoke-GUIScanner.ps1 does not fall back when launching the winget command itself fails.' }
    if ($text -notmatch 'winget returned no process handle') { Add-Failure 'Invoke-GUIScanner.ps1 does not fall back when winget returns a null process handle.' }
    if ($text -notmatch 'Drive a scan in the Malwarebytes UI') { Add-Failure 'Invoke-GUIScanner.ps1 missing the Malwarebytes GUI attended-scan prompt.' }
    if ($text -notmatch 'Test-PeExecutable') { Add-Failure 'Invoke-GUIScanner.ps1 missing the launch-time PE-header guard - a corrupt staged exe would launch to nothing silently.' }
    if ($text -notmatch 'Scanner file is corrupt/truncated') { Add-Failure 'Invoke-GUIScanner.ps1 missing the corrupt-scanner error message.' }
    if ($text -notmatch '\$graceMs = 60000') { Add-Failure 'Invoke-GUIScanner.ps1 missing the 60s launch-grace probe - an instantly-exiting scanner would be reported as Completed.' }
    if ($text -notmatch 'ExitedEarly') { Add-Failure 'Invoke-GUIScanner.ps1 missing the ExitedEarly status - an early-exiting scanner must never count as a completed scan.' }
    if (-not (Test-Path -LiteralPath $downloadDiagnostics)) {
        Add-Failure 'Get-MalwarebytesDownloadDiagnostics.ps1 is missing.'
    } else {
        $diagText = [System.IO.File]::ReadAllText($downloadDiagnostics)
        if ($diagText -notmatch 'function Get-MalwarebytesDownloadDiagnostics') { Add-Failure 'Download diagnostics helper does not expose Get-MalwarebytesDownloadDiagnostics.' }
        if ($diagText -notmatch 'downloads\.malwarebytes\.com/file/mb-windows') { Add-Failure 'Download diagnostics do not probe the official Malwarebytes download endpoint.' }
        if ($diagText -notmatch '(?i)Techloq') { Add-Failure 'Download diagnostics do not identify Techloq evidence.' }
        if ($diagText -notmatch '(?i)Zscaler|Netskope|Cisco Umbrella|DNSFilter|Forcepoint') { Add-Failure 'Download diagnostics do not identify other common web-filter evidence.' }
        if ($diagText -notmatch 'ProxyEnable|DefaultWebProxy|winhttp') { Add-Failure 'Download diagnostics do not inspect configured proxy evidence.' }
        if ($diagText -notmatch 'hosts') { Add-Failure 'Download diagnostics do not inspect hosts-file blocking evidence.' }
    }
    if ($text -notmatch 'Get-MalwarebytesDownloadDiagnostics') { Add-Failure 'Invoke-GUIScanner.ps1 does not call the Malwarebytes download diagnostic helper.' }
    if ($text -notmatch 'FilterSuspected') { Add-Failure 'Invoke-GUIScanner.ps1 does not preserve whether a filter/proxy block is suspected.' }
    if ($text -notmatch 'Malwarebytes installation failed') { Add-Failure 'Invoke-GUIScanner.ps1 does not notify the technician when the Malwarebytes install fails.' }
    if ($text -notmatch 'ResultPath') { Add-Failure 'Invoke-GUIScanner.ps1 does not support persisting the Malwarebytes failure diagnostics.' }
    if ($text -notmatch 'exit 6') { Add-Failure 'Invoke-GUIScanner.ps1 does not expose a distinct nonzero exit code for a failed Malwarebytes install.' }
    if ($text -notmatch "Join-Path \`$scriptRoot \('tools\\AV\\' \+ \`$name\)") {
        Add-Failure 'Invoke-GUIScanner.ps1 does not search tools\\AV\\ (Get-AVTools.ps1 default staging sibling).'
    }
    # KVRT report-format flags: -dontencrypt writes plain-text reports so
    # Get-ScannerFindings.ps1 can parse detections (vendor doc kvrt2024/269475).
    # The attended GUI model is preserved: -silent and -processlevel must not
    # be passed (auto-neutralization would violate the attended model).
    if ($text -notmatch "'-accepteula', '-dontencrypt', '-details'") { Add-Failure 'Invoke-GUIScanner.ps1 does not launch KVRT with -accepteula -dontencrypt -details (plain-text reports).' }
    if ($text -match "'-silent'|'-processlevel'") { Add-Failure 'Invoke-GUIScanner.ps1 passes -silent or -processlevel to KVRT - the attended GUI model must be preserved.' }
    # The 60s launch-grace probe and the UAC warning must still apply to the
    # direct EXE scanners now that KVRT carries launch args (previously gated
    # on $toolArgs.Count -eq 0, which the KVRT flags would silently bypass).
    if ($text -notmatch 'if \(-not \$wingetViaCmd\)') { Add-Failure 'Invoke-GUIScanner.ps1 does not gate the launch-grace probe and UAC warning on -not $wingetViaCmd - KVRT args would bypass them.' }
    if ($text -notmatch 'LaunchArgs') { Add-Failure 'Invoke-GUIScanner.ps1 does not record LaunchArgs in its result artifact.' }
    if ($script:failures.Count -eq 0) { Write-Host '  OK Invoke-GUIScanner.ps1: ValidateSet = KVRT/ESET/Malwarebytes; Malwarebytes via winget + GUI launch; KVRT plain-text report flags.' }
}

# --- Contract 2b: pipeline preserves Malwarebytes diagnostics --------------
Write-Host 'Section 2b: sc-cleanup.ps1 forwards scanner result artifacts'
if (-not (Test-Path -LiteralPath $cleanup)) {
    Add-Failure 'sc-cleanup.ps1 missing.'
} else {
    $pipelineText = [System.IO.File]::ReadAllText($cleanup)
    if ($pipelineText -notmatch "'-ResultPath'") { Add-Failure 'sc-cleanup.ps1 does not pass a per-scanner -ResultPath artifact.' }
    if ($pipelineText -notmatch "\$rc -eq 6.*InstallFailed") { Add-Failure 'sc-cleanup.ps1 does not preserve the distinct Malwarebytes install-failure status.' }
    if ($pipelineText -notmatch 'FilterSuspected') { Add-Failure 'sc-cleanup.ps1 does not forward filter-suspected state into scanner_results.json.' }
    if ($pipelineText -notmatch 'FilterNames') { Add-Failure 'sc-cleanup.ps1 does not forward named filter evidence into scanner_results.json.' }
    if ($pipelineText -notmatch 'DownloadDiagnostics') { Add-Failure 'sc-cleanup.ps1 does not forward Malwarebytes download diagnostics into scanner_results.json.' }
    if ($pipelineText -notmatch 'FallbackUsed') { Add-Failure 'sc-cleanup.ps1 does not forward Malwarebytes offline-fallback state into scanner_results.json.' }
    if ($pipelineText -notmatch 'ConvertTo-Json -Depth 10') { Add-Failure 'sc-cleanup.ps1 scanner summary depth is too shallow for endpoint diagnostics.' }
    if ($script:failures.Count -eq 0) { Write-Host '  OK sc-cleanup.ps1: per-scanner result artifacts and Malwarebytes diagnostics are preserved.' }
}

# --- Contract 3: AV-uninstaller is attended-only (never silent) ----------
Write-Host 'Section 3: Invoke-AVUninstaller.ps1 (attended AV removal)'
$avUninstaller = Join-Path $repoRoot 'Invoke-AVUninstaller.ps1'
if (-not (Test-Path -LiteralPath $avUninstaller)) { Add-Failure 'Invoke-AVUninstaller.ps1 missing.' }
else {
    $text = [System.IO.File]::ReadAllText($avUninstaller)
    if ($text -notmatch 'function Get-InstalledAv') { Add-Failure 'Invoke-AVUninstaller.ps1 missing Get-InstalledAv discovery.' }
    if ($text -notmatch 'function Open-Uninstaller') { Add-Failure 'Invoke-AVUninstaller.ps1 missing Open-Uninstaller launch+wait.' }
    $codeOnly = $text -replace '(?s)<#.*?#>', '' -replace '(?m)^\s*#.*$', ''
    if ($codeOnly -match '/quiet|/silent|/passive|/S\s|/S"') { Add-Failure 'Invoke-AVUninstaller.ps1 appears to pass silent uninstall flags - must be attended only.' }
    if ($text -match 'Windows Defender' -and $text -notmatch 'osExclude') { Add-Failure 'Invoke-AVUninstaller.ps1 does not exclude Windows Defender from removal.' }
    if ($text -notmatch 'winget uninstall -e --id ') { Add-Failure 'Invoke-AVUninstaller.ps1 does not run winget uninstall -e --id for winget-managed products.' }
    if ($text -notmatch 'accept-source-agreements') { Add-Failure 'Invoke-AVUninstaller.ps1 does not pass --accept-source-agreements to winget uninstall.' }
    if ($codeOnly -match 'accept-package-agreements') { Add-Failure 'Invoke-AVUninstaller.ps1 must not pass --accept-package-agreements to winget uninstall (invalid flag for winget uninstall).' }
    if ($text -notmatch "'Malwarebytes'\s*=\s*'Malwarebytes\.Malwarebytes'") { Add-Failure 'Invoke-AVUninstaller.ps1 missing the Malwarebytes winget package id.' }
    if ($text -notmatch 'function Clear-ProductLeftovers') { Add-Failure 'Invoke-AVUninstaller.ps1 missing the leftover sweep (Clear-ProductLeftovers).' }
    if ($text -notmatch 'av-uninstall-quarantine') { Add-Failure 'Invoke-AVUninstaller.ps1 missing the av-uninstall-quarantine destination.' }
    if ($text -notmatch 'NoLeftoverSweep') { Add-Failure 'Invoke-AVUninstaller.ps1 missing the -NoLeftoverSweep opt-out.' }
    if ($codeOnly -match 'Remove-Item') { Add-Failure 'Invoke-AVUninstaller.ps1 deletes instead of quarantining - the sweep must Move-Item only.' }
    if ($script:failures.Count -eq 0) { Write-Host '  OK Invoke-AVUninstaller.ps1: attended-only, Defender excluded, Malwarebytes via winget, quarantine sweep.' }
}

# --- Contract 4: START-HERE.bat delegates Malwarebytes to the wrapper -----
Write-Host 'Section 4: START-HERE.bat uses the Malwarebytes fallback wrapper'
$startHere = Join-Path $repoRoot 'START-HERE.bat'
if (-not (Test-Path -LiteralPath $startHere)) { Add-Failure 'START-HERE.bat missing.' }
else {
    $text = [System.IO.File]::ReadAllText($startHere)
    if ($text -notmatch 'Invoke-GUIScanner\.ps1.*-Scanner Malwarebytes') { Add-Failure 'START-HERE.bat Step 6c does not delegate Malwarebytes to Invoke-GUIScanner.' }
    if ($text -notmatch 'scanner-Malwarebytes-result\.json') { Add-Failure 'START-HERE.bat does not persist the Malwarebytes scanner result in the current-run logs.' }
    if ($text -match 'MBSetup\.exe') { Add-Failure 'START-HERE.bat still advertises the removed MBSetup.exe path.' }
    if ($text -match 'winget install -e --id Malwarebytes\.Malwarebytes') { Add-Failure 'START-HERE.bat duplicates the winget install instead of using the wrapper fallback path.' }
    if ($text -match 'DiagnosticsOnly') { Add-Failure 'START-HERE.bat bypasses the automatic offline fallback with diagnostics-only mode.' }
    if ($text -match 'start "" "%MBAMEXE%"') { Add-Failure 'START-HERE.bat launches Malwarebytes asynchronously instead of using the waited GUI wrapper.' }
    if ($script:failures.Count -eq 0) { Write-Host '  OK START-HERE.bat: Step 6c delegates winget plus official offline fallback to the GUI wrapper.' }
}

# --- Contract 5: Get-ScannerFindings.ps1 parses scanner logs -----------
Write-Host 'Section 5: Get-ScannerFindings.ps1 log parsing'
$scannerFindings = Join-Path $repoRoot 'Get-ScannerFindings.ps1'
if (-not (Test-Path -LiteralPath $scannerFindings)) { Add-Failure 'Get-ScannerFindings.ps1 is missing.' }
else {
    $sfText = [System.IO.File]::ReadAllText($scannerFindings)
    if ($sfText -notmatch 'C:\\KVRT_Data\\Reports') { Add-Failure 'Get-ScannerFindings.ps1 does not read KVRT plain reports from C:\KVRT_Data\Reports.' }
    if ($sfText -notmatch 'C:\\KVRT2020_Data\\Reports') { Add-Failure 'Get-ScannerFindings.ps1 does not cover the newer C:\KVRT2020_Data\Reports location.' }
    if ($sfText -notmatch 'dontencrypt') { Add-Failure 'Get-ScannerFindings.ps1 does not explain the -dontencrypt remedy when KVRT reports are encrypted/missing.' }
    if ($sfText -notmatch '\.klr') { Add-Failure 'Get-ScannerFindings.ps1 does not read .klr KVRT report files.' }
    if ($sfText -notmatch 'HEUR:|UDS:|not-a-virus:') { Add-Failure 'Get-ScannerFindings.ps1 does not recognize Kaspersky verdict names.' }
    if ($sfText -notmatch 'NotParseable') { Add-Failure 'Get-ScannerFindings.ps1 does not mark unparseable KVRT results (NotParseable).' }
    if ($sfText -notmatch 'Temp\\log\.txt') { Add-Failure 'Get-ScannerFindings.ps1 does not read the ESET Online Scanner log at %LOCALAPPDATA%\Temp\log.txt.' }
    if ($sfText -notmatch 'Encoding Unicode') { Add-Failure 'Get-ScannerFindings.ps1 does not read the ESET log as UTF-16 (Unicode).' }
    if ($sfText -notmatch 'ProgramData.*Malwarebytes|Malwarebytes.*\.xml') { Add-Failure 'Get-ScannerFindings.ps1 does not search the Malwarebytes program-data folders for XML reports.' }
    if ($script:failures.Count -eq 0) { Write-Host '  OK Get-ScannerFindings.ps1: KVRT plain reports (+encrypted fallback), ESET log, Malwarebytes XML.' }
}

# --- Fail/exit ----------------------------------------------------------
if ($script:failures.Count -gt 0) {
    foreach ($f in $script:failures) { Write-Host ("FAIL: " + $f) -ForegroundColor Red }
    exit 1
}
Write-Host 'Scanner contracts OK: KVRT/ESET/Malwarebytes attended line-up verified.' -ForegroundColor Green
exit 0
