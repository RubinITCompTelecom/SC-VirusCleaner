<#
  Invoke-GUIScanner.ps1 - Launch a GUI-only AV scanner and WAIT for the
  technician to finish with it.

  WHY THIS EXISTS
    KVRT and ESET Online Scanner are used here as attended GUI technician
    tools; Malwarebytes is installed here via winget when available (owner
    directive 2026-08-27). If winget is unavailable, its install fails, or the
    installed GUI cannot be launched, the script downloads the official
    Malwarebytes consumer offline installer and launches it visibly. This
    script does only three things:

      1. resolve what to run - the scanner EXE (KVRT/ESET, found or explicit)
         or the winget install command (Malwarebytes),
      2. launch it as a NORMAL VISIBLE process (GUI for the scanners; a
         console window for winget; the official offline installer on fallback),
      3. block until the Malwarebytes GUI/scanner process exits, then report
         elapsed time + exit code.
         For Malwarebytes the script launches the GUI (mbam.exe) after either
         installation path and waits on it like any scanner, so the pipeline
         stays paused while the technician runs the scan. A fallback download
         is validated as a PE and staged atomically through a .part file.

  It never passes scan/clean switches, never parses the scanner's output, and
  never fabricates a result: the technician drives the UI; this script just
  keeps the pipeline paused while they do, so later snapshots and the report are
  taken AFTER any GUI-driven cleaning has actually finished. A failed winget
  install still records the existing read-only endpoint diagnostics before the
  offline fallback is attempted.

  One exception: KVRT is launched with -accepteula -dontencrypt -details.
  These are report-format flags only (vendor doc
  https://support.kaspersky.com/kvrt2024/269475): they keep the attended GUI
  and make KVRT write PLAIN-TEXT reports under C:\KVRT_Data\Reports so
  Get-ScannerFindings.ps1 can parse detections for the HTML report. -silent
  and -processlevel are never passed: -silent would drop the attended GUI and
  -processlevel would auto-neutralize (disinfect/delete) detected objects.

  USAGE
    .\Invoke-GUIScanner.ps1 -Scanner KVRT            # KVRT.exe
    .\Invoke-GUIScanner.ps1 -Scanner ESET            # esetonlinescanner.exe
    .\Invoke-GUIScanner.ps1 -Scanner Malwarebytes    # winget, then official offline fallback, then GUI
    .\Invoke-GUIScanner.ps1 -DiagnosticsOnly -InstallerExitCode 1 -ResultPath C:\path\result.json
    .\Invoke-GUIScanner.ps1 -ToolPath C:\path\tool.exe   # any explicit EXE

  Search order when -ToolPath is not given (KVRT/ESET):
    tools\AV\<name>.exe next to this script, then legacy AV\ and the bare
    script root, then ..\tools\AV. Downloads and TEMP are NOT searched (user-
    writable, would be launched elevated). A found EXE must carry a valid
    Authenticode signature from the vendor (Kaspersky / ESET) or it is refused.
    If not found: exits 3 with a clear message; nothing is downloaded here -
    staging is tools\Get-AVTools.ps1's job.
    Malwarebytes tries `winget install -e --id Malwarebytes.Malwarebytes` first.
    If winget is missing, returns a nonzero code, or installs without a usable
    GUI, the official `https://downloads.malwarebytes.com/file/mb5_offline`
    installer is downloaded fresh into a locked folder under the run root
    (Administrators + SYSTEM only), validated, signature-checked, launched visibly, and followed
    by the attended mbam.exe GUI launch.

  NOTES
    - Use inside sc-cleanup.ps1 runs: the runner launches each scanner and waits.
    - -TimeoutMinutes caps a forgotten/abandoned GUI (default 240 = 4 h).
      On timeout the process is LEFT RUNNING (killing it mid-scan could abort a
      cleanup mid-write); the script reports Timeout and exits 4.
    - Exit codes: 0 technician closed the tool; 2 tool failed to start;
      3 tool not found; 4 timeout reached (process still running);
      5 launched EXE exited within the 60s launch-grace window with no
      surviving GUI process (reported as failure, never as a completed scan);
      6 Malwarebytes winget and official offline fallback both failed.

  House rules: PS 5.1 compatible, pure ASCII, no BOM.
#>

[CmdletBinding()]
param(
    [ValidateSet('KVRT', 'ESET', 'Malwarebytes')]
    [string]$Scanner,
    [string]$ToolPath,              # explicit path wins over -Scanner lookup
    [int]$TimeoutMinutes = 240,     # cap for an abandoned GUI window
    [string]$ResultPath,            # optional machine-readable result artifact
    [switch]$DiagnosticsOnly,       # run Malwarebytes failure checks without installing
    [int]$InstallerExitCode = -1    # winget code supplied to -DiagnosticsOnly
)

Set-StrictMode -Version 2.0

$start = Get-Date

$knownTools = @{
    'KVRT' = 'KVRT.exe'
    'ESET' = 'esetonlinescanner.exe'
}

function Test-PeExecutable {
    # Cheap structural validity check: a real Windows PE starts with 'MZ' and
    # carries the 'PE\0\0' signature at the offset stored in e_lfanew (0x3C).
    # A partial/interrupted download can pass an existence check AND a size
    # check, then silently "launch to nothing" ("KVRT downloaded but does not
    # launch" - the observed failure). Only a structurally valid PE passes.
    param([string]$Path)
    try {
        $fs = [System.IO.File]::OpenRead($Path)
        try {
            $buf = New-Object byte[] 4096
            $n = $fs.Read($buf, 0, 4096)
            if ($n -lt 64) { return $false }
            if ($buf[0] -ne 0x4D -or $buf[1] -ne 0x5A) { return $false }   # 'MZ'
            $peOff = [BitConverter]::ToInt32($buf, 0x3C)
            if ($peOff -lt 0 -or ($peOff + 4) -gt $n) { return $false }
            return ($buf[$peOff] -eq 0x50 -and $buf[$peOff + 1] -eq 0x45 -and
                    $buf[$peOff + 2] -eq 0 -and $buf[$peOff + 3] -eq 0)    # 'PE\0\0'
        } finally {
            $fs.Dispose()
        }
    } catch {
        return $false
    }
}

# Vendor signer table. A scanner EXE is launched elevated, so it must carry a
# VALID Authenticode signature whose signer ORGANISATION (the O= part of the
# certificate subject) is the vendor. Tests stub Get-AuthenticodeSignature.
$script:ScannerVendors = @{ 'KVRT' = 'Kaspersky'; 'ESET' = 'ESET' }
$script:VendorSignerPatterns = @{
    'Malwarebytes' = '^Malwarebytes(\s|$)'
    'Kaspersky'    = '^(Z?AO\s+)?Kaspersky(\s|$)'
    'ESET'         = '^ESET(\s|,|$)'
}

function Get-SignerOrganization {
    # Returns the value of the first O= attribute of a certificate subject, or
    # $null. Walks the string so a quoted value that merely CONTAINS ", O=x"
    # cannot be mistaken for the attribute.
    param([string]$Subject)
    if ([string]::IsNullOrWhiteSpace($Subject)) { return $null }
    $parts = New-Object System.Collections.ArrayList
    $sb = New-Object System.Text.StringBuilder
    $inQuote = $false
    for ($i = 0; $i -lt $Subject.Length; $i++) {
        $ch = $Subject[$i]
        if ($ch -eq '"') {
            if ($inQuote -and ($i + 1) -lt $Subject.Length -and $Subject[$i + 1] -eq '"') {
                [void]$sb.Append('"'); $i++; continue
            }
            $inQuote = -not $inQuote
            continue
        }
        if ($ch -eq ',' -and -not $inQuote) {
            [void]$parts.Add($sb.ToString()); [void]$sb.Clear(); continue
        }
        [void]$sb.Append($ch)
    }
    [void]$parts.Add($sb.ToString())
    foreach ($part in $parts) {
        $m = [regex]::Match($part, '^\s*O\s*=\s*(.*?)\s*$')
        if ($m.Success) { return $m.Groups[1].Value }
    }
    return $null
}

function Test-VendorSignature {
    # Valid = Authenticode Status 'Valid' AND signer organisation matches the
    # vendor pattern. Fails closed: any read error, unknown vendor, missing
    # certificate or other status returns Valid = $false with an Error reason.
    param([string]$Path, [string]$Vendor)
    $r = [ordered]@{ Valid = $false; Status = $null; Signer = $null; Error = $null }
    try {
        if (-not $Vendor -or -not $script:VendorSignerPatterns.ContainsKey($Vendor)) {
            throw ("No signer rule for vendor '" + $Vendor + "'.")
        }
        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $r.Status = [string]$sig.Status
        if ($r.Status -ne 'Valid') { throw ("Authenticode status is " + $r.Status + ", not Valid.") }
        if ($null -eq $sig.SignerCertificate) { throw 'No signer certificate.' }
        $org = Get-SignerOrganization -Subject ([string]$sig.SignerCertificate.Subject)
        $r.Signer = $org
        if (-not $org) { throw 'Signer certificate has no organisation (O=).' }
        if ($org -notmatch $script:VendorSignerPatterns[$Vendor]) {
            throw ("Signed by '" + $org + "', not by " + $Vendor + '.')
        }
        $r.Valid = $true
    } catch {
        $r.Valid = $false
        $r.Error = $_.Exception.Message
    }
    return [pscustomobject]$r
}

function Get-RunDownloadParent {
    # Where scanner downloads live: next to the result artifact (inside the
    # run's own folder) when -ResultPath is given, else C:\RIT-SCC. Never TEMP.
    param([string]$ResultPath)
    if ($ResultPath) {
        $dir = Split-Path -Parent $ResultPath
        if ($dir) { return $dir }
    }
    $drive = if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }
    return (Join-Path ($drive + '\') 'RIT-SCC')
}

function New-LockedDownloadDir {
    # Fresh, uniquely named folder that only Administrators and SYSTEM can
    # touch (inheritance cut), so a standard user cannot swap a file between
    # download, validation and elevated launch.
    param([string]$Parent)
    if (-not (Test-Path -LiteralPath $Parent)) { $null = New-Item -ItemType Directory -Path $Parent -Force }
    $dir = Join-Path $Parent ('scanner-download-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Path $dir -ErrorAction Stop
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    foreach ($sidText in 'S-1-5-32-544', 'S-1-5-18') {
        $sid = New-Object System.Security.Principal.SecurityIdentifier($sidText)
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            $sid, [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow)))
    }
    Set-Acl -LiteralPath $dir -AclObject $acl -ErrorAction Stop
    return $dir
}

$script:MalwarebytesFallbackUrl = 'https://downloads.malwarebytes.com/file/mb5_offline'
$script:MalwarebytesFallbackMinimumBytes = 1048576

function Get-MalwarebytesGuiPath {
    $candidates = @()
    if ($env:ProgramFiles) {
        $candidates += (Join-Path $env:ProgramFiles 'Malwarebytes\Anti-Malware\mbam.exe')
    }
    if (${env:ProgramFiles(x86)}) {
        $candidates += (Join-Path ${env:ProgramFiles(x86)} 'Malwarebytes\Anti-Malware\mbam.exe')
    }
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    return $null
}

function Invoke-MalwarebytesOfflineFallback {
    param(
        [int]$TimeoutMinutes,
        [string]$DestinationRoot,
        [string]$FallbackUrl
    )

    $fallback = [ordered]@{
        Success          = $false
        Status           = 'FallbackFailed'
        DownloadUrl      = $FallbackUrl
        InstallerPath    = $null
        InstallerExitCode = $null
        GuiPath          = $null
        GuiExitCode      = $null
        TimedOut         = $false
        Error            = $null
    }
    $part = $null

    try {
        if (-not $DestinationRoot) {
            $DestinationRoot = New-LockedDownloadDir -Parent (Get-RunDownloadParent -ResultPath '')
        }
        if (-not (Test-Path -LiteralPath $DestinationRoot)) {
            $null = New-Item -ItemType Directory -Path $DestinationRoot -Force
        }

        # Always a fresh download: a file already sitting at a predictable path
        # is never trusted or reused.
        $installer = Join-Path $DestinationRoot 'MalwarebytesOfflineSetup.exe'
        $part = $installer + '.part'
        foreach ($stale in $part, $installer) {
            if (Test-Path -LiteralPath $stale) { Remove-Item -LiteralPath $stale -Force -ErrorAction Stop }
        }
        Write-Host ("Downloading Malwarebytes fallback installer: " + $FallbackUrl) -ForegroundColor Cyan
        try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
        $prevProg = $ProgressPreference
        try {
            $ProgressPreference = 'SilentlyContinue'
            Invoke-WebRequest -Uri $FallbackUrl -OutFile $part -UseBasicParsing -TimeoutSec 900 -ErrorAction Stop
        } finally {
            $ProgressPreference = $prevProg
        }
        $downloaded = Get-Item -LiteralPath $part -ErrorAction Stop
        if ($downloaded.Length -lt $script:MalwarebytesFallbackMinimumBytes -or
            -not (Test-PeExecutable -Path $part)) {
            throw 'Malwarebytes fallback download is not a valid Windows executable.'
        }
        Move-Item -LiteralPath $part -Destination $installer -Force -ErrorAction Stop

        $sigCheck = Test-VendorSignature -Path $installer -Vendor 'Malwarebytes'
        if (-not $sigCheck.Valid) {
            Remove-Item -LiteralPath $installer -Force -ErrorAction SilentlyContinue
            throw ('Malwarebytes installer refused - signature check failed: ' + $sigCheck.Error)
        }

        $fallback.InstallerPath = $installer
        Write-Host ("Launching Malwarebytes fallback installer: " + $installer) -ForegroundColor Cyan
        $installerProc = Start-Process -FilePath $installer -PassThru -ErrorAction Stop
        if ($null -eq $installerProc) {
            throw 'Start-Process returned no process handle for the Malwarebytes fallback installer.'
        }
        if (-not $installerProc.WaitForExit($TimeoutMinutes * 60 * 1000)) {
            $fallback.Status = 'Timeout'
            $fallback.TimedOut = $true
            return [pscustomobject]$fallback
        }
        $fallback.InstallerExitCode = $installerProc.ExitCode
        if ($fallback.InstallerExitCode -ne 0) {
            throw ("Malwarebytes fallback installer exited with code " + $fallback.InstallerExitCode + '.')
        }

        # The vendor EXE can hand installation to a detached bootstrapper.
        # Its exit is NOT proof that setup finished; keep this attended stage
        # parked until the technician confirms completion before looking for UI.
        Write-Host 'Finish the Malwarebytes installation in its own window. This step will not continue automatically.' -ForegroundColor Cyan
        # With redirected stdin (the GUI) Windows PowerShell 5.1 does not print Read-Host's own prompt, so echo it; interactively Read-Host prints it itself.
        if ([Console]::IsInputRedirected) { Write-Host 'When installation is finished, type DONE (anything else cancels this scanner step)' -NoNewline }
        $installConfirmation = Read-Host 'When installation is finished, type DONE (anything else cancels this scanner step)'
        if ($installConfirmation -notmatch '^\s*(?i:DONE)\s*$') {
            throw 'Malwarebytes installation was not confirmed; no attended scan was completed.'
        }

        $gui = $null
        $deadline = (Get-Date).AddSeconds(30)
        do {
            $gui = Get-MalwarebytesGuiPath
            if ($gui) { break }
            if ((Get-Date) -ge $deadline) { break }
            Start-Sleep -Seconds 1
        } while (-not $gui)
        if (-not $gui) {
            throw 'Malwarebytes fallback installed but mbam.exe was not found at a standard path.'
        }

        $fallback.GuiPath = $gui
        Write-Host ("Launching Malwarebytes GUI: " + $gui) -ForegroundColor Cyan
        # For the downloaded fallback, completion is technician-confirmed:
        # detached installer/GUI launchers must never advance this stage alone.
        Write-Host "Drive a scan in the Malwarebytes UI - this script waits until you close it and confirm DONE." -ForegroundColor Cyan
        $guiProc = Start-Process -FilePath $gui -PassThru -ErrorAction Stop
        if ($null -eq $guiProc) {
            throw 'Start-Process returned no process handle for the Malwarebytes GUI.'
        }
        if (-not $guiProc.WaitForExit($TimeoutMinutes * 60 * 1000)) {
            $fallback.Status = 'Timeout'
            $fallback.TimedOut = $true
            return [pscustomobject]$fallback
        }
        $fallback.GuiExitCode = $guiProc.ExitCode
        # mbam.exe may only activate an already-running GUI and exit immediately.
        # Do not mistake that handoff (or the tray lifetime) for a finished scan.
        Write-Host 'Finish the scan and any requested cleanup in Malwarebytes, then close its window.' -ForegroundColor Cyan
        if ([Console]::IsInputRedirected) { Write-Host 'When the Malwarebytes scan is finished and its window is closed, type DONE (anything else cancels this scanner step)' -NoNewline }
        $scanConfirmation = Read-Host 'When the Malwarebytes scan is finished and its window is closed, type DONE (anything else cancels this scanner step)'
        if ($scanConfirmation -notmatch '^\s*(?i:DONE)\s*$') {
            throw 'Malwarebytes scan completion was not confirmed.'
        }
        $fallback.Status = 'Completed'
        $fallback.Success = $true
    } catch {
        $fallback.Error = $_.Exception.Message
        Write-Host ("  [WARN] Malwarebytes offline fallback failed: " + $fallback.Error) -ForegroundColor Yellow
    } finally {
        if ($part -and (Test-Path -LiteralPath $part)) {
            Remove-Item -LiteralPath $part -Force -ErrorAction SilentlyContinue
        }
    }

    return [pscustomobject]$fallback
}

# Scanners that are INSTALLED via winget instead of being staged as EXEs
# (owner directive 2026-08-27: Malwarebytes install/uninstall via winget).
$wingetScanners = @{
    'Malwarebytes' = 'Malwarebytes.Malwarebytes'
}

# The failure diagnostics are kept in a separate function-only script so the
# CLI runner can reuse the same checks without turning this launcher into a
# second network/inventory implementation.
$downloadDiagnosticScript = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'Get-MalwarebytesDownloadDiagnostics.ps1'
if (Test-Path -LiteralPath $downloadDiagnosticScript) {
    . $downloadDiagnosticScript
}

if ($DiagnosticsOnly) {
    Write-Host ("Malwarebytes installation failed (reported winget exit code " + $InstallerExitCode + ").") -ForegroundColor Red
    Write-Host "Checking for Techloq or other web-filter/proxy blocking evidence..." -ForegroundColor Yellow
    try {
        if (-not (Get-Command Get-MalwarebytesDownloadDiagnostics -CommandType Function -ErrorAction Stop)) {
            throw 'Get-MalwarebytesDownloadDiagnostics is unavailable.'
        }
        $diagnostics = Get-MalwarebytesDownloadDiagnostics -InstallerExitCode $InstallerExitCode
    } catch {
        Write-Host ("  [WARN] Malwarebytes download diagnostics could not run: " + $_.Exception.Message) -ForegroundColor Yellow
        exit 7
    }

    $result = [ordered]@{
        Tool                = 'Malwarebytes.Malwarebytes (winget install)'
        Status              = 'InstallFailed'
        StartTimeUtc        = $start.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture)
        EndTimeUtc          = [datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture)
        DurationSeconds     = 0
        ProcessExitCode     = $InstallerExitCode
        InstallExitCode     = $InstallerExitCode
        ScannerPath         = $null
        PeValid             = $null
        EarlyExit           = $false
        UacDisabled         = $false
        FilterSuspected     = [bool]$diagnostics.FilterSuspected
        FilterClassification = $diagnostics.Classification
        DownloadDiagnostics  = $diagnostics
    }
    $json = $result | ConvertTo-Json -Depth 10 -Compress
    if ($ResultPath) {
        try {
            $resultDir = Split-Path -Parent $ResultPath
            if ($resultDir -and -not (Test-Path -LiteralPath $resultDir)) {
                $null = New-Item -ItemType Directory -Path $resultDir -Force
            }
            $json | Set-Content -LiteralPath $ResultPath -Encoding UTF8 -NoNewline
            Write-Host ("Scanner result written: " + $ResultPath) -ForegroundColor DarkGray
        } catch {
            Write-Host ("  [WARN] Could not write scanner result " + $ResultPath + ": " + $_.Exception.Message) -ForegroundColor Yellow
        }
    }
    if ([bool]$diagnostics.FilterSuspected) {
        Write-Host "  [ALERT] Possible Techloq or another web-filter/proxy block detected." -ForegroundColor Red
        $filterNames = @($diagnostics.FilterNames)
        if ($filterNames.Count -gt 0) { Write-Host ("  Named evidence: " + ($filterNames -join ', ')) -ForegroundColor Yellow }
        $strong = @($diagnostics.StrongEvidence)
        if ($strong.Count -gt 0) { Write-Host ("  Evidence: " + ($strong -join '; ')) -ForegroundColor Yellow }
        Write-Host "  Evidence, not proof - ask the filter admin to allow the checked endpoints, then retry." -ForegroundColor Yellow
    } elseif ($diagnostics.Classification -eq 'EndpointReachable') {
        Write-Host "  No filter block observed - endpoint reachable. Check winget source/package policy next." -ForegroundColor Yellow
    } else {
        Write-Host "  Probe failed without a named filter - review saved diagnostics (DNS/TLS/proxy), then retry." -ForegroundColor Yellow
    }
    $json | Write-Output
    exit 6
}

# ---------------------------------------------------------------------------
# Resolve what to run
# ---------------------------------------------------------------------------
$target = $null
$toolArgs = @()
$toolLabel = $null
$wingetViaCmd = $false
$fallbackRequested = $false
$fallbackUsed = $false
$fallbackResult = $null
$fallbackFailed = $false

if ($ToolPath) {
    if (-not (Test-Path -LiteralPath $ToolPath)) {
        Write-Error ("ToolPath not found: " + $ToolPath)
        exit 3
    }
    $target = $ToolPath
    $toolLabel = Split-Path -Leaf $ToolPath
} elseif ($Scanner) {
    if ($knownTools.ContainsKey($Scanner)) {
        $name = $knownTools[$Scanner]
        $scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
        # Search order: Get-AVTools.ps1's canonical staging sibling (tools\AV\) first
        # (its default $ToolDir is <Get-AVTools script dir>\AV), then legacy AV\ and
        # the bare script root, then ..\tools\AV (covers invoking this script from
        # inside tools\), (never Downloads or %TEMP%: user-writable).
        $candidates = @(
            (Join-Path $scriptRoot ('tools\AV\' + $name)),
            (Join-Path $scriptRoot ('AV\' + $name)),
            (Join-Path $scriptRoot $name),
            (Join-Path $scriptRoot ('..\tools\AV\' + $name))
        )
        foreach ($c in $candidates) {
            if ($c -and (Test-Path -LiteralPath $c)) { $target = $c; break }
        }
        if (-not $target) {
            Write-Host ("Scanner not found: " + $name) -ForegroundColor Red
            Write-Host "Stage it first with tools\Get-AVTools.ps1, or pass -ToolPath explicitly." -ForegroundColor Yellow
            exit 3
        }
        $toolLabel = Split-Path -Leaf $target
        # Launched elevated: must be validly signed by the vendor.
        $vendorSig = Test-VendorSignature -Path $target -Vendor $script:ScannerVendors[$Scanner]
        if (-not $vendorSig.Valid) {
            Write-Host ("Refusing to launch " + $target + " - signature check failed: " + $vendorSig.Error) -ForegroundColor Red
            Write-Host "Re-run Step 1 - Get-AVTools.ps1 to re-stage a genuine copy." -ForegroundColor Yellow
            exit 3
        }
    } elseif ($wingetScanners.ContainsKey($Scanner)) {
        # Malwarebytes: winget install (attended - visible console).
        $wingetCmd = Get-Command winget -ErrorAction SilentlyContinue
        if (-not $wingetCmd) {
            Write-Host "winget not found - using the official Malwarebytes offline installer fallback." -ForegroundColor Yellow
            $toolLabel = 'Malwarebytes (official offline fallback installer)'
            $fallbackRequested = $true
        } else {
            $target   = $wingetCmd.Source
            # --accept-package-agreements / --accept-source-agreements: never let
            # the install stall on an interactive agreement prompt (owner directive
            # 2026-08-28 - accept the msstore/source agreements by default).
            $toolArgs = @('install', '-e', '--id', $wingetScanners[$Scanner],
                          '--accept-package-agreements', '--accept-source-agreements')
            $toolLabel = $wingetScanners[$Scanner] + ' (winget install)'
            # winget on Windows 10/11 is an App Execution Alias: a 0-byte reparse
            # stub under WindowsApps. Start-Process -FilePath on the stub is
            # unreliable in PS 5.1 (silent $null process handle, or 'not a valid
            # Win32 application'), which used to crash the launcher right after
            # "launching Malwarebytes". Launch it through cmd.exe instead - the OS
            # resolves the alias and the console stays visible for the technician.
            $wingetViaCmd = $true
        }
    }
} else {
    Write-Error "Specify -Scanner KVRT|ESET|Malwarebytes or -ToolPath <exe>."
    exit 3
}

if (-not $target -and -not $fallbackRequested) {
    Write-Host ("Scanner not found: " + $Scanner) -ForegroundColor Red
    exit 3
}

# KVRT report-format flags (vendor doc:
# https://support.kaspersky.com/kvrt2024/269475). -dontencrypt makes KVRT
# write plain-text reports/traces under C:\KVRT_Data\Reports so
# Get-ScannerFindings.ps1 can parse detections into the report; -details
# logs every event; -accepteula accepts the EULA. The GUI stays visible and
# attended. -silent and -processlevel are deliberately NOT passed: -silent
# drops the attended GUI and -processlevel would auto-neutralize
# (disinfect/delete) detected objects instead of leaving the decision to
# the technician. Applied for -Scanner KVRT and also for -ToolPath launches
# whose file name identifies KVRT.
if (($Scanner -eq 'KVRT') -or ($toolLabel -match '(?i)^KVRT[^\\]*\.exe$')) {
    $toolArgs = @('-accepteula', '-dontencrypt', '-details')
}

# The staged EXE must actually BE a Windows executable. A broken/truncated
# file (partial download that is big enough to pass the staging size check)
# used to "launch to nothing" silently. Name the failure instead.
$fileSizeBytes = $null
$peValid = $null
if ($target -and -not $wingetViaCmd -and (Test-Path -LiteralPath $target)) {
    try { $fileSizeBytes = (Get-Item -LiteralPath $target).Length } catch { }
    $peValid = Test-PeExecutable -Path $target
}
if ($target -and -not $wingetViaCmd -and -not $peValid) {
    Write-Host ("Scanner file is corrupt/truncated (not a valid executable): " + $target) -ForegroundColor Red
    Write-Host "Re-run Step 1 - Get-AVTools.ps1 re-fetches and validates it." -ForegroundColor Yellow
    exit 3
}

if ($wingetViaCmd) {
    Write-Host ("Installing via winget: winget " + ($toolArgs -join ' ')) -ForegroundColor Cyan
    Write-Host "A console window opens for winget - wait until the install finishes." -ForegroundColor Cyan
} elseif ($fallbackRequested) {
    Write-Host "winget is unavailable; the official Malwarebytes offline installer will be downloaded and launched." -ForegroundColor Cyan
} else {
    Write-Host ("Launching GUI scanner: " + $target) -ForegroundColor Cyan
    if ($toolArgs.Count -gt 0) {
        Write-Host ("  Launch flags: " + ($toolArgs -join ' ')) -ForegroundColor DarkGray
    }
    Write-Host "Drive the scanner UI now. This script waits until you close it." -ForegroundColor Cyan
}
Write-Host ("Hard cap: " + $TimeoutMinutes + " min (on timeout the process is LEFT running).") -ForegroundColor DarkGray

# ---------------------------------------------------------------------------
# UAC-disabled machines: KVRT/ESET typically exit immediately because they
# need UAC-enabled elevation semantics. Warn BEFORE launching so the failure
# mode is known; the launch-grace probe still decides. (v1.7.27)
# ---------------------------------------------------------------------------
$uacDisabled = $false
try {
    $uacValue = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -ErrorAction SilentlyContinue).EnableLUA
    if ($uacValue -eq 0) { $uacDisabled = $true }
} catch { $uacDisabled = $false }
if ($uacDisabled -and -not $wingetViaCmd -and -not $fallbackRequested) {
    Write-Host "  [WARN] UAC is DISABLED on this machine (EnableLUA=0)." -ForegroundColor Yellow
    Write-Host "  KVRT and ESET typically exit immediately without UAC - they need elevation semantics." -ForegroundColor Yellow
    Write-Host '  Enable UAC: reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v EnableLUA /t REG_DWORD /d 1 /f  (reboot required)' -ForegroundColor Yellow
    Write-Host "  Launching anyway - if it exits within 60s this run records ExitedEarly, never a completed scan." -ForegroundColor Yellow
}

# ---------------------------------------------------------------------------
# Launch VISIBLE (no CreateNoWindow, no redirects) and wait
# ---------------------------------------------------------------------------
$timedOut = $false
$earlyExit = $false
$earlyExitCode = $null
$exitCode = $null
$proc = $null
$installFailed = $false
if (-not $fallbackRequested) {
try {
    if ($toolArgs.Count -gt 0) {
        if ($wingetViaCmd) {
            # cmd.exe resolves the WindowsApps alias stub; a fresh console
            # window opens for winget (visible, attended).
            $comSpec = $env:ComSpec
            if (-not $comSpec) { $comSpec = 'cmd.exe' }
            $cmdArgs = @('/c', 'winget')
            $cmdArgs += $toolArgs
            $proc = Start-Process -FilePath $comSpec -ArgumentList $cmdArgs -PassThru -ErrorAction Stop
        } else {
            $proc = Start-Process -FilePath $target -ArgumentList $toolArgs -PassThru -ErrorAction Stop
        }
    } else {
        $proc = Start-Process -FilePath $target -PassThru -ErrorAction Stop
    }
} catch {
    if ($wingetViaCmd) {
        $installFailed = $true
        $fallbackRequested = $true
        Write-Host ("Malwarebytes winget launch failed: " + $_.Exception.Message) -ForegroundColor Yellow
    } else {
        Write-Host ("Failed to launch: " + $_.Exception.Message) -ForegroundColor Red
        $result = @{
            Tool       = $toolLabel
            Status     = 'LaunchFailed'
            StartedUtc = $start.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
            Error      = $_.Exception.Message
        }
        $result | ConvertTo-Json -Compress | Write-Output
        exit 2
    }
}

# Guard: Start-Process can return $null on some alias/handle paths - a null
# method call below would crash the launcher instead of failing cleanly.
if ($null -eq $proc) {
    if ($wingetViaCmd) {
        $installFailed = $true
        $fallbackRequested = $true
        Write-Host "Malwarebytes winget returned no process handle; using the offline fallback." -ForegroundColor Yellow
    } else {
        Write-Host "Failed to launch: Start-Process returned no process handle." -ForegroundColor Red
        $result = @{
            Tool       = $toolLabel
            Status     = 'LaunchFailed'
            StartedUtc = $start.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
            Error      = 'Start-Process returned no process handle'
        }
        $result | ConvertTo-Json -Compress | Write-Output
        exit 2
    }
}

$timedOut = $false
$earlyExit = $false
$earlyExitCode = $null
$waitMs = $TimeoutMinutes * 60 * 1000

# ---------------------------------------------------------------------------
# Wait, with a launch-grace probe for the direct EXE scanners (KVRT/ESET).
# A real GUI scanner stays alive while the technician drives it. If the
# launched process exits within the first 60 seconds, that is NOT a completed
# scan: either the client's own AV killed it, the staged copy is still
# broken, or it was a self-extracting launcher that handed off to a child
# process. Name the failure instead of silently reporting Completed.
# (The winget path is exempt: cmd.exe /c winget exits quickly by design.)
# ---------------------------------------------------------------------------
if ($null -ne $proc) {
if (-not $wingetViaCmd) {
    $graceMs = 60000
    if ($proc.WaitForExit($graceMs)) {
        # Launched EXE exited within the grace window - suspicious.
        try { $earlyExitCode = $proc.ExitCode } catch { }
        $elapsedNow = [int]((Get-Date) - $start).TotalSeconds
        # Hand-off check: a surviving child process (self-extractor pattern)
        # means the GUI may still be up - wait on the child instead of
        # declaring failure.
        $handoff = $null
        try {
            $handoff = Get-CimInstance -ClassName Win32_Process -Filter "ParentProcessId = $($proc.Id)" -ErrorAction SilentlyContinue |
                       Where-Object { $_.ProcessId -ne $proc.Id } | Select-Object -First 1
        } catch { $handoff = $null }
        if (-not $handoff) {
            # Reparenting race: the extracted child of a dead launcher may
            # already have been reparented, so ParentProcessId no longer
            # points at the launched PID. Fall back to family-name +
            # start-time evidence (v1.7.27).
            $childPattern = 'kvrt|kaspersky|kav'
            if ($toolLabel -match 'ESET') { $childPattern = 'eos|eset' }
            try {
                $handoff = Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue |
                           Where-Object { $_.ProcessId -ne $proc.Id -and
                                          $_.Name -match $childPattern -and
                                          [datetime]$_.CreationDate -ge $start.AddSeconds(-10) } |
                           Sort-Object CreationDate | Select-Object -First 1
            } catch { $handoff = $null }
        }
        if ($handoff) {
            Write-Host ("  [i] " + $toolLabel + " launcher exited after " + $elapsedNow + "s but child " + $handoff.Name + " (PID " + $handoff.ProcessId + ") is still running - waiting on the child GUI.") -ForegroundColor Yellow
            try {
                $childProc = Get-Process -Id $handoff.ProcessId -ErrorAction Stop
                $remainingMs = $waitMs - $elapsedNow * 1000
                if ($remainingMs -lt 1000) { $remainingMs = 1000 }
                if (-not $childProc.WaitForExit($remainingMs)) {
                    $timedOut = $true   # deliberately NOT killed: mid-scan kill could corrupt a cleanup
                }
            } catch {
                Write-Host ("  [WARN] could not attach to child process " + $handoff.ProcessId + ": " + $_.Exception.Message) -ForegroundColor Yellow
                $earlyExit = $true
            }
        } else {
            $earlyExit = $true
        }
    } else {
        $remainingMs = $waitMs - $graceMs
        if ($remainingMs -lt 1000) { $remainingMs = 1000 }
        if (-not $proc.WaitForExit($remainingMs)) {
            $timedOut = $true   # deliberately NOT killed: mid-scan kill could corrupt a cleanup
        }
    }
} else {
    if (-not $proc.WaitForExit($waitMs)) {
        $timedOut = $true   # deliberately NOT killed: mid-scan kill could corrupt a cleanup
    }
}
}
}

$end = Get-Date
$duration = [int]($end - $start).TotalSeconds
if (-not $fallbackRequested) {
    $exitCode = $null
    if (-not $timedOut) {
        if ($earlyExit) { $exitCode = $earlyExitCode }
        else { try { $exitCode = $proc.ExitCode } catch { } }
    }
}
$wingetExitCode = if ($wingetViaCmd) { $exitCode } else { $null }

# A failed winget install is not a completed scanner session. Run a bounded,
# read-only diagnostic pass before returning so the technician can distinguish
# a possible Techloq/web-filter block from a normal winget/App Installer error.
$downloadDiagnostics = $null
if ($wingetViaCmd -and -not $timedOut -and ($null -eq $exitCode -or $exitCode -ne 0)) {
    $installFailed = $true
    $displayExitCode = if ($null -eq $exitCode) { 'unknown' } else { [string]$exitCode }
    Write-Host ("Malwarebytes installation failed (winget exit code " + $displayExitCode + ").") -ForegroundColor Red
    Write-Host "Checking for Techloq or other web-filter/proxy blocking evidence..." -ForegroundColor Yellow
    try {
        if (Get-Command Get-MalwarebytesDownloadDiagnostics -CommandType Function -ErrorAction Stop) {
            $diagnosticExitCode = -1
            if ($null -ne $exitCode) { $diagnosticExitCode = [int]$exitCode }
            $downloadDiagnostics = Get-MalwarebytesDownloadDiagnostics -InstallerExitCode $diagnosticExitCode
        }
    } catch {
        Write-Host ("  [WARN] Malwarebytes download diagnostics could not run: " + $_.Exception.Message) -ForegroundColor Yellow
    }
    if ($downloadDiagnostics) {
        $filterNames = @($downloadDiagnostics.FilterNames)
        if ([bool]$downloadDiagnostics.FilterSuspected) {
            Write-Host "  [ALERT] Possible Techloq or another web-filter/proxy block detected." -ForegroundColor Red
            if ($filterNames.Count -gt 0) {
                Write-Host ("  Named evidence: " + ($filterNames -join ', ')) -ForegroundColor Yellow
            }
            $strong = @($downloadDiagnostics.StrongEvidence)
            if ($strong.Count -gt 0) {
                Write-Host ("  Evidence: " + ($strong -join '; ')) -ForegroundColor Yellow
            }
            Write-Host "  Evidence, not proof - ask the filter admin to allow the checked endpoints, then retry." -ForegroundColor Yellow
        } elseif ($downloadDiagnostics.Classification -eq 'EndpointReachable') {
            Write-Host "  No filter block observed - endpoint reachable. Check winget source/package policy next." -ForegroundColor Yellow
        } else {
            Write-Host "  Probe failed without a named filter - review saved diagnostics (DNS/TLS/proxy), then retry." -ForegroundColor Yellow
        }
    }
}

# Malwarebytes: winget just installed it - launch the GUI so the technician
# can scan with it, the same attended model as KVRT/ESET (waits for the UI
# to close; the scan happens inside it).
$launchFailed = $false
if ($wingetViaCmd -and -not $timedOut -and $exitCode -eq 0) {
    $mbam = Get-MalwarebytesGuiPath
    if ($mbam) {
        Write-Host ("Launching Malwarebytes GUI: " + $mbam) -ForegroundColor Cyan
        Write-Host "Drive a scan in the Malwarebytes UI - this script waits until you close it." -ForegroundColor Cyan
        $mbamProc = $null
        try {
            $mbamProc = Start-Process -FilePath $mbam -PassThru -ErrorAction Stop
        } catch {
            $launchFailed = $true
            Write-Host ("  [WARN] Could not launch Malwarebytes GUI: " + $_.Exception.Message) -ForegroundColor Yellow
        }
        if ($null -ne $mbamProc) {
            if (-not $mbamProc.WaitForExit($TimeoutMinutes * 60 * 1000)) {
                $timedOut = $true   # deliberately NOT killed, same rule as the scanners
            }
        } else {
            $launchFailed = $true
        }
        $end = Get-Date
        $duration = [int]($end - $start).TotalSeconds
    } else {
        $launchFailed = $true
        Write-Host "  [WARN] Malwarebytes installed but mbam.exe not found at standard paths - launch it from the Start Menu." -ForegroundColor Yellow
    }
}

# If winget is unavailable, or its install/GUI path failed, use the official
# Malwarebytes offline consumer installer. The installer and the resulting
# Malwarebytes GUI are both launched visibly and the GUI remains attended.
if ($fallbackRequested -or $installFailed -or $launchFailed) {
    $fallbackUsed = $true
    $fallbackRoot = $null
    try { $fallbackRoot = New-LockedDownloadDir -Parent (Get-RunDownloadParent -ResultPath $ResultPath) } catch { Write-Host ('  [WARN] Could not create locked download folder: ' + $_.Exception.Message) -ForegroundColor Yellow }
    $fallbackResult = Invoke-MalwarebytesOfflineFallback `
        -TimeoutMinutes $TimeoutMinutes `
        -DestinationRoot $fallbackRoot `
        -FallbackUrl $script:MalwarebytesFallbackUrl
    if ($fallbackResult.Success) {
        $installFailed = $false
        $launchFailed = $false
        $timedOut = [bool]$fallbackResult.TimedOut
        $earlyExit = $false
        if ($null -ne $fallbackResult.GuiExitCode) {
            $exitCode = $fallbackResult.GuiExitCode
        } else {
            $exitCode = $fallbackResult.InstallerExitCode
        }
        $end = Get-Date
        $duration = [int]($end - $start).TotalSeconds
    } else {
        $fallbackFailed = $true
        $timedOut = [bool]$fallbackResult.TimedOut
        if ($null -ne $fallbackResult.GuiExitCode) {
            $exitCode = $fallbackResult.GuiExitCode
        } elseif ($null -ne $fallbackResult.InstallerExitCode) {
            $exitCode = $fallbackResult.InstallerExitCode
        }
        $end = Get-Date
        $duration = [int]($end - $start).TotalSeconds
    }
}

$status = 'Completed'
if ($timedOut) { $status = 'Timeout' }
elseif ($fallbackFailed) { $status = 'FallbackFailed' }
elseif ($installFailed) { $status = 'InstallFailed' }
elseif ($launchFailed) { $status = 'LaunchFailed' }
elseif ($earlyExit) { $status = 'ExitedEarly' }

$result = @{
    Tool                  = $toolLabel
    Status                = $status
    StartTimeUtc          = $start.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture)
    EndTimeUtc            = $end.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture)
    DurationSeconds       = $duration
    ProcessExitCode       = $exitCode
    WingetExitCode        = $wingetExitCode
    InstallExitCode       = if ($installFailed) { $exitCode } else { $null }
    FallbackUsed          = $fallbackUsed
    FallbackStatus        = if ($fallbackResult) { $fallbackResult.Status } else { $null }
    FallbackUrl           = if ($fallbackResult) { $fallbackResult.DownloadUrl } else { $null }
    FallbackInstallerPath = if ($fallbackResult) { $fallbackResult.InstallerPath } else { $null }
    FallbackInstallerExitCode = if ($fallbackResult) { $fallbackResult.InstallerExitCode } else { $null }
    FallbackError         = if ($fallbackResult) { $fallbackResult.Error } else { $null }
    ScannerPath           = $target
    LaunchArgs            = if ($toolArgs.Count -gt 0) { ($toolArgs -join ' ') } else { $null }
    FileSizeBytes         = $fileSizeBytes
    PeValid               = $peValid
    EarlyExit             = $earlyExit
    UacDisabled           = $uacDisabled
    FilterSuspected       = if ($downloadDiagnostics) { [bool]$downloadDiagnostics.FilterSuspected } else { $false }
    FilterClassification   = if ($downloadDiagnostics) { $downloadDiagnostics.Classification } else { $null }
    DownloadDiagnostics   = $downloadDiagnostics
}
$json = $result | ConvertTo-Json -Depth 10 -Compress
if ($ResultPath) {
    try {
        $resultDir = Split-Path -Parent $ResultPath
        if ($resultDir -and -not (Test-Path -LiteralPath $resultDir)) {
            $null = New-Item -ItemType Directory -Path $resultDir -Force
        }
        $json | Set-Content -LiteralPath $ResultPath -Encoding UTF8 -NoNewline
        Write-Host ("Scanner result written: " + $ResultPath) -ForegroundColor DarkGray
    } catch {
        Write-Host ("  [WARN] Could not write scanner result " + $ResultPath + ": " + $_.Exception.Message) -ForegroundColor Yellow
    }
}
$json | Write-Output

if ($timedOut) {
    Write-Host ("TIMEOUT after " + $TimeoutMinutes + " min - scanner or fallback installer still running; pipeline result marked Timeout.") -ForegroundColor Yellow
    exit 4
}
if ($fallbackFailed) {
    Write-Host "Malwarebytes winget and official offline fallback both failed; no attended scan was completed." -ForegroundColor Red
    exit 6
}
if ($installFailed) {
    exit 6
}
if ($launchFailed) {
    Write-Host "Malwarebytes GUI launch failed; no attended scan was completed." -ForegroundColor Red
    exit 2
}
if ($earlyExit) {
    Write-Host ("SUSPICIOUS: " + $toolLabel + " exited " + $duration + "s after launch (exit code " + $earlyExitCode + ") with no GUI - NOT a completed scan.") -ForegroundColor Yellow
    Write-Host "  Likely causes: the client's own antivirus blocked the tool, a stale/corrupt staged copy, or SmartScreen interference." -ForegroundColor Yellow
    if ($uacDisabled) {
        Write-Host "  ** UAC IS DISABLED on this machine - KVRT/ESET commonly exit immediately for exactly this reason." -ForegroundColor Yellow
        Write-Host "  ** Enable UAC (reg add ... EnableLUA /d 1 /f) and REBOOT, then retry." -ForegroundColor Yellow
    }
    Write-Host "  Check Task Manager for kvrt*/kaspersky* processes and re-stage with Get-AVTools.ps1 -Force before retrying." -ForegroundColor Yellow
    exit 5
}

Write-Host ("Technician closed the scanner after " + $duration + "s (exit code " + $exitCode + ").") -ForegroundColor Green
exit 0
