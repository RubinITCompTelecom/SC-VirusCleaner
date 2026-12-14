<# 
  sc-cleanup.ps1  -  Top-level stage runner for the SC-VirusCleaner pipeline

  Runs the full incident investigation pipeline in order:
  Stage 0: Preflight
  Stage 1: Snapshot (BEFORE)  [never skippable]
  Stage 2: Remote-access detection
  Stage 3: Technician review gate
  Stage 4: Contain + Remove  [skip: -sr; explicit confirmation required]
  Stage 5: Scanners  [skip: -sa]
  Stage 6: Uninstall installed AV  [skip: -avu; attended GUI]
  Stage 7: Procmon  [opt-in: -procmon]
  Stage 8: Snapshot (AFTER) + Diff
  Stage 9: Report

  Nothing destructive is reachable without explicit flags and the review gate.
  -ExecuteRemoval pre-authorizes Stage 4 for lab/VM testing: every detected
  ScreenConnect instance is auto-marked REMOVE and the typed confirmation is
  waived. The normal interactive review gate asks ONE typed confirmation to
  remove all detected ScreenConnect instances. It still honors -sr. Do not
  use -ExecuteRemoval on a client machine.
  PowerShell 5.1 compatible. Pure ASCII, no BOM.
#>

param(
    # Skip flags
    [switch]$sa,          # skip antivirus scanners (Stage 5)
    [switch]$sr,          # skip removal (detect + report only)
    [switch]$avu,         # skip uninstalling installed AV (Stage 6)
    [switch]$np,          # no restore point
    [switch]$offline,     # use pre-staged tool pack, do not download
    [switch]$procmon,     # force Procmon stage (bounded live capture)
    [switch]$force,       # override server-OS refusal
    [switch]$ExecuteRemoval, # TEST MODE: pre-authorize removal (no typed confirmation)
    [switch]$RepairPowerOptions, # opt-in system repair before the after snapshot
    [switch]$ResetLocalGpo, # explicit opt-in to back up and reset local GPO folders
    [switch]$AllowManagedDevice, # explicit authorization to override local policy on managed devices

    # Configuration
    [int]$ProcmonRuntime = 180,  # Stage 7 capture window in seconds (default 3 min)
    [string]$IncidentDate,   # incident window anchor (yyyy-MM-dd; never prompted - defaults to today)
    [string]$OutRoot,        # working directory root (default: C:\RIT-SCC)
    [string]$ToolDir,        # tool pack directory (default: <script dir>\tools)
    [int]$MinFreeGB = 10,    # recommended free-space threshold; Y/Yes may override

    # Debug / development
    [switch]$WhatIf,         # show what would run, execute nothing
    [switch]$VerboseLog,     # verbose stage logging
    # Report sharing (MicroBin only; no relay): the report step shares the
    # sanitized report JSON to the MicroBin server. The server base URL comes
    # from microbin-url.txt beside the script unless -MicroBinUrl is given.
    [string]$MicroBinUrl,
    [string]$MicroBinUploaderPasswordFile,
    [switch]$NoShare,         # create the local package but do not share it
    [switch]$Debug           # full debug logger: console transcript + debug
                             # detail to <WorkDir>\logs\debug.log (v1.7.26)
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if (($ResetLocalGpo -or $AllowManagedDevice) -and -not $RepairPowerOptions) {
    [Console]::Error.WriteLine('-ResetLocalGpo and -AllowManagedDevice require -RepairPowerOptions.')
    exit 2
}

# -----------------------------------------------------------------------------
# Constants & script metadata
# -----------------------------------------------------------------------------
$ScriptVersion = '1.8.13-beta.10'
$ScriptName = 'sc-cleanup.ps1'
$PipelineStages = @(
    @{ Id = 0; Name = 'Preflight';            SkipFlag = '' },
    @{ Id = 1; Name = 'Snapshot (Before)';    SkipFlag = '' },
    @{ Id = 2; Name = 'Detect';               SkipFlag = '' },
    @{ Id = 3; Name = 'Review Gate';          SkipFlag = '' },
    @{ Id = 4; Name = 'Contain + Remove';     SkipFlag = 'sr' },
    @{ Id = 5; Name = 'Scanners';             SkipFlag = 'sa' },
    @{ Id = '5b'; Name = 'Persistence scan';  SkipFlag = '' },
    @{ Id = 6; Name = 'Uninstall installed AV'; SkipFlag = 'avu' },
    @{ Id = 7; Name = 'Procmon';              SkipFlag = '' },
    @{ Id = 8; Name = 'Snapshot (After)+Diff'; SkipFlag = '' },
    @{ Id = 9; Name = 'Report';               SkipFlag = '' }
)

# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------
function Write-StageLog {
    param([string]$Message, [string]$Level = 'Info')
    $stamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $prefix = @{ 'Info' = '==>'; 'Warn' = '!! '; 'Error' = '!!!'; 'Debug' = '...' }[$Level]
    if (-not $prefix) { $prefix = '==>' }
    $line = "$stamp $prefix $Message"
    Write-Host $line
    if (Test-Path variable:MasterLogPath) {
        if ($MasterLogPath -and (Test-Path $MasterLogPath) -and ($VerboseLog -or $Level -ne 'Debug')) {
            Add-Content -Path $MasterLogPath -Value $line -Encoding UTF8
        }
    }
}

function Write-Dbg {
    # Debug-only detail: always shown on the console (and therefore captured
    # by the -Debug transcript), written to master.log only with -VerboseLog.
    param([string]$Message)
    if ($Debug) { Write-StageLog $Message 'Debug' }
}

function Write-Section {
    param([string]$Title)
    Write-Host ("== " + $Title + " ==") -ForegroundColor Cyan
    if ($MasterLogPath -and (Test-Path $MasterLogPath)) {
        Add-Content -Path $MasterLogPath -Value "" -Encoding UTF8
        Add-Content -Path $MasterLogPath -Value ("== " + $Title + " ==") -Encoding UTF8
    }
}

function Test-IsAdmin {
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $p = New-Object System.Security.Principal.WindowsPrincipal($id)
        return $p.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Test-UacEnabled {
    # HKLM\...\Policies\System!EnableLUA. Absent key = UAC on (pre-Vista-style
    # machines do not exist anymore); 0 = disabled; anything else = enabled.
    try {
        $val = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'EnableLUA' -ErrorAction Stop
        return ($val.EnableLUA -ne 0)
    } catch {
        return $true
    }
}

function Test-IsServerOS {
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        if ($null -ne $os -and $null -ne $os.ProductType) {
            return ([int]$os.ProductType -ne 1)
        }
        $caption = $os.Caption
        return $caption -match '(?i)Server'
    } catch {
        return $false
    }
}

function Get-AvailableDiskSpace {
    param([string]$Path)
    try {
        $drive = [System.IO.DriveInfo]::new($Path)
        return [math]::Floor($drive.AvailableFreeSpace / 1GB)
    } catch {
        return -1
    }
}

function Confirm-LowDiskSpace {
    param(
        [int]$FreeGB,
        [string]$Path,
        [int]$MinFreeGB
    )

    Write-StageLog ("WARNING: Only {0} GB free on {1}; the recommended minimum is {2} GB." -f $FreeGB, $Path, $MinFreeGB) 'Warn'
    # Emit the prompt text explicitly: with redirected stdin (CI, piped runs),
    # Read-Host does not echo the prompt on Windows PowerShell 5.1.
    Write-Host 'Continue anyway? [y/N]' -NoNewline
    try {
        $answer = Read-Host
    } catch {
        Write-StageLog ("Could not read the low-disk confirmation: {0}" -f $_.Exception.Message) 'Error'
        return $false
    }

    if ($null -ne $answer -and $answer.Trim() -match '^(?i:y|yes)$') {
        Write-StageLog 'Continuing despite the low-disk warning because the operator confirmed.' 'Warn'
        return $true
    }

    Write-StageLog 'Low disk space was not approved; aborting before the pipeline.' 'Error'
    return $false
}

function Resolve-WorkingDir {
    param([string]$Root, [string]$HostName)
    $ts = (Get-Date).ToUniversalTime().ToString('yyyyMMdd_HHmmss')
    $dir = Join-Path $Root ("$HostName-$ts")
    return $dir
}

function Get-JsonItems {
    # The unary comma is required: 'return @()' hands back $null once PowerShell
    # unrolls the empty array, and under Set-StrictMode 2.0 the caller's
    # $result.Count then blows up with "property 'Count' cannot be found".
    param($Value)
    if ($null -eq $Value) { return , @() }
    if ($Value -is [pscustomobject] -and @($Value.PSObject.Properties).Count -eq 0) { return , @() }
    if ($Value -is [System.Array]) { return , @($Value) }
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) { return , @($Value) }
    return , @($Value)
}

function Get-PropertyValue {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

# Quotes one argument for a Windows command line (CommandLineToArgvW rules):
# empty strings survive as "", embedded quotes are escaped, and backslashes
# are doubled only where they precede a quote or end a quoted value - so a
# path such as 'D:\Out Dir\' is not turned into an escaped closing quote.
function ConvertTo-ProcessArgument {
    param([AllowNull()][AllowEmptyString()][string]$Value)
    if ($null -eq $Value) { $Value = '' }
    if ($Value -and $Value -notmatch '[\s"&|<>^]') { return $Value }
    $escaped = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
    $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')
    return '"' + $escaped + '"'
}

# Runs a child script in its OWN process so it cannot inherit the runner's
# variable table (PowerShell scope-bleed otherwise corrupts child scripts that
# use Get-Prop/Get-Items-style helpers). Fault containment + clean separation,
# matching how Tron spawns each of its tools. Returns the process exit code.
function Invoke-ChildScript {
    param(
        [string]$ScriptPath,
        [string[]]$ArgumentList,
        [string]$LogTag = 'child',
        [switch]$Interactive
    )

    if (-not (Test-Path $ScriptPath)) {
        Write-StageLog ("$LogTag script not found: " + $ScriptPath) 'Error'
        return 1
    }

    $runner = $null
    # The field workflow's compatibility baseline is Windows PowerShell 5.1.
    # On Windows, prefer powershell.exe even when the orchestrator itself was
    # started from pwsh; use pwsh first only on non-Windows CI/dev hosts.
    $isWindowsHost = ($env:OS -eq 'Windows_NT') -or ($PSVersionTable.PSEdition -eq 'Desktop')
    if ($isWindowsHost) {
        $runner = Get-Command powershell.exe -ErrorAction SilentlyContinue
        if (-not $runner) { $runner = Get-Command pwsh -ErrorAction SilentlyContinue }
    } else {
        $runner = Get-Command pwsh -ErrorAction SilentlyContinue
        if (-not $runner) { $runner = Get-Command powershell.exe -ErrorAction SilentlyContinue }
    }
    if (-not $runner) {
        Write-StageLog "No PowerShell child-process host found." 'Error'
        return 1
    }
    $runnerPath = if ($runner.Source) { $runner.Source } else { $runner.Path }
    if (-not $runnerPath) {
        Write-StageLog "PowerShell child-process host has no executable path." 'Error'
        return 1
    }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $runnerPath
    $psi.Arguments = '-NoProfile -ExecutionPolicy Bypass -File "' + $ScriptPath + '"'
    if(-not $Interactive){$psi.Arguments='-NonInteractive '+$psi.Arguments}
    foreach ($a in $ArgumentList) {
        $psi.Arguments += ' ' + (ConvertTo-ProcessArgument $a)
    }
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    if($Interactive) {
        # Inherit the technician's console/input. Buffering a Read-Host child's
        # output would hide its selection and approval prompts until after exit.
        $psi.RedirectStandardOutput=$false
        $psi.RedirectStandardError=$false
        $psi.CreateNoWindow=$false
    }

    try {
        $proc = [System.Diagnostics.Process]::Start($psi)
    } catch {
        Write-StageLog ("$LogTag failed to start: " + $_.Exception.Message) 'Error'
        return 1
    }

    if($Interactive){$proc.WaitForExit();return $proc.ExitCode}

    # Read stderr asynchronously. Draining both pipes synchronously deadlocks
    # when the child fills one buffer while we are blocked on the other.
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $stderrTask.Result
    $proc.WaitForExit()
    $exitCode = $proc.ExitCode
    Write-Dbg ($LogTag + " child exit code: " + $exitCode)

    if ($stdout) {
        foreach ($line in ($stdout -split "`n")) {
            $line = $line.TrimEnd("`r")
            if ($line) { Write-StageLog ($LogTag + ": " + $line) }
        }
    }
    if ($stderr) {
        foreach ($line in ($stderr -split "`n")) {
            $line = $line.TrimEnd("`r")
            if ($line) { Write-StageLog ($LogTag + " ERR: " + $line) 'Warn' }
        }
    }

    return $exitCode
}

function Invoke-Stage {
    param(
        [string]$StageId,
        [string]$StageName,
        [scriptblock]$StageBlock,
        [string]$SkipFlag = ''
    )

    $skipFlagValue = $false
    if ($SkipFlag) {
        $skipFlagValue = (Get-Variable -Name $SkipFlag -ValueOnly -ErrorAction SilentlyContinue)
        if (-not $skipFlagValue) { $skipFlagValue = $false }
    }

    if ($skipFlagValue) {
        Write-StageLog ("Stage " + $StageId + " (" + $StageName + ") SKIPPED via -" + $SkipFlag) 'Warn'
        return @{ Skipped = $true; Result = $null }
    }

    Write-Section ("STAGE " + $StageId + ": " + $StageName)
    Write-Dbg ("Starting Stage " + $StageId + ": " + $StageName)

    $stageStart = Get-Date
    $stageResult = $null
    $stageError = $null

    try {
        if ($WhatIf) {
            Write-StageLog ("[WhatIf] Would execute: " + $StageName)
            $stageResult = @{ WhatIf = $true }
        } else {
            $stageResult = & $StageBlock
        }
    } catch {
        $stageError = $_.Exception.Message
        Write-StageLog ("Stage " + $StageId + " FAILED: " + $stageError) 'Error'
        throw
    } finally {
        $stageEnd = Get-Date
        $duration = [math]::Round(($stageEnd - $stageStart).TotalSeconds, 2)
        if ($stageError) {
            Write-StageLog ("Stage " + $StageId + " completed with ERROR in " + $duration + "s") 'Error'
        } else {
            Write-StageLog ("Stage " + $StageId + " completed in " + $duration + "s")
        }
        Write-Dbg ("Stage " + $StageId + " result: Error=" + $stageError + " WhatIf=" + ($WhatIf -eq $true) + " duration=" + $duration + "s")
    }

    return @{ Skipped = $false; Result = $stageResult; Duration = $duration; Error = $stageError }
}

# -----------------------------------------------------------------------------
# Main pipeline execution
# -----------------------------------------------------------------------------

# Initialize
$ScriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path

# Shared System Restore helper (enablement + verified pre-change point).
# Package-relative: a missing helper fails the restore-point step closed
# instead of silently skipping the rollback boundary.
$script:SystemRestoreModulePath = Join-Path $ScriptRoot 'SystemRestore.psm1'
if (Test-Path -LiteralPath $script:SystemRestoreModulePath) {
    try {
        Import-Module -Name $script:SystemRestoreModulePath -Force -ErrorAction Stop
    } catch {
        Write-StageLog ("Could not load SystemRestore.psm1: " + $_.Exception.Message + "; the restore-point step will fail closed.") 'Warn'
    }
} else {
    Write-StageLog ("SystemRestore.psm1 not found at " + $script:SystemRestoreModulePath + "; the restore-point step will fail closed.") 'Warn'
}
$isAdmin = Test-IsAdmin
$isServer = Test-IsServerOS
$hostName = $env:COMPUTERNAME
if (-not $hostName) { $hostName = $env:HOSTNAME }
if (-not $hostName) { try { $hostName = [System.Net.Dns]::GetHostName() } catch { $hostName = 'unknown' } }

$psVersion = $PSVersionTable.PSVersion.ToString()
$osCaption = $null
try {
    $osCaption = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue).Caption
} catch {
    $osCaption = $null
}

Write-Host ""
Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "  SC-VirusCleaner  v$ScriptVersion" -ForegroundColor Cyan
Write-Host "  Pipeline: $($PipelineStages.Count) stages" -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "Host: $hostName  |  OS: $osCaption"
if ($ExecuteRemoval -and -not $sr) {
    Write-Host ""
    Write-Host "  *** -ExecuteRemoval: REMOVAL IS PRE-AUTHORIZED. THIS RUN WILL ACTUALLY" -ForegroundColor Red
    Write-Host "  *** STOP SERVICES, RUN UNINSTALLERS AND QUARANTINE FILES. LAB USE ONLY." -ForegroundColor Red
    Write-Host ""
}

# Resolve output root
if (-not $OutRoot) { $OutRoot = 'C:\RIT-SCC' }
if (-not (Test-Path $OutRoot)) {
    try { New-Item -ItemType Directory -Path $OutRoot -Force | Out-Null }
    catch { throw "Cannot create output root '$OutRoot': $($_.Exception.Message)" }
}

# Check disk space. The default recommendation is 10 GB; an operator may
# explicitly continue below it after seeing the measured free space.
$freeGb = Get-AvailableDiskSpace $OutRoot
if ($freeGb -lt 0) {
    Write-StageLog "WARNING: Could not determine free disk space on $OutRoot; continuing with a warning." 'Warn'
} elseif ($freeGb -lt $MinFreeGB) {
    if (-not (Confirm-LowDiskSpace -FreeGB $freeGb -Path $OutRoot -MinFreeGB $MinFreeGB)) {
        exit 1
    }
}

# Resolve working directory
$WorkDir = Resolve-WorkingDir -Root $OutRoot -HostName $hostName
Write-StageLog "Working directory: $WorkDir"
$null = New-Item -ItemType Directory -Path $WorkDir -Force

# Master log
$MasterLogPath = Join-Path $WorkDir 'master.log'
Write-StageLog "Master log: $MasterLogPath"
Add-Content -Path $MasterLogPath -Value "sc-cleanup.ps1 v$ScriptVersion - Master Log" -Encoding UTF8
Add-Content -Path $MasterLogPath -Value "Started: $((Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))" -Encoding UTF8
Add-Content -Path $MasterLogPath -Value "Host: $hostName  OS: $osCaption  PS: $psVersion  Admin: $isAdmin  Server: $isServer" -Encoding UTF8
Add-Content -Path $MasterLogPath -Value "Flags: sa=$sa sr=$sr np=$np offline=$offline procmon=$procmon force=$force ExecuteRemoval=$ExecuteRemoval NoShare=$NoShare MinFreeGB=$MinFreeGB" -Encoding UTF8
Add-Content -Path $MasterLogPath -Value "IncidentDate: $IncidentDate" -Encoding UTF8

# --- Debug logger (v1.7.26): -Debug captures a full console transcript ---
# plus debug-level stage detail into one file for field debugging. Always
# on only when asked; the transcript catches EVERYTHING the console shows,
# including child-script output, so a tech can send back one file.
$DebugLogPath = $null
if ($Debug) {
    $debugLogDir = Join-Path $WorkDir 'logs'
    $null = New-Item -ItemType Directory -Path $debugLogDir -Force
    $DebugLogPath = Join-Path $debugLogDir 'debug.log'
    try {
        Start-Transcript -Path $DebugLogPath -Force -ErrorAction Stop | Out-Null
        $DebugPreference = 'Continue'
        Write-StageLog ("DEBUG LOGGER ACTIVE - transcript: " + $DebugLogPath) 'Debug'
        Write-Dbg ("sc-cleanup.ps1 v" + $ScriptVersion + " flags: sa=" + $sa + " sr=" + $sr + " avu=" + $avu + " np=" + $np + " offline=" + $offline + " procmon=" + $procmon + " force=" + $force + " ExecuteRemoval=" + $ExecuteRemoval + " NoShare=" + $NoShare + " IncidentDate=" + $IncidentDate + " OutRoot=" + $OutRoot + " ToolDir=" + $ToolDir)
    } catch {
        Write-StageLog ("Could not start debug transcript: " + $_.Exception.Message) 'Warn'
        $DebugLogPath = $null
    }
}
# A trap only covers the statement block it is written in, so it must sit at
# script level to see failures from the stages below; declared inside the
# `if ($Debug)` block above it only ever caught errors from starting the
# transcript. In non-debug runs it rethrows (break), preserving old behavior.
trap {
    if (-not $Debug) { break }
    Write-StageLog ("UNHANDLED ERROR: " + $_.Exception.Message + " | " + $_.InvocationInfo.PositionMessage) 'Error'
    if ((Test-Path variable:DebugLogPath) -and $DebugLogPath) {
        try { Stop-Transcript -ErrorAction SilentlyContinue | Out-Null } catch { }
        Write-Host ("Debug log: " + $DebugLogPath) -ForegroundColor Yellow
    }
    exit 1
}

# Resolve tool directory
if (-not $ToolDir) {
    $ToolDir = Join-Path $ScriptRoot 'tools'
}

# Resolve incident date (never prompted - owner directive 2026-08-27)
if (-not $IncidentDate) {
    $IncidentDate = (Get-Date).ToString('yyyy-MM-dd')
}

Write-StageLog "Incident window anchor: $IncidentDate"

# Destructive mode must fail closed before any stage can mutate the host.
# Read-only and -WhatIf runs may still execute on a non-elevated dev host.
if ($ExecuteRemoval -and -not $isAdmin) {
    Write-StageLog "ERROR: -ExecuteRemoval requires an elevated Administrator shell. Aborting before Stage 0." 'Error'
    exit 2
}

# Preflight checks
if (-not $isAdmin) {
    Write-StageLog "WARNING: Not elevated - re-run elevated on Windows." 'Warn'
    # throw "Admin rights required. Re-run elevated."
}

if ($isServer -and -not $force) {
    throw "Server OS detected. Use -force to override (not recommended for production servers)."
}

$uacEnabled = Test-UacEnabled
if (-not $uacEnabled -and -not $force) {
    # Owner directive 2026-08-28: preflight always runs - do not hard-fail on a
    # disabled UAC. Prompt the user to enable it and WAIT, then re-check and
    # continue. (F force-continues with UAC disabled, like -force.)
    Write-Host ""
    Write-Host "  *** UAC (User Account Control) is DISABLED on this machine." -ForegroundColor Red
    Write-Host "  *** This is itself a security finding, and the pipeline needs UAC for safe" -ForegroundColor Red
    Write-Host "  *** elevation of the removal and scanner stages." -ForegroundColor Red
    Write-Host "  *** Enable it now (as administrator):" -ForegroundColor Yellow
    Write-Host '  ***   reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v EnableLUA /t REG_DWORD /d 1 /f' -ForegroundColor Yellow
    Write-Host "  ***   (a reboot is required for the change to fully apply)" -ForegroundColor Yellow
    Write-Host "  ***   KVRT and ESET scanners will likely fail to launch until UAC is enabled." -ForegroundColor Yellow
    Write-Host ""
    $uacAnswer = ''
    do {
        # Emit explicitly so the prompt stays visible with redirected stdin (5.1).
        Write-Host 'Type Y once UAC is enabled, or F to force-continue with UAC disabled' -NoNewline
        $uacInput = Read-Host
        if ($null -eq $uacInput -or [string]::IsNullOrWhiteSpace($uacInput)) {
            Write-StageLog 'UAC confirmation was not provided; aborting. Type Y after enabling UAC or F to force-continue.' 'Error'
            exit 2
        }
        $uacValue = $uacInput.Trim()
        if ($uacValue -match '^(?i:y|yes)$') {
            $uacAnswer = 'Y'
        } elseif ($uacValue -match '^(?i:f|force)$') {
            $uacAnswer = 'F'
        } else {
            Write-StageLog 'Invalid UAC confirmation; aborting. Type Y after enabling UAC or F to force-continue.' 'Error'
            exit 2
        }
    } while ($uacAnswer -ne 'Y' -and $uacAnswer -ne 'F')
    if ($uacAnswer -eq 'F') {
        Write-StageLog "UAC still disabled - recording as finding." 'Warn'
    } else {
        if (Test-UacEnabled) {
            Write-StageLog "UAC check: enabled (confirmed after user action)."
        } else {
            Write-StageLog "EnableLUA still reads 0 (reboot pending?) - continuing on user confirmation." 'Warn'
        }
    }
} elseif (-not $uacEnabled) {
    Write-StageLog "UAC disabled (-force set) - recording as finding." 'Warn'
} else {
    Write-StageLog "UAC check: enabled."
}

# -----------------------------------------------------------------------------
# Stage 0: Preflight
# -----------------------------------------------------------------------------
$script:RegistryExportFailed = $false
$script:RestorePointFailed = $false
$stage0Result = Invoke-Stage -StageId 0 -StageName 'Preflight' -SkipFlag '' -StageBlock {
    # Admin check - report the truth. Non-admin is tolerated (non-Windows
    # test host / read-only runs), but it must never be logged as PASSED.
    $adminLine = "Admin check: " + $(if ($isAdmin) { 'PASSED' } else { 'FAILED (not elevated)' })
    Write-StageLog $adminLine
    Add-Content -Path $MasterLogPath -Value $adminLine -Encoding UTF8

    # OS role check
    Write-StageLog "OS: $osCaption  (Server: $isServer)"
    Add-Content -Path $MasterLogPath -Value "OS check: $osCaption (Server=$isServer)" -Encoding UTF8

    # Disk space
    Write-StageLog ("Disk space on " + $OutRoot + ": " + $freeGb + "GB free")
    Add-Content -Path $MasterLogPath -Value ("Disk space: " + $freeGb + "GB free") -Encoding UTF8

    # Working directory (console copy printed at init; keep master.log copy)
    Add-Content -Path $MasterLogPath -Value "WorkDir: $WorkDir" -Encoding UTF8

    # Master log opened (console copy printed at init)

    # System Restore point. System Restore is frequently DISABLED on client
    # machines, so the shared helper enables it (idempotent - no Group Policy,
    # quota or service changes), creates the point, and verifies that a fresh
    # point was actually recorded. Only a verified point is logged as created;
    # throttling permits Stage 4 only with a verified existing point under 24h old.
    $script:RestorePointFailed = $false
    if (-not $np) {
        if (-not (Get-Command -Name 'Invoke-SccRestorePoint' -ErrorAction SilentlyContinue)) {
            $script:RestorePointFailed = $true
            Write-StageLog "System Restore helper unavailable (SystemRestore.psm1 missing); no restore point was created." 'Warn'
            Add-Content -Path $MasterLogPath -Value "Restore point: FAILED - helper unavailable" -Encoding UTF8
        } else {
            Write-StageLog "Ensuring System Restore is enabled, then creating the restore point..."
            $restorePoint = Invoke-SccRestorePoint -Description ("SC-VirusCleaner - " + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')) -IsElevated $isAdmin -IsServerSku $isServer
            foreach ($restoreLine in @($restorePoint.LogLines)) {
                Write-StageLog $restoreLine.Text $restoreLine.Level
            }
            if (-not $restorePoint.CanContinue) {
                # Recorded so Stage 4 can fail closed before any destructive work.
                $script:RestorePointFailed = $true
            }
            Write-StageLog ("Restore point status: " + $restorePoint.Status)
            Add-Content -Path $MasterLogPath -Value ("Restore point: " + $restorePoint.Summary) -Encoding UTF8
        }
    } else {
        Write-StageLog "Skipping System Restore point (-np specified)"
        Add-Content -Path $MasterLogPath -Value "Restore point: SKIPPED (-np)" -Encoding UTF8
    }

    # Registry hive export
    $hiveExportDir = Join-Path $WorkDir 'registry_hives'
    $null = New-Item -ItemType Directory -Path $hiveExportDir -Force
    Write-StageLog "Exporting registry hives to $hiveExportDir..."
    # Registry backup is a second rollback/audit boundary. A failed export blocks
    # confirmed removal just like a failed restore point.
    $hives = @('HKLM\SOFTWARE', 'HKLM\SYSTEM', 'HKCU\SOFTWARE')
    foreach ($hive in $hives) {
        $hiveName = ($hive -replace '\\', '_').Trim('_')
        $exportPath = Join-Path $hiveExportDir "$hiveName.reg"
        try {
            $regOutput = & reg.exe export $hive $exportPath /y 2>$null
            if ($LASTEXITCODE -ne 0) {
                throw ("reg.exe export failed with exit code " + $LASTEXITCODE)
            }
            Write-StageLog "  Exported $hive -> $exportPath"
        } catch {
            $script:RegistryExportFailed = $true
            Write-StageLog ("  Failed to export " + $hive + ": " + $_.Exception.Message) 'Warn'
            Add-Content -Path $MasterLogPath -Value ("Registry export FAILED: " + $hive) -Encoding UTF8
        }
    }

    # Tool pack verification
    Write-StageLog "Verifying tool pack at $ToolDir..."
    $getToolPack = Join-Path $ScriptRoot 'tools/Get-ToolPack.ps1'
    if (Test-Path $getToolPack) {
        # Get-ToolPack.ps1 uses top-level exit codes. Run it in its own process
        # so exit 0/1 cannot terminate the orchestrator host.
        $toolPackArgs = @('-ToolDir', $ToolDir, '-Quiet')
        if (-not $offline) {
            Write-StageLog "Downloading/updating tool pack..."
            $toolPackExit = Invoke-ChildScript -ScriptPath $getToolPack -ArgumentList $toolPackArgs -LogTag 'ToolPack'
        } else {
            Write-StageLog "Offline mode: verifying existing tool pack..."
            $toolPackArgs += '-Verify'
            $toolPackExit = Invoke-ChildScript -ScriptPath $getToolPack -ArgumentList $toolPackArgs -LogTag 'ToolPack'
        }
        if ($toolPackExit -ne 0) {
            Write-StageLog ("Tool pack verification: FAILED (Get-ToolPack.ps1 exit code " + $toolPackExit + "). Procmon/Autoruns stages will be unavailable.") 'Warn'
            Add-Content -Path $MasterLogPath -Value ("Tool pack: FAILED (exit " + $toolPackExit + ")") -Encoding UTF8
        } else {
            Write-StageLog "Tool pack verification: PASSED"
            Add-Content -Path $MasterLogPath -Value "Tool pack: VERIFIED" -Encoding UTF8
        }
    } else {
        Write-StageLog "Get-ToolPack.ps1 not found at $getToolPack" 'Warn'
        Add-Content -Path $MasterLogPath -Value "Tool pack: Get-ToolPack.ps1 NOT FOUND" -Encoding UTF8
    }

    # AV scanner staging (KVRT / ESET Online Scanner) - separate from the
    # Sysinternals pack above. Malwarebytes is NOT staged here: since v1.7.3 it
    # is installed via winget (owner directive 2026-08-27) in Stage 5.
    # Never fatal: Stage 5 already treats a missing scanner as NotInstalled,
    # not a pipeline failure.
    $getAvTools = Join-Path $ScriptRoot 'tools/Get-AVTools.ps1'
    if ((Test-Path $getAvTools) -and -not $offline) {
        Write-StageLog "Staging AV scanners (KVRT / ESET Online Scanner; Malwarebytes via winget with official offline fallback)..."
        $avToolDir = Join-Path $ToolDir 'AV'
        $avToolsExit = Invoke-ChildScript -ScriptPath $getAvTools -ArgumentList @('-ToolDir', $avToolDir, '-Quiet') -LogTag 'AVToolStaging'
        if ($avToolsExit -ne 0) {
            Write-StageLog "AV scanner staging: some tools unavailable (see above)." 'Warn'
        } else {
            Write-StageLog "AV scanner staging: done."
        }
    } elseif ($offline) {
        Write-StageLog "Offline mode: skipping AV scanner staging (needs internet)."
    } else {
        Write-StageLog "tools/Get-AVTools.ps1 not found - skipping AV scanner staging." 'Warn'
    }

    return @{
        WorkDir = $WorkDir
        MasterLog = $MasterLogPath
        ToolDir = $ToolDir
        IncidentDate = $IncidentDate
        IsServer = $isServer
    }
}

# -----------------------------------------------------------------------------
# Stage 1: Snapshot (BEFORE)
# -----------------------------------------------------------------------------
$stage1Result = Invoke-Stage -StageId 1 -StageName 'Snapshot (Before)' -SkipFlag '' -StageBlock {
    $collectSnapshot = Join-Path $ScriptRoot 'collect-snapshot.ps1'
    if (-not (Test-Path $collectSnapshot)) {
        throw "collect-snapshot.ps1 not found at $collectSnapshot"
    }

    $beforeSnapshot = Join-Path $WorkDir 'snapshot_before.json'
    $incidentDaysInt = 0
    if ($IncidentDate) {
        $incidentDateTime = [DateTime]::Parse($IncidentDate, [System.Globalization.CultureInfo]::InvariantCulture)
        $incidentDaysInt = [int]([math]::Max(0, [math]::Round((Get-Date).Subtract($incidentDateTime).TotalDays)))
    }

    Write-StageLog ("Running collect-snapshot.ps1 -Label before -OutFile " + $beforeSnapshot)
    $snapArgs = @('-Label', 'before', '-IncidentWindowDays', [string]$incidentDaysInt, '-OutFile', $beforeSnapshot, '-Quiet')
    $rc = Invoke-ChildScript -ScriptPath $collectSnapshot -ArgumentList $snapArgs -LogTag 'Snapshot(before)'
    if ($rc -ne 0) { throw ("collect-snapshot.ps1 exited with code " + $rc) }
    Write-StageLog ("Snapshot saved: " + $beforeSnapshot)

    return @{ SnapshotPath = $beforeSnapshot }
}

# -----------------------------------------------------------------------------
# Stage 2: Remote-access detection
# -----------------------------------------------------------------------------
$stage2Result = Invoke-Stage -StageId 2 -StageName 'Detect' -SkipFlag '' -StageBlock {
    $detectScript = Join-Path $ScriptRoot 'detect-remote-access.ps1'
    if (-not (Test-Path $detectScript)) {
        throw "detect-remote-access.ps1 not found at $detectScript"
    }

    $detectOutRoot = Join-Path $WorkDir 'detect'
    $null = New-Item -ItemType Directory -Path $detectOutRoot -Force

    Write-StageLog ("Running detect-remote-access.ps1 -OutRoot " + $detectOutRoot)
    # The top-level runner shares once, after the final report (Stage 9).
    # Suppress the detector's standalone share so a run shares only once.
    $detectArgs = @('-OutRoot', $detectOutRoot, '-NoPause', '-NoZip', '-NoReportShare', '-TranscriptCopyDir', $WorkDir)
    $rc = Invoke-ChildScript -ScriptPath $detectScript -ArgumentList $detectArgs -LogTag 'Detect'
    if ($rc -ne 0) { throw ("detect-remote-access.ps1 exited with code " + $rc) }
    Write-StageLog ("Detection complete. Output in " + $detectOutRoot)

    # detect-remote-access.ps1 creates <OutRoot>\<COMPUTERNAME>_<stamp>\findings.json,
    # so resolve the newest one under the tree rather than assuming a flat path.
    $findingsItem = Get-ChildItem -Path $detectOutRoot -Filter 'findings.json' -Recurse -ErrorAction SilentlyContinue |
                    Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $findingsItem) {
        throw "findings.json not produced by detect-remote-access.ps1 (searched $detectOutRoot recursively)"
    }
    $findingsJson = $findingsItem.FullName

    return @{ FindingsJson = $findingsJson; DetectDir = $detectOutRoot }
}

# -----------------------------------------------------------------------------
# Stage 3: Technician Review Gate
# -----------------------------------------------------------------------------
$stage3Result = Invoke-Stage -StageId 3 -StageName 'Review Gate' -SkipFlag '' -StageBlock {
    $findingsJson = $stage2Result.Result.FindingsJson
    $planJson = Join-Path $WorkDir 'plan.json'
    $findings = Get-Content -LiteralPath $findingsJson -Raw | ConvertFrom-Json
    $screenConnect = Get-PropertyValue $findings 'ScreenConnect'
    $instances = @()
    $renamedInstances = @()
    $reviewFindings = @()
    # NOTE: do NOT wrap this call in an outer @(). Get-JsonItems already
    # comma-protects its return value so an empty result stays Count=0; an
    # outer @() re-enumerates that single protected pipeline object and
    # turns a genuinely EMPTY array into a phantom 1-element array (whose
    # element is the empty array itself) - "Found 1 instance" with no real
    # data, which is why nothing was ever found to remove.
    if ($screenConnect) {
        $allInstances = Get-JsonItems (Get-PropertyValue $screenConnect 'Instances')
        $instances = @($allInstances | Where-Object { -not [bool](Get-PropertyValue $_ 'Renamed') })
        $renamedInstances = @($allInstances | Where-Object { [bool](Get-PropertyValue $_ 'Renamed') })
        $reviewFindings = Get-JsonItems (Get-PropertyValue $screenConnect 'ReviewFindings')
    }
    # ScreenConnect installer files left in user folders (Downloads, Desktop,
    # Documents, Temp). Same rule as the instances: approved together, moved
    # to quarantine, never deleted.
    $installerFiles = @()
    if ($screenConnect) { $installerFiles = Get-JsonItems (Get-PropertyValue $screenConnect 'InstallerFiles') }
    $removeInstances = New-Object System.Collections.ArrayList
    Write-StageLog ("Found " + $instances.Count + " ScreenConnect instance(s).")
    Write-StageLog ("Found " + $installerFiles.Count + " ScreenConnect installer file(s) in user folders.")
    if ($renamedInstances.Count -gt 0) {
        Write-StageLog ("Found " + $renamedInstances.Count + " RENAMED ScreenConnect copy(ies) (excluded from automatic removal - remove by hand).") 'Warn'
    }
    if ($reviewFindings.Count -gt 0) {
        Write-StageLog ("Found " + $reviewFindings.Count + " review-only ScreenConnect finding(s) (excluded from automatic removal; see report).") 'Warn'
    }

    $instanceNumber = 0
    foreach ($instance in $instances) {
        $instanceNumber++
        $identifier = Get-PropertyValue $instance 'Identifier'
        if (-not $identifier) { $identifier = Get-PropertyValue $instance 'InstanceId' }
        if (-not $identifier) { $identifier = '(unidentified instance ' + $instanceNumber + ')' }
        $installDir = Get-PropertyValue $instance 'InstallDir'
        Write-Host ""
        Write-Host ("ScreenConnect instance " + $instanceNumber + "/" + $instances.Count + ": " + $identifier)
        if ($installDir) { Write-Host ("  Install directory: " + $installDir) }
        Write-Host "  Owner policy: ScreenConnect is eligible for removal; other products are detect-only."
        [void]$removeInstances.Add($instance)
        Write-StageLog ("Removal candidate: " + $identifier)
    }
    foreach ($installerFile in $installerFiles) {
        $installerPath = Get-PropertyValue $installerFile 'Path'
        Write-Host ""
        Write-Host ("ScreenConnect installer file: " + $installerPath)
        $matchedBy = Get-PropertyValue $installerFile 'MatchedBy'
        if ($matchedBy) { Write-Host ("  Found by: " + $matchedBy) }
        Write-StageLog ("Removal candidate (installer file): " + $installerPath)
    }

    $candidateCount = $instances.Count + $installerFiles.Count
    $removalConfirmed = $false
    if ($candidateCount -gt 0 -and -not $sr) {
        Write-Host ""
        Write-Host ($instances.Count.ToString() + " ScreenConnect instance(s) and " + $installerFiles.Count + " installer file(s) detected. The review is a single typed")
        Write-Host "confirmation for ALL of them - one prompt, remove once."
        if ($ExecuteRemoval) {
            $removalConfirmed = $true
            Write-StageLog "-ExecuteRemoval: removal pre-authorized, typed confirmation waived (TEST MODE)." 'Warn'
        } else {
            Write-Host "Files are quarantined, never deleted. Type y to remove all detected instances."
            # Emit explicitly so the prompt stays visible with redirected stdin (5.1).
            Write-Host 'Remove all detected ScreenConnect instances? [y/N]' -NoNewline
            do {
                $confirmation = Read-Host
                if ([string]::IsNullOrWhiteSpace($confirmation)) { $confirmation = 'N' }
                $confirmation = $confirmation.Trim().Substring(0,1).ToUpperInvariant()
            } while ($confirmation -ne 'Y' -and $confirmation -ne 'N')
            if ($confirmation -eq 'Y') {
                $removalConfirmed = $true
                Write-StageLog "Removal confirmed."
            } else { Write-StageLog "Removal declined; Stage 4 will remain a dry-run." 'Warn' }
        }
    } elseif ($candidateCount -gt 0 -and $sr) {
        Write-StageLog ("-sr set: " + $candidateCount + " removal candidate(s) recorded but removal is disabled.") 'Warn'
    }

    $decision = 'KEEP_ALL'
    if ($candidateCount -gt 0 -and $removeInstances.Count -eq $instances.Count) { $decision = 'ALL_REMOVE' }
    elseif ($removeInstances.Count -gt 0) { $decision = 'PARTIAL_REMOVE' }
    $sourceFindingsHash = (Get-FileHash -LiteralPath $findingsJson -Algorithm SHA256 -ErrorAction Stop).Hash
    $sourceRunId = Split-Path -Leaf (Split-Path -Parent $findingsJson)
    $plan = [ordered]@{
        PlanSchemaVersion = 2
        RunId = $sourceRunId
        GeneratedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
        ComputerName = $env:COMPUTERNAME
        Decision = $decision
        SourceFindings = $findingsJson
        SourceFindingsSha256 = $sourceFindingsHash
        RemovalConfirmed = $removalConfirmed
        ScreenConnectInstances = $removeInstances.ToArray()
        ScreenConnectInstallerFiles = @($installerFiles)
    }
    $plan | ConvertTo-Json -Depth 12 | Set-Content -Path $planJson -Encoding UTF8 -NoNewline
    $removalCount = $removeInstances.Count + $installerFiles.Count
    Write-StageLog ("Review plan written: " + $planJson + " (" + $removalCount + " removal candidate(s))")
    return @{ PlanJson = $planJson; RemovalConfirmed = $removalConfirmed; RemovalCount = $removalCount; RenamedCount = $renamedInstances.Count }
}

# -----------------------------------------------------------------------------
# Stage 4: Contain + Remove (skipped if -sr)
# -----------------------------------------------------------------------------
$stage4Result = Invoke-Stage -StageId 4 -StageName 'Contain + Remove' -SkipFlag 'sr' -StageBlock {
    if ($sr) {
        Write-StageLog "Stage 4 SKIPPED via -sr (detect-only mode)"
        return @{ Skipped = $true }
    }

    $planJson = $stage3Result.Result.PlanJson
    $removeScript = Join-Path $ScriptRoot 'remove-screenconnect.ps1'
    if (-not (Test-Path $removeScript)) { throw "remove-screenconnect.ps1 not found at $removeScript" }
    # The rollback restore point is already established in Stage 0, so the
    # remover does not create its own.
    $removeArgs = @('-PlanJson', $planJson, '-WorkDir', $WorkDir)
    $confirmed = [bool]$stage3Result.Result.RemovalConfirmed

    # Fail closed: a confirmed DESTRUCTIVE run must not proceed when the Stage 0
    # restore point failed and the operator did not explicitly waive it with -np.
    # Do NOT throw here - Invoke-Stage rethrows and would abort Stages 5-8 before
    # any post-removal evidence is produced. Record a blocked result instead so
    # the snapshot/diff/report still run and the pipeline ends nonzero.
    if ($confirmed -and -not $sr -and ($script:RegistryExportFailed -or ($script:RestorePointFailed -and -not $np))) {
        $rollbackReason = if ($script:RegistryExportFailed) { 'registry hive export failed' } else { 'System Restore point failed' }
        Write-StageLog "Stage 4 BLOCKED: $rollbackReason in Stage 0. Destructive removal refused (fail closed)." 'Error'
        Add-Content -Path $MasterLogPath -Value ("Removal: BLOCKED - $rollbackReason") -Encoding UTF8
        return @{ Skipped = $false; ManifestPath = $null; Executed = $false; ExitCode = 2; RestorePointBlocked = $true }
    }

    if ($confirmed -and -not $sr) { $removeArgs += '-Execute' }
    if ($VerboseLog) { $removeArgs += '-VerboseLog' }
    if ($confirmed -and -not $sr) { Write-StageLog "Running approved ScreenConnect removal with -Execute." }
    else { Write-StageLog "Running removal helper in dry-run mode (no explicit authorization)." }
    $rc = Invoke-ChildScript -ScriptPath $removeScript -ArgumentList $removeArgs -LogTag 'Remove'
    # A partial/failed removal exits 1. That is precisely when the after-snapshot,
    # diff and report matter most, so record it and carry on rather than aborting
    # the pipeline before any of that is produced.
    $renamedCount = 0
    if ($stage3Result.Result -and $stage3Result.Result.ContainsKey('RenamedCount')) { $renamedCount = [int]$stage3Result.Result.RenamedCount }
    if ($renamedCount -gt 0) {
        if ($rc -eq 0) { $rc = 1 }
        Write-StageLog ("Removal INCOMPLETE: " + $renamedCount + " renamed ScreenConnect copy(ies) were skipped by automatic removal - remove by hand.") 'Error'
        Add-Content -Path $MasterLogPath -Value ("Removal: INCOMPLETE (" + $renamedCount + " renamed copy(ies) require manual removal)") -Encoding UTF8
    } elseif ($rc -ne 0) {
        Write-StageLog ("Removal exited " + $rc + " - continuing to produce manifest/diff/report.") 'Warn'
        Add-Content -Path $MasterLogPath -Value ("Removal: INCOMPLETE (exit " + $rc + ")") -Encoding UTF8
    }
    $manifest = Join-Path $WorkDir 'removal-manifest.json'
    $reportTxt = Join-Path $WorkDir 'removal-report.txt'
    return @{ Skipped = $false; ManifestPath = $manifest; ReportTxtPath = $reportTxt; Executed = ($confirmed -and -not $sr); ExitCode = $rc }
}

# -----------------------------------------------------------------------------
# Stage 5: Scanners (skipped if -sa)
# -----------------------------------------------------------------------------
$scannerStageFailure = $null
try { $stage5Result = Invoke-Stage -StageId 5 -StageName 'Scanners' -SkipFlag 'sa' -StageBlock {
    if ($sa) {
        Write-StageLog "Stage 5 SKIPPED via -sa (no scanners)"
        return @{ Skipped = $true }
    }

    # Stage 5 = KVRT + ESET Online Scanner (attended GUIs) + Malwarebytes
    # (installed via winget since v1.7.3 - owner directive 2026-08-27).
    # The technician drives each visible UI. The pipeline never invents silent
    # scan/clean flags; it only waits so the after-snapshot + report happen
    # after any GUI-driven cleaning has finished. AdwCleaner and Defender remain
    # removed from scope by owner decision.
    $scannerResults = @()
    $logsDir = Join-Path $WorkDir 'logs'
    $null = New-Item -ItemType Directory -Path $logsDir -Force

    $guiScanner = Join-Path $ScriptRoot 'Invoke-GUIScanner.ps1'
    if (Test-Path $guiScanner) {
        $scannerLaunches = @(
            @{ Scanner = 'KVRT'; Tool = 'KVRT.exe' },
            @{ Scanner = 'ESET'; Tool = 'esetonlinescanner.exe' },
            @{ Scanner = 'Malwarebytes'; Tool = 'Malwarebytes (winget + offline fallback)' }
        )
        foreach ($launch in $scannerLaunches) {
            Write-StageLog ("Launching " + $launch.Scanner + " for attended scan (technician drives the GUI)...")
            $scannerResultPath = Join-Path $logsDir ('scanner-' + $launch.Scanner + '-result.json')
            # Session start of THIS scanner launch (reset per scanner); binds the
            # findings parser to reports written during this session.
            $scannerSessionStartUtc = ''
            $scannerArgs = @('-Scanner', $launch.Scanner, '-TimeoutMinutes', '240', '-ResultPath', $scannerResultPath)
            $rc = Invoke-ChildScript -ScriptPath $guiScanner -ArgumentList $scannerArgs -LogTag ("Scanner(" + $launch.Scanner + ")") -Interactive
            $status = 'Completed'
            if ($rc -eq 2) { $status = 'LaunchFailed' }
            elseif ($rc -eq 3) { $status = 'NotInstalled' }
            elseif ($rc -eq 4) { $status = 'Timeout' }
            elseif ($rc -eq 5) { $status = 'ExitedEarly' }
            elseif ($rc -eq 6) { $status = 'InstallFailed' }
            elseif ($rc -ne 0) { $status = 'Failed' }
            $record = @{ Tool = $launch.Tool; Scanner = $launch.Scanner; Status = $status; ExitCode = $rc; ResultPath = $scannerResultPath }
            if (Test-Path -LiteralPath $scannerResultPath) {
                try {
                    $childResult = Get-Content -LiteralPath $scannerResultPath -Raw | ConvertFrom-Json
                    $childStartUtc = Get-PropertyValue $childResult 'StartTimeUtc'
                    if ($childStartUtc) { $scannerSessionStartUtc = [string]$childStartUtc }
                    $childStatus = Get-PropertyValue $childResult 'Status'
                    if ($childStatus) { $record['ChildStatus'] = [string]$childStatus }
                    $childFilterSuspected = Get-PropertyValue $childResult 'FilterSuspected'
                    if ($null -ne $childFilterSuspected) { $record['FilterSuspected'] = [bool]$childFilterSuspected }
                    $childClassification = Get-PropertyValue $childResult 'FilterClassification'
                    if ($childClassification) { $record['FilterClassification'] = [string]$childClassification }
                    $childFallbackUsed = Get-PropertyValue $childResult 'FallbackUsed'
                    if ($null -ne $childFallbackUsed) { $record['FallbackUsed'] = [bool]$childFallbackUsed }
                    $childFallbackStatus = Get-PropertyValue $childResult 'FallbackStatus'
                    if ($childFallbackStatus) { $record['FallbackStatus'] = [string]$childFallbackStatus }
                    $childFallbackError = Get-PropertyValue $childResult 'FallbackError'
                    if ($childFallbackError) { $record['FallbackError'] = [string]$childFallbackError }
                    $childDiagnostics = Get-PropertyValue $childResult 'DownloadDiagnostics'
                    if ($childDiagnostics) {
                        $record['DownloadDiagnostics'] = $childDiagnostics
                        $childFilterNames = Get-PropertyValue $childDiagnostics 'FilterNames'
                        if ($childFilterNames) { $record['FilterNames'] = @($childFilterNames) }
                        $childStrongEvidence = Get-PropertyValue $childDiagnostics 'StrongEvidence'
                        if ($childStrongEvidence) { $record['StrongEvidence'] = @($childStrongEvidence) }
                    }
                } catch {
                    $record['ResultReadError'] = $_.Exception.Message
                    Write-StageLog ("Could not read " + $launch.Scanner + " result artifact: " + $_.Exception.Message) 'Warn'
                }
            } else {
                Write-StageLog ($launch.Scanner + " did not write its result artifact: " + $scannerResultPath) 'Warn'
            }
            # Collect scanner-specific findings (threats detected) from the
            # scanner's own log/report file. KVRT encrypts its traces so
            # detections are not extractable; ESET and Malwarebytes leave
            # parseable logs.
            $findingsScript = Join-Path $ScriptRoot 'Get-ScannerFindings.ps1'
            if ($status -eq 'Completed' -and (Test-Path -LiteralPath $findingsScript)) {
                try {
                    $findingsResult = & $findingsScript -Scanner $launch.Scanner -SessionStartTimeUtc $scannerSessionStartUtc
                    if ($findingsResult) {
                        $record['Findings'] = $findingsResult
                        $record['FindingsPath'] = $null
                        # Persist the findings as a standalone JSON so the
                        # report generator can load it independently.
                        $findingsJsonPath = Join-Path $logsDir ('scanner-' + $launch.Scanner + '-findings.json')
                        try {
                            $findingsResult | ConvertTo-Json -Depth 10 |
                                Set-Content -LiteralPath $findingsJsonPath -Encoding UTF8 -NoNewline
                            $record['FindingsPath'] = $findingsJsonPath
                        } catch {
                            Write-StageLog ("Could not write " + $launch.Scanner + " findings: " + $_.Exception.Message) 'Warn'
                        }
                    }
                } catch {
                    Write-StageLog ("Get-ScannerFindings failed for " + $launch.Scanner + ": " + $_.Exception.Message) 'Warn'
                }
            }

            $scannerResults += $record
        }
    } else {
        Write-StageLog "Invoke-GUIScanner.ps1 not found - GUI scanners cannot be launched." 'Warn'
    }

    $scannerSummary = Join-Path $WorkDir 'scanner_results.json'
    $scannerResults | ConvertTo-Json -Depth 10 | Set-Content -Path $scannerSummary -Encoding UTF8 -NoNewline
    Write-StageLog "Scanner results summary: $scannerSummary"

    return @{ ScannerResults = $scannerResults; SummaryPath = $scannerSummary }
} } catch {
    $scannerStageFailure = $_.Exception.Message
    Write-StageLog ("Scanner stage failed unexpectedly: " + $scannerStageFailure + "; continuing to mandatory persistence scan.") 'Error'
    $stage5Result = @{ Skipped = $false; Result = @{ Error = $scannerStageFailure; SummaryPath = (Join-Path $WorkDir 'scanner_results.json') } }
}

# -----------------------------------------------------------------------------
# Stage 5b: mandatory persistence inventory/review, after AV scanners
$stage5bResult = Invoke-Stage -StageId '5b' -StageName 'Persistence scan' -SkipFlag '' -StageBlock {
    $persistenceScript = Join-Path $ScriptRoot 'Invoke-PersistenceScan.ps1'
    if (-not (Test-Path -LiteralPath $persistenceScript)) {
        $persistenceFailure = 'Invoke-PersistenceScan.ps1 missing: ' + $persistenceScript
        Write-StageLog $persistenceFailure 'Error'
        try {
            $persistenceDir = Join-Path $WorkDir 'persistence'; $null = New-Item -ItemType Directory -Path $persistenceDir -Force
            @{SchemaVersion=1;Status='Incomplete';InventoryPath=(Join-Path $persistenceDir 'inventory.json');RemovalPath=(Join-Path $persistenceDir 'removal.json');InventoryStatus='Missing';RemovalStatus='Incomplete';Errors=@($persistenceFailure)} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $persistenceDir 'result.json') -Encoding UTF8
            @{SchemaVersion=1;Status='Incomplete';Actions=@();Errors=@($persistenceFailure)} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $persistenceDir 'removal.json') -Encoding UTF8
        } catch { Write-StageLog ("Could not write persistence failure result: " + $_.Exception.Message) 'Error' }
        return @{ ExitCode=1; Error=$persistenceFailure; ResultPath=(Join-Path $WorkDir 'persistence\result.json'); InventoryPath=(Join-Path $WorkDir 'persistence\inventory.json'); RemovalPath=(Join-Path $WorkDir 'persistence\removal.json') }
    }
    $rollbackReady = $false
    if (-not $np -and -not $script:RestorePointFailed -and -not $script:RegistryExportFailed) {
        $registryDir = Join-Path $WorkDir 'registry_hives'
        $expectedHives = @('HKLM_SOFTWARE.reg','HKLM_SYSTEM.reg','HKCU_SOFTWARE.reg')
        $rollbackReady = $true
        foreach ($hiveName in $expectedHives) {
            $hivePath = Join-Path $registryDir $hiveName
            if (-not (Test-Path -LiteralPath $hivePath -PathType Leaf) -or (Get-Item -LiteralPath $hivePath).Length -le 0) { $rollbackReady = $false }
        }
    }
    $args = @('-WorkDir', $WorkDir)
    if ($sr) { $args += '-SkipRemoval' }

    if ($rollbackReady) { $args += '-RollbackReady' }
    if ($WhatIf) { $args += '-WhatIf' }
    try { $rc = Invoke-ChildScript -ScriptPath $persistenceScript -ArgumentList $args -LogTag 'Persistence' -Interactive }
    catch {
        $rc = 1; $persistenceFailure = 'Persistence child launch failed: ' + $_.Exception.Message
        Write-StageLog $persistenceFailure 'Error'
        try {
            $persistenceDir = Join-Path $WorkDir 'persistence'; $null = New-Item -ItemType Directory -Path $persistenceDir -Force
            @{SchemaVersion=1;Status='Incomplete';InventoryPath=(Join-Path $persistenceDir 'inventory.json');RemovalPath=(Join-Path $persistenceDir 'removal.json');InventoryStatus='Unknown';RemovalStatus='Incomplete';Errors=@($persistenceFailure)} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $persistenceDir 'result.json') -Encoding UTF8
            @{SchemaVersion=1;Status='Incomplete';Actions=@();Errors=@($persistenceFailure)} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $persistenceDir 'removal.json') -Encoding UTF8
        } catch { Write-StageLog ("Could not write persistence failure result: " + $_.Exception.Message) 'Error' }
    }
    if ($rc -ne 0) { Write-StageLog ("Persistence scan incomplete (exit $rc); preserving evidence and continuing to report.") 'Error' }
    $resultPath = Join-Path $WorkDir 'persistence\result.json'
    if (-not (Test-Path -LiteralPath $resultPath)) {
        $rc = 1; Write-StageLog 'Persistence child did not write result.json; continuing to report.' 'Error'
        try {
            $persistenceDir = Split-Path -Parent $resultPath
            @{SchemaVersion=1;Status='Incomplete';InventoryPath=(Join-Path $persistenceDir 'inventory.json');RemovalPath=(Join-Path $persistenceDir 'removal.json');InventoryStatus='Unknown';RemovalStatus='Incomplete';Errors=@('Persistence child did not write result.json.')} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $resultPath -Encoding UTF8
            @{SchemaVersion=1;Status='Incomplete';Actions=@();Errors=@('Persistence child did not write removal.json.')} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $persistenceDir 'removal.json') -Encoding UTF8
        } catch { Write-StageLog ("Could not persist missing-artifact failure record: " + $_.Exception.Message) 'Error' }
    }
    else {
        try { $pResult = Get-Content -LiteralPath $resultPath -Raw | ConvertFrom-Json -ErrorAction Stop; if ([string]$pResult.Status -ne 'Complete') { $rc = 1 } }
        catch { $rc = 1; Write-StageLog ("Persistence result artifact is unreadable: " + $_.Exception.Message) 'Error' }
    }
    return @{ ExitCode=$rc; ResultPath=$resultPath; InventoryPath=(Join-Path $WorkDir 'persistence\inventory.json'); RemovalPath=(Join-Path $WorkDir 'persistence\removal.json') }
}

# Stage 6: Uninstall installed third-party AV (opt-in via -avu; attended GUI)
# -----------------------------------------------------------------------------
$stage6Result = Invoke-Stage -StageId 6 -StageName 'Uninstall installed AV' -SkipFlag 'avu' -StageBlock {
    if ($avu) {
        Write-StageLog "Stage 6 SKIPPED via -avu (no AV uninstall)"
        return @{ Skipped = $true }
    }

    # Attended only: open each detected AV product's uninstaller GUI and wait
    # for the technician to finish. Never invents silent uninstall flags.
    $avUninstaller = Join-Path $ScriptRoot 'Invoke-AVUninstaller.ps1'
    $logsDir = Join-Path $WorkDir 'logs'
    $null = New-Item -ItemType Directory -Path $logsDir -Force

    if (-not (Test-Path $avUninstaller)) {
        Write-StageLog ("Invoke-AVUninstaller.ps1 not found at " + $avUninstaller) 'Warn'
        return @{ Skipped = $false; Error = 'script-not-found' }
    }

    Write-StageLog "Launching installed-AV uninstallers (attended - technician drives each GUI)..."
    try {
        $avJson = & $avUninstaller -LogDir $logsDir -TimeoutMinutes 240 -ErrorAction Stop
        $avPath = Join-Path $logsDir 'av-uninstall-results.json'
        if (Test-Path -LiteralPath $avPath) {
            Write-StageLog ("AV uninstall session recorded: " + $avPath) 'Cyan'
        } else {
            Write-StageLog "AV uninstaller produced no results file." 'Warn'
        }
        return @{ Skipped = $false; ResultsPath = $avPath; Raw = $avJson }
    } catch {
        Write-StageLog ("AV uninstaller launch failed: " + $_.Exception.Message) 'Warn'
        return @{ Skipped = $false; Error = $_.Exception.Message }
    }
}

# -----------------------------------------------------------------------------
# Stage 7: Procmon (opt-in only via -procmon) - bounded live capture
# -----------------------------------------------------------------------------
$stage7Result = Invoke-Stage -StageId 7 -StageName 'Procmon' -SkipFlag '' -StageBlock {
    if (-not $procmon) {
        Write-StageLog "Stage 7 SKIPPED (not requested via -procmon)"
        return @{ Skipped = $true; Note = 'Opt-in only' }
    }

    # Targeted live capture, bounded by design. Procmon boot-logging and
    # pre-built path filters require GUI configuration (PMF) - there is no
    # reliable CLI equivalent (docs/07 Q6) - so this stage captures everything
    # for a bounded window while the technician reproduces the resurrection;
    # the Stage 8 diff then names the paths to focus on inside the saved .pml.
    $procmonExe = $null
    foreach ($candidate in @(
        (Join-Path $ToolDir 'ProcessMonitor\Procmon64.exe'),
        (Join-Path $ToolDir 'Procmon64.exe'),
        (Join-Path $ToolDir 'ProcessMonitor\Procmon.exe'),
        (Join-Path $ToolDir 'Procmon.exe')
    )) {
        if (Test-Path -LiteralPath $candidate) { $procmonExe = $candidate; break }
    }
    if (-not $procmonExe) {
        Write-StageLog ("Procmon not found in tool pack (" + $ToolDir + ") - run Step 1 / Stage 0 to fetch it. Stage 7 skipped (non-fatal).") 'Warn'
        return @{ Skipped = $true; Note = 'Procmon not staged'; PmlPath = $null }
    }

    $procmonDir = Join-Path $WorkDir 'logs\Procmon'
    $null = New-Item -ItemType Directory -Path $procmonDir -Force
    $stamp = (Get-Date).ToString('yyyyMMdd_HHmmss')
    $pmlPath = Join-Path $procmonDir ("procmon-" + $stamp + ".pml")
    $runtimeSec = 180
    if ($ProcmonRuntime -gt 0) { $runtimeSec = $ProcmonRuntime }

    Write-StageLog ("Procmon capture: " + $procmonExe)
    Write-StageLog ("  capturing for " + $runtimeSec + "s -> " + $pmlPath)
    Write-StageLog ("  REPRODUCE the resurrection now (capture ends in " + $runtimeSec + "s); afterwards open the .pml and focus on the Stage 8 diff paths.")

    # /BackingFile path is quoted because the work dir can contain spaces.
    $argStr = '/AcceptEula /Quiet /Minimized /BackingFile "' + $pmlPath + '" /Runtime ' + $runtimeSec
    $proc = $null
    try {
        $proc = Start-Process -FilePath $procmonExe -ArgumentList $argStr -PassThru -ErrorAction Stop
    } catch {
        Write-StageLog ("Procmon failed to start: " + $_.Exception.Message) 'Error'
        return @{ Skipped = $false; Error = $_.Exception.Message; PmlPath = $null }
    }

    $timedOut = $false
    $exitCode = $null
    # Hard cap = runtime + 120s grace; Procmon /Runtime self-exits, this only
    # guards against a hung instance.
    if (-not $proc.WaitForExit(($runtimeSec + 120) * 1000)) {
        $timedOut = $true
        try { $proc.Kill() } catch { }
        Write-StageLog "Procmon capture exceeded its hard cap - killed (capture likely incomplete)." 'Warn'
    } else {
        try { $exitCode = $proc.ExitCode } catch { }
        Write-StageLog ("Procmon exited with code " + $exitCode + " after its capture window.")
    }

    if (Test-Path -LiteralPath $pmlPath) {
        Write-StageLog ("Procmon capture saved: " + $pmlPath) 'Cyan'
    } else {
        Write-StageLog "Procmon did not produce a .pml - capture failed." 'Warn'
    }

    return @{
        Skipped = $false
        Note = 'Bounded live capture (v1.7.21)'
        PmlPath = $pmlPath
        TimedOut = $timedOut
        ExitCode = $exitCode
        RuntimeSeconds = $runtimeSec
    }
}

# -----------------------------------------------------------------------------
# Stage 8: Snapshot (AFTER) + Diff
# -----------------------------------------------------------------------------
try {
$stage8Result = Invoke-Stage -StageId 8 -StageName 'Snapshot (After)+Diff' -SkipFlag '' -StageBlock {
    $powerOptionsRepairPath = Join-Path $WorkDir 'power-options-repair.json'
    $powerOptionsRepairExitCode = $null
    $powerOptionsRepairAttempted = [bool]$RepairPowerOptions
    if ($RepairPowerOptions) {
        $resetLocalGpoConsent = [bool]$ResetLocalGpo
        if (-not $resetLocalGpoConsent) {
            Write-Host 'Local Group Policy can reapply restrictions. Reset it only after a backup; default is No.' -ForegroundColor Yellow
            Write-Host 'Also reset local Group Policy folders? [y/N]' -NoNewline
            $resetAnswer = ''
            try { $resetAnswer = Read-Host } catch { $resetAnswer = '' }
            if ($resetAnswer -and $resetAnswer.Trim() -match '^(?i:y|yes)$') { $resetLocalGpoConsent = $true }
        }

        $repairScript = Join-Path $ScriptRoot 'Repair-PowerOptions.ps1'
        if (-not (Test-Path -LiteralPath $repairScript -PathType Leaf)) {
            Write-StageLog 'Repair-PowerOptions.ps1 is missing; the optional repair did not run.' 'Error'
            $powerOptionsRepairExitCode = 4
        } else {
            $repairArgs = @('-Apply', '-WorkDir', $WorkDir, '-ResultPath', $powerOptionsRepairPath)
            if ($resetLocalGpoConsent) { $repairArgs += '-ResetLocalGpo' }
            if ($AllowManagedDevice) { $repairArgs += '-AllowManagedDevice' }
            Write-StageLog 'Running the consented power-options repair before the after snapshot.'
            $powerOptionsRepairExitCode = Invoke-ChildScript -ScriptPath $repairScript -ArgumentList $repairArgs -LogTag 'PowerRepair'
            $powerOptionsRepairAttempted = Test-Path -LiteralPath $powerOptionsRepairPath -PathType Leaf
            if ($powerOptionsRepairExitCode -ne 0) {
                Write-StageLog ("Power-options repair exited " + $powerOptionsRepairExitCode + '; review power-options-repair.json. Continuing to produce the after snapshot and report.') 'Warn'
            }
        }
    }

    $collectSnapshot = Join-Path $ScriptRoot 'collect-snapshot.ps1'
    if (-not (Test-Path $collectSnapshot)) {
        throw "collect-snapshot.ps1 not found at $collectSnapshot"
    }

    $afterSnapshot = Join-Path $WorkDir 'snapshot_after.json'
    $beforeSnapshot = $stage1Result.Result.SnapshotPath
    $incidentDaysInt = 0
    if ($IncidentDate) {
        $incidentDateTime = [DateTime]::Parse($IncidentDate, [System.Globalization.CultureInfo]::InvariantCulture)
        $incidentDaysInt = [int]([math]::Max(0, [math]::Round((Get-Date).Subtract($incidentDateTime).TotalDays)))
    }

    Write-StageLog ("Running collect-snapshot.ps1 -Label after -OutFile " + $afterSnapshot)
    $snapArgs = @('-Label', 'after', '-IncidentWindowDays', [string]$incidentDaysInt, '-OutFile', $afterSnapshot, '-Quiet')
    $rc = Invoke-ChildScript -ScriptPath $collectSnapshot -ArgumentList $snapArgs -LogTag 'Snapshot(after)'
    if ($rc -ne 0) { throw ("collect-snapshot.ps1 (after) exited with code " + $rc) }
    Write-StageLog ("After-snapshot saved: " + $afterSnapshot)

    # Diff the two snapshots
    Write-StageLog "Computing diff between before/after snapshots..."
    $diffScript = Join-Path $ScriptRoot 'diff-snapshots.ps1'
    $diffPath = Join-Path $WorkDir 'snapshot_diff.json'
    $diffVerdict = 'INCOMPLETE'

    if (Test-Path $diffScript) {
        $diffArgs = @('-Before', $beforeSnapshot, '-After', $afterSnapshot, '-OutFile', $diffPath)
        $diffManifest = Join-Path $WorkDir 'removal-manifest.json'
        if (Test-Path -LiteralPath $diffManifest -PathType Leaf) { $diffArgs += @('-ManifestPath', $diffManifest) }
        $rc = Invoke-ChildScript -ScriptPath $diffScript -ArgumentList $diffArgs -LogTag 'Diff'
        # diff-snapshots.ps1: 0 = CLEAN, 1 = RESURRECTION or INCOMPLETE,
        # 2 = failure. Exit code 1 is a finding, not a launcher error.
        if ($rc -ne 0 -and $rc -ne 1) {
            throw ("diff-snapshots.ps1 exited with code " + $rc)
        }
        Write-StageLog ("Diff saved: " + $diffPath)
        $diffResult = Get-Content $diffPath -Raw | ConvertFrom-Json
        $diffVerdict = [string](Get-PropertyValue $diffResult 'Verdict')
        if ($rc -eq 1) {
            if ($diffVerdict -eq 'INCOMPLETE') {
                Write-StageLog "Diff: INCOMPLETE collection evidence - continuing to report." 'Error'
            } else {
                Write-StageLog "Diff: RESURRECTION detected - continuing to report." 'Warn'
            }
        }
    } else {
        Write-StageLog "diff-snapshots.ps1 not found - performing basic diff in-line" 'Warn'
        $before = Get-Content $beforeSnapshot -Raw | ConvertFrom-Json
        $after = Get-Content $afterSnapshot -Raw | ConvertFrom-Json
        $diffResult = @{
            BeforeFile = $beforeSnapshot
            AfterFile = $afterSnapshot
            DiffComputedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
            Note = 'Basic diff - diff-snapshots.ps1 not available'
        }
        $diffResult | ConvertTo-Json -Depth 5 | Set-Content -Path $diffPath -Encoding UTF8 -NoNewline
    }

    # Feed the removal manifest into the resurrection evidence.
    $removalManifest = Join-Path $WorkDir 'removal-manifest.json'
    $manifest = $null
    if (Test-Path -LiteralPath $removalManifest) {
        $manifest = Get-Content -LiteralPath $removalManifest -Raw | ConvertFrom-Json
        Write-StageLog ("Loaded removal manifest for resurrection comparison: " + $removalManifest)
    } else {
        Write-StageLog "No removal manifest found; resurrection comparison is snapshot-only." 'Warn'
    }

    # Resurrection detection: correlate stable snapshot additions with manifest
    # targets when an action was recorded for the run.
    $resurrected = $false
    $resurrectionMatches = @()
    if ($diffResult) {
        Write-StageLog "Resurrection detection: checking for re-appearance of removed items..."
        if ($diffVerdict -eq 'RESURRECTION') {
            $resurrected = $true
            foreach ($sp in (Get-JsonItems (Get-PropertyValue $diffResult 'TargetsStillPresent'))) {
                $spText = [string](Get-PropertyValue $sp 'Target')
                if (-not $spText) { $spText = [string]$sp }
                if ($spText -and $resurrectionMatches -notcontains $spText) { $resurrectionMatches += $spText }
            }
        }
        $manifestEntries = @()
        if ($manifest -and $manifest.Entries) { $manifestEntries = Get-JsonItems $manifest.Entries }
        foreach ($section in (Get-JsonItems $diffResult.Sections)) {
            if ((Get-PropertyValue $section 'Kind') -ne 'stable') { continue }
            foreach ($added in (Get-JsonItems (Get-PropertyValue $section 'Added'))) {
                foreach ($entry in $manifestEntries) {
                    $target = [string](Get-PropertyValue $entry 'Target')
                    $instanceId = [string](Get-PropertyValue $entry 'InstanceId')
                    $targetMatch = $target -and ([string]$added).IndexOf($target, [System.StringComparison]::OrdinalIgnoreCase) -ge 0
                    $instanceMatch = $instanceId -and ([string]$added).IndexOf($instanceId, [System.StringComparison]::OrdinalIgnoreCase) -ge 0
                    if ($targetMatch -or $instanceMatch) {
                        if ($resurrectionMatches -notcontains [string]$added) { $resurrectionMatches += [string]$added }
                        $resurrected = $true
                    }
                }
            }
        }
    }
    if ($resurrected) { Write-StageLog ("Resurrection match(es): " + ($resurrectionMatches -join ', ')) 'Warn' }
    else { Write-StageLog "No manifest-correlated resurrection found." }

    # Point the technician at the Procmon capture if one was made (Stage 7
    # with -procmon): the .pml is the evidence that answers "what reinstalled
    # it?" for the paths the diff just flagged.
    $procmonPml = $null
    $stage7Pml = if ($stage7Result -and $stage7Result.Result) { Get-PropertyValue $stage7Result.Result 'PmlPath' } else { $null }
    if ($stage7Pml -and (Test-Path -LiteralPath $stage7Pml)) {
        $procmonPml = $stage7Pml
    }
    if ($resurrected -and $procmonPml) {
        Write-StageLog ("Procmon capture available: " + $procmonPml) 'Cyan'
        Write-StageLog "  Open it in Procmon and filter on the resurrected path(s) above to find what re-created them."
    }

    Write-StageLog "Diff complete. Resurrected items detected: $resurrected"

    return @{
        AfterSnapshot = $afterSnapshot
        BeforeSnapshot = $beforeSnapshot
        DiffPath = $diffPath
        Resurrected = $resurrected
        DiffResult = $diffResult
        DiffVerdict = $diffVerdict
        DiffIncomplete = ($diffVerdict -eq 'INCOMPLETE')
        RemovalManifest = $removalManifest
        RemovalManifestData = $manifest
        PowerOptionsRepairPath = $(if ($RepairPowerOptions) { $powerOptionsRepairPath } else { $null })
        PowerOptionsRepairExitCode = $powerOptionsRepairExitCode
        PowerOptionsRepairAttempted = $powerOptionsRepairAttempted
    }
}
} catch {
    # Post-removal evidence failure must not prevent the technician's report.
    # Record an unknown/incomplete comparison, not synthetic clean diff rows.
    $stage8Error=$_.Exception.Message
    Write-StageLog ('After-snapshot/diff failed; continuing to report: '+$stage8Error) 'Error'
    $afterPath=Join-Path $WorkDir 'snapshot_after.json'
    $beforePath=$stage1Result.Result.SnapshotPath
    $failedDiffPath=Join-Path $WorkDir ('snapshot_diff.failure.'+[guid]::NewGuid().ToString('N')+'.json')
    $failedDiff=[ordered]@{
        SchemaVersion=1
        DiffUtc=(Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
        BeforeFile=(Split-Path -Leaf $beforePath)
        AfterFile=(Split-Path -Leaf $afterPath)
        BeforeCollectionComplete=$null
        BeforeCollectionErrors=@()
        BeforeCollectionWarnings=@()
        AfterCollectionComplete=$false
        AfterCollectionErrors=@([pscustomobject]@{Section='SnapshotAfterDiff';Error=$stage8Error})
        AfterCollectionWarnings=@()
        ResurrectionsAdded=$null
        Verdict='INCOMPLETE'
        Sections=@()
    }
    try {
        $failureBytes=(New-Object Text.UTF8Encoding($false)).GetBytes(($failedDiff | ConvertTo-Json -Depth 8))
        $failureStream=New-Object IO.FileStream($failedDiffPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try {$failureStream.Write($failureBytes,0,$failureBytes.Length);$failureStream.Flush()}
        finally {$failureStream.Dispose()}
    }
    catch {Write-StageLog ('Could not write incomplete diff evidence: '+$_.Exception.Message) 'Error'}
    $stage8Result=@{
        Skipped=$false;Error=$stage8Error
        Result=@{
            AfterSnapshot=$afterPath;BeforeSnapshot=$beforePath;DiffPath=$failedDiffPath
            Resurrected=$false;DiffResult=$failedDiff;DiffVerdict='INCOMPLETE';DiffIncomplete=$true
            RemovalManifest=(Join-Path $WorkDir 'removal-manifest.json');RemovalManifestData=$null
            PowerOptionsRepairPath=$null;PowerOptionsRepairExitCode=$null;PowerOptionsRepairAttempted=$false
        }
    }
}

# -----------------------------------------------------------------------------
# Stage 9: Report
# -----------------------------------------------------------------------------
$stage9Result = Invoke-Stage -StageId 9 -StageName 'Report' -SkipFlag '' -StageBlock {
    $reportScript = Join-Path $ScriptRoot 'New-InvestigationReport.ps1'
    if (-not (Test-Path $reportScript)) {
        throw "New-InvestigationReport.ps1 not found at $reportScript"
    }

    $findingsJson = $stage2Result.Result.FindingsJson
    $reportHtml = Join-Path $WorkDir 'report.html'
    $resultsJson = Join-Path $WorkDir 'results.json'
    $reportUploadExitCode = 0
    $reportUploadPackage = $null

    Write-StageLog ("Generating HTML report from " + $findingsJson)
    $repArgs = @('-FindingsJson', $findingsJson, '-OutputPath', $reportHtml)
    $powerOptionsRepairPath = $null
    if ($stage8Result -and $stage8Result.Result -is [System.Collections.IDictionary] -and $stage8Result.Result.Contains('PowerOptionsRepairPath')) {
        $powerOptionsRepairPath = [string]$stage8Result.Result['PowerOptionsRepairPath']
    }
    if ($powerOptionsRepairPath -and (Test-Path -LiteralPath $powerOptionsRepairPath -PathType Leaf)) { $repArgs += @('-PowerOptionsRepair', $powerOptionsRepairPath) }
    $reportDiffPath = if ($stage8Result -and $stage8Result.Result -and $stage8Result.Result.DiffPath) { [string]$stage8Result.Result.DiffPath } else { $null }
    if ($reportDiffPath) { $repArgs += @('-DiffPath', $reportDiffPath) }
    $avUninstallResults = if ($stage6Result -and $stage6Result.Result) { Get-PropertyValue $stage6Result.Result 'ResultsPath' } else { $null }
    if ($avUninstallResults -and (Test-Path -LiteralPath $avUninstallResults)) { $repArgs += @('-AVUninstall', $avUninstallResults) }
    # Scanner status into the report (docs/06 rules 9-10): pass the results
    # file when Stage 5 ran; pass -ScannersSkipped when -sa suppressed it so
    # the report never silently implies a clean malware verdict.
    $scannerSummary = if ($stage5Result -and $stage5Result.Result -and $stage5Result.Result.SummaryPath) { $stage5Result.Result.SummaryPath } else { $null }
    if ($scannerSummary -and (Test-Path -LiteralPath $scannerSummary)) { $repArgs += @('-ScannerSummary', $scannerSummary) }
    elseif ($stage5Result -and $stage5Result.Skipped) { $repArgs += '-ScannersSkipped' }
    $persistenceInventory = Join-Path $WorkDir 'persistence\inventory.json'
    $persistenceRemoval = Join-Path $WorkDir 'persistence\removal.json'
    $persistenceResult = Join-Path $WorkDir 'persistence\result.json'
    $persistenceInventoryStatus = 'Missing'; $persistenceRemovalStatus = 'Missing'; $persistenceStatus = 'Missing'
    if (Test-Path -LiteralPath $persistenceResult) { try { $pr=Get-Content -LiteralPath $persistenceResult -Raw | ConvertFrom-Json; $persistenceStatus=[string]$pr.Status; $persistenceInventoryStatus=[string]$pr.InventoryStatus; $persistenceRemovalStatus=[string]$pr.RemovalStatus } catch { $persistenceStatus='Unreadable' } }
    $repArgs += @('-PersistenceInventory', $persistenceInventory, '-PersistenceRemoval', $persistenceRemoval, '-PersistenceResult', $persistenceResult)
    $reportRemovalManifest = if ($stage8Result -and $stage8Result.Result -and $stage8Result.Result.RemovalManifest) { [string]$stage8Result.Result.RemovalManifest } else { $null }
    if ($reportRemovalManifest -and $stage4Result -and -not $stage4Result.Skipped) {
        # Pass the path even when the removal stage was blocked: the report then
        # records that no manifest was produced instead of silently omitting the
        # removal section. A skipped stage is intentionally omitted.
        $repArgs += @('-RemovalManifest', $reportRemovalManifest)
    }
    $rc = Invoke-ChildScript -ScriptPath $reportScript -ArgumentList $repArgs -LogTag 'Report'
    if ($rc -ne 0) { throw ("New-InvestigationReport.ps1 exited with code " + $rc) }
    Write-StageLog ("Report generated: " + $reportHtml)

    # Also produce a machine-readable results.json with key findings
    $findings = Get-Content $findingsJson -Raw | ConvertFrom-Json
    # Safe nested access - stages may have been skipped (Result = $null).
    $beforeSnap = if ($stage1Result -and $stage1Result.Result) { $stage1Result.Result.SnapshotPath } else { $null }
    $afterSnap = if ($stage8Result -and $stage8Result.Result) { $stage8Result.Result.AfterSnapshot } else { $null }
    $diffPath = if ($stage8Result -and $stage8Result.Result) { $stage8Result.Result.DiffPath } else { $null }
    $removalManifest = if ($stage8Result -and $stage8Result.Result) { $stage8Result.Result.RemovalManifest } else { $null }
    $scannerSummary = if ($stage5Result -and $stage5Result.Result) { $stage5Result.Result.SummaryPath } else { $null }
    $planJson = if ($stage3Result -and $stage3Result.Result) { $stage3Result.Result.PlanJson } else { $null }
    $screenInstances = @()
    if ($findings -and $findings.ScreenConnect) {
        $screenInstances = Get-JsonItems (Get-PropertyValue $findings.ScreenConnect 'Instances')
    }
    $scCount = 0
    if ($findings -and $findings.ScreenConnect) {
        $scCount = @($screenInstances).Count
    }
    $otherTotal = 0
    if ($findings) {
        $otherTargets = Get-JsonItems (Get-PropertyValue $findings 'OtherTargets')
        foreach ($otherTarget in $otherTargets) {
            $otherHits = Get-JsonItems (Get-PropertyValue $otherTarget 'Hits')
            $otherTotal += $otherHits.Count
        }
    }
    $repairPath = $null
    $repairExit = $null
    if ($stage8Result -and $stage8Result.Result) {
        $repairPath = Get-PropertyValue $stage8Result.Result 'PowerOptionsRepairPath'
        $repairExit = Get-PropertyValue $stage8Result.Result 'PowerOptionsRepairExitCode'
    }
    $summary = @{
        GeneratedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
        ComputerName = $findings.ComputerName
        OSCaption = $findings.OSCaption
        IncidentDate = $IncidentDate
        WorkDir = $WorkDir
        ReportHtml = $reportHtml
        FindingsJson = $findingsJson
        BeforeSnapshot = $beforeSnap
        AfterSnapshot = $afterSnap
        DiffPath = $diffPath
        RemovalManifest = $removalManifest
        ScannerSummary = $scannerSummary
        PersistenceInventory = $persistenceInventory
        PersistenceRemoval = $persistenceRemoval
        PersistenceResult = $persistenceResult
        PersistenceStatus = $persistenceStatus
        PersistenceInventoryStatus = $persistenceInventoryStatus
        PersistenceRemovalStatus = $persistenceRemovalStatus
        PowerOptionsRepairPath = $repairPath
        PowerOptionsRepairExitCode = $repairExit
        PowerOptionsRepairOutcome = $(if (-not $RepairPowerOptions) { 'NotRequested' } elseif ($repairExit -eq 0) { 'Succeeded' } else { 'Failed' })
        PowerOptionsRepairAttempted = [bool]$RepairPowerOptions
        PlanJson = $planJson
        SCInstanceCount = $scCount
        OtherHitTotal = $otherTotal
    }
    $summary | ConvertTo-Json -Depth 5 | Set-Content -Path $resultsJson -Encoding UTF8 -NoNewline
    Write-StageLog "Results summary: $resultsJson"

    # Create the sanitized holding package after the final report exists and
    # share it to MicroBin (the only share path; the server URL comes from
    # -MicroBinUrl or microbin-url.txt beside the uploader). A share failure is
    # visible and fail-closed, but does not discard the local evidence already
    # produced by this run.
    $uploadScript = Join-Path $ScriptRoot 'Submit-ConnectWiseReport.ps1'
    if (-not (Test-Path -LiteralPath $uploadScript)) {
        $reportUploadExitCode = 1
        Write-StageLog ("Report uploader not found: " + $uploadScript) 'Error'
    } else {
        $uploadArgs = @('-FindingsJson', [string]$findingsJson, '-WorkDir', [string]$WorkDir, '-ReportHtml', [string]$reportHtml, '-PersistenceInventory', [string]$persistenceInventory, '-PersistenceRemoval', [string]$persistenceRemoval, '-PersistenceResult', [string]$persistenceResult)
        if ($MicroBinUrl) { $uploadArgs += @('-MicroBinUrl', [string]$MicroBinUrl) }
        if ($MicroBinUploaderPasswordFile) { $uploadArgs += @('-MicroBinUploaderPasswordFile', [string]$MicroBinUploaderPasswordFile) }
        if ($NoShare) { $uploadArgs += '-NoUpload' }
        $reportUploadExitCode = Invoke-ChildScript -ScriptPath $uploadScript -ArgumentList $uploadArgs -LogTag 'ReportUpload'
        if ($reportUploadExitCode -ne 0) {
            Write-StageLog ("Report upload exited with code " + $reportUploadExitCode + "; local package/evidence remain available.") 'Error'
        }
        $packageItem = Get-ChildItem -LiteralPath $WorkDir -Filter 'connectwise-report*.zip' -File -ErrorAction SilentlyContinue |
                       Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($packageItem) {
            $reportUploadPackage = $packageItem.FullName
            Write-StageLog ("ConnectWise package: " + $reportUploadPackage)
        }
    }
    $summary['ReportUploadExitCode'] = $reportUploadExitCode
    $summary['ConnectWisePackage'] = $reportUploadPackage
    $summary | ConvertTo-Json -Depth 5 | Set-Content -Path $resultsJson -Encoding UTF8 -NoNewline
    Write-StageLog "Results summary updated with report-upload status."

    # Present the final annotated report, even when sharing failed.
    # Owner directive 2026-08-27: end a run by opening the report folder
    # (Explorer) and the report itself (default browser) so the technician
    # sees the result immediately. Failures here are non-fatal - the report
    # already exists on disk.
    try {
        $null = Start-Process -FilePath explorer.exe -ArgumentList ('/select,"' + $reportHtml + '"') -ErrorAction Stop
    } catch {
        Write-StageLog ("Could not open report folder: " + $_.Exception.Message) 'Warn'
    }
    $reportLaunchSucceeded = $false
    try {
        $null = Start-Process -FilePath $reportHtml -ErrorAction Stop
        $reportLaunchSucceeded = $true
    } catch {
        Write-StageLog ("Could not open report: " + $_.Exception.Message) 'Warn'
    }
    if ($RepairPowerOptions -and $reportLaunchSucceeded -and $powerOptionsRepairPath -and
        (Test-Path -LiteralPath $powerOptionsRepairPath -PathType Leaf)) {
        Write-Host 'Restart will forcibly close apps and may lose unsaved work. Save your work first.' -ForegroundColor Yellow
        Write-Host 'Restart now from CMD? [y/N]' -NoNewline
        $rebootChoice = ''
        try { $rebootChoice = Read-Host } catch { $rebootChoice = '' }
        if ($rebootChoice -match '^(?i:y|yes)$') {
            & $env:ComSpec /d /c 'shutdown /r /t 0 /f'
        }
    }

    # Owner directive 2026-09-06: leave a copy of report.html on the current
    # user's Desktop so the run's summary is easy to find and hand off. The
    # run-root original is preserved; a failed copy is reported visibly (never
    # silently swallowed) but does not fail the stage - the report exists in
    # the run root either way.
    try {
        $desktopDir = [Environment]::GetFolderPath('Desktop')
        if (-not $desktopDir) { $desktopDir = Join-Path $env:USERPROFILE 'Desktop' }
        if ($desktopDir -and (Test-Path -LiteralPath $reportHtml)) {
            $desktopReport = Join-Path $desktopDir 'report.html'
            $reportOnDesktop = $false
            try {
                $reportOnDesktop = ([System.IO.Path]::GetFullPath($reportHtml) -ieq [System.IO.Path]::GetFullPath($desktopReport))
            } catch {
                $reportOnDesktop = $false
            }
            if ($reportOnDesktop) {
                Write-StageLog "Report is already on the Desktop - no copy needed."
            } else {
                Copy-Item -LiteralPath $reportHtml -Destination $desktopReport -Force -ErrorAction Stop
                Write-StageLog ("Report copy placed on the Desktop: " + $desktopReport)
            }
        }
    } catch {
        Write-StageLog ("Could not copy report.html to the Desktop: " + $_.Exception.Message) 'Warn'
    }

    return @{ ReportHtml = $reportHtml; ResultsJson = $resultsJson; FindingsJson = $findingsJson; ReportUploadExitCode = $reportUploadExitCode; ConnectWisePackage = $reportUploadPackage }
}

# -----------------------------------------------------------------------------
# Pipeline complete
# -----------------------------------------------------------------------------
$removalExitCode = $null
if ($stage4Result -and $stage4Result.Result) {
    $stage4Payload = $stage4Result.Result
    # StrictMode-safe read: a WhatIf/skipped Stage 4 payload is a hashtable with
    # no ExitCode key, and direct property access would throw PropertyNotFoundStrict
    # under Set-StrictMode 2.0 on Windows PowerShell 5.1.
    if ($stage4Payload -is [System.Collections.IDictionary]) {
        if ($stage4Payload.Contains('ExitCode')) { $removalExitCode = $stage4Payload['ExitCode'] }
    } else {
        $ecProp = $stage4Payload.PSObject.Properties['ExitCode']
        if ($ecProp) { $removalExitCode = $ecProp.Value }
    }
}
$diffIncomplete = $false
if ($stage8Result -and $stage8Result.Result) {
    $stage8Payload = $stage8Result.Result
    if ($stage8Payload -is [System.Collections.IDictionary]) {
        if ($stage8Payload.Contains('DiffIncomplete')) { $diffIncomplete = [bool]$stage8Payload['DiffIncomplete'] }
    } else {
        $diffIncompleteProp = $stage8Payload.PSObject.Properties['DiffIncomplete']
        if ($diffIncompleteProp) { $diffIncomplete = [bool]$diffIncompleteProp.Value }
    }
}
$reportUploadExitCode = $null
if ($stage9Result -and $stage9Result.Result) {
    $reportPayload = $stage9Result.Result
    if ($reportPayload -is [System.Collections.IDictionary]) {
        if ($reportPayload.Contains('ReportUploadExitCode')) { $reportUploadExitCode = $reportPayload['ReportUploadExitCode'] }
    } else {
        $reportUploadProp = $reportPayload.PSObject.Properties['ReportUploadExitCode']
        if ($reportUploadProp) { $reportUploadExitCode = $reportUploadProp.Value }
    }
}
$reportUploadFailed = ($null -ne $reportUploadExitCode -and $reportUploadExitCode -ne 0)
$persistenceExitCode = $null
if ($stage5bResult -and $stage5bResult.ContainsKey('Result') -and $stage5bResult.Result -is [System.Collections.IDictionary] -and $stage5bResult.Result.ContainsKey('ExitCode')) { $persistenceExitCode = [int]$stage5bResult.Result.ExitCode }
$pipelineIncomplete = (($null -ne $removalExitCode -and $removalExitCode -ne 0) -or $diffIncomplete -or $reportUploadFailed -or [bool]$scannerStageFailure -or ($null -ne $persistenceExitCode -and $persistenceExitCode -ne 0))
if ($pipelineIncomplete) {
    if ($diffIncomplete -and $null -ne $removalExitCode -and $removalExitCode -ne 0) {
        Write-StageLog ("PIPELINE COMPLETED WITH ERRORS: removal exit " + $removalExitCode + "; before/after collection was incomplete. Post-removal evidence was still produced.") 'Error'
    } elseif ($diffIncomplete) {
        Write-StageLog "PIPELINE COMPLETED WITH ERRORS: before/after collection was incomplete. Review the diff and collection errors." 'Error'
    } elseif ($null -ne $removalExitCode -and $removalExitCode -ne 0) {
        Write-StageLog ("PIPELINE COMPLETED WITH ERRORS: Stage 4 removal did not complete cleanly (exit code " + $removalExitCode + "). Post-removal evidence was still produced.") 'Error'
    } elseif ($reportUploadFailed) {
        Write-StageLog ("PIPELINE COMPLETED WITH ERRORS: sanitized report upload failed (exit code " + $reportUploadExitCode + "). Local package/evidence remain available.") 'Error'
    }
} else {
    Write-StageLog "All stages executed successfully."
}
$reportHtml = $null
$resultsJson = $null
$connectwisePackage = $null
if ($stage9Result -and $stage9Result.ContainsKey('Result') -and $stage9Result.Result -and $stage9Result.Result.ContainsKey('ReportHtml')) {
    $reportHtml = $stage9Result.Result.ReportHtml
}
if ($stage9Result -and $stage9Result.ContainsKey('Result') -and $stage9Result.Result -and $stage9Result.Result.ContainsKey('ResultsJson')) {
    $resultsJson = $stage9Result.Result.ResultsJson
}
if ($stage9Result -and $stage9Result.ContainsKey('Result') -and $stage9Result.Result -and $stage9Result.Result.ContainsKey('ConnectWisePackage')) {
    $connectwisePackage = $stage9Result.Result.ConnectWisePackage
}
if ($reportHtml) {
    Write-StageLog ("HTML report: " + $reportHtml)
}
if ($resultsJson) {
    Write-StageLog ("Results JSON: " + $resultsJson)
}
if ($connectwisePackage) {
    Write-StageLog ("ConnectWise package: " + $connectwisePackage)
}

Add-Content -Path $MasterLogPath -Value "" -Encoding UTF8
Add-Content -Path $MasterLogPath -Value ("Pipeline completed: " + (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')) -Encoding UTF8
Add-Content -Path $MasterLogPath -Value ("WorkDir: " + $WorkDir) -Encoding UTF8

# Final summary to console
Write-Host ""
Write-Host "======================================================================" -ForegroundColor Green
Write-Host "  SC-VIRUSCLEANER PIPELINE COMPLETE" -ForegroundColor Green
Write-Host "======================================================================" -ForegroundColor Green
Write-Host ("Working directory: " + $WorkDir)
Write-Host ("Master log:       " + $MasterLogPath)
if ($reportHtml) {
    Write-Host ("Report (HTML):    " + $reportHtml)
}
if ($resultsJson) {
    Write-Host ("Results (JSON):   " + $resultsJson)
}
if ($connectwisePackage) {
    Write-Host ("ConnectWise ZIP:  " + $connectwisePackage)
}
if ($DebugLogPath) {
    try { Stop-Transcript -ErrorAction SilentlyContinue | Out-Null } catch { }
    Write-Host ("Debug log:        " + $DebugLogPath)
}
Write-Host "======================================================================" -ForegroundColor Green

# Truthful exit: a nonzero remove-screenconnect exit (or any recorded Stage 4
# problem) must propagate so launchers and operators see the incomplete run.
$finalOutcome = 'SUCCESS'
if ($pipelineIncomplete) {
    $reasons = @()
    if ($null -ne $removalExitCode -and $removalExitCode -ne 0) { $reasons += ('Stage 4 exit ' + $removalExitCode) }
    if ($diffIncomplete) { $reasons += 'before/after collection incomplete' }
    if ($reportUploadFailed) { $reasons += ('report upload exit ' + $reportUploadExitCode) }
    if ($scannerStageFailure) { $reasons += 'scanner stage failed unexpectedly' }
    if ($null -ne $persistenceExitCode -and $persistenceExitCode -ne 0) { $reasons += ('persistence scan exit ' + $persistenceExitCode) }
    $finalOutcome = 'INCOMPLETE (' + ($reasons -join '; ') + ')'
}
Add-Content -Path $MasterLogPath -Value ("Final outcome: " + $finalOutcome) -Encoding UTF8
if ($pipelineIncomplete) {
    exit 1
} else {
    exit 0
}
