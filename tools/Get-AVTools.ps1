<#
  Get-AVTools.ps1  -  Stage third-party AV scanners for the Stage 5 pass.

  Distinct from Get-ToolPack.ps1 (which stages Sysinternals diagnostic
  utilities as zips from download.sysinternals.com). This script stages the
  antivirus scanners the technician can run during Stage 5:

    KVRT.exe               Kaspersky Virus Removal Tool - downloaded from
                           Kaspersky's official distribution URL when missing
                           or corrupt (KVRT is meant to be used current; it is
                           not versioned/pinned upstream). An already-staged
                           valid copy is skipped. Staged for attended
                           technician use; no silent flags are invented here.

    esetonlinescanner.exe  ESET Online Scanner (consumer, GUI-only). No
                           officially documented unattended/silent scan
                           switches exist for this standalone consumer tool.
                           Downloaded when missing or corrupt; an already
                           staged valid copy is skipped. Staged for attended
                           technician use.

    (Malwarebytes is no longer staged here: since v1.7.3 it is installed and
    uninstalled via winget - `winget install -e --id Malwarebytes.Malwarebytes
    --accept-package-agreements --accept-source-agreements` / `winget uninstall
    -e --id Malwarebytes.Malwarebytes --accept-package-agreements
    --accept-source-agreements` (owner directive 2026-08-27; agreements are
    accepted by default since v1.7.24). No MBSetup.exe download happens
    anymore.)

    (AdwCleaner remains removed from staging by owner decision.)

  Usage:
    Get-AVTools.ps1 -ToolDir .\tools\AV
    Get-AVTools.ps1 -ToolDir .\tools\AV -Verify
    Get-AVTools.ps1 -ToolDir .\tools\AV -Force     # re-download even if present

  Download policy: a tool already staged as a valid copy (at least 1 MB - the
  v1.7.8 sanity threshold that rejects HTML error pages / partial downloads,
  plus the v1.7.17 PE-header check) is KEPT and skipped; only missing or
  corrupt/partial copies are downloaded. -Force bypasses the skip. This stops
  Step 1 from re-fetching ~150 MB of scanners every run when they are already
  on disk. There is NO internal-share/NAS fallback (removed v1.7.22): every
  download comes fresh from the official vendor URLs above.

  PS 5.1 compatible. Pure ASCII, no BOM.
#>

param(
    [string]$ToolDir,
    [switch]$Verify,
    [switch]$Force,
    [switch]$Quiet
)

# Keep Invoke-WebRequest's rendered progress bar disabled: it redraws per
# buffer and can halve or worse the throughput of a 100MB+ file on PS 5.1.
# The BITS path explicitly enables its own lightweight progress bar locally.
$ProgressPreference = 'SilentlyContinue'

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

if (-not $ToolDir) {
    $ToolDir = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'AV'
}
if (-not (Test-Path -LiteralPath $ToolDir)) {
    $null = New-Item -ItemType Directory -Path $ToolDir -Force
}

function Say {
    param([string]$Message, [string]$Color = 'Gray')
    if (-not $Quiet) { Write-Host $Message -ForegroundColor $Color }
}

# v1.7.8 sanity threshold: a real scanner download is tens of MB. Anything
# under 1 MB is an HTML error page or a partial/interrupted download - the
# "KVRT downloaded but does not launch" failure mode. A copy is only
# considered usable (and therefore skippable) when it is at least this big.
$script:minToolBytes = 1048576

function Test-PeExecutable {
    # Cheap structural validity check: a real Windows PE starts with 'MZ' and
    # carries the 'PE\0\0' signature at the offset stored in e_lfanew (0x3C).
    # A partial/interrupted download can pass a SIZE check while still being
    # broken ("KVRT downloaded but does not launch" - the observed failure);
    # only a structurally valid PE is treated as a usable, skippable copy.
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

function Test-ToolUsable {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    try {
        $item = Get-Item -LiteralPath $Path -ErrorAction Stop
        if ($item.Length -lt $script:minToolBytes) { return $false }
        return (Test-PeExecutable -Path $Path)
    } catch {
        return $false
    }
}

$kvrtPath = Join-Path $ToolDir 'KVRT.exe'
$eosPath  = Join-Path $ToolDir 'esetonlinescanner.exe'

if ($Verify) {
    $ok = $true
    foreach ($p in @($kvrtPath, $eosPath)) {
        if (Test-ToolUsable $p) {
            Say ("  present: " + $p) 'Green'
        } elseif (Test-Path -LiteralPath $p) {
            Say ("  CORRUPT (under 1 MB or not a valid executable - re-run staging to fetch a fresh copy): " + $p) 'Red'
            $ok = $false
        } else {
            Say ("  MISSING: " + $p) 'Red'
            $ok = $false
        }
    }
    if (-not $ok) { exit 1 }
    exit 0
}

$script:BitsStallSeconds = 60

function Test-BitsStall {
    # Pure helper (unit-tested): a BITS job is stalled when its byte count has
    # not grown for StallSeconds. Returns Progressed (bytes grew) and Stalled.
    param([long]$Bytes, [long]$LastBytes, [datetime]$LastProgress, [datetime]$Now, [int]$StallSeconds = 60)
    $progressed = ($Bytes -gt $LastBytes)
    $stalled = (-not $progressed) -and (($Now - $LastProgress).TotalSeconds -ge $StallSeconds)
    return [pscustomobject]@{ Progressed = $progressed; Stalled = $stalled }
}

function Start-DownloadFast {
    # Download helper for the big scanner files (KVRT is ~114 MB):
    # 1. BITS (Start-BitsTransfer, every Windows 10/11) - the OS transfer
    #    engine. Far faster than Invoke-WebRequest for 100MB+ files and
    #    network-aware. Run ASYNCHRONOUSLY and poll for a live progress bar
    #    (the synchronous form shows nothing for the whole transfer).
    #    If it fails (403/UA rejection, BITS disabled by policy, service
    #    stopped) fall through to Invoke-WebRequest.
    # 2. Invoke-WebRequest with the browser-like UA and the progress bar
    #    suppressed (see $ProgressPreference above). Also the path used by
    #    pwsh on Linux, which keeps CI functional tests meaningful.
    param([string]$Url, [string]$OutFile, [string]$Label)
    $bits = Get-Command Start-BitsTransfer -ErrorAction SilentlyContinue
    if ($bits -and $env:OS -eq 'Windows_NT') {
        $progressActivity = "Downloading " + $Label
        $progressVisible = $false
        $progressPreferenceBefore = $ProgressPreference
        $bitsJobId = $null
        try {
            Say ("  (BITS) " + $Label) 'DarkGray'
            $job = Start-BitsTransfer -Source $Url -Destination $OutFile -DisplayName ('SC-VirusCleaner: ' + $Label) -Asynchronous -ErrorAction Stop
            $bitsJobId = $job.JobId
            if (-not $Quiet) {
                # The script suppresses IWR's expensive progress renderer
                # globally, so explicitly enable the BITS bar locally.
                $ProgressPreference = 'Continue'
                Write-Progress -Activity $progressActivity -Status 'Starting BITS transfer...' -PercentComplete 0
                $progressVisible = $true
            }
            $deadline = (Get-Date).AddMinutes(20)
            $sizeUnknown = $true
            $lastBytes = [long]-1
            $lastProgress = Get-Date
            do {
                Start-Sleep -Seconds 1
                $job = Get-BitsTransfer -JobId $job.JobId -ErrorAction SilentlyContinue
                if (-not $job) { break }
                # No byte progress for ~60 s: give up on BITS (the job is
                # removed in the catch below) and use the fallback downloader.
                $stall = Test-BitsStall -Bytes ([long]$job.BytesTransferred) -LastBytes $lastBytes -LastProgress $lastProgress -Now (Get-Date) -StallSeconds $script:BitsStallSeconds
                if ($stall.Progressed) { $lastBytes = [long]$job.BytesTransferred; $lastProgress = Get-Date }
                elseif ($stall.Stalled) { throw ('BITS stalled: no data for ' + $script:BitsStallSeconds + ' s (state=' + $job.JobState + ')') }
                if ($job.TotalBytes -gt 0) {
                    $pct = [int][math]::Round(($job.BytesTransferred / $job.TotalBytes) * 100)
                    if ($pct -lt 0) { $pct = 0 }
                    if ($pct -gt 100) { $pct = 100 }
                    if (-not $Quiet) {
                        $mb = [math]::Round($job.BytesTransferred / 1MB, 1)
                        $tmb = [math]::Round($job.TotalBytes / 1MB, 1)
                        Write-Progress -Activity $progressActivity -Status (("{0}% ({1} / {2} MB)" -f $pct, $mb, $tmb)) -PercentComplete $pct
                    }
                    $sizeUnknown = $false
                } elseif ($sizeUnknown -and -not $Quiet) {
                    Write-Progress -Activity $progressActivity -Status 'Waiting for BITS size information...'
                }
            } while ($job -and $job.JobState -in @('Queued', 'Connecting', 'Transferring', 'TransientError') -and (Get-Date) -lt $deadline)
            if (-not $job) { throw 'BITS job disappeared' }
            if ($job.JobState -eq 'Transferred') {
                if (-not $Quiet) {
                    Write-Progress -Activity $progressActivity -Status 'Completing BITS transfer...' -PercentComplete 100
                }
                Complete-BitsTransfer -BitsJob $job -ErrorAction Stop
            } elseif ($job.JobState -eq 'Error') {
                throw ('BITS error: ' + $job.ErrorDescription)
            } else {
                throw ('BITS did not finish: state=' + $job.JobState)
            }
            return
        } catch {
            Say ("  BITS failed (" + $_.Exception.Message + ") - falling back to Invoke-WebRequest.") 'Yellow'
            # Never leave a stuck/failed job behind in the BITS queue.
            if ($bitsJobId) {
                try { Get-BitsTransfer -JobId $bitsJobId -ErrorAction SilentlyContinue | Remove-BitsTransfer -ErrorAction SilentlyContinue } catch { }
            }
            # Remove only the partial transfer target (the .part staging file),
            # never the final staged tool - the anti-clobber contract stands.
            Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
        } finally {
            if (-not $Quiet -and $progressVisible) {
                Write-Progress -Activity $progressActivity -Completed
            }
            # Keep the IWR fallback suppressed even after a BITS failure.
            $ProgressPreference = $progressPreferenceBefore
        }
    }
    $headers = @{ 'User-Agent' = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36' }
    Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing -Headers $headers -TimeoutSec 900 -ErrorAction Stop
}

function Get-DownloadFile {
    # Download to <name>.part and swap it into place ONLY after the size
    # sanity check passes. An interrupted/partial download can therefore
    # never leave a broken KVRT.exe / esetonlinescanner.exe at the final
    # path - the previous copy (or its absence) stays untouched until a
    # verified replacement exists. Before this, a partial file AT the real
    # path made the skip check fail forever: every Step 1 run saw a
    # sub-1-MB file, deleted it and re-downloaded (the "still redownloading
    # the AVs" loop). A leftover .part from a killed run is simply
    # overwritten on the next attempt.
    param([string]$Url, [string]$Dest, [string]$Label)
    $part = $Dest + '.part'
    Say ("Downloading " + $Label + "...")
    try {
        Start-DownloadFast -Url $Url -OutFile $part -Label $Label
        $item = Get-Item -LiteralPath $part -ErrorAction Stop
        # Version resources are optional display metadata. Failure to read them
        # must not bypass mandatory size/PE validation or authorize replacement.
        try {
            $ver = $item.VersionInfo.FileVersion
            if ($ver) { Say ("       version: " + $ver + "  size: " + $item.Length) 'DarkGray' }
        } catch { }
        if ($item.Length -lt 1048576 -or -not (Test-PeExecutable -Path $part)) {
            throw ($Label + " looks incomplete or corrupt (" + $item.Length + " bytes, not a valid executable) - re-run staging.")
        }
        # Swap into place only after the sanity check passed. -Force also
        # replaces a corrupt copy from an older run.
        Move-Item -LiteralPath $part -Destination $Dest -Force -ErrorAction Stop
        Say ("  OK: " + $Dest) 'Green'
        return $true
    } catch {
        Remove-Item -LiteralPath $part -Force -ErrorAction SilentlyContinue
        Say ("  FAILED: " + $_.Exception.Message) 'Yellow'
        return $false
    }
}

# Ensure-Tool: download only when needed. A valid existing copy (>= 1 MB) is
# kept and skipped - Step 1 runs every session, and re-fetching ~150 MB of
# scanners each time is pointless. A corrupt/partial copy is NOT deleted up
# front: Get-DownloadFile swaps atomically, so a failed fetch keeps whatever
# was already there instead of leaving nothing. -Force bypasses the skip.
function Ensure-Tool {
    param([string]$Url, [string]$Dest, [string]$Label)
    if (-not $Force) {
        if (Test-ToolUsable $Dest) {
            $sizeMb = [math]::Round((Get-Item -LiteralPath $Dest).Length / 1MB, 1)
            Say ("  already present (" + $sizeMb + " MB) - skipping download (use -Force to refresh)") 'Green'
            return $true
        }
        if (Test-Path -LiteralPath $Dest) {
            Say ("  existing copy is corrupt/partial (under 1 MB or not a valid executable) - fetching a fresh copy") 'Yellow'
        } else {
            Say ("  not staged in " + $ToolDir + " yet - downloading") 'DarkGray'
        }
    }
    return (Get-DownloadFile -Url $Url -Dest $Dest -Label $Label)
}

# --- After an update: take verified scanners from an older version installed
# next to this one before downloading (tools\StagedTools.psm1). Only for the
# default tools\AV folder of this package.
if (-not $Force -and ([IO.Path]::GetFullPath((Split-Path -Parent $ToolDir)).TrimEnd('\') -ieq ([IO.Path]::GetFullPath($PSScriptRoot)).TrimEnd('\'))) {
    try {
        Import-Module (Join-Path $PSScriptRoot 'StagedTools.psm1') -Force -ErrorAction Stop
        foreach ($c in @(Import-StagedToolsFromSiblings -FilesDir (Split-Path -Parent $PSScriptRoot))) {
            Say ("  " + $c.Tool + ": copied from the earlier version in " + $c.Source + " (no download needed)") 'Green'
        }
    } catch { }
}

# --- KVRT: fetch from Kaspersky's official URL when missing/corrupt --------
# Endpoint previously verified live as the official current KVRT distribution.
$failures = @()
if (-not (Ensure-Tool -Url 'https://devbuilds.s.kaspersky-labs.com/kvrt/latest/full/KVRT.exe' -Dest $kvrtPath -Label 'KVRT.exe (Kaspersky Virus Removal Tool)')) {
    $failures += 'KVRT.exe'
}

# --- ESET Online Scanner: fetch from ESET's official download host ---------
# The bootstrapper downloads current detection-engine modules on first run.
# GUI-only tool staged for attended technician use.
if (-not (Ensure-Tool -Url 'https://download.eset.com/com/eset/tools/online_scanner/latest/esetonlinescanner.exe' -Dest $eosPath -Label 'esetonlinescanner.exe (ESET Online Scanner, GUI-only)')) {
    $failures += 'esetonlinescanner.exe'
}

# --- Malwarebytes: NOT staged here (v1.7.3+). Installed/uninstalled via winget:
#   winget install -e --id Malwarebytes.Malwarebytes --accept-package-agreements --accept-source-agreements
#   winget uninstall -e --id Malwarebytes.Malwarebytes --accept-package-agreements --accept-source-agreements
# Owner directive 2026-08-27: replace the MBSetup.exe download + GUI launch
# with winget for both install and uninstall. Agreements accepted by default
# (owner directive 2026-08-28).

# NOTE (v1.7.22): there is NO internal-share/NAS fallback. Tools are staged
# exclusively from the official vendor URLs above; a failed download is a
# loud FAILED and the next run fetches fresh. The old internal-share copy
# path was removed - it staged stale/corrupt copies and caused field issues.

Say ''
Say ('Done. GUI scanners staged in ' + $ToolDir + ': KVRT.exe, esetonlinescanner.exe') 'Cyan'
Say 'Malwarebytes installs via winget: winget install -e --id Malwarebytes.Malwarebytes --accept-package-agreements --accept-source-agreements' 'Cyan'
if ($failures.Count -gt 0) {
    Say ("FAILED to stage: " + ($failures -join ', ') + " - re-run Step 1 to retry. A failed download is never reported as success (v1.7.23).") 'Yellow'
    exit 1
}
exit 0
