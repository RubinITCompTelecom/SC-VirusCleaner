# =====================================================================
# Test-PipelineLauncherContracts.ps1 -- CI contract gate for the
# pipeline launcher lane (task: truthful outcomes + robust batch
# self-elevation).
#
# Contracts under test (non-destructive; source-level checks only,
# never any vendor executable):
#   C1. sc-cleanup.ps1 must NOT finish with "All stages executed
#       successfully." plus exit 0 when remove-screenconnect.ps1
#       returned a nonzero exit code. It must report an incomplete
#       pipeline and propagate a nonzero exit code, while still
#       producing post-removal evidence (manifest/diff/report).
#   C2. sc-cleanup.ps1 must fail closed BEFORE a destructive Stage 4
#       execution when the Stage 0 restore point failed, unless the
#       operator explicitly passed -np (-NoRestorePoint). Read-only /
#       dry-run paths stay unaffected.
#   C3. Every self-elevating .bat launcher must build its elevated
#       relaunch from an environment variable (apostrophe-safe), NOT
#       from a single-quoted literal like '%~f0', and must surface a
#       useful error when elevation cannot be launched/cancelled
#       instead of exiting silently.
#   C4. Touched .bat files are pure ASCII, no BOM, CRLF line endings.
#   C5. The last step opens the report folder (Explorer) and the report
#       itself (default browser) - in START-HERE.bat Step 10 and in
#       sc-cleanup.ps1 Stage 9 (owner directive 2026-08-27).
#   C6. collect-snapshot.ps1 collects sections in concurrent GROUPS
#       (-Sections mode, Invoke-SectionGroups) and shows a live progress
#       ticker that is not gated by -Quiet (owner directive 2026-08-28).
#   C11. Every run keeps a copy of the detect-remote-access console
#       transcript in the run folder: START-HERE.bat Step 4 and sc-cleanup.ps1
#       Stage 2 pass the C:\RIT-SCC run root to detect-remote-access.ps1
#       (-TranscriptCopyDir), which copies the Desktop transcript there while
#       preserving the original (owner directive 2026-09-06).
#   C12. Every run leaves a copy of report.html on the current user's Desktop
#       (START-HERE.bat Step 9 and sc-cleanup.ps1 Stage 9), preserving the
#       run-root original and reporting copy failures visibly.
#
# Exit codes: 0 = all contracts hold, 1 = violations found.
# PowerShell 5.1 compatible. Pure ASCII, no BOM.
# =====================================================================
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$failures = @()

function Add-Failure {
    param([string]$Contract, [string]$Message)
    $script:failures += ("[{0}] {1}" -f $Contract, $Message)
}

function Read-AsciiText {
    param([string]$Path)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    return [System.Text.Encoding]::ASCII.GetString($bytes)
}

# --- C1: truthful pipeline outcome -----------------------------------------
$cleanupPath = Join-Path $repoRoot 'sc-cleanup.ps1'
$cleanup = Read-AsciiText $cleanupPath

# Persistence scan is an unconditional post-AV stage, and the launcher passes
# the expected evidence paths even when one or more files are missing.
if ($cleanup -notmatch "StageId '5b'") { Add-Failure 'C15' 'Mandatory persistence Stage 5b is missing.' }
if ($cleanup -notmatch "-PersistenceInventory'.*?-PersistenceRemoval'.*?-PersistenceResult'") { Add-Failure 'C15' 'Stage 9 does not pass all expected persistence artifact paths.' }
$persistenceRunner = Read-AsciiText (Join-Path $repoRoot 'Invoke-PersistenceScan.ps1')
$persistenceWorker = Read-AsciiText (Join-Path $repoRoot 'Invoke-PersistenceInventoryWorker.ps1')
if ($persistenceRunner -notmatch 'Invoke-SccInventoryWorker -OutDir' -or $persistenceWorker -notmatch 'Get-SccPersistenceInventory -OutDir' -or $persistenceRunner -notmatch 'AllowRemoval:') { Add-Failure 'C15' 'Persistence runner does not collect through its bounded worker independently and gate attended removal.' }
if ($cleanup -notmatch '\[string\]\$StageId') { Add-Failure 'C16' 'Invoke-Stage StageId cannot represent the required 5b label.' }
if ($cleanup -notmatch 'registry_hives' -or $cleanup -notmatch 'HKLM_SOFTWARE\.reg' -or $cleanup -notmatch 'HKLM_SYSTEM\.reg' -or $cleanup -notmatch 'HKCU_SOFTWARE\.reg') { Add-Failure 'C16' 'Direct-run rollback readiness does not require the exact three nonempty registry exports.' }
$guidedPersistence = Read-AsciiText (Join-Path $repoRoot 'START-HERE.bat')
if ($guidedPersistence -notmatch '-PreflightRoot "!SCC_RUN_ROOT!"' -or $guidedPersistence -notmatch 'Invoke-PersistenceScan\.ps1" -WorkDir "!SCC_RUN_ROOT!"') { Add-Failure 'C16' 'Guided launcher does not quote and pass its preflight/run roots to persistence.' }
if ($guidedPersistence -notmatch 'Submit-ConnectWiseReport\.ps1[^\r\n]*-PersistenceInventory[^\r\n]*-PersistenceRemoval[^\r\n]*-PersistenceResult') { Add-Failure 'C16' 'Guided sanitized uploader does not receive expected persistence artifact paths.' }

if ($cleanup -match '(?m)All stages executed successfully\.') {
    # The success line may exist, but only acceptable if the script can
    # still report failure and return nonzero afterwards. Require both:
    # a failure summary marker AND an explicit nonzero exit path that is
    # reachable after the success line is evaluated.
    if ($cleanup -notmatch 'PIPELINE COMPLETED WITH ERRORS') {
        Add-Failure 'C1' ("sc-cleanup.ps1 never reports 'PIPELINE COMPLETED WITH ERRORS' - a nonzero remove-screenconnect exit still ends as a claimed success.")
    }
    if ($cleanup -notmatch '(?ms)PIPELINE COMPLETED WITH ERRORS.*?exit 1') {
        Add-Failure 'C1' "sc-cleanup.ps1 does not return a nonzero exit code after reporting pipeline errors."
    }
    # The final exit decision must consult the recorded removal exit code.
    if ($cleanup -notmatch 'RemovalExitCode') {
        Add-Failure 'C1' "sc-cleanup.ps1 does not carry the remove-screenconnect exit code (RemovalExitCode) out of Stage 4."
    }
    # The ExitCode read must be StrictMode-safe: a WhatIf/skipped Stage 4
    # payload has no ExitCode, and direct property access throws
    # PropertyNotFoundStrict on Windows PowerShell 5.1.
    if ($cleanup -notmatch 'Contains\(''ExitCode''\)') {
        Add-Failure 'C1' "sc-cleanup.ps1 reads the Stage 4 ExitCode without a StrictMode-safe Contains guard (WhatIf runs would throw PropertyNotFoundStrict and exit nonzero)."
    }
} else {
    Add-Failure 'C1' "sc-cleanup.ps1 lost its completion banner; verify outcome reporting was not broken."
}

# --- C2: restore point fail-closed gate before destructive Stage 4 --------
# Stage 0 must record restore-point failure...
if ($cleanup -notmatch 'RestorePointFailed') {
    Add-Failure 'C2' "sc-cleanup.ps1 does not record restore-point failure state (RestorePointFailed)."
}
# ...and Stage 4 must refuse destructive execution when it failed and -np
# was not explicitly passed.
$stage4Gate = [regex]::Match($cleanup, '(?ms)-StageId 4 .*?(?=-StageId 5 )')
if (-not $stage4Gate.Success) {
    Add-Failure 'C2' "Could not locate the Stage 4 block in sc-cleanup.ps1."
} else {
    if ($stage4Gate.Value -notmatch 'RestorePointFailed') {
        Add-Failure 'C2' "Stage 4 does not check RestorePointFailed before executing - restore-point failure cannot fail the run closed."
    }
    if ($stage4Gate.Value -notmatch '\$np') {
        Add-Failure 'C2' "Stage 4 fail-closed gate does not honor explicit -np (-NoRestorePoint)."
    }
    # Operator correction: Invoke-Stage rethrows, so the gate must NOT throw -
    # it records a blocked result (nonzero code) and returns normally so
    # Stages 5-8 still produce evidence.
    if ($stage4Gate.Value -notmatch 'RestorePointBlocked') {
        Add-Failure 'C2' "Stage 4 does not record a RestorePointBlocked result - a failed restore point cannot fail the run closed without aborting the evidence chain."
    }
}

# --- C5: truthful preflight admin log ---------------------------------------
if ($cleanup -match '(?m)Write-StageLog "Admin check: PASSED"') {
    Add-Failure 'C5' "Stage 0 logs 'Admin check: PASSED' unconditionally - must reflect the actual admin state (Admin check: PASSED/FAILED)."
}

# --- C3: apostrophe-safe, failure-aware batch self-elevation ---------------
$launchers = @('START-HERE.bat', 'RUN-REMOVAL-TEST.bat', 'Run-DetectRemoteAccess.bat')
foreach ($name in $launchers) {
    $path = Join-Path $repoRoot $name
    if (-not (Test-Path $path)) {
        Add-Failure 'C3' ("{0} missing from repo root." -f $name)
        continue
    }
    $bat = Read-AsciiText $path

    # C3b: cmd expands %~dp0 / %~f0 / %~1 / %* at PARSE time. If such a token is
    # written inside an if/for ( ... ) block, a ( or ) in the expanded value ends
    # the block early and the batch aborts with no message and no UAC prompt
    # (observed with the folder Windows creates on a second extract:
    # "SC-VirusCleaner-v1.8.8 (1)"). Any line that needs the launcher's own
    # path must therefore reference a value captured BEFORE delayed expansion is
    # enabled (set "SCC_DP0=%~dp0" / SCC_F0 / SCC_ARG1 / SCC_ARGS) as !VAR!.
    $batLines = $bat -split "\r?\n"
    $captureIdx = -1
    for ($i = 0; $i -lt $batLines.Count; $i++) {
        if ($batLines[$i].Trim() -eq 'setlocal EnableDelayedExpansion') { $captureIdx = $i; break }
    }
    if ($captureIdx -ge 0) {
        for ($i = $captureIdx; $i -lt $batLines.Count; $i++) {
            $line = $batLines[$i]
            if ($line.TrimStart().StartsWith('rem')) { continue }
            if (($line.Contains('%~dp0')) -or ($line.Contains('%~f0')) -or ($line.Contains('%~1')) -or ($line.Contains('%*'))) {
                Add-Failure 'C3b' ("{0}:L{1}: parse-time expansion inside the delayed-expansion body - a path containing ( ) aborts the launcher. Use the captured !SCC_*! form." -f $name, ($i + 1))
            }
        }
    }

    if ($bat -match "-FilePath '%~f0'") {
        Add-Failure 'C3' ("{0}: elevated relaunch uses single-quoted '%~f0' literal - breaks on paths containing apostrophes." -f $name)
    }
    if ($bat -notmatch '\$env:SCC_SELF') {
        Add-Failure 'C3' ("{0}: elevated relaunch does not pass the script path through the SCC_SELF environment variable (apostrophe-safe)." -f $name)
    }
    # The script path must be captured once and then used for SCC_SELF. It may be
    # taken directly from %~f0, or captured first (set "SCC_F0=%~f0") and
    # referenced through delayed expansion so a path containing ( ) cannot break
    # cmd's parse-time block matching.
    if (($bat -notmatch 'set "?SCC_F0=?=%~f0"?') -and ($bat -notmatch 'set "?SCC_SELF=?=%~f0"?')) {
        Add-Failure 'C3' ("{0}: %%~f0 is never captured for the elevated relaunch." -f $name)
    }
    if ($bat -notmatch 'set "?SCC_SELF=?=(?:%~f0|!SCC_F0!)"?') {
        Add-Failure 'C3' ("{0}: SCC_SELF is never populated from %%~f0 (directly or via the captured SCC_F0)." -f $name)
    }
    # Elevation must be decided by the real admin token (no external probe) and
    # must be bounded to ONE UAC request, so a wrong answer cannot loop prompts.
    if ($bat -match '(?i)fltmc') {
        Add-Failure 'C3' ("{0}: elevation still depends on the fltmc probe, which can misreport and re-prompt." -f $name)
    }
    if ($bat -notmatch 'WindowsBuiltInRole\]::Administrator') {
        Add-Failure 'C3' ("{0}: elevation does not check the real administrator token." -f $name)
    }
    $elevBlock = [regex]::Match($bat, '(?ms)powershell[^\r\n]*WindowsBuiltInRole.*?\r?\n\)\r?\n')
    if (-not $elevBlock.Success) {
        Add-Failure 'C3' ("{0}: could not locate the token-based self-elevation block." -f $name)
    } else {
        if ($elevBlock.Value -match '>nul 2>&1\s*\r?\n\s*exit /b\s*$') {
            Add-Failure 'C3' ("{0}: elevation attempt is silenced with >nul 2>&1 and a silent 'exit /b' - a cancelled/blocked UAC prompt leaves no error." -f $name)
        }
        if ($elevBlock.Value -notmatch 'errorlevel') {
            Add-Failure 'C3' ("{0}: elevation block does not check errorlevel after the relaunch attempt." -f $name)
        }
        if ($elevBlock.Value -notmatch 'pause') {
            Add-Failure 'C3' ("{0}: elevation failure path does not pause, so the window closes before the technician can read it." -f $name)
        }
        if ($elevBlock.Value -notmatch '--elevation-attempted') {
            Add-Failure 'C3' ("{0}: elevation block has no one-shot marker, so a still-unelevated window can prompt again." -f $name)
        }
        if ($elevBlock.Value -notmatch '"%~1"="?--elevation-attempted"?' -and $elevBlock.Value -notmatch '--elevation-attempted') {
            Add-Failure 'C3' ("{0}: elevation block does not refuse a repeat attempt." -f $name)
        }
    }
    if (([regex]::Matches($bat, '-Verb\s+RunAs')).Count -ne 1) {
        Add-Failure 'C3' ("{0}: expected exactly one elevation request in the launcher." -f $name)
    }
}

# Run-DetectRemoteAccess.bat forwards arguments; they must also travel via
# the environment rather than a single-quoted '%*' literal.
$rdr = Read-AsciiText (Join-Path $repoRoot 'Run-DetectRemoteAccess.bat')
if ($rdr -match "'%*'") {
    Add-Failure 'C3' "Run-DetectRemoteAccess.bat: forwarded arguments use a single-quoted '%*' literal - unsafe with apostrophes in arguments."
}
if ($rdr -match '-ArgumentList' -and $rdr -notmatch '\$env:SCC_ARGS') {
    Add-Failure 'C3' "Run-DetectRemoteAccess.bat: forwarded arguments do not travel via the SCC_ARGS environment variable."
}

# --- C4: touched .bat files are pure ASCII, no BOM, CRLF -------------------
foreach ($name in $launchers) {
    $path = Join-Path $repoRoot $name
    if (-not (Test-Path $path)) { continue }
    $bytes = [System.IO.File]::ReadAllBytes($path)
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        Add-Failure 'C4' ("{0}: file starts with a UTF-8 BOM." -f $name)
    }
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        if ($bytes[$i] -gt 127) {
            Add-Failure 'C4' ("{0}: non-ASCII byte 0x{1:X2} at offset {2}." -f $name, $bytes[$i], $i)
            break
        }
    }
    $text = [System.Text.Encoding]::ASCII.GetString($bytes)
    $lfCount = ([regex]::Matches($text, "(?<!`r)`n")).Count
    if ($lfCount -gt 0) {
        Add-Failure 'C4' ("{0}: {1} lone LF line ending(s) found - .bat files must use CRLF." -f $name, $lfCount)
    }
}

# --- C5: report auto-open at the end of a run --------------------------------
# Owner directive 2026-08-27: the last step opens the report folder (Explorer)
# and the report itself (default browser). Both the guided runner (START-HERE
# Step 9) and the orchestrator (sc-cleanup.ps1 Stage 9) must do it.
$startHereBat = Read-AsciiText (Join-Path $repoRoot 'START-HERE.bat')
if ($startHereBat -notmatch '(?i)explorer /select,[^\r\n]*report\.html') {
    Add-Failure 'C5' "START-HERE.bat Step 9 does not open the current-run report folder (explorer /select)."
}
if ($startHereBat -notmatch '(?i)start "" [^\r\n]*report\.html') {
    Add-Failure 'C5' "START-HERE.bat Step 9 does not open the current-run report itself (start report.html)."
}
if ($cleanup -notmatch 'explorer\.exe') {
    Add-Failure 'C5' "sc-cleanup.ps1 Stage 9 does not open the report folder via explorer.exe."
}
if ($cleanup -notmatch 'Start-Process -FilePath \$reportHtml') {
    Add-Failure 'C5' "sc-cleanup.ps1 Stage 9 does not open the report itself (Start-Process reportHtml)."
}

# --- C6: snapshot group concurrency + live progress --------------------------
# Owner directive 2026-08-28: speed up the before/after snapshots further and
# show progress in the cmd window. collect-snapshot.ps1 must collect sections
# in concurrent groups (-Sections mode) and tick a visible progress line that
# is NOT gated by -Quiet (the guided runner passes -Quiet).
$snap = Read-AsciiText (Join-Path $repoRoot 'collect-snapshot.ps1')
if ($snap -notmatch '\[string\]\$Sections') {
    Add-Failure 'C6' "collect-snapshot.ps1 missing the -Sections group-collection parameter."
}
if ($snap -notmatch 'Sections = \$map') {
    Add-Failure 'C6' "collect-snapshot.ps1 does not emit the {Sections} group envelope."
}
if ($snap -notmatch 'Invoke-SectionGroups') {
    Add-Failure 'C6' "collect-snapshot.ps1 missing the concurrent group runner (Invoke-SectionGroups)."
}
if ($snap -notmatch 'Write-Tick') {
    Add-Failure 'C6' "collect-snapshot.ps1 missing the live progress ticker (Write-Tick)."
}
if ($snap -notmatch '\[snapshot " \+ \$Label') {
    Add-Failure 'C6' "collect-snapshot.ps1 progress ticker does not label before/after."
}

# --- C7: debug logger (v1.7.26) ----------------------------------------------
# -Debug must start a console transcript to <WorkDir>\logs\debug.log so field
# debugging is one file; an unhandled error must be named with its source
# location and exit truthfully (never a silent death).
$cleanupDbg = Read-AsciiText (Join-Path $repoRoot 'sc-cleanup.ps1')
if ($cleanupDbg -notmatch '\[switch\]\$Debug') {
    Add-Failure 'C7' "sc-cleanup.ps1 missing the -Debug switch."
}
if ($cleanupDbg -notmatch 'Start-Transcript -Path \$DebugLogPath') {
    Add-Failure 'C7' "sc-cleanup.ps1 -Debug does not start the console transcript (Start-Transcript DebugLogPath)."
}
if ($cleanupDbg -notmatch 'trap \{') {
    Add-Failure 'C7' "sc-cleanup.ps1 missing the unhandled-error trap that names the failure with source location."
}
if ($cleanupDbg -notmatch 'UNHANDLED ERROR') {
    Add-Failure 'C7' "sc-cleanup.ps1 unhandled-error trap does not log the UNHANDLED ERROR marker."
}
$preflightDbg = Read-AsciiText (Join-Path $repoRoot 'preflight.ps1')
if ($preflightDbg -notmatch '\[CmdletBinding\(\)\]') {
    Add-Failure 'C7' "preflight.ps1 must use CmdletBinding so the built-in -Debug common parameter is available."
}
if ($preflightDbg -match '(?m)^\s*\[switch\]\$Debug\s*,?\s*$') {
    Add-Failure 'C7' "preflight.ps1 redeclares the built-in -Debug common parameter, causing ParameterNameAlreadyExistsForCommand."
}
if ($preflightDbg -notmatch 'Start-Transcript -Path \$debugLogPath') {
    Add-Failure 'C7' "preflight.ps1 -Debug does not start the console transcript (Start-Transcript debugLogPath)."
}

# --- C8: preflight invocation must bind and reach its self-test -------------
# CmdletBinding automatically supplies the common -Debug switch. A duplicate
# explicit declaration fails during parameter metadata construction, before any
# UAC or self-test logic runs. Exercise the actual child invocation so this
# contract catches that runtime-only failure rather than just checking text.
$preflightPath = Join-Path $repoRoot 'preflight.ps1'
$psHost = $null
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    $psHost = Join-Path $PSHOME 'powershell.exe'
} else {
    $psHost = (Get-Command pwsh -ErrorAction Stop).Source
}
$preflightOutput = & $psHost -NoProfile -File $preflightPath -SelfTest 2>&1
$preflightRc = $LASTEXITCODE
if ($preflightRc -ne 0 -or ($preflightOutput -notmatch 'SELFTEST OK')) {
    Add-Failure 'C8' ("preflight.ps1 -SelfTest did not execute successfully (exit {0}). Output: {1}" -f $preflightRc, ($preflightOutput -join ' | '))
}

# --- C9: preflight without -Debug must not read an unbound variable ---------
# The common -Debug parameter is present in PSBoundParameters only when passed;
# StrictMode must therefore not evaluate a bare $Debug variable on a normal run.
$debugProbeRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('rit-scc-preflight-debug-' + [guid]::NewGuid().ToString('N'))
try {
    $null = New-Item -ItemType Directory -Path $debugProbeRoot -Force
    $toolStub = Join-Path $debugProbeRoot 'toolpack-stub.ps1'
    @'
param([switch]$Verify, [switch]$Quiet)
exit 0
'@ | Set-Content -Path $toolStub -Encoding ASCII
    $probeRunRoot = Join-Path $debugProbeRoot 'run'
    $probeOutput = & $psHost -NoProfile -File $preflightPath -np -Force -MinFreeGB 0 -WorkingRoot $probeRunRoot -ToolPackPath $toolStub 2>&1
    $probeRc = $LASTEXITCODE
    if ($probeRc -ne 0 -and ($probeOutput -match '\$Debug.*has not been set')) {
        Add-Failure 'C9' ("preflight.ps1 normal run reads unbound `$Debug under StrictMode (exit {0})." -f $probeRc)
    } elseif ($probeRc -eq 1 -and ($probeOutput -match 'FAIL: Not running elevated')) {
        Write-Host 'SKIP: C9 full preflight success requires an elevated test host (binding and Debug guard reached).'
    } elseif ($probeRc -ne 0) {
        Add-Failure 'C9' ("preflight.ps1 safe no- Debug probe failed for another reason (exit {0}). Output: {1}" -f $probeRc, ($probeOutput -join ' | '))
    }
} catch {
    Add-Failure 'C9' ("preflight.ps1 safe no- Debug probe could not run: {0}" -f $_.Exception.Message)
} finally {
    Remove-Item -LiteralPath $debugProbeRoot -Recurse -Force -ErrorAction SilentlyContinue
}

# --- C10: uploader receives the HTML report path (MicroBin paste link) -------
# After a successful MicroBin upload the paste URL is appended to the run's
# generated HTML report, so both callers must pass the report path to
# Submit-ConnectWiseReport.ps1 (-ReportHtml). A caller that drops it would
# silently produce a report without the paste link.
if ($startHereBat -notmatch '(?i)-ReportHtml[^\r\n]*report\.html') {
    Add-Failure 'C10' "START-HERE.bat Step 9 does not pass the current-run report path to the uploader (-ReportHtml)."
}
if ($cleanup -notmatch "'-ReportHtml', \[string\]\`$reportHtml") {
    Add-Failure 'C10' "sc-cleanup.ps1 Stage 9 does not pass the report HTML path to the uploader (-ReportHtml)."
}

# --- C11: transcript log copy lands in the run folder ------------------------
# Owner directive 2026-09-06: the detect-remote-access console transcript
# (Desktop\detect-remote-access_<stamp>.log) must also be copied into the
# C:\RIT-SCC run root. Both callers pass the run root via -TranscriptCopyDir,
# and detect-remote-access.ps1 performs the copy after stopping the
# transcript, preserving the Desktop original.
$detect = Read-AsciiText (Join-Path $repoRoot 'detect-remote-access.ps1')
if ($detect -notmatch '\[string\]\$TranscriptCopyDir') {
    Add-Failure 'C11' "detect-remote-access.ps1 does not declare -TranscriptCopyDir."
}
if ($detect -notmatch 'Copy-Item -LiteralPath \$transcriptPath') {
    Add-Failure 'C11' "detect-remote-access.ps1 never copies the transcript file (Copy-Item transcriptPath)."
}
if ($detect -notmatch 'Preserve a copy of the console transcript') {
    Add-Failure 'C11' "detect-remote-access.ps1 lost the transcript copy step marker."
}
if ($startHereBat -notmatch '-TranscriptCopyDir "!SCC_RUN_ROOT!"') {
    Add-Failure 'C11' "START-HERE.bat Step 4 does not pass the C:\RIT-SCC run root to detect-remote-access.ps1 (-TranscriptCopyDir)."
}
if ($cleanup -notmatch "'-TranscriptCopyDir', \`$WorkDir") {
    Add-Failure 'C11' "sc-cleanup.ps1 Stage 2 does not pass the run root to detect-remote-access.ps1 (-TranscriptCopyDir WorkDir)."
}

# --- C12: report.html copy lands on the current user's Desktop ----------------
# Owner directive 2026-09-06: besides opening the report, a run must also leave
# a copy of report.html on the Desktop (hand-off copy). The run-root original
# stays; both callers resolve the real Desktop folder and copy, and report a
# failed copy visibly instead of swallowing it.
if ($startHereBat -notmatch "GetFolderPath\('Desktop'\)") {
    Add-Failure 'C12' "START-HERE.bat Step 9 does not resolve the current user's Desktop folder for the report copy."
}
# The copy itself (readable name, Desktop + C:\RIT-SCC\Reports backup) lives in ONE place,
# tools\ReportCopies.psm1; no launcher copies report.html on its own.
$reportCopies = Get-Content -Raw -LiteralPath (Join-Path $repoRoot 'tools\ReportCopies.psm1')
if ($reportCopies -notmatch '\[i\] Report copy on Desktop' -or $reportCopies -notmatch '\[i\] Report backup') {
    Add-Failure 'C12' "tools\ReportCopies.psm1 does not report the Desktop copy and the backup copy."
}
if (([regex]::Matches($startHereBat, 'Publish-SccReportCopies')).Count -ne 2) {
    Add-Failure 'C12' "START-HERE.bat must publish the report copies through tools\ReportCopies.psm1 in Step 9 and after the Online share."
}
if ($cleanup -notmatch 'Publish-SccReportCopies') {
    Add-Failure 'C12' "sc-cleanup.ps1 Stage 9 does not publish the report copies through tools\ReportCopies.psm1."
}
foreach ($src in @($startHereBat, $cleanup, (Get-Content -Raw -LiteralPath (Join-Path $repoRoot 'gui\Gui.Core.psm1')))) {
    if ($src -match "Copy-Item[^\r\n]*report\.html") {
        Add-Failure 'C12' "A launcher copies report.html itself; that overwrites the previous run's copy. Use Publish-SccReportCopies."
    }
}
if ($startHereBat -notmatch '\[WARN\] Could not copy report\.html to the current user') {
    Add-Failure 'C12' "START-HERE.bat Step 9 does not fail visibly when the Desktop report copy fails."
}
if ($cleanup -notmatch "GetFolderPath\('Desktop'\)") {
    Add-Failure 'C12' "sc-cleanup.ps1 Stage 9 does not resolve the current user's Desktop folder for the report copy."
}
if ($cleanup -notmatch 'Report copy placed on the Desktop') {
    Add-Failure 'C12' "sc-cleanup.ps1 Stage 9 does not report the Desktop report copy."
}
if ($cleanup -notmatch 'Could not copy report\.html to the Desktop') {
    Add-Failure 'C12' "sc-cleanup.ps1 Stage 9 does not fail visibly when the Desktop report copy fails."
}

# --- C13: keep the computer and display awake only for the guided runner -------
# The monitor must own no machine-wide configuration. It requests execution
# state only from a hidden helper process, watches the isolated runner cmd.exe,
# and clears its request when that process exits.
$keepAwakePath = Join-Path $repoRoot 'tools\Keep-Awake.ps1'
if (-not (Test-Path -LiteralPath $keepAwakePath)) {
    Add-Failure 'C13' 'tools\Keep-Awake.ps1 is missing.'
} else {
    $keepAwake = Read-AsciiText $keepAwakePath
    $flagValues = @{
        ES_CONTINUOUS = '0x80000000u'
        ES_SYSTEM_REQUIRED = '0x00000001u'
        ES_DISPLAY_REQUIRED = '0x00000002u'
    }
    foreach ($flag in @('ES_CONTINUOUS', 'ES_SYSTEM_REQUIRED', 'ES_DISPLAY_REQUIRED')) {
        if ($keepAwake -notmatch ($flag + '\s*=\s*' + [regex]::Escape($flagValues[$flag]))) {
            Add-Failure 'C13' ("Keep-Awake.ps1 assigns the wrong native value to {0}." -f $flag)
        }
    }
    if ($keepAwake -notmatch 'SetThreadExecutionState') {
        Add-Failure 'C13' 'Keep-Awake.ps1 does not call SetThreadExecutionState.'
    }
    if ($keepAwake -notmatch 'Win32_Process' -or $keepAwake -notmatch 'ParentProcessId') {
        Add-Failure 'C13' 'Keep-Awake.ps1 does not identify its parent runner process.'
    }
    if ($keepAwake -notmatch '(?is)finally\s*\{.*?ES_CONTINUOUS') {
        Add-Failure 'C13' 'Keep-Awake.ps1 does not clear the execution-state request in finally.'
    }
    if ($keepAwake -match '(?i)Caffeine|powercfg(?:\.exe)?|reg(?:\.exe)?\s+add|Set-ItemProperty|New-ItemProperty') {
        Add-Failure 'C13' 'Keep-Awake.ps1 changes machine configuration or uses an external keep-awake tool.'
    }
}
$keepAwakeLaunch = [regex]::Match($startHereBat, '(?im)^.*Keep-Awake\.ps1.*$')
if (-not $keepAwakeLaunch.Success -or $keepAwakeLaunch.Value -notmatch 'start "" powershell\.exe' -or $keepAwakeLaunch.Value -notmatch '-WindowStyle Hidden') {
    Add-Failure 'C13' 'START-HERE.bat does not launch the keep-awake helper as a hidden, detached PowerShell process.'
}
$elevationFinishedAt = $startHereBat.IndexOf('set "SCC_SELF="')
$keepAwakeStartedAt = $startHereBat.IndexOf('Keep-Awake.ps1')
if ($elevationFinishedAt -lt 0 -or $keepAwakeStartedAt -lt $elevationFinishedAt) {
    Add-Failure 'C13' 'START-HERE.bat must start the helper only after the UAC/elevation branch completes.'
}
if ($startHereBat -notmatch '(?i)SCC_RUNNER_CHILD' -or $startHereBat -notmatch '(?i)cmd\.exe /d /s /c') {
    Add-Failure 'C13' 'START-HERE.bat does not isolate its run in a dedicated cmd.exe process for reliable helper cleanup.'
}
$bundleBuilder = Read-AsciiText (Join-Path $repoRoot 'make-deploy-bundle.sh')
if ($bundleBuilder -notmatch 'Keep-Awake\.ps1') {
    Add-Failure 'C13' 'make-deploy-bundle.sh does not include Keep-Awake.ps1 in deploy ZIPs.'
}

# --- C14: require confirmation before starting while on battery ----------------
# The guided launcher must detect known AC-offline state after UAC and stop
# before the keep-awake helper, run-root creation, or any cleanup stage unless
# the technician explicitly confirms. The popup defaults to cancellation.
$confirmBatteryPath = Join-Path $repoRoot 'tools\Confirm-OnBattery.ps1'
if (-not (Test-Path -LiteralPath $confirmBatteryPath)) {
    Add-Failure 'C14' 'tools\Confirm-OnBattery.ps1 is missing.'
} else {
    $confirmBattery = Read-AsciiText $confirmBatteryPath
    if ($confirmBattery -notmatch 'GetSystemPowerStatus' -or $confirmBattery -notmatch 'ACLineStatus') {
        Add-Failure 'C14' 'Confirm-OnBattery.ps1 does not read the Windows AC-line status.'
    }
    if ($confirmBattery -notmatch 'ACLineStatus\s*-eq\s*0') {
        Add-Failure 'C14' 'Confirm-OnBattery.ps1 does not identify the disconnected-AC state.'
    }
    if ($confirmBattery -notmatch 'ShowDialog\(' -or $confirmBattery -notmatch 'Confirm and continue' -or $confirmBattery -notmatch 'Cancel') {
        Add-Failure 'C14' 'Confirm-OnBattery.ps1 does not show a modal confirm/cancel warning.'
    }
    if ($confirmBattery -notmatch 'CancelButton' -or $confirmBattery -notmatch 'DialogResult.*Cancel') {
        Add-Failure 'C14' 'Confirm-OnBattery.ps1 does not make cancellation the default/safe dialog outcome.'
    }
    if ($confirmBattery -notmatch 'SelfTest') {
        Add-Failure 'C14' 'Confirm-OnBattery.ps1 is missing its non-interactive classifier self-test.'
    }
}
$confirmBatteryAt = $startHereBat.IndexOf('Confirm-OnBattery.ps1')
$confirmBatteryFailAt = $startHereBat.IndexOf('if errorlevel 1 goto :battery_not_confirmed')
$keepAwakeStartedAt = $startHereBat.IndexOf('Keep-Awake.ps1')
$runRootCreatedAt = $startHereBat.IndexOf('SCC_RUN_ROOT=%%R')
if ($confirmBatteryAt -lt 0 -or $confirmBatteryFailAt -lt $confirmBatteryAt -or $keepAwakeStartedAt -lt $confirmBatteryFailAt -or $runRootCreatedAt -lt $confirmBatteryFailAt) {
    Add-Failure 'C14' 'START-HERE.bat must abort on missing confirmation before keep-awake startup and run setup.'
}
if ($confirmBatteryAt -lt $elevationFinishedAt) {
    Add-Failure 'C14' 'START-HERE.bat must check battery state after UAC elevation.'
}
$bundleBuilder = Read-AsciiText (Join-Path $repoRoot 'make-deploy-bundle.sh')
if ($bundleBuilder -notmatch 'Confirm-OnBattery\.ps1') {
    Add-Failure 'C14' 'make-deploy-bundle.sh does not include Confirm-OnBattery.ps1 in deploy ZIPs.'
}
$toolsIgnore = Read-AsciiText (Join-Path $repoRoot 'tools\.gitignore')
if ($toolsIgnore -notmatch '(?m)^!Confirm-OnBattery\.ps1\r?$') {
    Add-Failure 'C14' 'tools/.gitignore does not permit tracking Confirm-OnBattery.ps1.'
}

if ($failures.Count -gt 0) {
    Write-Host ""
    Write-Host ("FAIL: {0} contract violation(s):" -f $failures.Count) -ForegroundColor Red
    foreach ($f in $failures) { Write-Host ("  " + $f) -ForegroundColor Red }
    exit 1
}

Write-Host "PASS: all pipeline-launcher contracts hold."
exit 0
