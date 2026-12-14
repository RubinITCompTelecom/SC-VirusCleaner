# test_report_copies.ps1 - tools\ReportCopies.psm1: readable report names, the Desktop
# copy and the Reports backup across several runs.
#
# Works on throwaway folders under TEMP only. No admin needed.
# PowerShell 5.1 compatible. Pure ASCII, no BOM.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $repoRoot 'tools\ReportCopies.psm1') -Force

$failures = @()
function Check {
    param([string]$Name, [bool]$Condition, [string]$Details)
    if ($Condition) { Write-Host ("PASS  " + $Name) }
    else {
        $message = "FAIL  " + $Name
        if ($Details) { $message += " - " + $Details }
        Write-Host $message
        $script:failures += $message
    }
}

$work = Join-Path ([IO.Path]::GetTempPath()) ('rit-scc-report-copies-' + [guid]::NewGuid().ToString('N'))
$rit = Join-Path $work 'RIT-SCC'
$desktop = Join-Path $work 'Desktop'
$null = New-Item -ItemType Directory -Path $rit, $desktop -Force

function New-Run {
    param([string]$Leaf, [datetime]$Started, [string]$Text)
    $run = Join-Path $rit $Leaf
    $null = New-Item -ItemType Directory -Path $run -Force
    (Get-Item -LiteralPath $run).CreationTime = $Started
    [IO.File]::WriteAllText((Join-Path $run 'report.html'), $Text)
    return $run
}

try {
    $run1 = New-Run 'PC1-aaaa' ([datetime]'2026-12-14 15:30:07') 'run one'
    $run2 = New-Run 'PC1-bbbb' ([datetime]'2026-12-15 09:02:44') 'run two'

    # --- names -------------------------------------------------------------
    $n1 = Get-SccReportCopyName -ReportPath (Join-Path $run1 'report.html') -ComputerName 'PC1'
    Check 'name carries the PC and the run start time' ($n1 -ceq 'SC-VirusCleaner report - PC1 - 2026-12-14 15.30.07.html') $n1
    Check 'the same report always gets the same name' ($n1 -ceq (Get-SccReportCopyName -ReportPath (Join-Path $run1 'report.html') -ComputerName 'PC1'))

    $attempt = Join-Path $run1 'after-scans-2'
    $null = New-Item -ItemType Directory -Path $attempt -Force
    (Get-Item -LiteralPath $attempt).CreationTime = [datetime]'2026-12-16 11:00:00'
    $online = Join-Path $run1 'report-after-scans-2.html'
    [IO.File]::WriteAllText($online, 'run one after scans')
    $nOnline = Get-SccReportCopyName -ReportPath $online -ComputerName 'PC1'
    Check 'an Online report is named after its own attempt' ($nOnline -ceq 'SC-VirusCleaner report - PC1 - 2026-12-16 11.00.00 - after scans 2.html') $nOnline

    # --- several runs: nothing is overwritten -------------------------------
    $c1 = Publish-SccReportCopies -ReportPath (Join-Path $run1 'report.html') -DesktopDir $desktop -ComputerName 'PC1' 6>$null
    $c2 = Publish-SccReportCopies -ReportPath (Join-Path $run2 'report.html') -DesktopDir $desktop -ComputerName 'PC1' 6>$null
    $c3 = Publish-SccReportCopies -ReportPath $online -DesktopDir $desktop -ComputerName 'PC1' 6>$null
    $archive = Join-Path $rit 'Reports'
    Check 'the backup folder sits beside the run folders' ((Split-Path -Parent $c1.ArchiveCopy) -ieq $archive) $c1.ArchiveCopy
    Check 'three reports leave three Desktop copies' (@(Get-ChildItem -LiteralPath $desktop -File).Count -eq 3)
    Check 'three reports leave three backup copies' (@(Get-ChildItem -LiteralPath $archive -File).Count -eq 3)
    Check 'the first run is still there after the second' ([IO.File]::ReadAllText($c1.DesktopCopy) -ceq 'run one' -and [IO.File]::ReadAllText($c1.ArchiveCopy) -ceq 'run one')
    Check 'the second run has its own copies' ([IO.File]::ReadAllText($c2.DesktopCopy) -ceq 'run two' -and [IO.File]::ReadAllText($c2.ArchiveCopy) -ceq 'run two')
    Check 'no copy is called report.html' (-not (Test-Path -LiteralPath (Join-Path $desktop 'report.html')))
    Check 'the run folder report is untouched' ([IO.File]::ReadAllText((Join-Path $run1 'report.html')) -ceq 'run one')

    # --- publishing the same report again replaces only its own copies -------
    [IO.File]::WriteAllText((Join-Path $run2 'report.html'), 'run two with paste link')
    $c2b = Publish-SccReportCopies -ReportPath (Join-Path $run2 'report.html') -DesktopDir $desktop -ComputerName 'PC1' 6>$null
    Check 'a refreshed report keeps its name' ($c2b.Name -ceq $c2.Name)
    Check 'a refreshed report replaces its own copies' ([IO.File]::ReadAllText($c2b.DesktopCopy) -ceq 'run two with paste link' -and [IO.File]::ReadAllText($c2b.ArchiveCopy) -ceq 'run two with paste link')
    Check 'a refresh adds no extra files' (@(Get-ChildItem -LiteralPath $desktop -File).Count -eq 3 -and @(Get-ChildItem -LiteralPath $archive -File).Count -eq 3)
    Check 'a refresh leaves the other runs alone' ([IO.File]::ReadAllText($c1.ArchiveCopy) -ceq 'run one')

    # --- one failing copy is loud and does not stop the other ----------------
    $blocker = Join-Path $work 'not-a-folder'
    Set-Content -LiteralPath $blocker -Value 'x' -Encoding ASCII
    $run3 = New-Run 'PC1-cccc' ([datetime]'2026-12-17 08:00:00') 'run three'
    $threw = ''
    try { $null = Publish-SccReportCopies -ReportPath (Join-Path $run3 'report.html') -DesktopDir $blocker -ComputerName 'PC1' 6>$null } catch { $threw = $_.Exception.Message }
    Check 'a failed Desktop copy is reported' ($threw -match 'Desktop copy failed') $threw
    Check 'the backup is still written when the Desktop copy fails' (Test-Path -LiteralPath (Join-Path $archive 'SC-VirusCleaner report - PC1 - 2026-12-17 08.00.00.html'))

    $threw = ''
    try { $null = Publish-SccReportCopies -ReportPath (Join-Path $run3 'report.html') -DesktopDir $desktop -ArchiveDir $blocker -ComputerName 'PC1' 6>$null } catch { $threw = $_.Exception.Message }
    Check 'a failed backup copy is reported' ($threw -match 'Backup copy failed') $threw
    Check 'the Desktop copy is still written when the backup fails' (Test-Path -LiteralPath (Join-Path $desktop 'SC-VirusCleaner report - PC1 - 2026-12-17 08.00.00.html'))

    $threw = ''
    try { $null = Publish-SccReportCopies -ReportPath (Join-Path $work 'missing.html') -DesktopDir $desktop 6>$null } catch { $threw = $_.Exception.Message }
    Check 'a missing report is an error' ($threw -match 'Report not found') $threw

    # --- never write through a junction ---------------------------------------
    $target = Join-Path $work 'junction-target'
    $link = Join-Path $work 'junction-archive'
    $null = New-Item -ItemType Directory -Path $target -Force
    $null = & cmd.exe /d /c mklink /J "$link" "$target" 2>&1
    if (Test-Path -LiteralPath $link) {
        $threw = ''
        try { $null = Publish-SccReportCopies -ReportPath (Join-Path $run3 'report.html') -DesktopDir $desktop -ArchiveDir $link -ComputerName 'PC1' 6>$null } catch { $threw = $_.Exception.Message }
        Check 'a junction as the backup folder is refused' ($threw -match 'junction or symlink') $threw
        Check 'nothing was written through the junction' (@(Get-ChildItem -LiteralPath $target -Force).Count -eq 0)
        & cmd.exe /d /c rmdir "$link" | Out-Null
    } else {
        Write-Host 'SKIP  junction check (could not create a junction here)'
    }
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failures.Count -gt 0) {
    Write-Host ("$($failures.Count) report-copies test(s) failed")
    exit 1
}
Write-Host 'ALL REPORT-COPIES TESTS PASSED'
exit 0
