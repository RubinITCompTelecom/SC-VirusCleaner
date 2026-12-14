<#
  ReportCopies.psm1 - where a finished report is copied to, and what the copies are called.

  The report of a run stays in its run folder (C:\RIT-SCC\<PC>-<id>\report.html, and
  report-after-scans[-N].html for each Online attempt). Those names say nothing, and every run
  uses the same ones. This module is the ONE place that hands a report out under a name a
  person can read, to two places:

      <Desktop>\SC-VirusCleaner report - <PC> - <date> <time>[ - after scans[ N]].html
      C:\RIT-SCC\Reports\<the same name>        (the backup: every report of every run)

  The date and time are when that run (or that Online attempt) STARTED, in local time, taken
  from the folder the report belongs to. So the name is fixed for a given report:

    - another run never overwrites it (a different start time gives a different name), and
    - publishing the same report again (after the share added the paste link) replaces only
      its own two copies.

  The backup folder sits beside the run folders, so it is locked the same way they are
  (C:\RIT-SCC: administrators and SYSTEM write, users read). Nothing is ever deleted here.

  All three launchers (START-HERE.bat, sc-cleanup.ps1, the window) call Publish-SccReportCopies
  and nothing else; none of them builds a name or copies a report itself.

  Windows PowerShell 5.1. Pure ASCII, no BOM.
#>

Set-StrictMode -Version 2.0

function Get-SccReportOwnerFolder {
    # report.html belongs to its run folder; report-<leaf>.html belongs to <run folder>\<leaf>
    # (the Online attempt folder) when that folder exists.
    param([Parameter(Mandatory = $true)][string]$ReportPath)
    $full = [IO.Path]::GetFullPath($ReportPath)
    $runRoot = Split-Path -Parent $full
    $base = [IO.Path]::GetFileNameWithoutExtension($full)
    if ($base -like 'report-?*') {
        $attempt = Join-Path $runRoot $base.Substring(7)
        if (Test-Path -LiteralPath $attempt -PathType Container) { return $attempt }
    }
    return $runRoot
}

function Get-SccReportCopyName {
    <#
      The readable file name for one report, for example
          SC-VirusCleaner report - FRONTDESK-PC - 2026-12-14 15.30.07.html
          SC-VirusCleaner report - FRONTDESK-PC - 2026-12-15 09.02.44 - after scans 2.html
    #>
    param(
        [Parameter(Mandatory = $true)][string]$ReportPath,
        [string]$ComputerName = $env:COMPUTERNAME
    )
    $owner = Get-SccReportOwnerFolder -ReportPath $ReportPath
    $started = (Get-Item -LiteralPath $owner -Force -ErrorAction Stop).CreationTime
    $kind = ''
    $base = [IO.Path]::GetFileNameWithoutExtension($ReportPath)
    if ($base -like 'report-?*') { $kind = ' - ' + ($base.Substring(7) -replace '-', ' ') }
    $pc = $(if ($ComputerName) { $ComputerName } else { 'PC' })
    $name = 'SC-VirusCleaner report - ' + $pc + ' - ' + $started.ToString('yyyy-MM-dd HH.mm.ss') + $kind + '.html'
    foreach ($c in [IO.Path]::GetInvalidFileNameChars()) { $name = $name.Replace([string]$c, '_') }
    return $name
}

function Copy-SccReportTo {
    # One copy. Never writes through a junction or symlink (a normal user could plant one where
    # this elevated tool is about to write).
    param([string]$ReportPath, [string]$Folder, [string]$Name)
    if (-not (Test-Path -LiteralPath $Folder)) { $null = [IO.Directory]::CreateDirectory($Folder) }
    $dir = Get-Item -LiteralPath $Folder -Force -ErrorAction Stop
    if (-not $dir.PSIsContainer) { throw ($Folder + ' is not a folder.') }
    if (($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw ($Folder + ' is a junction or symlink.') }
    $dest = Join-Path $Folder $Name
    if (Test-Path -LiteralPath $dest) {
        $old = Get-Item -LiteralPath $dest -Force -ErrorAction Stop
        if ($old.PSIsContainer -or (($old.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) { throw ($dest + ' is not a plain file.') }
    }
    Copy-Item -LiteralPath $ReportPath -Destination $dest -Force -ErrorAction Stop
    return $dest
}

function Publish-SccReportCopies {
    <#
      Copies one report to the Desktop and to the backup folder under its readable name.
      Both copies are attempted even when one fails. Prints one line per copy, returns the two
      paths, and THROWS at the end when either copy failed (the report in the run folder is
      untouched either way).

      -DesktopDir  the signed-in user's Desktop (the caller resolves it); falls back to
                   %USERPROFILE%\Desktop.
      -ArchiveDir  the backup folder; default <folder holding the run folders>\Reports.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$ReportPath,
        [string]$DesktopDir = '',
        [string]$ArchiveDir = '',
        [string]$ComputerName = $env:COMPUTERNAME
    )
    $ReportPath = [IO.Path]::GetFullPath(($ReportPath -replace '/', '\'))
    if (-not (Test-Path -LiteralPath $ReportPath -PathType Leaf)) { throw ('Report not found: ' + $ReportPath) }
    $name = Get-SccReportCopyName -ReportPath $ReportPath -ComputerName $ComputerName
    if (-not $DesktopDir) { $DesktopDir = Join-Path $env:USERPROFILE 'Desktop' }
    if (-not $ArchiveDir) { $ArchiveDir = Join-Path (Split-Path -Parent (Split-Path -Parent $ReportPath)) 'Reports' }

    $problems = @()
    $desktopCopy = ''
    $archiveCopy = ''
    try {
        $desktopCopy = Copy-SccReportTo -ReportPath $ReportPath -Folder $DesktopDir -Name $name
        Write-Host ('[i] Report copy on Desktop: ' + $desktopCopy)
    } catch { $problems += ('Desktop copy failed: ' + $_.Exception.Message) }
    try {
        $archiveCopy = Copy-SccReportTo -ReportPath $ReportPath -Folder $ArchiveDir -Name $name
        Write-Host ('[i] Report backup (all runs are kept here): ' + $archiveCopy)
    } catch { $problems += ('Backup copy failed: ' + $_.Exception.Message) }

    if ($problems.Count -gt 0) { throw ($problems -join ' ') }
    return [pscustomobject]@{ Name = $name; DesktopCopy = $desktopCopy; ArchiveCopy = $archiveCopy }
}

Export-ModuleMember -Function Get-SccReportCopyName, Publish-SccReportCopies
