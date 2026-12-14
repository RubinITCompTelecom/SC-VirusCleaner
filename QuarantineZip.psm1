#Requires -Version 5.1
<#
.SYNOPSIS
  Packs a quarantine folder into a zip and removes the loose copies only after the zip is proven.

.DESCRIPTION
  Used by remove-screenconnect.ps1 (quarantine\) and Persistence.Removal.psm1 (persistence\quarantine\)
  at the END of a removal, after every move has been verified. Quarantined files are kept, in the zip:
  the content is never lost, only the loose runnable copies go.

  Order, and what makes it safe:
    1. Every file under the folder is hashed (SHA-256). A reparse point anywhere = stop, nothing touched.
    2. The zip is written as <name>.partial, closed, opened again and every entry is hashed and its
       length compared with the file it came from. Any difference = the partial is removed, the loose
       files stay where they are, Status Failed.
    3. Only then is the zip given its final name (quarantine.zip, or quarantine-2.zip, -3, ... when an
       earlier pass already made one; an existing zip is never changed or overwritten).
    4. Each loose file is hashed once more and removed only if it still matches its verified entry. A
       file that changed is left in place and listed in LeftLoose.
    5. Folders left empty are removed (never the quarantine folder itself).

  Entry names are the paths under the quarantine folder, so a manifest path such as
  quarantine\<instance>\ScreenConnect Client (abc)\ScreenConnect.ClientService.exe is the entry
  <instance>/ScreenConnect Client (abc)/ScreenConnect.ClientService.exe in the zip.

  Pure ASCII, Windows PowerShell 5.1 compatible.
#>

Set-StrictMode -Version 2.0

function Get-SccQzFileSha256 {
    param([Parameter(Mandatory = $true)][string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
        try { return ([BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '') } finally { $fs.Dispose() }
    } finally { $sha.Dispose() }
}

function Get-SccQzStreamSha256 {
    param([Parameter(Mandatory = $true)][System.IO.Stream]$Stream)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Stream)) -replace '-', '') } finally { $sha.Dispose() }
}

function Test-SccQzZipName {
    # Our own zips (quarantine.zip, quarantine-2.zip, ...) and a left-over .partial, at the folder's top level.
    param([string]$Name, [string]$BaseName)
    return ($Name -match ('^' + [regex]::Escape($BaseName) + '(-\d+)?\.zip(\.partial)?$'))
}

function Compress-SccQuarantine {
    <#
    .OUTPUTS
      [pscustomobject] Status (Zipped | Empty | Failed), ZipPath, ZipSha256, FileCount, Bytes,
      RemovedCount, LeftLoose (paths), Entries (Entry, Original, Sha256, Length), Error.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$QuarantineDir,
        [string]$BaseName = 'quarantine'
    )
    $result = [ordered]@{
        Status = 'Failed'; ZipPath = $null; ZipSha256 = $null; FileCount = 0; Bytes = [int64]0
        RemovedCount = 0; LeftLoose = @(); Entries = @(); Error = $null
    }
    $partial = $null
    try {
        if ($BaseName -notmatch '^[A-Za-z0-9._-]+$') { throw "Invalid zip base name: $BaseName" }
        $root = [System.IO.Path]::GetFullPath($QuarantineDir).TrimEnd('\')
        if (-not (Test-Path -LiteralPath $root -PathType Container)) { $result.Status = 'Empty'; return [pscustomobject]$result }
        $rootItem = Get-Item -LiteralPath $root -Force -ErrorAction Stop
        if (($rootItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Quarantine folder is a reparse point: $root" }
        $rootPrefix = $root + '\'

        # 1. Inventory. A junction or symlink anywhere below = stop before anything is written.
        $files = New-Object System.Collections.ArrayList
        $dirs = New-Object System.Collections.ArrayList
        foreach ($item in @(Get-ChildItem -LiteralPath $root -Recurse -Force -ErrorAction Stop)) {
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Reparse point in quarantine, not zipped: $($item.FullName)" }
            $full = [System.IO.Path]::GetFullPath($item.FullName)
            if (-not $full.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) { throw "Item outside the quarantine folder: $full" }
            if ($item.PSIsContainer) { [void]$dirs.Add($full); continue }
            if ((Split-Path -Parent $full) -ieq $root -and (Test-SccQzZipName -Name $item.Name -BaseName $BaseName)) { continue }
            [void]$files.Add($item)
        }
        if ($files.Count -eq 0) { $result.Status = 'Empty'; return [pscustomobject]$result }

        # 2. Final name: never reuse or overwrite an existing zip.
        $zipPath = Join-Path $root ($BaseName + '.zip')
        $n = 2
        while ((Test-Path -LiteralPath $zipPath) -or (Test-Path -LiteralPath ($zipPath + '.partial'))) {
            if ($n -gt 999) { throw 'Too many quarantine zips in this folder.' }
            $zipPath = Join-Path $root ($BaseName + '-' + $n + '.zip'); $n++
        }
        $partial = $zipPath + '.partial'

        Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop
        $records = New-Object System.Collections.ArrayList
        $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        $zfs = New-Object System.IO.FileStream($partial, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        try {
            $zip = New-Object System.IO.Compression.ZipArchive($zfs, [System.IO.Compression.ZipArchiveMode]::Create, $true)
            try {
                foreach ($f in $files) {
                    $full = [System.IO.Path]::GetFullPath($f.FullName)
                    $entryName = $full.Substring($rootPrefix.Length).Replace('\', '/')
                    if (-not $seen.Add($entryName)) { throw "Duplicate zip entry name: $entryName" }
                    $hash = Get-SccQzFileSha256 -Path $full
                    $entry = $zip.CreateEntry($entryName, [System.IO.Compression.CompressionLevel]::Optimal)
                    try { $entry.LastWriteTime = New-Object System.DateTimeOffset($f.LastWriteTime) } catch { }
                    $src = New-Object System.IO.FileStream($full, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
                    try {
                        $dst = $entry.Open()
                        try { $src.CopyTo($dst) } finally { $dst.Dispose() }
                    } finally { $src.Dispose() }
                    [void]$records.Add([pscustomobject]@{ Entry = $entryName; Original = $full; Sha256 = $hash; Length = [int64]$f.Length })
                }
            } finally { $zip.Dispose() }
            $zfs.Flush($true)
        } finally { $zfs.Dispose() }

        # 3. Prove the zip: open it again, every entry present, same length, same SHA-256, nothing extra.
        $rfs = New-Object System.IO.FileStream($partial, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
        try {
            $rzip = New-Object System.IO.Compression.ZipArchive($rfs, [System.IO.Compression.ZipArchiveMode]::Read, $false)
            try {
                if ($rzip.Entries.Count -ne $records.Count) { throw ('Zip has ' + $rzip.Entries.Count + ' entries, expected ' + $records.Count) }
                foreach ($r in $records) {
                    $e = $rzip.GetEntry($r.Entry)
                    if ($null -eq $e) { throw "Zip entry missing: $($r.Entry)" }
                    if ([int64]$e.Length -ne $r.Length) { throw "Zip entry length differs: $($r.Entry)" }
                    $es = $e.Open()
                    try { $eh = Get-SccQzStreamSha256 -Stream $es } finally { $es.Dispose() }
                    if ($eh -cne $r.Sha256) { throw "Zip entry hash differs: $($r.Entry)" }
                }
            } finally { $rzip.Dispose() }
        } finally { $rfs.Dispose() }

        [System.IO.File]::Move($partial, $zipPath)
        $partial = $null
        $result.ZipPath = $zipPath
        $result.ZipSha256 = Get-SccQzFileSha256 -Path $zipPath
        $result.FileCount = $records.Count
        $result.Bytes = [int64](($records | Measure-Object -Property Length -Sum).Sum)
        $result.Entries = @($records.ToArray())

        # 4. Remove a loose copy only while it still matches its verified entry.
        $left = New-Object System.Collections.ArrayList
        foreach ($r in $records) {
            try {
                $info = New-Object System.IO.FileInfo($r.Original)
                if (($info.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'became a reparse point' }
                if ((Get-SccQzFileSha256 -Path $r.Original) -cne $r.Sha256) { throw 'changed after it was zipped' }
                if ($info.IsReadOnly) { $info.IsReadOnly = $false }
                [System.IO.File]::Delete($r.Original)
                $result.RemovedCount++
            } catch {
                [void]$left.Add($r.Original + ' (' + $_.Exception.Message + ')')
            }
        }
        $result.LeftLoose = @($left.ToArray())

        # 5. Folders the move created and the zip emptied. Deepest first; the quarantine folder itself stays.
        foreach ($d in @($dirs | Sort-Object { $_.Length } -Descending)) {
            try {
                if (-not $d.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) { continue }
                $di = New-Object System.IO.DirectoryInfo($d)
                if (-not $di.Exists -or (($di.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) { continue }
                if (@($di.GetFileSystemInfos()).Count -eq 0) { $di.Delete($false) }
            } catch { }
        }

        $result.Status = 'Zipped'
        if ($left.Count -gt 0) { $result.Error = ($left.Count.ToString() + ' loose file(s) were kept: ' + ($left -join '; ')) }
    } catch {
        $result.Status = 'Failed'
        $result.Error = $_.Exception.Message
        # Only our own unfinished zip is removed; the loose quarantined files are untouched.
        if ($partial -and (Test-Path -LiteralPath $partial)) { try { [System.IO.File]::Delete($partial) } catch { } }
    }
    return [pscustomobject]$result
}

Export-ModuleMember -Function Compress-SccQuarantine
