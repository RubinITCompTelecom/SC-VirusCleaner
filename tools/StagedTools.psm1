# StagedTools.psm1 - carry the tools Part 1 (Stage tools) already downloaded
# from an older copy of SC-VirusCleaner into a newer one, so an update does
# not have to download them again (and Part 2 still works offline).
#
# What is carried (and nothing else):
#   tools\<Autoruns|Sigcheck|ProcessMonitor|TCPView>\<files listed in tools\manifest.json>
#   tools\AV\KVRT.exe, tools\AV\esetonlinescanner.exe
# A file is copied only when the source is a plain local file (no link or
# junction on the path), its size and SHA-256 match what the older copy's
# manifest recorded (Sysinternals) and it has a VALID Authenticode signature
# from the expected vendor. A copy is re-hashed after it lands. A tool that
# is already valid in the target is never replaced. Anything that does not
# pass is simply left out, so the normal download fetches it.
#
# Pure ASCII, Windows PowerShell 5.1 compatible.

$script:SysinternalsTools = @('Autoruns', 'Sigcheck', 'ProcessMonitor', 'TCPView')
$script:AvTools = @(
    @{ Name = 'KVRT.exe'; Vendor = '^(Z?AO\s+)?Kaspersky(\s|$)' }
    @{ Name = 'esetonlinescanner.exe'; Vendor = '^ESET(\s|,|$)' }
)
$script:MicrosoftSigner = '^Microsoft Corporation$'
$script:MinAvBytes = 1MB

function Get-StagedSignerOrganization {
    # First O= attribute of a certificate subject, honouring quoted values.
    param([string]$Subject)
    if ([string]::IsNullOrWhiteSpace($Subject)) { return $null }
    $parts = New-Object System.Collections.ArrayList
    $sb = New-Object System.Text.StringBuilder
    $inQuote = $false
    for ($i = 0; $i -lt $Subject.Length; $i++) {
        $ch = $Subject[$i]
        if ($ch -eq '"') {
            if ($inQuote -and ($i + 1) -lt $Subject.Length -and $Subject[$i + 1] -eq '"') { [void]$sb.Append('"'); $i++; continue }
            $inQuote = -not $inQuote; continue
        }
        if ($ch -eq ',' -and -not $inQuote) { [void]$parts.Add($sb.ToString()); [void]$sb.Clear(); continue }
        [void]$sb.Append($ch)
    }
    [void]$parts.Add($sb.ToString())
    foreach ($part in $parts) {
        $m = [regex]::Match($part, '^\s*O\s*=\s*(.*?)\s*$')
        if ($m.Success) { return $m.Groups[1].Value }
    }
    return $null
}

function Test-StagedSignature {
    param([string]$Path, [string]$SignerPattern)
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        if ([string]$sig.Status -ne 'Valid' -or $null -eq $sig.SignerCertificate) { return $false }
        $org = Get-StagedSignerOrganization -Subject ([string]$sig.SignerCertificate.Subject)
        return ($org -and $org -match $SignerPattern)
    } catch { return $false }
}

function Test-StagedPlainPath {
    # True when the file and every folder above it up to $Root exist and none is
    # a reparse point (junction, symbolic link, cloud placeholder).
    param([string]$Path, [string]$Root)
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if ($item.PSIsContainer) { return $false }
        $rootFull = [IO.Path]::GetFullPath($Root).TrimEnd('\')
        $cur = $item
        while ($cur) {
            if ($cur.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
            if ($cur.FullName.TrimEnd('\') -ieq $rootFull) { return $true }
            $cur = if ($cur -is [IO.DirectoryInfo]) { $cur.Parent } else { $cur.Directory }
        }
        return $false
    } catch { return $false }
}

function Get-StagedSha256 {
    param([string]$Path)
    try { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant() } catch { return $null }
}

function Read-StagedManifest {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    try { return (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json) } catch { return $null }
}

function Test-StagedToolEntry {
    # Every file the manifest lists for $Name exists under $ToolsDir\$Name with
    # that size and SHA-256 (optionally also a valid Microsoft signature on exes).
    param([string]$ToolsDir, [string]$Name, $Entry, [switch]$CheckSignature, [string]$Root)
    if ($null -eq $Entry -or -not $Entry.PSObject.Properties['files'] -or $null -eq $Entry.files) { return $false }
    $files = @($Entry.files.PSObject.Properties)
    if ($files.Count -eq 0) { return $false }
    foreach ($f in $files) {
        if ([string]$f.Name -notmatch '^[A-Za-z0-9_.-]+$') { return $false }
        $p = Join-Path (Join-Path $ToolsDir $Name) $f.Name
        if (-not (Test-StagedPlainPath -Path $p -Root $Root)) { return $false }
        if ((Get-Item -LiteralPath $p -Force).Length -ne [int64]$f.Value.size) { return $false }
        if ((Get-StagedSha256 $p) -ne ([string]$f.Value.sha256).ToUpperInvariant()) { return $false }
        if ($CheckSignature -and $f.Name -like '*.exe' -and -not (Test-StagedSignature -Path $p -SignerPattern $script:MicrosoftSigner)) { return $false }
    }
    return $true
}

function Test-StagedAvFile {
    param([string]$Path, [string]$SignerPattern, [string]$Root, [switch]$CheckSignature)
    if (-not (Test-StagedPlainPath -Path $Path -Root $Root)) { return $false }
    if ((Get-Item -LiteralPath $Path -Force).Length -lt $script:MinAvBytes) { return $false }
    if ($CheckSignature) { return (Test-StagedSignature -Path $Path -SignerPattern $SignerPattern) }
    return $true
}

function Copy-StagedFileChecked {
    # Copy to <dest>.carry, re-hash, then move into place. Returns $true on success.
    param([string]$From, [string]$To, [string]$ExpectedHash)
    $tmp = $To + '.carry'
    try {
        $dir = Split-Path -Parent $To
        if (-not (Test-Path -LiteralPath $dir)) { $null = New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop }
        Copy-Item -LiteralPath $From -Destination $tmp -Force -ErrorAction Stop
        if ((Get-StagedSha256 $tmp) -ne $ExpectedHash) { throw 'hash changed while copying' }
        Move-Item -LiteralPath $tmp -Destination $To -Force -ErrorAction Stop
        return $true
    } catch {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
        return $false
    }
}

function Copy-StagedTools {
    <#
      Copies verified staged tools from one SC-VirusCleaner package folder to
      another. -Source and -Target are package "files" folders (the folder
      that holds VERSION and tools\). Returns one result per tool:
      Tool, Status (Copied | AlreadyPresent | NotInSource | Rejected | Failed).
      Never throws.
    #>
    param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Target)
    $results = New-Object System.Collections.ArrayList
    function Add-R { param($Tool, $Status) [void]$results.Add([pscustomobject]@{ Tool = $Tool; Status = $Status }) }
    try {
        $src = [IO.Path]::GetFullPath($Source).TrimEnd('\')
        $dst = [IO.Path]::GetFullPath($Target).TrimEnd('\')
        if ($src -ieq $dst -or -not (Test-Path -LiteralPath (Join-Path $src 'tools') -PathType Container) -or
            -not (Test-Path -LiteralPath $dst -PathType Container)) { return @($results) }
        $srcTools = Join-Path $src 'tools'
        $dstTools = Join-Path $dst 'tools'

        # --- Sysinternals tool pack -----------------------------------------
        $srcManifest = Read-StagedManifest (Join-Path $srcTools 'manifest.json')
        $dstManifestPath = Join-Path $dstTools 'manifest.json'
        $dstManifest = Read-StagedManifest $dstManifestPath
        if ($null -eq $dstManifest) { $dstManifest = New-Object PSObject }
        $manifestChanged = $false
        foreach ($name in $script:SysinternalsTools) {
            $dstEntry = $dstManifest.PSObject.Properties[$name]
            if ($dstEntry -and (Test-StagedToolEntry -ToolsDir $dstTools -Name $name -Entry $dstEntry.Value -Root $dst)) { Add-R $name 'AlreadyPresent'; continue }
            $srcEntry = if ($srcManifest) { $srcManifest.PSObject.Properties[$name] } else { $null }
            if (-not $srcEntry) { Add-R $name 'NotInSource'; continue }
            if (-not (Test-StagedToolEntry -ToolsDir $srcTools -Name $name -Entry $srcEntry.Value -Root $src -CheckSignature)) { Add-R $name 'Rejected'; continue }
            $incoming = Join-Path $dstTools ($name + '.carry-incoming')
            $final = Join-Path $dstTools $name
            $ok = $true
            try {
                if (Test-Path -LiteralPath $incoming) { Remove-Item -LiteralPath $incoming -Recurse -Force -ErrorAction Stop }
                foreach ($f in @($srcEntry.Value.files.PSObject.Properties)) {
                    $from = Join-Path (Join-Path $srcTools $name) $f.Name
                    if (-not (Copy-StagedFileChecked -From $from -To (Join-Path $incoming $f.Name) -ExpectedHash ([string]$f.Value.sha256).ToUpperInvariant())) { $ok = $false; break }
                }
                if ($ok) {
                    if (Test-Path -LiteralPath $final) { Remove-Item -LiteralPath $final -Recurse -Force -ErrorAction Stop }
                    Move-Item -LiteralPath $incoming -Destination $final -Force -ErrorAction Stop
                }
            } catch { $ok = $false }
            if (-not $ok) {
                if (Test-Path -LiteralPath $incoming) { Remove-Item -LiteralPath $incoming -Recurse -Force -ErrorAction SilentlyContinue }
                Add-R $name 'Failed'; continue
            }
            $dstManifest | Add-Member -NotePropertyName $name -NotePropertyValue $srcEntry.Value -Force
            $manifestChanged = $true
            Add-R $name 'Copied'
        }
        if ($manifestChanged) {
            $json = ConvertTo-Json -InputObject $dstManifest -Depth 10
            $tmp = $dstManifestPath + '.carry'
            [IO.File]::WriteAllText($tmp, $json, (New-Object Text.UTF8Encoding($false)))
            Move-Item -LiteralPath $tmp -Destination $dstManifestPath -Force
        }

        # --- AV scanners (KVRT, ESET Online Scanner) -------------------------
        foreach ($av in $script:AvTools) {
            $to = Join-Path (Join-Path $dstTools 'AV') $av.Name
            if ((Test-Path -LiteralPath $to) -and (Test-StagedAvFile -Path $to -SignerPattern $av.Vendor -Root $dst)) { Add-R $av.Name 'AlreadyPresent'; continue }
            $from = Join-Path (Join-Path $srcTools 'AV') $av.Name
            if (-not (Test-Path -LiteralPath $from)) { Add-R $av.Name 'NotInSource'; continue }
            if (-not (Test-StagedAvFile -Path $from -SignerPattern $av.Vendor -Root $src -CheckSignature)) { Add-R $av.Name 'Rejected'; continue }
            $hash = Get-StagedSha256 $from
            if ($hash -and (Copy-StagedFileChecked -From $from -To $to -ExpectedHash $hash)) { Add-R $av.Name 'Copied' } else { Add-R $av.Name 'Failed' }
        }
    } catch {
        Add-R '(carry-over)' ('Failed: ' + $_.Exception.Message)
    }
    return @($results)
}

function Find-SiblingPackageFolders {
    <#
      For a package installed by install-latest.ps1 at
      <Destination>\v<version>\files, returns the "files" folders of the other
      versions installed next to it, newest first. Returns nothing for any other
      layout. Never throws.
    #>
    param([Parameter(Mandatory)][string]$FilesDir)
    try {
        $files = [IO.Path]::GetFullPath($FilesDir).TrimEnd('\')
        $runDir = Split-Path -Parent $files
        $parent = Split-Path -Parent $runDir
        if (-not $parent -or (Split-Path -Leaf $runDir) -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+') { return @() }
        return @(Get-ChildItem -LiteralPath $parent -Directory -Force -ErrorAction Stop |
            Where-Object { $_.Name -match '^v[0-9]+\.[0-9]+\.[0-9]+' -and $_.FullName.TrimEnd('\') -ine $runDir -and
                -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
                (Test-Path -LiteralPath (Join-Path $_.FullName 'files\VERSION') -PathType Leaf) } |
            Sort-Object LastWriteTimeUtc -Descending |
            ForEach-Object { Join-Path $_.FullName 'files' })
    } catch { return @() }
}

function Import-StagedToolsFromSiblings {
    # Fills $FilesDir from the newest sibling version that has the tools.
    # Returns the combined results (Source added). Never throws.
    param([Parameter(Mandatory)][string]$FilesDir)
    $all = New-Object System.Collections.ArrayList
    foreach ($sib in @(Find-SiblingPackageFolders -FilesDir $FilesDir)) {
        foreach ($r in @(Copy-StagedTools -Source $sib -Target $FilesDir)) {
            if ($r.Status -eq 'Copied') { [void]$all.Add([pscustomobject]@{ Tool = $r.Tool; Status = 'Copied'; Source = $sib }) }
        }
    }
    return @($all)
}

Export-ModuleMember -Function Copy-StagedTools, Find-SiblingPackageFolders, Import-StagedToolsFromSiblings
