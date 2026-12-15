<#
  install-latest.ps1 - one-liner bootstrap for SC-VirusCleaner.

  Downloads the latest GitHub release zip of pupontech/SC-VirusCleaner,
  extracts it to your Desktop\SC-VirusCleaner\<version>\ and launches it:
  START-HERE-GUI.bat (the window) for releases laid out with a files\ folder,
  START-HERE.bat (the console runner) for older releases. Designed to run from a copy-paste one-liner:

      irm https://raw.githubusercontent.com/pupontech/SC-VirusCleaner/main/install-latest.ps1 | iex

  What it does / does not do:
    - It only: queries the GitHub API for the latest release, downloads the
      deploy zip asset, expands it into a versioned folder on your Desktop,
      and starts the launcher (the same file you would double-click after a
      manual download). Nothing outside that folder is touched, and nothing
      from the zip runs except that launcher.
    - When it runs from an installed copy (the window's Get latest version
      button), it copies that copy's already-staged tools (Sysinternals pack,
      KVRT, ESET) into the new version after checking each file's hash and
      signature, so Stage tools does not have to download them again.
    - No admin rights are needed to install. The guided runner elevates
      itself via UAC only when a step actually needs it (preflight/removal).
    - The zip is NOT hash-verified: you are trusting the release assets at
      github.com/pupontech/SC-VirusCleaner/releases. To verify, compare
      the sha256 published in the release notes against the downloaded zip.
      When GitHub exposes an asset digest (newer releases), it is checked
      automatically and a mismatch aborts the install.

  Parameters (useful when running the script directly, not via iex):
    -Destination <path>   install base folder (default: Desktop\SC-VirusCleaner)
    -NoLaunch             do not start the launcher after installing
    -Force                overwrite/re-extract an existing <version> subfolder
                          (without it, a same-version re-run detects the
                          existing install and just launches it)

  PS 5.1 compatible. Pure ASCII, no BOM.
#>
[CmdletBinding()]
param(
    [string]$Destination = '',
    [switch]$NoLaunch,
    [switch]$Force
)

& {
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# Add TLS 1.2 without dropping protocols the caller's session already allows
# (e.g. TLS 1.3), which assigning a static value would silently remove.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Repo = 'pupontech/SC-VirusCleaner'
$DefaultVirusTotalUrl = 'https://www.virustotal.com/gui/file/55143747409e65d201d2a09e90b2a19a6b66ba729a0f79532ae86b6a73395355'
$virusTotalUrl = $DefaultVirusTotalUrl

function Test-SccVirusBlockError {
    param($ErrorRecord)
    if ($null -eq $ErrorRecord) { return $false }
    if (($ErrorRecord -is [System.Management.Automation.ErrorRecord] -and $ErrorRecord.FullyQualifiedErrorId -match 'ScriptContainedMaliciousContent') -or [string]$ErrorRecord -match '(?i)contains a virus|potentially unwanted software|blocked by your antivirus|malicious content and has been blocked') {
        return $true
    }
    $queue = New-Object System.Collections.Generic.Queue[object]
    if ($ErrorRecord -is [System.Management.Automation.ErrorRecord] -and $null -ne $ErrorRecord.Exception) {
        $queue.Enqueue($ErrorRecord.Exception)
    } elseif ($ErrorRecord -is [System.Exception]) {
        $queue.Enqueue($ErrorRecord)
    }
    while ($queue.Count -gt 0) {
        $ex = $queue.Dequeue()
        if ($null -eq $ex) { continue }
        if ($ex.PSObject.Properties['NativeErrorCode'] -and ($ex.NativeErrorCode -eq 225 -or $ex.NativeErrorCode -eq 226)) {
            return $true
        }
        if ($ex.HResult -eq -2147024671 -or $ex.HResult -eq -2147024670) {
            return $true
        }
        if ($ex.Message -match '(?i)contains a virus|potentially unwanted software|blocked by your antivirus|malicious content and has been blocked') {
            return $true
        }
        if ($null -ne $ex.InnerException) { $queue.Enqueue($ex.InnerException) }
        if ($ex -is [System.AggregateException] -and $null -ne $ex.InnerExceptions) {
            foreach ($inner in $ex.InnerExceptions) { $queue.Enqueue($inner) }
        }
    }
    return $false
}

# Two release layouts exist. From 1.8.12-gui-alpha.3 on, the zip holds only
# START-HERE-GUI.bat at the top and everything else (VERSION included) in
# files\. Older releases hold VERSION and START-HERE.bat at the top.
function Get-SccBundle {
    param([string]$Dir)
    $gui = Join-Path $Dir 'START-HERE-GUI.bat'
    $filesVer = Join-Path (Join-Path $Dir 'files') 'VERSION'
    if ((Test-Path -LiteralPath $gui) -and (Test-Path -LiteralPath $filesVer)) {
        return [pscustomobject]@{ VersionFile = $filesVer; Launcher = $gui }
    }
    return [pscustomobject]@{ VersionFile = (Join-Path $Dir 'VERSION'); Launcher = (Join-Path $Dir 'START-HERE.bat') }
}

if (-not $Destination) {
    $desktop = [Environment]::GetFolderPath('Desktop')
    if (-not $desktop) { $desktop = Join-Path $env:USERPROFILE 'Desktop' }
    $Destination = Join-Path $desktop 'SC-VirusCleaner'
}
if (-not $env:TEMP) { $env:TEMP = [System.IO.Path]::GetTempPath() }

try {

Write-Host "== SC-VirusCleaner bootstrap ==" -ForegroundColor Cyan
Write-Host ("  repo:       " + $Repo)
Write-Host ("  install to: " + $Destination)

# 1. Resolve the latest release and its deploy zip asset.
$release = Invoke-RestMethod -Uri ("https://api.github.com/repos/" + $Repo + "/releases/latest") -Headers @{ 'User-Agent' = 'SC-VirusCleaner-bootstrap' } -UseBasicParsing -ErrorAction Stop
if ($release.PSObject.Properties['body'] -and [string]$release.body -match 'https://www\.virustotal\.com/gui/file/[0-9a-fA-F]{64}') {
    $virusTotalUrl = $Matches[0]
}
# Releases up to 1.8.13-beta.5 were named screenconnect-cleanup-v*.zip; prefer the new name.
$asset = @($release.assets | Where-Object { $_.name -like 'SC-VirusCleaner-v*.zip' })[0]
if (-not $asset) { $asset = @($release.assets | Where-Object { $_.name -like 'screenconnect-cleanup-v*.zip' })[0] }
if (-not $asset) { throw ("No deploy zip asset found in release " + $release.tag_name) }
Write-Host ("  release:    " + $release.tag_name + "  (" + $asset.size + " bytes)")

# 2. Same-version fast path: the release tag names the install folder, so an
# existing complete folder means this exact version is already installed.
# Skip the download and launch it - re-extracting would also delete any AV
# scanners the technician already staged into tools\AV inside that folder.
$runDir = Join-Path $Destination $release.tag_name
if (-not $Force -and (Test-Path -LiteralPath $runDir)) {
    $existingVer = $null
    $existingBundle = Get-SccBundle $runDir
    $existingVerFile = $existingBundle.VersionFile
    $existingBat = $existingBundle.Launcher
    try {
        if (Test-Path -LiteralPath $existingVerFile) {
            $existingVer = (Get-Content -LiteralPath $existingVerFile -Raw -ErrorAction Stop).Trim()
        }
    } catch { $existingVer = $null }
    if ($existingVer -eq $release.tag_name.TrimStart('v') -and (Test-Path -LiteralPath $existingBat)) {
        Write-Host ("  already installed and up to date: " + $runDir) -ForegroundColor Green
        Write-Host "  (pass -Force to re-extract a fresh copy)" -ForegroundColor DarkGray
        if ($NoLaunch) {
            Write-Host ("  -NoLaunch given; run " + (Split-Path -Leaf $existingBat) + " from: " + $runDir)
        } else {
            Write-Host ("  launching " + (Split-Path -Leaf $existingBat) + " ...")
            Start-Process -FilePath $existingBat -WorkingDirectory $runDir
        }
        Write-Host "== done ==" -ForegroundColor Cyan
        return
    }
    Write-Host ("  existing folder at " + $runDir + " is incomplete or does not match " + $release.tag_name + " - re-installing.") -ForegroundColor Yellow
    Remove-Item -LiteralPath $runDir -Recurse -Force -ErrorAction Stop
}

# 3. Download the zip (to TEMP so the install folder stays clean).
$zip = Join-Path $env:TEMP $asset.name
Write-Host ("  downloading " + $asset.name + " ...")
Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $zip -UseBasicParsing -ErrorAction Stop

# GitHub publishes a server-computed 'digest' (sha256:<hex>) for release
# assets. Verify it when present; older assets without one fall back to the
# manual release-notes comparison described above.
$assetDigest = $null
if ($asset.PSObject.Properties['digest']) { $assetDigest = [string]$asset.digest }
if ($assetDigest -match '^sha256:([0-9a-fA-F]{64})$') {
    $expectedHash = $Matches[1]
    $actualHash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
    if ($actualHash -ne $expectedHash) {
        Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue
        throw ("Downloaded zip SHA-256 " + $actualHash + " does not match the release digest " + $expectedHash + ". Aborting.")
    }
    Write-Host ("  sha256 verified: " + $actualHash.ToLowerInvariant()) -ForegroundColor Green
} else {
    Write-Host "  (release asset has no published digest - sha256 not verified)" -ForegroundColor DarkGray
}

# 4. Extract into the versioned subfolder.
if (Test-Path -LiteralPath $runDir) {
    # Only reachable with -Force (the fast path above handled the rest).
    Remove-Item -LiteralPath $runDir -Recurse -Force -ErrorAction Stop
}
$null = New-Item -ItemType Directory -Path $runDir -Force
Expand-Archive -Path $zip -DestinationPath $runDir -Force -ErrorAction Stop

# The zip nests everything under one 'SC-VirusCleaner' folder (releases up to
# 1.8.13-beta.5: 'screenconnect-cleanup'); lift the contents up so the launcher
# lives directly in the versioned folder.
foreach ($innerName in @('SC-VirusCleaner', 'screenconnect-cleanup')) {
    $inner = Join-Path $runDir $innerName
    if (Test-Path -LiteralPath $inner) {
        Get-ChildItem -LiteralPath $inner -Force | Move-Item -Destination $runDir -Force
        Remove-Item -LiteralPath $inner -Force
    }
}

# 5. Sanity: the bundle must be self-identifying and complete.
$bundle = Get-SccBundle $runDir
$verFile = $bundle.VersionFile
if (-not (Test-Path -LiteralPath $verFile)) { throw ("Bundle missing VERSION - install incomplete at " + $runDir) }
$ver = (Get-Content -LiteralPath $verFile -Raw).Trim()
$bat = $bundle.Launcher
if (-not (Test-Path -LiteralPath $bat)) { throw ("Bundle missing " + (Split-Path -Leaf $bat) + " - install incomplete at " + $runDir) }

Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue

Write-Host ("  installed:  v" + $ver + " -> " + $runDir) -ForegroundColor Green

# 5b. Keep what Part 1 (Stage tools) already downloaded. When this script runs
# from an installed copy (the window's Get latest version button), copy that
# copy's verified tool pack and scanners into the new version, so they are not
# downloaded again. Only signed, hash-checked files are copied; anything else
# is fetched by Part 1 as usual. Never fails the install.
$newFiles = Split-Path -Parent $verFile
if ($PSScriptRoot -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'tools') -PathType Container)) {
    try {
        $carryModule = Join-Path $newFiles 'tools\StagedTools.psm1'
        if (-not (Test-Path -LiteralPath $carryModule)) { $carryModule = Join-Path $PSScriptRoot 'tools\StagedTools.psm1' }
        if (Test-Path -LiteralPath $carryModule) {
            Import-Module $carryModule -Force -ErrorAction Stop
            $carried = @(Copy-StagedTools -Source $PSScriptRoot -Target $newFiles | Where-Object { $_.Status -eq 'Copied' })
            if ($carried.Count) { Write-Host ("  kept staged tools (no new download): " + (($carried | ForEach-Object { $_.Tool }) -join ', ')) -ForegroundColor Green }
        }
    } catch { Write-Host ("  (could not copy the staged tools: " + $_.Exception.Message + " - Part 1 downloads them)") -ForegroundColor DarkGray }
}

# 6. Launch it (unless told not to).
if ($NoLaunch) {
    Write-Host ("  -NoLaunch given; run " + (Split-Path -Leaf $bat) + " from: " + $runDir)
} else {
    Write-Host ("  launching " + (Split-Path -Leaf $bat) + " ...")
    Start-Process -FilePath $bat -WorkingDirectory $runDir
}
Write-Host "== done ==" -ForegroundColor Cyan

} catch {
    if (Test-SccVirusBlockError $_) {
        Write-Host ""
        Write-Host ("  [ERROR] " + $_.Exception.Message) -ForegroundColor Red
        Write-Host ""
        Write-Host "  FALSE POSITIVE: Microsoft Defender (or your antivirus) flagged SC-VirusCleaner." -ForegroundColor Yellow
        Write-Host ("  VirusTotal results: " + $virusTotalUrl) -ForegroundColor Cyan
        Write-Host ""
        return
    }
    throw
}
}
