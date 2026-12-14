# QuarantineZip.psm1: the quarantine is packed into a verified zip, loose copies go only after the check.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$root = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'QuarantineZip.psm1') -Force
Add-Type -AssemblyName System.IO.Compression
$failures = 0
function Check([bool]$Cond, [string]$Name) {
    if ($Cond) { Write-Host ('PASS ' + $Name) } else { Write-Host ('FAIL ' + $Name) -ForegroundColor Red; $script:failures++ }
}
function Get-Sha([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash }
function Get-ZipEntryHashes([string]$Zip) {
    $map = @{}
    $fs = [IO.File]::OpenRead($Zip)
    try {
        $z = New-Object IO.Compression.ZipArchive($fs, [IO.Compression.ZipArchiveMode]::Read)
        try {
            foreach ($e in $z.Entries) {
                $s = $e.Open(); $sha = [Security.Cryptography.SHA256]::Create()
                try { $map[$e.FullName] = ([BitConverter]::ToString($sha.ComputeHash($s)) -replace '-', '') } finally { $s.Dispose(); $sha.Dispose() }
            }
        } finally { $z.Dispose() }
    } finally { $fs.Dispose() }
    return $map
}

$work = Join-Path $env:TEMP ('scc-qzip-' + [guid]::NewGuid().ToString('N'))
try {
    $q = Join-Path $work 'quarantine'
    $null = New-Item -ItemType Directory -Path (Join-Path $q 'inst-1\ScreenConnect Client (abc)\Sub') -Force
    $null = New-Item -ItemType Directory -Path (Join-Path $q 'installer-files') -Force
    $a = Join-Path $q 'inst-1\ScreenConnect Client (abc)\ScreenConnect.ClientService.exe'
    $b = Join-Path $q 'inst-1\ScreenConnect Client (abc)\Sub\app.config'
    $c = Join-Path $q 'installer-files\ScreenConnect.ClientSetup.exe'
    [IO.File]::WriteAllBytes($a, [byte[]](1..255))
    [IO.File]::WriteAllText($b, 'config')
    [IO.File]::WriteAllText($c, 'setup')
    Set-ItemProperty -LiteralPath $c -Name IsReadOnly -Value $true
    $expected = @{
        'inst-1/ScreenConnect Client (abc)/ScreenConnect.ClientService.exe' = (Get-Sha $a)
        'inst-1/ScreenConnect Client (abc)/Sub/app.config' = (Get-Sha $b)
        'installer-files/ScreenConnect.ClientSetup.exe' = (Get-Sha $c)
    }

    $r = Compress-SccQuarantine -QuarantineDir $q
    Check ($r.Status -eq 'Zipped') 'first pass zips'
    Check ($r.ZipPath -eq (Join-Path $q 'quarantine.zip')) 'zip is quarantine\quarantine.zip'
    Check ($r.FileCount -eq 3 -and $r.RemovedCount -eq 3) 'three files zipped and removed (read-only one too)'
    Check ($r.ZipSha256 -eq (Get-Sha $r.ZipPath)) 'zip SHA-256 reported'
    $hashes = Get-ZipEntryHashes $r.ZipPath
    $same = ($hashes.Count -eq 3)
    foreach ($k in $expected.Keys) { if ($hashes[$k] -ne $expected[$k]) { $same = $false } }
    Check $same 'every entry has the original path and SHA-256'
    $left = @(Get-ChildItem -LiteralPath $q -Recurse -Force)
    Check ($left.Count -eq 1 -and $left[0].Name -eq 'quarantine.zip') 'only the zip is left (empty folders removed)'
    Check (-not (Test-Path -LiteralPath ($r.ZipPath + '.partial'))) 'no .partial left'

    $r2 = Compress-SccQuarantine -QuarantineDir $q
    Check ($r2.Status -eq 'Empty') 'second pass with nothing new does nothing'

    $null = New-Item -ItemType Directory -Path (Join-Path $q 'inst-2') -Force
    $d = Join-Path $q 'inst-2\late.exe'
    [IO.File]::WriteAllText($d, 'late')
    $before = Get-Sha $r.ZipPath
    $r3 = Compress-SccQuarantine -QuarantineDir $q
    Check ($r3.Status -eq 'Zipped' -and $r3.ZipPath -eq (Join-Path $q 'quarantine-2.zip')) 'a later pass writes quarantine-2.zip'
    Check ((Get-Sha $r.ZipPath) -eq $before) 'the first zip is never changed'
    Check ($r3.FileCount -eq 1 -and -not (Test-Path -LiteralPath $d)) 'the later file is zipped and its loose copy removed'

    # A file that cannot be read: nothing is removed and no zip or .partial is left.
    $null = New-Item -ItemType Directory -Path (Join-Path $q 'inst-3') -Force
    $e = Join-Path $q 'inst-3\locked.exe'; $f = Join-Path $q 'inst-3\other.exe'
    [IO.File]::WriteAllText($e, 'locked'); [IO.File]::WriteAllText($f, 'other')
    $lock = New-Object IO.FileStream($e, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    try { $r4 = Compress-SccQuarantine -QuarantineDir $q } finally { $lock.Dispose() }
    Check ($r4.Status -eq 'Failed') 'unreadable file = Failed'
    Check ((Test-Path -LiteralPath $e) -and (Test-Path -LiteralPath $f)) 'on failure every loose file stays'
    Check (-not (Test-Path -LiteralPath (Join-Path $q 'quarantine-3.zip')) -and -not (Test-Path -LiteralPath (Join-Path $q 'quarantine-3.zip.partial'))) 'on failure no zip or .partial is left'

    $r5 = Compress-SccQuarantine -QuarantineDir (Join-Path $work 'missing')
    Check ($r5.Status -eq 'Empty') 'a missing folder is Empty, not an error'
} finally {
    if (Test-Path -LiteralPath $work) {
        Get-ChildItem -LiteralPath $work -Recurse -Force | ForEach-Object { if (-not $_.PSIsContainer) { $_.IsReadOnly = $false } }
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}
if ($failures -gt 0) { Write-Host ("$failures check(s) failed") -ForegroundColor Red; exit 1 }
Write-Host 'All quarantine zip checks passed.'
exit 0
