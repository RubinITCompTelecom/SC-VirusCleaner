<#
  Regression tests for the "marked as virus" (Win32 225/226 / Defender / AMSI)
  false-positive notice and direct VirusTotal link across:
    - install-latest.ps1
    - START-HERE-GUI.bat
    - START-HERE.bat
    - packaging\START-HERE-GUI.bat

  PS 5.1 compatible. Pure ASCII, no BOM.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent $PSScriptRoot
$DefaultVtUrl = 'https://www.virustotal.com/gui/file/55143747409e65d201d2a09e90b2a19a6b66ba729a0f79532ae86b6a73395355'
$failures = New-Object System.Collections.Generic.List[string]

function Check {
    param([bool]$Ok, [string]$Message)
    if ($Ok) {
        Write-Host ("ok:   " + $Message)
    } else {
        $script:failures.Add($Message)
        Write-Host ("FAIL: " + $Message) -ForegroundColor Red
    }
}

function Invoke-PsHarness {
    param([string]$ScriptText, [hashtable]$EnvVars)
    $tmpFile = Join-Path $script:TempRoot ('harness-' + [guid]::NewGuid().ToString('N') + '.ps1')
    [IO.File]::WriteAllText($tmpFile, $ScriptText, [Text.Encoding]::ASCII)
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = (Get-Process -Id $PID).Path
    $psi.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $tmpFile + '"'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    foreach ($k in $EnvVars.Keys) { $psi.EnvironmentVariables[$k] = [string]$EnvVars[$k] }
    $p = [Diagnostics.Process]::Start($psi)
    try {
        $outTask = $p.StandardOutput.ReadToEndAsync()
        $errTask = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit(15000)) { $p.Kill(); throw 'Harness timed out.' }
        return [pscustomobject]@{
            ExitCode = $p.ExitCode
            Out      = $outTask.Result
            Err      = $errTask.Result
        }
    } finally { $p.Dispose() }
}

function Invoke-BatFixture {
    param([string]$BatPath)
    $inFile = Join-Path $script:TempRoot ('in-' + [guid]::NewGuid().ToString('N') + '.txt')
    $outFile = Join-Path $script:TempRoot ('out-' + [guid]::NewGuid().ToString('N') + '.txt')
    [IO.File]::WriteAllText($inFile, "`r`n`r`n`r`n", [Text.Encoding]::ASCII)
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = 'cmd.exe'
    $psi.Arguments = '/d /s /c ""' + $BatPath + '" < "' + $inFile + '" > "' + $outFile + '" 2>&1"'
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $p = [Diagnostics.Process]::Start($psi)
    try {
        if (-not $p.WaitForExit(15000)) { $p.Kill(); throw ('Batch fixture timed out: ' + $BatPath) }
        $text = ''
        if (Test-Path -LiteralPath $outFile) {
            $fs = [IO.File]::Open($outFile, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
            try {
                $sr = New-Object IO.StreamReader($fs)
                $text = $sr.ReadToEnd()
                $sr.Dispose()
            } finally { $fs.Dispose() }
        }
        return [pscustomobject]@{ ExitCode = $p.ExitCode; Out = $text }
    } finally { $p.Dispose() }
}

$script:TempRoot = Join-Path ([IO.Path]::GetTempPath()) ('scc-virus-fp-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $script:TempRoot -Force

try {
    # --- 1. Encoding / line-ending contracts ---------------------------------
    foreach ($rel in @('install-latest.ps1', 'START-HERE-GUI.bat', 'START-HERE.bat', 'packaging\START-HERE-GUI.bat')) {
        $full = Join-Path $RepoRoot $rel
        $bytes = [IO.File]::ReadAllBytes($full)
        $hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
        $raw = [IO.File]::ReadAllText($full)
        Check (-not $hasBom) ($rel + ' has no UTF-8 BOM')
        Check (-not [regex]::IsMatch($raw, '[^\x00-\x7F]')) ($rel + ' is pure ASCII')
        if ($rel -like '*.bat') {
            $crlf = ([regex]::Matches($raw, "`r`n")).Count
            $lf = ([regex]::Matches($raw, "`n")).Count
            Check ($crlf -eq $lf) ($rel + ' uses CRLF throughout')
        }
    }

    # --- 2. install-latest.ps1: Win32 error 225 on Start-Process -------------
    $cachedRoot = Join-Path $script:TempRoot 'cached-dest'
    $installed = Join-Path $cachedRoot 'v99.9.9'
    $null = New-Item -ItemType Directory -Path $installed -Force
    [IO.File]::WriteAllText((Join-Path $installed 'VERSION'), '99.9.9', [Text.Encoding]::ASCII)
    [IO.File]::WriteAllText((Join-Path $installed 'START-HERE.bat'), 'rem fixture', [Text.Encoding]::ASCII)

    $hVirusLaunch = @'
function Invoke-RestMethod { param($Uri,$Headers,[switch]$UseBasicParsing,$ErrorAction) [pscustomobject]@{ tag_name='v99.9.9'; body='release notes'; assets=@([pscustomobject]@{ name='SC-VirusCleaner-v99.9.9.zip'; size=1; browser_download_url='https://example.invalid/z.zip' }) } }
function Invoke-WebRequest { throw 'must not download' }
function Start-Process { throw (New-Object System.ComponentModel.Win32Exception 225) }
$src = [IO.File]::ReadAllText($env:SCC_SRC)
$src = $src.Replace("[string]`$Destination = ''", '[string]$Destination = $env:SCC_DEST')
Invoke-Expression $src
Write-Output 'CALLER_SURVIVED'
'@
    $r1 = Invoke-PsHarness $hVirusLaunch @{
        SCC_SRC  = (Join-Path $RepoRoot 'install-latest.ps1')
        SCC_DEST = $cachedRoot
    }
    Check ($r1.ExitCode -eq 0 -and $r1.Out -match 'CALLER_SURVIVED') 'install-latest.ps1 returns to caller on Win32 225 without closing console'
    Check ($r1.Out -match '(?i)FALSE POSITIVE') 'install-latest.ps1 writes FALSE POSITIVE on Win32 225'
    Check ($r1.Out.Contains($DefaultVtUrl)) 'install-latest.ps1 writes default direct VirusTotal link on Win32 225'

    # --- 3. install-latest.ps1: release-body VirusTotal link override --------
    $customVt = 'https://www.virustotal.com/gui/file/' + ('a' * 64)
    $freshDest = Join-Path $script:TempRoot 'fresh-dest'
    $hVirusDownload = @'
function Invoke-RestMethod { param($Uri,$Headers,[switch]$UseBasicParsing,$ErrorAction) [pscustomobject]@{ tag_name='v99.9.8'; body=('Scan: ' + $env:SCC_CUSTOM_VT); assets=@([pscustomobject]@{ name='SC-VirusCleaner-v99.9.8.zip'; size=1; browser_download_url='https://example.invalid/z.zip' }) } }
function Invoke-WebRequest { throw 'Operation did not complete successfully because the file contains a virus or potentially unwanted software.' }
$src = [IO.File]::ReadAllText($env:SCC_SRC)
$src = $src.Replace("[string]`$Destination = ''", '[string]$Destination = $env:SCC_DEST')
Invoke-Expression $src
'@
    $r2 = Invoke-PsHarness $hVirusDownload @{
        SCC_SRC       = (Join-Path $RepoRoot 'install-latest.ps1')
        SCC_DEST      = $freshDest
        SCC_CUSTOM_VT = $customVt
    }
    Check ($r2.ExitCode -eq 0 -and $r2.Out -match '(?i)FALSE POSITIVE') 'install-latest.ps1 catches virus text during download'
    Check ($r2.Out.Contains($customVt)) 'install-latest.ps1 uses release-notes VirusTotal link when present'

    # --- 4. install-latest.ps1: non-virus error still throws -----------------
    $hNormalErr = @'
function Invoke-RestMethod { throw 'Simulated network timeout' }
$src = [IO.File]::ReadAllText($env:SCC_SRC)
$src = $src.Replace("[string]`$Destination = ''", '[string]$Destination = $env:SCC_DEST')
try {
    Invoke-Expression $src
    Write-Output 'UNEXPECTED_SUCCESS'
} catch {
    Write-Output ('CAUGHT_NON_VIRUS:' + $_.Exception.Message)
}
'@
    $r3 = Invoke-PsHarness $hNormalErr @{
        SCC_SRC  = (Join-Path $RepoRoot 'install-latest.ps1')
        SCC_DEST = $freshDest
    }
    Check ($r3.Out -match 'CAUGHT_NON_VIRUS:Simulated network timeout' -and $r3.Out -notmatch '(?i)FALSE POSITIVE') 'install-latest.ps1 still rethrows non-virus errors without false-positive text'

    # --- 5. packaging\START-HERE-GUI.bat on exit 225 -------------------------
    $pkgDir = Join-Path $script:TempRoot 'pkg-225'
    $pkgFiles = Join-Path $pkgDir 'files'
    $null = New-Item -ItemType Directory -Path $pkgFiles -Force
    Copy-Item -LiteralPath (Join-Path $RepoRoot 'packaging\START-HERE-GUI.bat') -Destination (Join-Path $pkgDir 'START-HERE-GUI.bat')
    [IO.File]::WriteAllText((Join-Path $pkgFiles 'START-HERE-GUI.bat'), "@echo off`r`nexit /b 225`r`n", [Text.Encoding]::ASCII)
    $rPkg = Invoke-BatFixture (Join-Path $pkgDir 'START-HERE-GUI.bat')
    Check ($rPkg.ExitCode -eq 1) 'packaging\START-HERE-GUI.bat exits 1 after showing false-positive notice on 225'
    Check ($rPkg.Out -match '(?i)FALSE POSITIVE' -and $rPkg.Out.Contains($DefaultVtUrl)) 'packaging\START-HERE-GUI.bat prints FALSE POSITIVE and VirusTotal link on 225'

    # --- 6. START-HERE-GUI.bat on Win32 225 during elevation -----------------
    $guiDir = Join-Path $script:TempRoot 'gui-elev-225'
    $null = New-Item -ItemType Directory -Path $guiDir -Force
    $guiBat = [IO.File]::ReadAllText((Join-Path $RepoRoot 'START-HERE-GUI.bat'))
    $guiBat = $guiBat.Replace('{exit 0}else{exit 1}', '{exit 1}else{exit 1}')
    $guiBat = $guiBat.Replace("Start-Process -FilePath `$env:SCC_SELF -ArgumentList '--elevation-attempted' -Verb RunAs -ErrorAction Stop", 'throw (New-Object System.ComponentModel.Win32Exception 225)')
    $guiBatPath = Join-Path $guiDir 'START-HERE-GUI.bat'
    [IO.File]::WriteAllText($guiBatPath, $guiBat, [Text.Encoding]::ASCII)
    $rGui = Invoke-BatFixture $guiBatPath
    Check ($rGui.ExitCode -eq 1) 'START-HERE-GUI.bat exits 1 on Win32 225 elevation error'
    Check ($rGui.Out -match '(?i)FALSE POSITIVE' -and $rGui.Out.Contains($DefaultVtUrl)) 'START-HERE-GUI.bat prints FALSE POSITIVE and VirusTotal link on Win32 225 elevation error'

    # --- 6b. START-HERE-GUI.bat when Start-CleanupGui.ps1 is blocked by AMSI/AV ---
    $guiAmsiDir = Join-Path $script:TempRoot 'gui-amsi'
    $null = New-Item -ItemType Directory -Path (Join-Path $guiAmsiDir 'tools') -Force
    $null = New-Item -ItemType Directory -Path (Join-Path $guiAmsiDir 'gui') -Force
    $guiBatAmsi = [IO.File]::ReadAllText((Join-Path $RepoRoot 'START-HERE-GUI.bat'))
    $guiBatAmsi = $guiBatAmsi.Replace('{exit 0}else{exit 1}', '{exit 0}else{exit 0}')
    $guiBatAmsiPath = Join-Path $guiAmsiDir 'START-HERE-GUI.bat'
    [IO.File]::WriteAllText($guiBatAmsiPath, $guiBatAmsi, [Text.Encoding]::ASCII)
    [IO.File]::WriteAllText((Join-Path $guiAmsiDir 'tools\Confirm-OnBattery.ps1'), "exit 0`r`n", [Text.Encoding]::ASCII)
    [IO.File]::WriteAllText((Join-Path $guiAmsiDir 'tools\Keep-Awake.ps1'), "exit 0`r`n", [Text.Encoding]::ASCII)
    [IO.File]::WriteAllText((Join-Path $guiAmsiDir 'gui\Start-CleanupGui.ps1'), "throw 'This script contains malicious content and has been blocked by your antivirus software.'`r`n", [Text.Encoding]::ASCII)
    $rGuiAmsi = Invoke-BatFixture $guiBatAmsiPath
    Check ($rGuiAmsi.ExitCode -eq 1) 'START-HERE-GUI.bat exits 1 on AMSI/AV block of Start-CleanupGui.ps1'
    Check ($rGuiAmsi.Out -match '(?i)FALSE POSITIVE' -and $rGuiAmsi.Out.Contains($DefaultVtUrl)) 'START-HERE-GUI.bat prints FALSE POSITIVE and VirusTotal link on AMSI/AV block of Start-CleanupGui.ps1'
    Check ($rGuiAmsi.Out -notmatch 'window ended with an error') 'START-HERE-GUI.bat does not show generic window-ended error on AMSI/AV block'

    # --- 7. START-HERE.bat on Win32 225 during elevation ---------------------
    $cliDir = Join-Path $script:TempRoot 'cli-elev-225'
    $null = New-Item -ItemType Directory -Path $cliDir -Force
    $cliBat = [IO.File]::ReadAllText((Join-Path $RepoRoot 'START-HERE.bat'))
    $cliBat = $cliBat.Replace('{exit 0}else{exit 1}', '{exit 1}else{exit 1}')
    $cliBat = $cliBat.Replace("Start-Process -FilePath `$env:SCC_SELF -ArgumentList ('--elevation-attempted ' + `$env:SCC_PHASE_ARG) -Verb RunAs -ErrorAction Stop", 'throw (New-Object System.ComponentModel.Win32Exception 225)')
    $cliBatPath = Join-Path $cliDir 'START-HERE.bat'
    [IO.File]::WriteAllText($cliBatPath, $cliBat, [Text.Encoding]::ASCII)
    $rCli = Invoke-BatFixture $cliBatPath
    Check ($rCli.ExitCode -eq 1) 'START-HERE.bat exits 1 on Win32 225 elevation error'
    Check ($rCli.Out -match '(?i)FALSE POSITIVE' -and $rCli.Out.Contains($DefaultVtUrl)) 'START-HERE.bat prints FALSE POSITIVE and VirusTotal link on Win32 225 elevation error'
} finally {
    Remove-Item -LiteralPath $script:TempRoot -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failures.Count -gt 0) {
    Write-Host ("FAILED: " + $failures.Count + " check(s).") -ForegroundColor Red
    exit 1
}
Write-Host 'PASS: virus false-positive prompt tests' -ForegroundColor Green
exit 0
