# An update keeps the tools Part 1 already downloaded.
# Uses real Microsoft-signed Sysinternals files from the repo's tools folder when
# present (else the Sysinternals cases are skipped and reported). No network:
# GitHub and downloads are replaced by functions in the install-latest case.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$fail = New-Object System.Collections.ArrayList
function Check { param([bool]$Ok, [string]$Name) if ($Ok) { Write-Host "PASS  $Name" } else { Write-Host "FAIL  $Name" -ForegroundColor Red; [void]$fail.Add($Name) } }

Import-Module (Join-Path $root 'tools\StagedTools.psm1') -Force
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('scc carry ' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $tmp

function New-Pkg {
    # <base>\v<ver>\files with VERSION and an empty tools folder.
    param([string]$Base, [string]$Ver)
    $files = Join-Path (Join-Path $Base ('v' + $Ver)) 'files'
    $null = New-Item -ItemType Directory -Path (Join-Path $files 'tools') -Force
    [IO.File]::WriteAllText((Join-Path $files 'VERSION'), $Ver)
    return $files
}
function Stage-Sysinternals {
    # Copy the repo's real tool folders and write a manifest from their actual hashes.
    param([string]$Files)
    $m = [ordered]@{}
    foreach ($t in 'Autoruns','Sigcheck','ProcessMonitor','TCPView') {
        $srcDir = Join-Path $root "tools\$t"
        $dstDir = Join-Path $Files "tools\$t"
        $null = New-Item -ItemType Directory -Path $dstDir -Force
        $entry = [ordered]@{}
        foreach ($exe in @(Get-ChildItem -LiteralPath $srcDir -Filter *.exe -File)) {
            Copy-Item -LiteralPath $exe.FullName -Destination $dstDir
            $entry[$exe.Name] = [ordered]@{ size = $exe.Length; sha256 = (Get-FileHash -LiteralPath $exe.FullName -Algorithm SHA256).Hash }
        }
        $m[$t] = [ordered]@{ url = 'https://download.sysinternals.com/files/x.zip'; files = $entry }
    }
    [IO.File]::WriteAllText((Join-Path $Files 'tools\manifest.json'), (ConvertTo-Json $m -Depth 10))
}
function Status-Of { param($Results, $Tool) (@($Results | Where-Object Tool -eq $Tool) | Select-Object -First 1).Status }

$haveReal = Test-Path -LiteralPath (Join-Path $root 'tools\Autoruns\Autoruns64.exe')
try {
    if ($haveReal) {
        # 1. Fresh copy: all four tool folders carried, re-verified by the real Get-ToolPack -Verify.
        $old = New-Pkg (Join-Path $tmp 'a') '1.0.0'; $new = New-Pkg (Join-Path $tmp 'a') '1.0.1'
        Stage-Sysinternals $old
        $r = Copy-StagedTools -Source $old -Target $new
        Check ((@($r | Where-Object Status -eq 'Copied').Count) -eq 4) 'all four Sysinternals tools copied'
        Copy-Item (Join-Path $root 'tools\Get-ToolPack.ps1') (Join-Path $new 'tools')
        & (Get-Process -Id $PID).Path -NoProfile -ExecutionPolicy Bypass -File (Join-Path $new 'tools\Get-ToolPack.ps1') -ToolDir (Join-Path $new 'tools') -Verify -Quiet | Out-Null
        Check ($LASTEXITCODE -eq 0) 'Get-ToolPack -Verify passes on the carried copy'
        # 2. Second run: already present, nothing replaced.
        $stamp = (Get-Item (Join-Path $new 'tools\Autoruns\Autoruns64.exe')).LastWriteTimeUtc
        $r = Copy-StagedTools -Source $old -Target $new
        Check ((@($r | Where-Object Status -eq 'AlreadyPresent').Count) -ge 4) 'valid target tools are left alone'
        Check ((Get-Item (Join-Path $new 'tools\Autoruns\Autoruns64.exe')).LastWriteTimeUtc -eq $stamp) 'target file not rewritten'

        # 3. Tampered byte, manifest unchanged: hash mismatch, not copied.
        $old = New-Pkg (Join-Path $tmp 'b') '1.0.0'; $new = New-Pkg (Join-Path $tmp 'b') '1.0.1'
        Stage-Sysinternals $old
        $f = Join-Path $old 'tools\Sigcheck\sigcheck64.exe'; $b = [IO.File]::ReadAllBytes($f); $b[4096] = $b[4096] -bxor 1;  # inside the signed code, not the padding after the signature
        [IO.File]::WriteAllBytes($f, $b)
        $r = Copy-StagedTools -Source $old -Target $new
        Check ((Status-Of $r 'Sigcheck') -eq 'Rejected') 'tampered file (hash mismatch) rejected'
        Check (-not (Test-Path (Join-Path $new 'tools\Sigcheck'))) 'rejected tool not copied'
        Check ((Status-Of $r 'Autoruns') -eq 'Copied') 'other tools still copied'
        # 4. Tampered byte AND manifest rewritten to match: the signature check rejects it.
        $m = Get-Content (Join-Path $old 'tools\manifest.json') -Raw | ConvertFrom-Json
        $m.Sigcheck.files.'sigcheck64.exe'.sha256 = (Get-FileHash $f -Algorithm SHA256).Hash
        [IO.File]::WriteAllText((Join-Path $old 'tools\manifest.json'), (ConvertTo-Json $m -Depth 10))
        $r = Copy-StagedTools -Source $old -Target $new
        Check ((Status-Of $r 'Sigcheck') -eq 'Rejected') 'tampered file with a matching manifest rejected by signature'
        Check ((Get-Content (Join-Path $new 'tools\manifest.json') -Raw | ConvertFrom-Json).PSObject.Properties['Sigcheck'] -eq $null) 'rejected tool not added to the target manifest'

        # 5. A junction in the source path is refused.
        $old = New-Pkg (Join-Path $tmp 'c') '1.0.0'; $new = New-Pkg (Join-Path $tmp 'c') '1.0.1'
        Stage-Sysinternals $old
        $real = Join-Path $tmp 'c-real-autoruns'
        Move-Item (Join-Path $old 'tools\Autoruns') $real
        $null = New-Item -ItemType Junction -Path (Join-Path $old 'tools\Autoruns') -Target $real
        $r = Copy-StagedTools -Source $old -Target $new
        Check ((Status-Of $r 'Autoruns') -eq 'Rejected') 'junction in the source path rejected'
        (Get-Item (Join-Path $old 'tools\Autoruns')).Delete()

        # 6. Sibling discovery through the real Get-ToolPack.ps1 (download mode, no network needed).
        $base = Join-Path $tmp 'Desktop SC-VirusCleaner'
        $old = New-Pkg $base '1.8.14-alpha.1'; $new = New-Pkg $base '1.8.14-alpha.2'
        Stage-Sysinternals $old
        (Get-Item (Split-Path -Parent $old)).LastWriteTimeUtc = [DateTime]::UtcNow.AddMinutes(-5)
        foreach ($s in 'Get-ToolPack.ps1','StagedTools.psm1') { Copy-Item (Join-Path $root "tools\$s") (Join-Path $new 'tools') }
        $out = & (Get-Process -Id $PID).Path -NoProfile -ExecutionPolicy Bypass -File (Join-Path $new 'tools\Get-ToolPack.ps1') 2>&1 | Out-String
        Check ($LASTEXITCODE -eq 0) 'Get-ToolPack in the new copy succeeds'
        Check (([regex]::Matches($out, 'copied from the earlier version')).Count -eq 4) 'Get-ToolPack took all four tools from the older sibling'
        Check ($out -notmatch 'Downloading ') 'Get-ToolPack downloaded nothing'
        Check ((Find-SiblingPackageFolders -FilesDir $old).Count -eq 1) 'sibling search finds the other version'
        Check ((Find-SiblingPackageFolders -FilesDir (Join-Path $tmp 'loose\files')).Count -eq 0) 'no sibling search outside the v<version> layout'
    } else {
        Write-Host 'SKIP  Sysinternals cases: tools\Autoruns not staged in this checkout'
    }

    # 7. AV scanners: wrong signer and unsigned are rejected; a vendor-signed copy is carried.
    $old = New-Pkg (Join-Path $tmp 'd') '1.0.0'; $new = New-Pkg (Join-Path $tmp 'd') '1.0.1'
    $null = New-Item -ItemType Directory -Path (Join-Path $old 'tools\AV') -Force
    $big = New-Object byte[] (1MB + 10); $big[0] = 0x4D; $big[1] = 0x5A
    [IO.File]::WriteAllBytes((Join-Path $old 'tools\AV\esetonlinescanner.exe'), $big)
    $msExe = @(Get-ChildItem (Join-Path $root 'tools\Autoruns') -Filter *.exe -ErrorAction SilentlyContinue | Where-Object Length -ge 1MB)[0]
    if ($msExe) { Copy-Item $msExe.FullName (Join-Path $old 'tools\AV\KVRT.exe') }
    $r = Copy-StagedTools -Source $old -Target $new
    Check ((Status-Of $r 'esetonlinescanner.exe') -eq 'Rejected') 'unsigned scanner rejected'
    if ($msExe) { Check ((Status-Of $r 'KVRT.exe') -eq 'Rejected') 'scanner signed by the wrong vendor rejected' }
    Check (-not (Test-Path (Join-Path $new 'tools\AV\KVRT.exe'))) 'rejected scanner not copied'
    # Positive case: stand in for a valid Kaspersky / ESET signature inside the module only.
    & (Get-Module StagedTools) {
        function script:Get-AuthenticodeSignature { param([string]$LiteralPath, $ErrorAction)
            $org = if ($LiteralPath -like '*KVRT*') { 'AO Kaspersky Lab' } else { 'ESET, spol. s r.o.' }
            [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = "CN=x, O=""$org"", C=XX" } } }
    }
    [IO.File]::WriteAllBytes((Join-Path $old 'tools\AV\KVRT.exe'), $big)
    $r = Copy-StagedTools -Source $old -Target $new
    Check ((Status-Of $r 'KVRT.exe') -eq 'Copied' -and (Status-Of $r 'esetonlinescanner.exe') -eq 'Copied') 'vendor-signed scanners copied'
    Check ((Get-FileHash (Join-Path $new 'tools\AV\KVRT.exe')).Hash -eq (Get-FileHash (Join-Path $old 'tools\AV\KVRT.exe')).Hash) 'copied scanner is byte-identical'
    Check (@(Get-ChildItem (Join-Path $new 'tools') -Recurse -Filter *.carry*).Count -eq 0) 'no temporary .carry files left behind'
    Check (@(Copy-StagedTools -Source $new -Target $new).Count -eq 0) 'source equal to target does nothing'
    Remove-Module StagedTools -Force; Import-Module (Join-Path $root 'tools\StagedTools.psm1') -Force

    # 8. install-latest.ps1 run from an installed copy (the window's button) keeps its tools.
    if ($haveReal) {
        $oldBase = Join-Path $tmp 'e old'
        $oldFiles = New-Pkg $oldBase '1.0.0'
        Stage-Sysinternals $oldFiles
        Copy-Item (Join-Path $root 'install-latest.ps1') $oldFiles
        Copy-Item (Join-Path $root 'tools\StagedTools.psm1') (Join-Path $oldFiles 'tools')
        # The release zip: START-HERE-GUI.bat on top, VERSION + the module in files\.
        $zipSrc = Join-Path $tmp 'e zip\SC-VirusCleaner'
        $null = New-Item -ItemType Directory -Path (Join-Path $zipSrc 'files\tools') -Force
        [IO.File]::WriteAllText((Join-Path $zipSrc 'START-HERE-GUI.bat'), 'rem fixture')
        [IO.File]::WriteAllText((Join-Path $zipSrc 'files\VERSION'), '2.0.0')
        Copy-Item (Join-Path $root 'tools\StagedTools.psm1') (Join-Path $zipSrc 'files\tools')
        $env:SCC_CARRY_ZIP = Join-Path $tmp 'SC-VirusCleaner-v2.0.0.zip'
        Compress-Archive -Path $zipSrc -DestinationPath $env:SCC_CARRY_ZIP
        $dest = Join-Path $tmp 'e dest'
        $harness = @'
param($Script, $Dest)
$ErrorActionPreference = 'Stop'
function Invoke-RestMethod { param($Uri, $Headers, [switch]$UseBasicParsing, $ErrorAction, $TimeoutSec)
    [pscustomobject]@{ tag_name = 'v2.0.0'; assets = @([pscustomobject]@{ name = 'SC-VirusCleaner-v2.0.0.zip'; size = 1; browser_download_url = 'https://example.invalid/z' }) } }
function Invoke-WebRequest { param($Uri, $OutFile, [switch]$UseBasicParsing, $ErrorAction) Copy-Item $env:SCC_CARRY_ZIP $OutFile }
function Start-Process { throw 'must not launch' }
& $Script -Destination $Dest -NoLaunch
'@
        $hp = Join-Path $tmp 'harness.ps1'; [IO.File]::WriteAllText($hp, $harness)
        $out = & (Get-Process -Id $PID).Path -NoProfile -ExecutionPolicy Bypass -File $hp -Script (Join-Path $oldFiles 'install-latest.ps1') -Dest $dest 2>&1 | Out-String
        $newFiles = Join-Path $dest 'v2.0.0\files'
        Check (Test-Path (Join-Path $newFiles 'VERSION')) 'install-latest installed the new version'
        Check ($out -match 'kept staged tools') 'install-latest reports the kept tools'
        $ok = $true
        foreach ($t in 'Autoruns','Sigcheck','ProcessMonitor','TCPView') { if (-not (Test-Path (Join-Path $newFiles "tools\$t"))) { $ok = $false } }
        Check ($ok -and (Test-Path (Join-Path $newFiles 'tools\manifest.json'))) 'the new version has the old copy''s tool pack and manifest'
        if (-not $ok) { Write-Host $out }
    }
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item Env:\SCC_CARRY_ZIP -ErrorAction SilentlyContinue
}
if ($fail.Count) { Write-Host ("$($fail.Count) staged-tools carry check(s) failed") -ForegroundColor Red; exit 1 }
Write-Host 'ALL STAGED-TOOLS CARRY CHECKS PASSED' -ForegroundColor Green
exit 0
