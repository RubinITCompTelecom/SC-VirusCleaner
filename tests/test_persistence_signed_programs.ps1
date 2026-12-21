# Signed per-user programs (OneDrive, Zoom, Teams...) and entries whose
# program no longer exists must not become persistence removal candidates
# just because they live under AppData.
# Script hosts, unsigned or tampered files, remote-access vendors, Temp and
# Public locations and script/DLL arguments must stay flagged.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'Persistence.Inventory.psm1') -Force
$failures = 0
function Check([bool]$ok,[string]$message) { if ($ok) { Write-Host "PASS: $message" } else { Write-Host "FAIL: $message"; $script:failures++ } }

# The trust rule needs real files under an AppData path. LOCALAPPDATA\Temp is
# excluded on purpose, so the fixture lives directly under LOCALAPPDATA.
$base = Join-Path $env:LOCALAPPDATA ('SccSignedTest-' + [guid]::NewGuid().ToString('N'))
$fake = @{
    OneDrive     = 'Microsoft\OneDrive\OneDrive.exe'
    Launcher     = 'Microsoft\OneDrive\26.218.1108.0006\OneDriveLauncher.exe'
    Zoom         = 'Zoom\bin\Zoom.exe'
    Unsigned     = 'Evil\updater.exe'
    Tampered     = 'Tampered\app.exe'
    ScreenConnect= 'Apps\2.0\X\Y\scre..tion\ScreenConnect.WindowsClient.exe'
    AnyDesk      = 'AnyDeskPortable\AnyDesk.exe'
    Node         = 'nodejs\node.exe'
    Signed       = 'Vendor\tool.exe'
}
$signers = @{
    OneDrive='CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US'
    Launcher='CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US'
    Zoom='CN="Zoom Communications, Inc.", O="Zoom Communications, Inc.", L=San Jose, S=California, C=US'
    ScreenConnect='CN="ConnectWise, LLC", O="ConnectWise, LLC", L=Tampa, S=Florida, C=US'
    AnyDesk='CN=AnyDesk Software GmbH, O=AnyDesk Software GmbH, L=Stuttgart, C=DE'
    Node='CN="OpenJS Foundation", O="OpenJS Foundation", L=San Francisco, S=California, C=US'
    Signed='CN=Example Vendor Ltd, O=Example Vendor Ltd, C=GB'
    Tampered='CN=Example Vendor Ltd, O=Example Vendor Ltd, C=GB'
}
try {
    $paths = @{}
    foreach ($k in $fake.Keys) {
        $p = Join-Path $base $fake[$k]
        $null = New-Item -ItemType Directory -Force -Path (Split-Path $p -Parent)
        [IO.File]::WriteAllBytes($p, [byte[]](0x4D,0x5A))
        $paths[$k] = $p
    }
    $tempExe = Join-Path ([IO.Path]::GetTempPath()) ('scc-signed-' + [guid]::NewGuid().ToString('N') + '.exe')
    [IO.File]::WriteAllBytes($tempExe, [byte[]](0x4D,0x5A))
    $paths.Temp = $tempExe
    # A signed program outside AppData/ProgramData (profile root, not Temp).
    $outsideDir = Join-Path $env:USERPROFILE ('SccSignedTest-' + [guid]::NewGuid().ToString('N'))
    $null = New-Item -ItemType Directory -Force -Path $outsideDir
    $outsideExe = Join-Path $outsideDir 'tool.exe'
    [IO.File]::WriteAllBytes($outsideExe, [byte[]](0x4D,0x5A))

    # Stub signature reader: keyed by file path, so nothing depends on the PC.
    $sigTable = @{}
    foreach ($k in $signers.Keys) { $sigTable[$paths[$k].ToLowerInvariant()] = [pscustomobject]@{Status=$(if($k -eq 'Tampered'){'HashMismatch'}else{'Valid'});Subject=$signers[$k]} }
    $sigTable[$tempExe.ToLowerInvariant()] = [pscustomobject]@{Status='Valid';Subject=$signers.Signed}
    $sigTable[$outsideExe.ToLowerInvariant()] = [pscustomobject]@{Status='Valid';Subject=$signers.Signed}
    $reader = { param($p) $hit=$sigTable[$p.ToLowerInvariant()]; if($hit){$hit}else{[pscustomobject]@{Status='NotSigned';Subject=''}} }.GetNewClosure()
    $module = Get-Module Persistence.Inventory
    & $module { param($r) $script:SccSignatureReader=$r; $script:SccSignatureCache=@{} } $reader

    $t = { param($cmd) & $module { param($c) Get-SccStartupVerdict $c } $cmd }

    # --- the three entries from the affected laptop -----------------------
    $r = & $t ('"' + $paths.OneDrive + '" /background')
    Check ($null -ne $r -and $r.Signer -eq 'Microsoft Corporation') 'OneDrive Run key (quoted, /background) is a signed program'
    $r = & $t ($paths.Launcher + ' /startInstances')
    Check ($null -ne $r) 'OneDrive Startup Task (unquoted, /startInstances) is a signed program'
    $r = & $t ('"' + $paths.Zoom + '" --action=UpdateSchedule')
    Check ($null -ne $r -and $r.Signer -eq 'Zoom Communications, Inc.') 'Zoom update task is a signed program, quoted O= parsed'

    # --- must stay flagged ------------------------------------------------------
    Check ($null -eq (& $t ('"' + $paths.Unsigned + '"'))) 'unsigned exe in AppData stays flagged'
    Check ($null -eq (& $t ('"' + $paths.Tampered + '"'))) 'signature HashMismatch stays flagged'
    Check ($null -eq (& $t ('"' + $paths.ScreenConnect + '" ?h=relay.example&p=8041'))) 'ConnectWise-signed ScreenConnect client stays flagged'
    Check ($null -eq (& $t ('"' + $paths.AnyDesk + '" --tray'))) 'AnyDesk-signed exe stays flagged'
    Check ($null -eq (& $t ('"' + $paths.Node + '" "' + (Join-Path $base 'x\run.js') + '"'))) 'signed interpreter (node.exe) with a script stays flagged'
    Check ($null -eq (& $t ('"' + $paths.Node + '" -e "require(1)"'))) 'signed interpreter (node.exe) with inline code stays flagged'
    Check ($null -eq (& $t ('"' + $paths.Signed + '" "' + (Join-Path $base 'payload.dll') + '",Start'))) 'signed exe loading a DLL argument stays flagged'
    Check ($null -eq (& $t ('"' + $paths.Signed + '" --script C:\x\a.ps1'))) 'signed exe with a .ps1 argument stays flagged'
    Check ($null -eq (& $t ('"' + $paths.Signed + '" --from https://example.invalid/a'))) 'signed exe with a URL argument stays flagged'
    Check ($null -eq (& $t ('"' + $paths.Signed + '" \\server\share\x'))) 'signed exe with a UNC argument stays flagged'
    $r = & $t ('"' + (Join-Path $base 'Missing\gone.exe') + '"')
    Check ($null -ne $r -and $r.Verdict -eq 'Missing') 'exe that no longer exists is "does nothing", not a candidate'
    Check ($null -ne (& $t ('"' + $paths.OneDrive + '" /background')) -and (& $t ('"' + $paths.OneDrive + '" /background')).Verdict -eq 'Signed') 'signed verdict is labelled Signed'
    Check ($null -eq (& $t ('"' + (Join-Path $base 'Missing\gone.exe') + '" | "' + $paths.OneDrive + '"'))) 'task mixing a missing and a signed action stays flagged'
    Check ($null -eq (& $t ('wscript.exe "' + (Join-Path $base 'Missing\gone.vbs') + '"'))) 'missing script stays flagged'
    Check ($null -eq (& $t ('"' + (Join-Path $base 'Missing\gone.exe') + '" C:\x\a.ps1'))) 'missing exe with a script argument stays flagged'
    Check ($null -eq (& $t '"%LOCALAPPDATA%\Microsoft\OneDrive\OneDrive.exe" /background')) 'a %VARIABLE% path is never trusted (it would expand for the scanning account)'
    Check ($null -eq (& $t '"%LOCALAPPDATA%\Gone\gone.exe"')) 'a %VARIABLE% path is never called missing'
    Check ($null -eq (& $t '"C:\Users\%USERNAME%\AppData\Local\Gone\gone.exe"')) 'a rooted path with a %VARIABLE% inside is never called missing'
    Check ($null -eq (& $t ('"' + $tempExe + '"'))) 'signed exe in a Temp folder stays flagged'
    Check ($null -eq (& $t ('"C:\Users\Public\tool.exe"'))) 'exe in Users\Public stays flagged'
    Check ($null -eq (& $t ('"' + $outsideExe + '" --load "' + (Join-Path $base 'payload.bin') + '"'))) 'signed exe outside AppData pointed at an AppData file stays flagged'
    Check ($null -eq (& $t ('powershell.exe -File "' + (Join-Path $base 'a.ps1') + '"'))) 'PowerShell command stays flagged'
    Check ($null -eq (& $t ('"' + $paths.OneDrive + '" | "' + $paths.Unsigned + '"'))) 'task with one signed and one unsigned action stays flagged'
    Check ($null -ne (& $t ('"' + $paths.OneDrive + '" | ' + $paths.Launcher + ' /startInstances'))) 'task whose every action is signed is a signed program'
    Check ($null -eq (& $t 'COM handler {11111111-1111-1111-1111-111111111111}')) 'COM handler task stays as before'
    Check ($null -eq (& $t '')) 'empty command is not trusted'
    $copy = Join-Path $base 'Microsoft\OneDrive\OneDrive2.exe'; Copy-Item $paths.Unsigned $copy
    Check ($null -eq (& $t ('"' + $copy + '"'))) 'a file named like OneDrive but not signed stays flagged'

    # --- Microsoft Store app alias ------------------------------------------------
    $pkg = Join-Path $base 'WindowsAppsPkg\MSTeams_1.0_x64__8wekyb3d8bbwe'
    $null = New-Item -ItemType Directory -Force -Path $pkg
    [IO.File]::WriteAllBytes((Join-Path $pkg 'ms-teams.exe'), [byte[]](0x4D,0x5A))
    $resolver = { param($family) if ($family -eq 'MSTeams_8wekyb3d8bbwe') { $pkg } }.GetNewClosure()
    & $module { param($r) $script:SccAppxResolver=$r } $resolver
    $alias = 'C:\Users\TestUser\AppData\Local\Microsoft\WindowsApps\MSTeams_8wekyb3d8bbwe\ms-teams.exe'
    $real = & $module { param($a) Resolve-SccStoreAlias $a } $alias
    Check ($real -eq (Join-Path $pkg 'ms-teams.exe')) 'Store alias resolves to the program inside its package'
    Check ($null -eq (& $module { Resolve-SccStoreAlias 'C:\Users\TestUser\AppData\Local\Microsoft\WindowsApps\Unknown_8wekyb3d8bbwe\x.exe' })) 'alias of a package that is not installed does not resolve'
    Check ($null -eq (& $module { Resolve-SccStoreAlias 'C:\Users\TestUser\AppData\Local\Evil\ms-teams.exe' })) 'a path outside WindowsApps is not treated as a Store alias'
    & $module { $script:SccAppxResolver=$null }

    # --- collectors: Run keys ---------------------------------------------------
    & $module { function Get-SccProfileRoots { [pscustomobject]@{Profiles=@([pscustomobject]@{Sid='S-1-5-21-111-222-333-1001';Name='TestUser';Root='Registry::HKEY_USERS\S-1-5-21-111-222-333-1001';Loaded=$true;ProfilePath='C:\Users\TestUser'});Errors=@()} } }
    $values = @{
        OneDrive = '"' + $paths.OneDrive + '" /background'
        Updater  = '"' + $paths.Unsigned + '"'
        Granola  = '"' + (Join-Path $base 'Programs\@granoladesktop\Granola.exe') + '"'
    }
    $reg = & $module { param($v) Get-SccRegistryEvidence -ValueReader { param($path,$profile) if($path -like '*HKEY_USERS*\CurrentVersion\Run'){ foreach($k in $v.Keys){[pscustomobject]@{Name=$k;Kind='String';Value=$v[$k]}} } elseif($path -like '*HKEY_USERS*\Winlogon'){[pscustomobject]@{Name='Shell';Kind='String';Value=$v.OneDrive}} }.GetNewClosure() } $values
    $runFindings = @($reg.Findings | Where-Object { $_.Target -like '*\CurrentVersion\Run|*' })
    Check ($runFindings.Count -eq 1 -and $runFindings[0].Target -like '*|Updater') 'Run key: unsigned updater is the only candidate'
    Check (@($reg.NotFlagged | Where-Object { $_.Target -like '*|OneDrive' -and $_.Signer -eq 'Microsoft Corporation' -and $_.Verdict -eq 'Signed' }).Count -eq 1) 'Run key: OneDrive is listed as signed, not flagged'
    Check (@($reg.NotFlagged | Where-Object { $_.Target -like '*|Granola' -and $_.Verdict -eq 'Missing' }).Count -eq 1) 'Run key: leftover entry of an uninstalled app is listed as "does nothing", not flagged'
    Check (@($reg.Findings | Where-Object { $_.Target -like '*Winlogon|Shell' -and $_.ReviewOnly }).Count -eq 1) 'Winlogon Shell pointing at a signed program is still reported (review only)'

    # --- collectors: scheduled tasks ---------------------------------------------
    $xmlDir = Join-Path $base 'task_xml'; $null = New-Item -ItemType Directory -Path $xmlDir
    $taskSpec = @(
        [pscustomobject]@{TaskName='OneDrive Startup Task-S-1-5-21-1';TaskPath='\';State='Ready';Principal=[pscustomobject]@{UserId='TestUser'};Actions=@([pscustomobject]@{Execute=$paths.Launcher;Arguments='/startInstances'})}
        [pscustomobject]@{TaskName='ZoomUpdateTaskUser-S-1-5-21-1';TaskPath='\';State='Ready';Principal=[pscustomobject]@{UserId='TestUser'};Actions=@([pscustomobject]@{Execute=$paths.Zoom;Arguments='--action=UpdateSchedule'})}
        [pscustomobject]@{TaskName='SysHelper';TaskPath='\';State='Ready';Principal=[pscustomobject]@{UserId='SYSTEM'};Actions=@([pscustomobject]@{Execute='powershell.exe';Arguments=('-w hidden -File "' + (Join-Path $base 'x.ps1') + '"')})}
        [pscustomobject]@{TaskName='Updater';TaskPath='\';State='Ready';Principal=[pscustomobject]@{UserId='TestUser'};Actions=@([pscustomobject]@{Execute=$paths.Unsigned;Arguments=''})}
    )
    $tasks = & $module { param($spec,$dir) function Get-ScheduledTask { $spec }; function Export-ScheduledTask { param($TaskName,$TaskPath,$ErrorAction) "<Task Name='$TaskName'/>" }; Get-SccTaskEvidence -XmlDirectory $dir } $taskSpec $xmlDir
    $flagged = @($tasks.Findings | ForEach-Object { $_.Details.TaskName }) | Sort-Object
    Check (($flagged -join ',') -eq 'SysHelper,Updater') ('tasks: only the PowerShell task and the unsigned updater are candidates (got ' + ($flagged -join ',') + ')')
    Check (@($tasks.NotFlagged).Count -eq 2) 'tasks: OneDrive and Zoom are listed as signed, not flagged'
    Check (@($tasks.Items).Count -eq 4) 'tasks: every task is still in the inventory'

    # --- collectors: Startup folder -----------------------------------------------
    $profileDir = Join-Path $base 'profile'
    $startupDir = Join-Path $profileDir 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
    $null = New-Item -ItemType Directory -Force -Path $startupDir
    Set-Content -LiteralPath (Join-Path $startupDir 'Zoom.lnk') -Value 'x' -Encoding ASCII
    Set-Content -LiteralPath (Join-Path $startupDir 'helper.lnk') -Value 'x' -Encoding ASCII
    $commonDir = Join-Path $base 'common'; $null = New-Item -ItemType Directory -Force -Path $commonDir
    $targets = @{ 'zoom.lnk'=('"' + $paths.Zoom + '"'); 'helper.lnk'=('wscript.exe "' + (Join-Path $base 'h.vbs') + '"') }
    $startup = & $module { param($pd,$cd,$tg) Get-SccStartupEvidence -Profiles @([pscustomobject]@{ProfilePath=$pd;Name='TestUser';Sid='S-1-5-21-1'}) -CommonDirectory $cd -ShortcutResolver { param($f) $tg[(Split-Path $f -Leaf).ToLowerInvariant()] }.GetNewClosure() } $profileDir $commonDir $targets
    Check (@($startup.Findings).Count -eq 1 -and $startup.Findings[0].Target -like '*helper.lnk') 'startup folder: only the script shortcut is a candidate'
    Check (@($startup.NotFlagged).Count -eq 1 -and $startup.NotFlagged[0].Target -like '*Zoom.lnk') 'startup folder: Zoom shortcut is listed as signed, not flagged'

    # --- real signature reader on a real unsigned file -------------------------------
    & $module { $script:SccSignatureReader=$null; $script:SccSignatureCache=@{} }
    Check ($null -eq (& $t ('"' + $paths.Unsigned + '"'))) 'real Authenticode check: an unsigned file is not trusted'

    # --- review screen shows the list --------------------------------------------------
    $work = Join-Path $base 'run'; $null = New-Item -ItemType Directory -Force -Path (Join-Path $work 'persistence')
    $inv = [pscustomobject]@{SchemaVersion=1;RunId='run';Status='Complete';Errors=@();Findings=@();Sections=[pscustomobject]@{StartupEntriesNotFlagged=[pscustomobject]@{Status='Complete';Items=@($tasks.NotFlagged);Errors=@()}}}
    [IO.File]::WriteAllText((Join-Path $work 'persistence\inventory.json'), (ConvertTo-Json $inv -Depth 8))
    $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'Show-PersistenceReview.ps1') -WorkDir $work -WhatIf 2>&1 | Out-String
    Check ($out -match 'Startup entries left alone \(2\)' -and $out -match 'Zoom\.exe' -and $out -match 'signed by Microsoft Corporation') 'review screen lists the signed programs it left alone'
    $inv.Sections.StartupEntriesNotFlagged.Items = @($reg.NotFlagged | Where-Object Verdict -eq 'Missing')
    $work2 = Join-Path $base 'run2'; $null = New-Item -ItemType Directory -Force -Path (Join-Path $work2 'persistence')
    [IO.File]::WriteAllText((Join-Path $work2 'persistence\inventory.json'), (ConvertTo-Json $inv -Depth 8))
    $out2 = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'Show-PersistenceReview.ps1') -WorkDir $work2 -WhatIf 2>&1 | Out-String
    Check ($out2 -match 'Granola\.exe' -and $out2 -match 'no longer exists') 'review screen says a missing program does nothing'
} finally {
    & (Get-Module Persistence.Inventory) { $script:SccSignatureReader=$null; $script:SccSignatureCache=@{} }
    if (Test-Path -LiteralPath $base) { Remove-Item -LiteralPath $base -Recurse -Force }
    if ($tempExe -and (Test-Path -LiteralPath $tempExe)) { Remove-Item -LiteralPath $tempExe -Force }
    if ($outsideDir -and (Test-Path -LiteralPath $outsideDir)) { Remove-Item -LiteralPath $outsideDir -Recurse -Force }
}
if ($failures) { Write-Host "$failures check(s) failed"; exit 1 }
Write-Host 'All signed-program checks passed.'
exit 0
