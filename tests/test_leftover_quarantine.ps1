# Leftover remote-tool folders (ScreenConnect ClickOnce clients, other tools' data
# folders): what the detector offers, what the remover re-checks before a move, and
# how the review step plans them. Built from the 2026-12-20 case (6 ClickOnce folders
# and AppData\Roaming\AnyDesk). Only a temp folder is touched; nothing is moved.
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$fail = 0
function Check { param([bool]$Ok, [string]$What) if ($Ok) { Write-Host "  ok   $What" } else { Write-Host "  FAIL $What"; $script:fail++ } }
function Import-Functions {
    param([string]$File, [string[]]$Names)
    $tokens = $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($File, [ref]$tokens, [ref]$errors)
    if ($errors) { throw $errors[0] }
    foreach ($name in $Names) {
        $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
        if (-not $fn) { throw "Missing function $name in $File" }
        . ([scriptblock]::Create($fn.Extent.Text))
    }
}

$work = Join-Path $env:TEMP ('scc-leftover-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $work -Force
try {
    # --- Detector: which folders are offered ------------------------------------
    Write-Host 'Detector: Get-LeftoverItems'
    . Import-Functions (Join-Path $repo 'detect-remote-access.ps1') @('Get-LeftoverItems')
    $co = 'C:\Users\victim\AppData\Local\Apps\2.0\3M8P5RNO.KQJ\88X5BNG0.KE2'
    $review = @(
        [pscustomobject]@{ Kind = 'SupportClient'; Source = 'ClickOnce'; Path = ($co + '\scre..ient_4b14_0006.0003_none_1d4f\ScreenConnect.WindowsClient.exe'); Owner = 'victim' },
        [pscustomobject]@{ Kind = 'SupportClient'; Source = 'ClickOnce'; Path = ($co + '\scre..tion_27fa_0019.0005_4c48\ScreenConnect.WindowsClient.exe'); Owner = 'victim' },
        [pscustomobject]@{ Kind = 'SupportClient'; Source = 'ClickOnce'; Path = ($co + '\scre..tion_27fa_0019.0005_4c48\user.config'); Owner = 'victim' },
        [pscustomobject]@{ Kind = 'SupportClient'; Source = 'ClickOnce'; Path = ($co + '\scre..tion_9999_0019.0006_aaaa\ScreenConnect.WindowsClient.exe'); Owner = 'victim' },
        [pscustomobject]@{ Kind = 'SupportClient'; Source = 'ClickOnce'; Path = 'C:\Users\victim\Downloads\ScreenConnect.WindowsClient.exe'; Owner = 'victim' },
        [pscustomobject]@{ Kind = 'BinaryMetadata'; Source = 'Service'; Path = ($co + '\scre..ient_x\ScreenConnect.WindowsClient.exe') }
    )
    $others = @(
        [pscustomobject]@{ Id = 'anydesk'; Name = 'AnyDesk'; Hits = @([pscustomobject]@{ Kind = 'directory'; Name = 'AnyDesk'; Path = 'C:\Users\victim\AppData\Roaming\AnyDesk' }) },
        [pscustomobject]@{ Id = 'rustdesk'; Name = 'RustDesk'; Hits = @(
            [pscustomobject]@{ Kind = 'directory'; Name = 'RustDesk'; Path = 'C:\Users\victim\AppData\Roaming\RustDesk' },
            [pscustomobject]@{ Kind = 'service'; Name = 'RustDesk'; Path = 'C:\Program Files\RustDesk\rustdesk.exe' }) },
        [pscustomobject]@{ Id = 'teamviewer'; Name = 'TeamViewer'; Hits = @([pscustomobject]@{ Kind = 'directory'; Name = 'TeamViewer'; Path = 'C:\Program Files\TeamViewer' }) },
        [pscustomobject]@{ Id = 'supremo'; Name = 'Supremo'; Hits = @([pscustomobject]@{ Kind = 'directory'; Name = 'Supremo'; Path = 'C:\Users\victim\AppData\Roaming\Supremo' }) }
    )
    $procs = @([pscustomobject]@{ ProcessId = 42; ExecutablePath = ($co + '\scre..tion_9999_0019.0006_aaaa\ScreenConnect.WindowsClient.exe') },
               [pscustomobject]@{ ProcessId = 43; ExecutablePath = 'C:\Users\victim\AppData\Roaming\Supremo\Supremo.exe' })
    $items = @(Get-LeftoverItems -ReviewFindings $review -OtherTargets $others -Processes $procs)
    $paths = @($items | ForEach-Object { $_.Path })
    Check ($items.Count -eq 3) ('three folders offered (got ' + $items.Count + ': ' + ($paths -join '; ') + ')')
    Check ($paths -contains ($co + '\scre..ient_4b14_0006.0003_none_1d4f')) 'ClickOnce component folder offered'
    Check (@($paths | Where-Object { $_ -eq ($co + '\scre..tion_27fa_0019.0005_4c48') }).Count -eq 1) 'ClickOnce app folder offered once (exe and user.config in it)'
    Check ($paths -contains 'C:\Users\victim\AppData\Roaming\AnyDesk') 'AnyDesk settings folder offered'
    Check ($paths -notcontains ($co + '\scre..tion_9999_0019.0006_aaaa')) 'a running ClickOnce client is not offered'
    Check ($paths -notcontains 'C:\Users\victim\AppData\Roaming\RustDesk') 'a tool with a service is not offered'
    Check ($paths -notcontains 'C:\Program Files\TeamViewer') 'a Program Files folder is not offered'
    Check ($paths -notcontains 'C:\Users\victim\AppData\Roaming\Supremo') 'a folder a program runs from is not offered'
    Check (@($items | Where-Object { $_.Kind -eq 'ToolDataFolder' -and $_.TargetId -eq 'anydesk' -and $_.Owner -eq 'victim' }).Count -eq 1) 'AnyDesk item carries tool id and owner'

    # --- Remover: the re-check before a move --------------------------------------
    Write-Host 'Remover: Test-PlannedLeftoverItem'
    . Import-Functions (Join-Path $repo 'remove-screenconnect.ps1') @('Test-PathContained', 'Get-EntryPropertySafe', 'Get-LeftoverLeafPatterns', 'Test-PlannedLeftoverItem')
    $prof = Join-Path $work 'Users\victim'
    $store = Join-Path $prof 'AppData\Local\Apps\2.0\AAA.KQJ\BBB.KE2'
    $click = Join-Path $store 'scre..tion_27fa_0019.0005_4c48'
    $null = New-Item -ItemType Directory -Path $click -Force
    Set-Content -LiteralPath (Join-Path $click 'ScreenConnect.WindowsClient.exe') -Value 'x'
    $noexe = Join-Path $store 'scre..ient_empty'
    $null = New-Item -ItemType Directory -Path $noexe -Force
    $any = Join-Path $prof 'AppData\Roaming\AnyDesk'
    $null = New-Item -ItemType Directory -Path $any -Force
    Set-Content -LiteralPath (Join-Path $any 'connection_trace.txt') -Value 'x'
    $chrome = Join-Path $prof 'AppData\Roaming\Google'
    $null = New-Item -ItemType Directory -Path $chrome -Force
    $docsAny = Join-Path $prof 'Documents\AnyDesk'
    $null = New-Item -ItemType Directory -Path $docsAny -Force
    $profiles = @($prof)
    function Entry($kind, $path, $target = '') { [pscustomobject]@{ Kind = $kind; Path = $path; TargetId = $target; Product = 'test' } }
    $t = { param($e, $p = @()) Test-PlannedLeftoverItem -Entry $e -Profiles $profiles -Processes $p }

    $r = & $t (Entry 'ClickOnceScreenConnect' $click 'screenconnect')
    Check ($r.Ok -and -not $r.Reason) 'ClickOnce folder passes'
    $r = & $t (Entry 'ToolDataFolder' $any 'anydesk')
    Check ($r.Ok -and -not $r.Reason) 'AnyDesk folder passes'
    $r = & $t (Entry 'ToolDataFolder' (Join-Path $prof 'AppData\Roaming\AnyDeskGone') 'anydesk')
    Check ($r.Ok -and $r.Reason -eq 'AlreadyAbsent') 'a folder already gone is reported, not an error'
    $r = & $t (Entry 'ClickOnceScreenConnect' $noexe 'screenconnect')
    Check (-not $r.Ok -and $r.Reason -match 'WindowsClient') 'ClickOnce folder without the client is refused'
    $r = & $t (Entry 'ClickOnceScreenConnect' (Join-Path $prof 'AppData\Local\Apps\2.0\AAA.KQJ') 'screenconnect')
    Check (-not $r.Ok) 'the ClickOnce store itself is refused'
    $r = & $t (Entry 'ToolDataFolder' $chrome 'anydesk')
    Check (-not $r.Ok -and $r.Reason -match 'does not match') 'another program''s folder is refused'
    $r = & $t (Entry 'ToolDataFolder' $docsAny 'anydesk')
    Check (-not $r.Ok -and $r.Reason -match 'directly inside') 'an AnyDesk folder outside AppData is refused'
    $nested = Join-Path $prof 'AppData\Roaming\Vendor\AnyDesk'
    $null = New-Item -ItemType Directory -Path $nested -Force
    $r = & $t (Entry 'ToolDataFolder' $nested 'anydesk')
    Check (-not $r.Ok -and $r.Reason -match 'directly inside') 'an AnyDesk folder nested deeper in AppData is refused'
    $r = & $t (Entry 'ToolDataFolder' $any 'screenconnect')
    Check (-not $r.Ok) 'a tool id with no data folder is refused'
    $r = & $t (Entry 'ToolDataFolder' $any '')
    Check (-not $r.Ok) 'no tool id is refused'
    $r = & $t (Entry 'Whatever' $any 'anydesk')
    Check (-not $r.Ok -and $r.Reason -match 'unknown') 'an unknown kind is refused'
    $r = & $t (Entry 'ToolDataFolder' $any 'anydesk') @([pscustomobject]@{ ProcessId = 7; ExecutablePath = (Join-Path $any 'AnyDesk.exe') })
    Check (-not $r.Ok -and $r.Reason -match 'running') 'a folder a program runs from is refused'
    $r = & $t (Entry 'ToolDataFolder' 'relative\AnyDesk' 'anydesk')
    Check (-not $r.Ok) 'a relative path is refused'
    $r = Test-PlannedLeftoverItem -Entry (Entry 'ToolDataFolder' $any 'anydesk') -Profiles @((Join-Path $work 'Users\someoneelse')) -Processes @()
    Check (-not $r.Ok) 'a folder outside every known profile is refused'

    # A junction on the path: the folder looks right but points elsewhere.
    $real = Join-Path $work 'elsewhere\Roaming'
    $null = New-Item -ItemType Directory -Path (Join-Path $real 'AnyDesk') -Force
    $jprof = Join-Path $work 'Users\jvictim'
    $null = New-Item -ItemType Directory -Path (Join-Path $jprof 'AppData') -Force
    $null = cmd /c mklink /J "$(Join-Path $jprof 'AppData\Roaming')" "$real" 2>&1
    if (Test-Path -LiteralPath (Join-Path $jprof 'AppData\Roaming\AnyDesk')) {
        $r = Test-PlannedLeftoverItem -Entry (Entry 'ToolDataFolder' (Join-Path $jprof 'AppData\Roaming\AnyDesk') 'anydesk') -Profiles @($jprof) -Processes @()
        Check (-not $r.Ok) 'a junction on the path is refused'
        cmd /c rmdir "$(Join-Path $jprof 'AppData\Roaming')" | Out-Null
    } else { Write-Host '  skip junction case (mklink /J unavailable)' }

    Check ((@(Get-LeftoverLeafPatterns -TargetId 'anydesk' -TargetsFile (Join-Path $repo 'targets.json')) -join ',') -eq 'AnyDesk*') 'AnyDesk data folder name from targets.json'
    Check (@(Get-LeftoverLeafPatterns -TargetId 'teamviewer' -TargetsFile (Join-Path $repo 'targets.json')).Count -eq 0) 'TeamViewer has no AppData data folder'
    Check ((@(Get-LeftoverLeafPatterns -TargetId 'anydesk' -TargetsFile (Join-Path $work 'missing.json')) -join ',') -eq 'AnyDesk*') 'built-in names when targets.json is missing'

    # --- Review step: numbering, y skip, n keep, plan --------------------------------
    Write-Host 'Review: Invoke-ReviewAndRemove.ps1 with leftover folders'
    function New-Case([string]$Name, [int]$Installers, [int]$Leftovers) {
        $dir = Join-Path $work ($Name + '\detect\RUN_1')
        $null = New-Item -ItemType Directory -Path $dir -Force
        $doc = [ordered]@{
            Tool = 'detect-remote-access.ps1'; Version = 'test'; RunId = 'T'; ComputerName = 'TESTPC'
            ScreenConnect = [ordered]@{ Instances = @(); ParseIssues = @(); Historical = @(); RawFilesSaved = @()
                InstallerFiles = @(for ($i = 1; $i -le $Installers; $i++) { [ordered]@{ Path = ('C:\Users\victim\Downloads\ScreenConnect.ClientSetup' + $i + '.exe'); Sha256 = ('AB' * 32); MatchedBy = 'file name' } }) }
            OtherTargets = @()
            LeftoverItems = @(for ($i = 1; $i -le $Leftovers; $i++) { [ordered]@{ Kind = 'ClickOnceScreenConnect'; TargetId = 'screenconnect'; Product = 'ScreenConnect ClickOnce client'; Path = ('C:\Users\victim\AppData\Local\Apps\2.0\A\B\scre..tion_' + $i); Reason = 'r' } })
        }
        $f = Join-Path $dir 'findings.json'
        $doc | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $f -Encoding UTF8
        return $f
    }
    function Invoke-Review([string]$Name, [int]$Installers, [int]$Leftovers, [string]$Stdin) {
        $f = New-Case $Name $Installers $Leftovers
        $wd = Join-Path $work ($Name + '\wd')
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = 'powershell.exe'
        $psi.Arguments = '-NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $repo 'Invoke-ReviewAndRemove.ps1') + '" -FindingsJson "' + $f + '" -WorkDir "' + $wd + '" -MinFreeGB 0 -WhatIfOnly'
        $psi.UseShellExecute = $false; $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
        $p = [System.Diagnostics.Process]::Start($psi)
        $p.StandardInput.Write($Stdin); $p.StandardInput.Close()
        $out = $p.StandardOutput.ReadToEnd() + $p.StandardError.ReadToEnd()
        $null = $p.WaitForExit(60000)
        $plan = $null; $kept = $null
        if (Test-Path -LiteralPath (Join-Path $wd 'plan.json')) { $plan = Get-Content -LiteralPath (Join-Path $wd 'plan.json') -Raw | ConvertFrom-Json }
        if (Test-Path -LiteralPath (Join-Path $wd 'kept-instances.json')) { $kept = Get-Content -LiteralPath (Join-Path $wd 'kept-instances.json') -Raw | ConvertFrom-Json }
        return [pscustomobject]@{ Exit = $p.ExitCode; Out = $out; Plan = $plan; Kept = $kept }
    }
    function Leaves($list) { return (@($list) | ForEach-Object { Split-Path -Leaf $_.Path }) -join '|' }

    $r = Invoke-Review 'only-y' 0 2 "y`n"
    Check ($r.Exit -eq 0 -and $r.Plan -and (Leaves $r.Plan.LeftoverItems) -eq 'scre..tion_1|scre..tion_2') 'leftovers only, y: both planned'
    Check ($r.Out -match "2 leftover remote-tool folder\(s\) will be quarantined on 'y'") 'leftovers only: the console says what y does'
    Check ($r.Out -match '\[1\] C:\\Users\\victim\\AppData\\Local\\Apps\\2\.0') 'leftovers only: numbered from 1'
    Check ($r.Plan.Decision -eq 'ALL_REMOVE') 'leftovers only, y: decision ALL_REMOVE'

    $r = Invoke-Review 'only-skip' 0 2 "y skip 2`n"
    Check ($r.Plan -and (Leaves $r.Plan.LeftoverItems) -eq 'scre..tion_1' -and (Leaves $r.Plan.LeftLeftoverItems) -eq 'scre..tion_2') 'y skip 2: folder 1 planned, folder 2 left'
    Check ($r.Kept -and (Leaves $r.Kept.LeftLeftoverItems) -eq 'scre..tion_2') 'y skip 2: kept-instances.json records the folder left in place'
    Check ($r.Plan.Decision -eq 'PARTIAL_REMOVE') 'y skip 2: decision PARTIAL_REMOVE'

    $r = Invoke-Review 'only-keep' 0 2 "n keep`n"
    Check ($r.Exit -eq 0 -and $null -eq $r.Plan -and $r.Kept -and @($r.Kept.LeftLeftoverItems).Count -eq 2) 'n keep: no plan, both recorded as left'

    $r = Invoke-Review 'only-no' 0 2 "n`n"
    Check ($r.Exit -eq 0 -and $null -eq $r.Plan) 'n: nothing planned'

    $r = Invoke-Review 'mixed' 2 2 "y skip 1,4`n"
    Check ($r.Plan -and (Leaves $r.Plan.ScreenConnectInstallerFiles) -eq 'ScreenConnect.ClientSetup2.exe') 'mixed y skip 1,4: installer 2 planned'
    Check ((Leaves $r.Plan.LeftoverItems) -eq 'scre..tion_1') 'mixed y skip 1,4: leftover 3 (first folder) planned'
    Check ((Leaves $r.Plan.LeftLeftoverItems) -eq 'scre..tion_2' -and (Leaves $r.Plan.LeftInstallerFiles) -eq 'ScreenConnect.ClientSetup1.exe') 'mixed y skip 1,4: installer 1 and folder 4 left'
    Check ($r.Out -match '\[3\] C:\\Users\\victim\\AppData') 'mixed: folders numbered after the installer files'

    $r = Invoke-Review 'mixed-bad' 1 1 "y skip 3`nn`n"
    Check ($null -eq $r.Plan -and $r.Out -match 'not in the list') 'a number past the list is refused and asked again'

    $r = Invoke-Review 'none' 0 0 ''
    Check ($r.Exit -eq 0 -and $null -eq $r.Plan -and $r.Out -match 'nothing to remove') 'no leftovers: nothing asked'

    # --- Window: tick boxes follow the same numbers ----------------------------------
    Write-Host 'Window: findings view and tick boxes'
    Import-Module (Join-Path $repo 'gui\Gui.Core.psm1') -Force
    $v = Get-GuiFindingsView -Path (New-Case 'gui' 2 2)
    Check ((@($v.LeftoverItems) | ForEach-Object { $_.Number }) -join ',' -eq '3,4') 'view numbers folders after the installer files'
    $gast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $repo 'gui\Start-CleanupGui.ps1'), [ref]$null, [ref]$null)
    . ([scriptblock]::Create(($gast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-InstallerFileChecks' }, $true)).Extent.Text))
    . ([scriptblock]::Create(($gast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-RemoveConfirmAnswer' }, $true)).Extent.Text))
    $checks = @(Get-InstallerFileChecks -View $v)
    Check ($checks.Count -eq 4 -and (($checks | ForEach-Object { $_.Number }) -join ',') -eq '1,2,3,4') 'four tick boxes, numbered 1-4'
    $ticked = @{}; foreach ($c in $checks) { $ticked[$c.Key] = $true }; $ticked[$checks[3].Key] = $false
    Check ((Get-RemoveConfirmAnswer -Accept 'y' -FileChecks $checks -Ticked $ticked) -eq 'y skip 4') 'unticking folder 4 sends y skip 4'
    $old = [pscustomobject]@{ InstallerFiles = @([pscustomobject]@{ Number = 1; Path = 'p' }) }
    Check (@(Get-InstallerFileChecks -View $old).Count -eq 1) 'a view without leftovers still works'
} finally {
    try { cmd /c rmdir "$(Join-Path $work 'Users\jvictim\AppData\Roaming')" 2>$null | Out-Null } catch { }
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

if ($fail -gt 0) { Write-Host "FAIL: $fail check(s) failed"; exit 1 }
Write-Host 'PASS: leftover remote-tool folders'
