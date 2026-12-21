# Removing a hidden ManageEngine Endpoint Central agent, built from the
# 2026-12-20 case (service "EdgeWebView", driver "acp_driver", product code
# {6AD2231F-...}, server endpoint.microcoft.co): what the detector offers, what
# the remover checks again, the order it removes things in, how the review step
# plans it, the window's tick box and the report. Only a folder under
# ProgramData and a key under HKCU are touched; services, msiexec, sc.exe and
# reg.exe are stand-ins.
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$fail = 0
function Check { param([bool]$Ok, [string]$What) if ($Ok) { Write-Host "  ok   $What" } else { Write-Host "  FAIL $What"; $script:fail++ } }
function Import-Functions {
    param([string]$File, [string[]]$Names, [string[]]$Vars = @())
    $tokens = $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($File, [ref]$tokens, [ref]$errors)
    if ($errors) { throw $errors[0] }
    foreach ($name in $Names) {
        $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
        if (-not $fn) { throw "Missing function $name in $File" }
        . ([scriptblock]::Create($fn.Extent.Text))
    }
    foreach ($var in $Vars) {
        $as = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq ('$script:' + $var) }, $true)
        if (-not $as) { throw "Missing `$script:$var in $File" }
        . ([scriptblock]::Create($as.Extent.Text))
    }
}

$code = '{6AD2231F-FF48-4D59-AC26-405AFAE23DB7}'
$work = Join-Path $env:TEMP ('scc-agent-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $work -Force
$pd = Join-Path $env:ProgramData ('SccAgentTest-' + [guid]::NewGuid().ToString('N'))
$regRoot = 'HKCU:\Software\SccAgentTest-' + [guid]::NewGuid().ToString('N')
try {
    # ==================================================================== detector
    Write-Host 'Detector: removal entry for a FOUND agent'
    . Import-Functions (Join-Path $repo 'detect-remote-access.ps1') @('Get-LaunchExePath', 'Get-EditDistance', 'Get-LookalikeHostReason',
        'Test-MicrosoftInstallLocation', 'Get-MicrosoftLookalikeParts', 'Test-MicrosoftSigned', 'ConvertFrom-UnixSecondsUtc',
        'Get-ManageEngineAgentRecord', 'Get-ManageEngineAgentRoot', 'Get-UninstallEntryRows', 'Get-ManageEngineProductCodes', 'Find-DisguisedAgentEvidence') @(
        'LookalikeBrands', 'RmmSignerPattern', 'MicrosoftLookalikePattern', 'ManageEngineKnownProductCodes')
    function Get-FileFacts { param([string]$Path) [ordered]@{ Path = $Path; Exists = $true; SignatureStatus = 'Valid'; SignerSubject = 'CN=Zoho Corporation Private Limited, O=Zoho Corporation Private Limited, C=IN'; Sha256 = 'AB'; ProductName = $null } }
    function New-Svc { param($Name, $Display, $Path) [pscustomobject]@{ Name = $Name; DisplayName = $Display; PathName = $Path; Description = $Display; State = 'Running'; StartMode = 'Auto'; StartName = 'LocalSystem' } }

    Check ((Get-ManageEngineAgentRoot 'C:\Program Files (x86)\EdgeWebView\UEMS_Agent\bin\dcagentservice.exe') -eq 'C:\Program Files (x86)\EdgeWebView\UEMS_Agent') 'agent folder from the service program'
    Check ((Get-ManageEngineAgentRoot 'C:\Program Files (x86)\EdgeWebView\UEMS_Agent\') -eq 'C:\Program Files (x86)\EdgeWebView\UEMS_Agent') 'agent folder from the registry InstallDir (trailing slash)'
    Check ((Get-ManageEngineAgentRoot '"C:\Program Files (x86)\DesktopCentral_Agent\bin\x.exe"') -eq 'C:\Program Files (x86)\DesktopCentral_Agent') 'DesktopCentral_Agent folder'
    Check ($null -eq (Get-ManageEngineAgentRoot 'C:\Program Files\UEMS_AgentX\bin\x.exe')) 'a folder that only starts with UEMS_Agent is not the agent folder'
    Check ($null -eq (Get-ManageEngineAgentRoot '')) 'empty path'

    $src = 'C:\Users\TestUser\AppData\Roaming\TENORSHARE(HONGKONG)LIMITED\PassFab Android Unlock\prerequisites\EdgeWebView'
    $rows = @(
        [pscustomobject]@{ KeyName = $code; DisplayName = 'EdgeWebView'; Publisher = 'Microsoft Corporation'; InstallSource = ($src + '\'); UninstallString = ('MsiExec.exe /I' + $code); ModifyPath = ('MsiExec.exe /I' + $code) }
        [pscustomobject]@{ KeyName = 'Microsoft EdgeWebView'; DisplayName = 'Microsoft Edge WebView2 Runtime'; Publisher = 'Microsoft Corporation'; InstallSource = ''; UninstallString = 'setup.exe --uninstall'; ModifyPath = '' }
        [pscustomobject]@{ KeyName = '{11111111-2222-3333-4444-555555555555}'; DisplayName = 'Zoom'; Publisher = 'Zoom'; InstallSource = 'C:\x\'; UninstallString = 'MsiExec.exe /X{11111111-2222-3333-4444-555555555555}'; ModifyPath = '' }
        [pscustomobject]@{ KeyName = '{AAAAAAAA-2222-3333-4444-555555555555}'; DisplayName = 'EdgeWebView'; Publisher = 'x'; InstallSource = ''; UninstallString = 'C:\evil\uninstall.exe'; ModifyPath = '' }
        [pscustomobject]@{ KeyName = '{BBBBBBBB-2222-3333-4444-555555555555}'; DisplayName = 'Something'; Publisher = 'x'; InstallSource = ($src + '\'); UninstallString = 'MsiExec.exe /X{BBBBBBBB-2222-3333-4444-555555555555}'; ModifyPath = '' }
        [pscustomobject]@{ KeyName = '{CCCCCCCC-2222-3333-4444-555555555555}'; DisplayName = 'ManageEngine UEMS - Agent'; Publisher = 'Zoho'; InstallSource = ''; UninstallString = 'MsiExec.exe /X{CCCCCCCC-2222-3333-4444-555555555555}'; ModifyPath = '' }
    )
    $record = [pscustomobject]@{
        RegistryKey = 'HKLM:\SOFTWARE\WOW6432Node\AdventNet\DesktopCentral\DCAgent'; ServerName = 'endpoint.microcoft.co'; ServerAddress = 'endpoint.microcoft.co'
        ServerAddress2 = '192.168.88.15'; LastServerUsed = 'endpoint.microcoft.co'; AgentServiceName = 'EdgeWebView'
        InstallDir = 'C:\Program Files (x86)\EdgeWebView\UEMS_Agent\'; InstalledFrom = ($src + '\EdgeWebViewUpdate.msi')
    }
    $codes = @(Get-ManageEngineProductCodes -ServiceNames @('EdgeWebView') -Rows $rows)
    Check ($codes -contains $code) 'known agent product code found'
    Check ($codes -notcontains '{BBBBBBBB-2222-3333-4444-555555555555}') 'a shared MSI folder alone is insufficient'
    Check ($codes -notcontains '{CCCCCCCC-2222-3333-4444-555555555555}') 'another ManageEngine package is excluded'
    $byService = @(Get-ManageEngineProductCodes -ServiceNames @('ManageEngine UEMS - Agent') -Rows @($rows[5]))
    Check ($byService.Count -eq 1 -and $byService[0] -eq $rows[5].KeyName) 'an MSI matching the agent service is included'
    Check ($codes -notcontains '{11111111-2222-3333-4444-555555555555}') 'an unrelated MSI (Zoom) is not taken'
    Check ($codes -notcontains '{AAAAAAAA-2222-3333-4444-555555555555}') 'an entry that is not a Windows Installer uninstall is not taken'
    Check (@($codes | Where-Object { $_ -like '*Edge*' }).Count -eq 0) 'the real Edge WebView2 runtime is not taken'

    $edge = New-Svc 'EdgeWebView' 'EdgeWebView' '"C:\Program Files (x86)\EdgeWebView\UEMS_Agent\bin\dcagentservice.exe"'
    $r = Find-DisguisedAgentEvidence -Services @($edge) -AgentRecord $record -UninstallRows @($rows[0], $rows[1], $rows[2])
    Check (@($r.Removals).Count -eq 1) ('real case: one removal entry (got ' + @($r.Removals).Count + ')')
    $rm = $r.Removals[0]
    Check ($rm.Kind -eq 'ManageEngineAgent' -and $rm.InstallDir -eq 'C:\Program Files (x86)\EdgeWebView\UEMS_Agent') 'real case: agent folder'
    Check ((@($rm.ProductCodes) -join ',') -eq $code) 'real case: product code'
    Check ((@($rm.ServiceNames) -join ',') -eq 'EdgeWebView') 'real case: service'
    Check ($rm.RegistryKey -eq 'HKLM:\SOFTWARE\WOW6432Node\AdventNet\DesktopCentral\DCAgent' -and $rm.Server -eq 'endpoint.microcoft.co') 'real case: registry key and server'
    $legit = New-Svc 'ManageEngine Desktop Central - Agent' 'ManageEngine Desktop Central - Agent' '"C:\Program Files (x86)\DesktopCentral_Agent\bin\dcagentservice.exe"'
    $legitRecord = [pscustomobject]@{ ServerName = 'desktopcentral.school.org'; ServerAddress = '10.0.0.20'; LastServerUsed = $null; ServerAddress2 = $null; RegistryKey = 'HKLM:\SOFTWARE\WOW6432Node\AdventNet\DesktopCentral\DCAgent'
        InstallDir = 'C:\Program Files (x86)\DesktopCentral_Agent\'; InstalledFrom = 'C:\Windows\Temp\dcagent\DesktopCentralAgent.msi'; AgentServiceName = 'ManageEngine Desktop Central - Agent' }
    $r = Find-DisguisedAgentEvidence -Services @($legit) -AgentRecord $legitRecord -UninstallRows @()
    Check ($r.Findings.Count -eq 1 -and $r.Findings[0].Level -eq 'Review' -and @($r.Removals).Count -eq 0) 'an agent marked CHECK (customer''s own IT?) is not offered for removal'
    $r = Find-DisguisedAgentEvidence -Services @($edge, $legit) -AgentRecord $legitRecord -UninstallRows $rows
    Check ($r.Removals.Count -eq 1 -and $r.Removals[0].InstallDir -like '*\EdgeWebView\UEMS_Agent' -and -not $r.Removals[0].RegistryKey -and $r.Removals[0].ProductCodes.Count -eq 0) 'a second agent keeps its folder, registry key and MSI'
    $r = Find-DisguisedAgentEvidence -Services @($legit, $edge) -AgentRecord $record -UninstallRows $rows
    Check ($r.Removals.Count -eq 1 -and $r.Removals[0].InstallDir -like '*\EdgeWebView\UEMS_Agent' -and $r.Findings[0].Level -eq 'Review') 'the disguised agent server does not implicate a separate installation'
    $r = Find-DisguisedAgentEvidence -Services @($edge) -SkipRegistry
    Check (@($r.Removals).Count -eq 1 -and @($r.Removals[0].ProductCodes).Count -eq 0 -and $r.Removals[0].InstallDir -like '*\UEMS_Agent') 'service only: offered by its folder, without reading the registry'

    # ===================================================================== remover
    Write-Host 'Remover: check again, then remove in order'
    . Import-Functions (Join-Path $repo 'remove-screenconnect.ps1') @('Expand-Env', 'Test-PathContained', 'Get-EntryPropertySafe',
        'ConvertTo-ServiceBinaryPath', 'Get-ServicesInFolder', 'Get-AgentUninstallEntry', 'Test-PlannedAgentRemoval',
        'Invoke-AgentScCommand', 'Remove-AgentRegistryKey', 'Invoke-AgentRemoval') @('ManageEngineKnownProductCodes', 'ManageEngineAgentKeys')

    Check ((ConvertTo-ServiceBinaryPath '\??\C:\Program Files (x86)\EdgeWebView\UEMS_Agent\appctrl\bin\NotifDriver_W10x64.sys') -eq 'C:\Program Files (x86)\EdgeWebView\UEMS_Agent\appctrl\bin\NotifDriver_W10x64.sys') 'driver path with \??\ (the real acp_driver)'
    Check ((ConvertTo-ServiceBinaryPath '"C:\Program Files (x86)\EdgeWebView\UEMS_Agent\bin\dcagentservice.exe" -run') -eq 'C:\Program Files (x86)\EdgeWebView\UEMS_Agent\bin\dcagentservice.exe') 'quoted service path with arguments'
    Check ((ConvertTo-ServiceBinaryPath 'system32\drivers\pdc.sys') -eq (Join-Path $env:SystemRoot 'system32\drivers\pdc.sys')) 'bare system32 driver path'

    # Stand-ins for everything that changes the PC.
    $script:Log = New-Object System.Collections.ArrayList
    $script:Manifest = New-Object System.Collections.ArrayList
    $script:Calls = New-Object System.Collections.ArrayList
    function Write-Log { param([string]$Message, [string]$Level = 'Info') [void]$script:Log.Add($Message) }
    function Add-ManifestEntry { param([string]$InstanceId, [string]$Action, [string]$Target, [string]$Result, [string]$Details = '', [object]$ExitCode = $null, [string]$SourcePath = '', [string]$DestinationPath = '', [string]$SourceIdentity = '')
        [void]$script:Manifest.Add([pscustomobject]@{ InstanceId = $InstanceId; Action = $Action; Target = $Target; Result = $Result; Details = $Details; DestinationPath = $DestinationPath }) }
    function Stop-ServiceSafe { param([string]$ServiceName, [string]$InstanceId) [void]$script:Calls.Add('stop-service ' + $ServiceName); return $true }
    function Kill-ProcessesForInstance { param([string]$InstallDir, [string]$ServiceName, [string]$InstanceId) [void]$script:Calls.Add('kill ' + $InstallDir); return $true }
    function Clean-Persistence { param([string]$InstallDir, [string]$InstanceId) [void]$script:Calls.Add('persistence ' + $InstallDir); return $true }
    function Get-QuarantineDir { param([string]$WorkDir, [switch]$Prepare) $q = Join-Path $WorkDir 'quarantine'; if (-not (Test-Path $q)) { $null = New-Item -ItemType Directory -Path $q -Force }; return $q }
    $script:MoveResult = 'MovedNow'
    function Move-ToQuarantine { param([string]$SourcePath, [string]$InstanceId, [string]$Description, [switch]$NoDefer)
        [void]$script:Calls.Add('quarantine ' + $SourcePath)
        if ($script:MoveResult -ne 'MovedNow') { return $script:MoveResult }
        $dest = Join-Path (Get-QuarantineDir -WorkDir $WorkDir) ([guid]::NewGuid().ToString('N'))
        Move-Item -LiteralPath $SourcePath -Destination $dest
        return 'MovedNow' }

    $WorkDir = Join-Path $work 'run'; $null = New-Item -ItemType Directory -Path $WorkDir -Force
    $Execute = $true
    function New-AgentFixture {
        param([switch]$NoExe)
        if (Test-Path -LiteralPath $pd) { Remove-Item -LiteralPath $pd -Recurse -Force }
        $dir = Join-Path $pd 'Program Files (x86)\EdgeWebView\UEMS_Agent'
        $null = New-Item -ItemType Directory -Path (Join-Path $dir 'bin') -Force
        $null = New-Item -ItemType Directory -Path (Join-Path $dir 'appctrl\bin') -Force
        if (-not $NoExe) { Set-Content -LiteralPath (Join-Path $dir 'bin\dcagentservice.exe') -Value 'MZ' -Encoding ASCII }
        Set-Content -LiteralPath (Join-Path $dir 'appctrl\bin\NotifDriver_W10x64.sys') -Value 'MZ' -Encoding ASCII
        if (Test-Path -LiteralPath $regRoot) { Remove-Item -LiteralPath $regRoot -Recurse -Force }
        $key = $regRoot + '\AdventNet\DesktopCentral\DCAgent'
        $null = New-Item -Path $key -Force
        New-ItemProperty -LiteralPath $key -Name 'DCServerName' -Value 'endpoint.microcoft.co' -Force | Out-Null
        $script:ManageEngineAgentKeys = @($key)
        $script:Log.Clear(); $script:Manifest.Clear(); $script:Calls.Clear(); $script:MoveResult = 'MovedNow'
        $script:State = @{ Uninstalled = $false; MsiExit = 0; DeleteExit = @{}; Deleted = @{} }
        return [pscustomobject]@{ Dir = $dir; Key = $key }
    }
    $script:AgentTestHooks = @{
        GetServices = { param($Folder)
            # The service and the driver, as the registry lists them. A deleted service stays listed
            # (marked for deletion until the restart), like on a real PC.
            if (-not ($Folder -like '*EdgeWebView\UEMS_Agent')) { return @() }
            if ($script:State.Uninstalled) { return @() }
            @([pscustomobject]@{ Name = 'EdgeWebView'; Binary = (Join-Path $Folder 'bin\dcagentservice.exe'); IsDriver = $false },
              [pscustomobject]@{ Name = 'acp_driver'; Binary = (Join-Path $Folder 'appctrl\bin\NotifDriver_W10x64.sys'); IsDriver = $true }) }
        GetUninstallEntry = { param($ProductCode)
            if ($ProductCode -eq '{DDDDDDDD-2222-3333-4444-555555555555}') { return [pscustomobject]@{ KeyPath = 'x'; DisplayName = 'Zoho Meeting'; Publisher = 'Zoho'; UninstallString = ('MsiExec.exe /X' + $ProductCode); ModifyPath = '' } }
            if ($ProductCode -eq '{6AD2231F-FF48-4D59-AC26-405AFAE23DB7}' -and -not $script:State.Uninstalled) { return [pscustomobject]@{ KeyPath = 'x'; DisplayName = 'EdgeWebView'; Publisher = 'Microsoft Corporation'; UninstallString = 'MsiExec.exe /I{6AD2231F-FF48-4D59-AC26-405AFAE23DB7}'; ModifyPath = '' } }
            if ($ProductCode -eq '{11111111-2222-3333-4444-555555555555}') { return [pscustomobject]@{ KeyPath = 'x'; DisplayName = 'Zoom'; Publisher = 'Zoom Video'; UninstallString = 'MsiExec.exe /X{11111111-2222-3333-4444-555555555555}'; ModifyPath = '' } }
            return $null }
        RunProcess = { param($File, $ProcArgs) [void]$script:Calls.Add('run ' + $File + ' ' + $ProcArgs); [pscustomobject]@{ ExitCode = $script:State.MsiExit; TimedOut = $false } }
        ScCommand = { param($Verb, $Name) [void]$script:Calls.Add('sc ' + $Verb + ' ' + $Name); if ($Verb -eq 'delete' -and $script:State.DeleteExit.ContainsKey($Name)) { return $script:State.DeleteExit[$Name] }; return 0 }
        ExportKey = { param($RegPath, $File) [void]$script:Calls.Add('export ' + $RegPath); [IO.File]::WriteAllText($File, "Windows Registry Editor Version 5.00`r`n`r`n[HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\AdventNet\DesktopCentral\DCAgent]`r`n", [Text.Encoding]::Unicode); return $true }
    }
    function New-Entry { param($Dir, $Key, $Codes = @($code)) [pscustomobject]@{ Kind = 'ManageEngineAgent'; Product = 'ManageEngine Endpoint Central agent'; InstallDir = $Dir; ServiceNames = @('EdgeWebView'); ProductCodes = @($Codes); RegistryKey = $Key; Server = 'endpoint.microcoft.co' } }
    function Get-Result { param($Action) @($script:Manifest | Where-Object Action -eq $Action) }

    # --- the re-check -------------------------------------------------------------
    $fx = New-AgentFixture
    $chk = Test-PlannedAgentRemoval -Entry (New-Entry $fx.Dir $fx.Key)
    Check ($chk.Ok -and $chk.Reason -eq 'Verified') 'real layout: verified'
    Check ((@($chk.Services | ForEach-Object { $_.Name }) -join ',') -eq 'EdgeWebView,acp_driver') 'real layout: service and driver found by folder'
    Check ((@($chk.ProductCodes) -join ',') -eq $code -and $chk.RegistryKey -eq $fx.Key) 'real layout: product code and registry key'
    Check (-not (Test-PlannedAgentRemoval -Entry (New-Entry ($fx.Dir + 'X') $fx.Key)).Ok) 'a folder not named UEMS_Agent is refused'
    Check (-not (Test-PlannedAgentRemoval -Entry (New-Entry 'C:\Users\TestUser\AppData\Local\UEMS_Agent' $fx.Key)).Ok) 'a folder in a user profile is refused'
    Check (-not (Test-PlannedAgentRemoval -Entry (New-Entry (Join-Path $env:SystemRoot 'UEMS_Agent') $fx.Key)).Ok) 'a folder in Windows is refused'
    Check (-not (Test-PlannedAgentRemoval -Entry (New-Entry 'UEMS_Agent' $fx.Key)).Ok) 'a relative folder is refused'
    Check (-not (Test-PlannedAgentRemoval -Entry ([pscustomobject]@{ Kind = 'SomethingElse'; InstallDir = $fx.Dir })).Ok) 'an unknown kind is refused'
    $bad = Test-PlannedAgentRemoval -Entry (New-Entry $fx.Dir $fx.Key @('{11111111-2222-3333-4444-555555555555}'))
    Check (-not $bad.Ok -and $bad.Reason -match 'does not belong') 'a product code of another program (Zoom) is refused'
    $bad = Test-PlannedAgentRemoval -Entry (New-Entry $fx.Dir $fx.Key @('{DDDDDDDD-2222-3333-4444-555555555555}'))
    Check (-not $bad.Ok -and $bad.Reason -match 'does not belong') 'the remover refuses a different application from the same publisher'
    Check (-not (Test-PlannedAgentRemoval -Entry (New-Entry $fx.Dir $fx.Key @('not-a-guid'))).Ok) 'a product code that is not a GUID is refused'
    $bad = Test-PlannedAgentRemoval -Entry (New-Entry $fx.Dir 'HKLM:\SOFTWARE\Microsoft\Windows')
    Check (-not $bad.Ok -and $bad.Reason -match 'DCAgent') 'any registry key but the agent''s own is refused'
    $fx = New-AgentFixture -NoExe
    $script:AgentTestHooks.GetServices = { param($Folder) @() }.GetNewClosure()
    $bad = Test-PlannedAgentRemoval -Entry (New-Entry $fx.Dir $fx.Key)
    Check (-not $bad.Ok -and $bad.Reason -match 'dcagentservice') 'a folder without the agent program and without its services is refused'
    $script:AgentTestHooks.GetServices = $null
    # junction above the folder
    $fx = New-AgentFixture
    $jTarget = Join-Path $pd 'Program Files (x86)'
    $jLink = Join-Path $pd 'Linked'
    cmd /c mklink /J "$jLink" "$jTarget" | Out-Null
    if (Test-Path -LiteralPath $jLink) {
        $script:AgentTestHooks.GetServices = { param($Folder) @() }
        $bad = Test-PlannedAgentRemoval -Entry (New-Entry (Join-Path $jLink 'EdgeWebView\UEMS_Agent') $fx.Key)
        Check (-not $bad.Ok -and $bad.Reason -match 'link or junction') 'an agent folder reached through a junction is refused'
        cmd /c rmdir "$jLink" | Out-Null
    } else { Check $false 'junction fixture could not be made' }
    # restore the real-case services hook
    $script:AgentTestHooks.GetServices = { param($Folder)
        if (-not ($Folder -like '*EdgeWebView\UEMS_Agent')) { return @() }
        if ($script:State.Uninstalled) { return @() }
        @([pscustomobject]@{ Name = 'EdgeWebView'; Binary = (Join-Path $Folder 'bin\dcagentservice.exe'); IsDriver = $false },
          [pscustomobject]@{ Name = 'acp_driver'; Binary = (Join-Path $Folder 'appctrl\bin\NotifDriver_W10x64.sys'); IsDriver = $true }) }

    # --- dry run: nothing runs ------------------------------------------------------
    $fx = New-AgentFixture
    $Execute = $false
    $ok = Invoke-AgentRemoval -Entries @(New-Entry $fx.Dir $fx.Key)
    Check ($ok -and $script:Calls.Count -eq 0 -and (Test-Path -LiteralPath $fx.Dir) -and (Test-Path -LiteralPath $fx.Key)) 'dry run: no uninstaller, no sc, nothing moved or deleted'
    Check ((Get-Result 'Uninstall').Result -eq 'DryRun' -and @(Get-Result 'DeleteService' | Where-Object Result -eq 'DryRun').Count -eq 2) 'dry run: says what it would do'
    $Execute = $true

    # --- full removal, the uninstaller blocked (exit 1603), the way an agent with uninstall protection behaves
    $fx = New-AgentFixture
    $script:State.MsiExit = 1603
    $ok = Invoke-AgentRemoval -Entries @(New-Entry $fx.Dir $fx.Key)
    $msi = @($script:Calls | Where-Object { $_ -like 'run msiexec*' })
    Check ($msi.Count -eq 1 -and $msi[0] -match ('/x ' + [regex]::Escape($code) + ' /qn /norestart REBOOT=ReallySuppress')) 'runs the agent''s own uninstaller silently: msiexec /x {code} /qn /norestart'
    Check ((Get-Result 'Uninstall').Result -eq 'Failed' -and (Get-Result 'Uninstall').Details -match 'manual removal continues') 'a blocked uninstaller is recorded, and the removal goes on by hand'
    Check ($script:Calls -contains 'stop-service EdgeWebView' -and $script:Calls -contains 'sc stop acp_driver') 'stops the service and the driver'
    Check (($script:Calls -contains 'sc delete EdgeWebView') -and ($script:Calls -contains 'sc delete acp_driver')) 'deletes the service and the driver'
    $iKill = [array]::IndexOf($script:Calls.ToArray(), ('kill ' + $fx.Dir)); $iDel = [array]::IndexOf($script:Calls.ToArray(), 'sc delete EdgeWebView'); $iQ = [array]::IndexOf($script:Calls.ToArray(), ('quarantine ' + $fx.Dir)); $iMsi = [array]::IndexOf($script:Calls.ToArray(), $msi[0])
    Check ($iMsi -ge 0 -and $iMsi -lt $iKill -and $iKill -lt $iDel -and $iDel -lt $iQ) 'order: uninstaller, stop programs, delete services, then move the folder'
    Check ($script:Calls -contains ('persistence ' + $fx.Dir)) 'removes tasks and Run entries pointing into the folder'
    Check (-not (Test-Path -LiteralPath $fx.Dir)) 'the agent folder is gone from Program Files (moved to quarantine)'
    Check (-not (Test-Path -LiteralPath (Split-Path -Parent $fx.Dir))) 'the empty fake "EdgeWebView" folder above it is removed'
    Check (-not (Test-Path -LiteralPath $fx.Key) -and -not (Test-Path -LiteralPath ($regRoot + '\AdventNet'))) 'the DCAgent key and its empty AdventNet parents are removed'
    Check (Test-Path -LiteralPath $regRoot) 'the key above AdventNet is left alone'
    $bk = Get-Result 'BackupRegistryKey'
    Check ($bk.Result -eq 'Success' -and (Test-Path -LiteralPath $bk.DestinationPath)) 'the registry key was backed up into quarantine first'
    Check (@(Get-Result 'UninstallEntry' | Where-Object Result -eq 'Warn').Count -eq 1) 'the hidden uninstall entry left by the blocked uninstaller is reported'
    Check ($ok -and (Get-Result 'AgentRemoval').Result -eq 'Success') 'result: agent removed (services marked for deletion count as removed)'

    # --- the uninstaller works -------------------------------------------------------
    $fx = New-AgentFixture
    $script:AgentTestHooks.RunProcess = { param($File, $ProcArgs) [void]$script:Calls.Add('run ' + $File + ' ' + $ProcArgs); $script:State.Uninstalled = $true; [pscustomobject]@{ ExitCode = 0; TimedOut = $false } }
    $ok = Invoke-AgentRemoval -Entries @(New-Entry $fx.Dir $fx.Key)
    Check ($ok -and (Get-Result 'Uninstall').Result -eq 'Success' -and @(Get-Result 'UninstallEntry').Count -eq 0) 'uninstaller exit 0: no leftover entry reported'
    Check (@($script:Calls | Where-Object { $_ -like 'sc delete*' }).Count -eq 0) 'services the uninstaller already removed are not deleted again'
    Check (-not (Test-Path -LiteralPath $fx.Dir) -and (Get-Result 'AgentRemoval').Result -eq 'Success') 'uninstaller exit 0: folder leftovers still moved, agent removed'
    $script:AgentTestHooks.RunProcess = { param($File, $ProcArgs) [void]$script:Calls.Add('run ' + $File + ' ' + $ProcArgs); [pscustomobject]@{ ExitCode = $script:State.MsiExit; TimedOut = $false } }

    # --- a driver that cannot be deleted ---------------------------------------------------
    $fx = New-AgentFixture
    $script:State.MsiExit = 1603; $script:State.DeleteExit['acp_driver'] = 5
    $ok = Invoke-AgentRemoval -Entries @(New-Entry $fx.Dir $fx.Key)
    Check (-not $ok -and (Get-Result 'AgentRemoval').Result -eq 'Failed' -and (Get-Result 'AgentRemoval').Details -match 'acp_driver') 'a driver sc cannot delete (access denied): not removed, says what is left'

    # --- files in use --------------------------------------------------------------------
    $fx = New-AgentFixture
    $script:State.MsiExit = 1603; $script:MoveResult = 'MoveFailed'
    $ok = Invoke-AgentRemoval -Entries @(New-Entry $fx.Dir $fx.Key)
    Check (-not $ok -and (Get-Result 'AgentRemoval').Details -match 'agent folder') 'folder could not be moved: not removed, agent folder named as left'
    Check (@($script:Log | Where-Object { $_ -match 'Restart the PC and run the removal again' }).Count -eq 1) 'folder could not be moved: tells the technician to restart and run again'

    # --- the registry backup fails: the key stays -------------------------------------------------
    $fx = New-AgentFixture
    $script:State.MsiExit = 1603
    $savedExport = $script:AgentTestHooks.ExportKey
    $script:AgentTestHooks.ExportKey = { param($RegPath, $File) return $false }
    $ok = Invoke-AgentRemoval -Entries @(New-Entry $fx.Dir $fx.Key)
    Check (-not $ok -and (Test-Path -LiteralPath $fx.Key) -and (Get-Result 'BackupRegistryKey').Result -eq 'Failed') 'registry backup failed: the key is NOT removed and the run is not counted as done'
    $script:AgentTestHooks.ExportKey = $savedExport

    # --- verification fails: nothing at all is changed ------------------------------------------
    $fx = New-AgentFixture
    $ok = Invoke-AgentRemoval -Entries @(New-Entry $fx.Dir 'HKLM:\SOFTWARE\Microsoft\Windows')
    Check (-not $ok -and $script:Calls.Count -eq 0 -and (Test-Path -LiteralPath $fx.Dir) -and (Get-Result 'AgentVerification').Result -eq 'Failed') 'a failed check changes nothing'

    # --- already gone --------------------------------------------------------------------------
    $fx = New-AgentFixture
    Remove-Item -LiteralPath $fx.Dir -Recurse -Force; Remove-Item -LiteralPath $fx.Key -Recurse -Force
    $script:State.Uninstalled = $true
    $ok = Invoke-AgentRemoval -Entries @(New-Entry $fx.Dir ('HKLM:\SOFTWARE\WOW6432Node\AdventNet\DesktopCentral\DCAgent'))
    $script:ManageEngineAgentKeys = @('HKLM:\SOFTWARE\WOW6432Node\AdventNet\DesktopCentral\DCAgent')
    $ok = Invoke-AgentRemoval -Entries @(New-Entry $fx.Dir ('HKLM:\SOFTWARE\WOW6432Node\AdventNet\DesktopCentral\DCAgent'))
    Check ($ok -and (Get-Result 'AgentRemoval' | Select-Object -Last 1).Result -eq 'Skipped' -and @($script:Calls | Where-Object { $_ -like 'run *' -or $_ -like 'sc *' }).Count -eq 0) 'nothing left of the agent: skipped, nothing run'

    # ====================================================================== review
    Write-Host 'Review: numbered after the leftover folders'
    function New-Case([string]$Name, [int]$Leftovers, [int]$Agents) {
        $dir = Join-Path $work ($Name + '\detect\RUN_1')
        $null = New-Item -ItemType Directory -Path $dir -Force
        $doc = [ordered]@{
            Tool = 'detect-remote-access.ps1'; Version = 'test'; RunId = 'T'; ComputerName = 'TESTPC'
            ScreenConnect = [ordered]@{ Instances = @(); ParseIssues = @(); Historical = @(); RawFilesSaved = @(); InstallerFiles = @() }
            OtherTargets = @()
            LeftoverItems = @(for ($i = 1; $i -le $Leftovers; $i++) { [ordered]@{ Kind = 'ClickOnceScreenConnect'; TargetId = 'screenconnect'; Product = 'ScreenConnect ClickOnce client'; Path = ('C:\Users\victim\AppData\Local\Apps\2.0\A\B\scre..tion_' + $i); Reason = 'r' } })
            DisguisedAgents = [ordered]@{
                Findings = @([ordered]@{ Level = 'High'; Kind = 'ManageEngineAgent'; ServiceName = 'EdgeWebView'; Path = 'C:\Program Files (x86)\EdgeWebView\UEMS_Agent\bin\dcagentservice.exe'; Server = [ordered]@{ ServerName = 'endpoint.microcoft.co' }; Reasons = @('r') })
                Removals = @(for ($i = 1; $i -le $Agents; $i++) { [ordered]@{ Kind = 'ManageEngineAgent'; Product = 'ManageEngine Endpoint Central agent'; InstallDir = 'C:\Program Files (x86)\EdgeWebView\UEMS_Agent'; ServiceNames = @('EdgeWebView'); ProductCodes = @($code); RegistryKey = 'HKLM:\SOFTWARE\WOW6432Node\AdventNet\DesktopCentral\DCAgent'; Server = 'endpoint.microcoft.co'; Reason = 'r' } })
                Coverage = [ordered]@{ Status = 'Complete' } }
        }
        $f = Join-Path $dir 'findings.json'
        $doc | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $f -Encoding UTF8
        return $f
    }
    function Invoke-Review([string]$Name, [int]$Leftovers, [int]$Agents, [string]$Stdin) {
        $f = New-Case $Name $Leftovers $Agents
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
    $r = Invoke-Review 'agent-y' 0 1 "y`n"
    Check ($r.Exit -eq 0 -and $r.Plan -and @($r.Plan.AgentRemovals).Count -eq 1 -and $r.Plan.AgentRemovals[0].InstallDir -like '*UEMS_Agent') 'agent only, y: agent planned for removal'
    Check ($r.Out -match "1 hidden remote-control agent\(s\) will be removed on 'y'" -and $r.Out -match '\[1\] ManageEngine Endpoint Central agent: C:\\Program Files \(x86\)\\EdgeWebView\\UEMS_Agent') 'agent only: listed as [1] and the console says what y does'
    Check ($r.Out -match 'Offered for removal below') 'the red warning says it is offered for removal'
    $r = Invoke-Review 'agent-skip' 2 1 "y skip 3`n"
    Check ($r.Plan -and @($r.Plan.AgentRemovals).Count -eq 0 -and @($r.Plan.LeftAgentRemovals).Count -eq 1 -and @($r.Plan.LeftoverItems).Count -eq 2) 'two leftovers + agent, y skip 3: agent left installed, folders planned'
    Check ($r.Kept -and @($r.Kept.LeftAgentRemovals).Count -eq 1) 'y skip 3: kept-instances.json records the agent left installed'
    Check ($r.Out -match '\[3\] ManageEngine') 'agent numbered after the leftover folders'
    $r = Invoke-Review 'agent-skip-folder' 2 1 "y skip 1`n"
    Check ($r.Plan -and @($r.Plan.AgentRemovals).Count -eq 1 -and @($r.Plan.LeftoverItems).Count -eq 1) 'y skip 1: folder 1 left, agent still removed'
    $r = Invoke-Review 'agent-keep' 0 1 "n keep`n"
    Check ($r.Exit -eq 0 -and $null -eq $r.Plan -and $r.Kept -and @($r.Kept.LeftAgentRemovals).Count -eq 1) 'n keep: no plan, agent recorded as left'
    $r = Invoke-Review 'agent-no' 0 1 "n`n"
    Check ($r.Exit -eq 0 -and $null -eq $r.Plan) 'n: nothing planned'
    $r = Invoke-Review 'agent-none' 0 0 ''
    Check ($r.Exit -eq 0 -and $null -eq $r.Plan -and $r.Out -match 'Not removed by this tool') 'a FOUND agent with nothing removable: warning only, nothing asked'

    # ====================================================================== window
    Write-Host 'Window: tick box'
    Import-Module (Join-Path $repo 'gui\Gui.Core.psm1') -Force
    $v = Get-GuiFindingsView -Path (New-Case 'gui' 2 1)
    Check (@($v.AgentRemovals).Count -eq 1 -and $v.AgentRemovals[0].Number -eq 3) 'view numbers the agent after the leftover folders'
    $gast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $repo 'gui\Start-CleanupGui.ps1'), [ref]$null, [ref]$null)
    foreach ($fnName in @('Get-InstallerFileChecks', 'Get-RemoveConfirmAnswer')) { . ([scriptblock]::Create(($gast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $fnName }, $true)).Extent.Text)) }
    $checks = @(Get-InstallerFileChecks -View $v)
    Check ($checks.Count -eq 3 -and $checks[2].Key -eq 'Agent3' -and $checks[2].Checked -and $checks[2].Text -match 'REMOVE hidden remote-control agent' -and $checks[2].Text -match 'microcoft') 'three tick boxes, the agent last, ticked, with its server'
    $ticked = @{}; foreach ($c in $checks) { $ticked[$c.Key] = $true }; $ticked['Agent3'] = $false
    Check ((Get-RemoveConfirmAnswer -Accept 'y' -FileChecks $checks -Ticked $ticked) -eq 'y skip 3') 'unticking the agent sends y skip 3'
    $old = [pscustomobject]@{ InstallerFiles = @([pscustomobject]@{ Number = 1; Path = 'p' }); LeftoverItems = @() }
    Check (@(Get-InstallerFileChecks -View $old).Count -eq 1) 'a view without agents still works'

    # ====================================================================== report
    Write-Host 'Report: removed or not'
    function Invoke-Report([string]$Name, $Entries) {
        $f = New-Case ('rep-' + $Name) 0 1
        $m = Join-Path $work ('rep-' + $Name + '\removal-manifest.json')
        [ordered]@{ Entries = @($Entries) } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $m -Encoding UTF8
        $o = Join-Path $work ('rep-' + $Name + '\report.html')
        $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'New-InvestigationReport.ps1') -FindingsJson $f -RemovalManifest $m -OutputPath $o 2>&1
        if (Test-Path -LiteralPath $o) { return (Get-Content -LiteralPath $o -Raw) } else { return '' }
    }
    $h = Invoke-Report 'ok' @([ordered]@{ InstanceId = 'agent-removal-1'; Action = 'AgentRemoval'; Target = 'C:\Program Files (x86)\EdgeWebView\UEMS_Agent'; Result = 'Success'; Details = 'd' })
    Check ($h -match 'It was removed, but do not trust this PC' -and $h -match 'The ManageEngine agent was removed by this run') 'removed: verdict and section say so, and still say do not trust the PC'
    $h = Invoke-Report 'failed' @(
        [ordered]@{ InstanceId = 'agent-removal-1'; Action = 'DeleteService'; Target = 'acp_driver'; Result = 'Failed'; Details = 'sc delete exit 5' },
        [ordered]@{ InstanceId = 'agent-removal-1'; Action = 'AgentRemoval'; Target = 'C:\x\UEMS_Agent'; Result = 'Failed'; Details = 'Left: service acp_driver' })
    Check ($h -match 'Removing the ManageEngine agent did not finish' -and $h -match 'sc delete exit 5' -and $h -match 'A hidden remote-control program is on this PC') 'not finished: says what failed and keeps the red verdict'
    $h = Invoke-Report 'none' @()
    Check ($h -match 'offered for removal at the review step' -and $h -match 'It was not removed: run the removal and tick it') 'no removal ran: says how to remove it'
} finally {
    if (Test-Path -LiteralPath (Join-Path $pd 'Linked')) { cmd /c rmdir "$(Join-Path $pd 'Linked')" 2>$null | Out-Null }
    Remove-Item -LiteralPath $pd -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $regRoot -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

if ($fail -gt 0) { Write-Host "FAIL: $fail check(s) failed"; exit 1 }
Write-Host 'PASS: hidden agent removal'
