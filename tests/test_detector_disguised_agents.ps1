# Disguised remote-management agents: the 2026-12-20 ManageEngine case
# ("EdgeWebView" service, endpoint.microcoft.co) and the false positives the
# check must not raise. No live services, registry or files are read.
$ErrorActionPreference = 'Stop'
$detector = Join-Path (Split-Path $PSScriptRoot) 'detect-remote-access.ps1'
$tokens = $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($detector, [ref]$tokens, [ref]$errors)
if ($errors) { throw $errors[0] }
foreach ($name in @('Get-LaunchExePath', 'Get-EditDistance', 'Get-LookalikeHostReason', 'Test-MicrosoftInstallLocation',
                    'Get-MicrosoftLookalikeParts', 'Test-MicrosoftSigned', 'ConvertFrom-UnixSecondsUtc',
                    'Get-ManageEngineAgentRecord', 'Get-ManageEngineAgentRoot', 'Get-UninstallEntryRows', 'Get-ManageEngineProductCodes',
                    'Find-DisguisedAgentEvidence')) {
    $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
    if (-not $fn) { throw "Missing function $name" }
    . ([scriptblock]::Create($fn.Extent.Text))
}
foreach ($var in @('LookalikeBrands', 'RmmSignerPattern', 'MicrosoftLookalikePattern', 'ManageEngineKnownProductCodes')) {
    $as = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq ('$script:' + $var) }, $true)
    if (-not $as) { throw "Missing `$script:$var" }
    . ([scriptblock]::Create($as.Extent.Text))
}

$fail = 0
function Check { param([bool]$Ok, [string]$What) if ($Ok) { Write-Host "  ok   $What" } else { Write-Host "  FAIL $What"; $script:fail++ } }

# --- Look-alike server names ------------------------------------------------
foreach ($h in @('endpoint.microcoft.co', 'microcoft.com', 'rnicrosoft-update.net', 'micr0soft.support', 'microsoft.co', 'login.microsoft-help.com', 'goog1e.com', 'paypa1.com', 'outlok.com', 'onedrlve.net')) {
    Check ([bool](Get-LookalikeHostReason $h)) "look-alike: $h"
}
foreach ($h in @('microsoft.com', 'login.microsoftonline.com', 'endpoint.manageengine.com', 'desktopcentral.school.org', 'toggle.example.com',
                 'google.com', '192.168.88.15', 'WIN-CIU0P4GIJU6', 'dc01.yeshiva.local', 'windows.techloq.com', 'mydomain.co.il', '', $null)) {
    Check (-not (Get-LookalikeHostReason $h)) ("not a look-alike: " + $(if ($h) { $h } else { '(empty)' }))
}

Check ((ConvertFrom-UnixSecondsUtc '1771330674') -eq '2026-02-17 12:17:54') 'unix seconds'
Check ((ConvertFrom-UnixSecondsUtc '1771330674000') -eq '2026-02-17 12:17:54') 'unix milliseconds'
Check ($null -eq (ConvertFrom-UnixSecondsUtc 'junk')) 'bad timestamp'

# --- File facts are faked: the signer is what matters --------------------------
$script:FakeSigners = @{
    'C:\Program Files (x86)\EdgeWebView\UEMS_Agent\bin\dcagentservice.exe' = @('Valid', 'CN=Zoho Corporation Private Limited, O=Zoho Corporation Private Limited, C=IN')
    'C:\Program Files (x86)\DesktopCentral_Agent\bin\dcagentservice.exe'   = @('Valid', 'CN=Zoho Corporation Private Limited, O=Zoho Corporation Private Limited, C=IN')
    'C:\Program Files (x86)\Techloq Filter\service\WindowsFilterAgentService.exe' = @('Valid', 'CN=Techloq Ltd, O=Techloq Ltd, C=IL')
    'C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe'  = @('Valid', 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, C=US')
    'D:\Apps\Edge\msedge_elevation_service.exe'                            = @('Valid', 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, C=US')
    'C:\ProgramData\Updater\WindowsUpdateHelper.exe'                       = @('NotSigned', $null)
    'C:\Program Files\SyncTool\OneDriveSync.exe'                           = @('Valid', 'CN=Sync Tool Inc, O=Sync Tool Inc, C=US')
    'C:\ProgramData\Svc\agent.exe'                                         = @('Valid', 'CN=AnyDesk Software GmbH, O=AnyDesk Software GmbH, C=DE')
}
function Get-FileFacts {
    param([string]$Path)
    $s = $script:FakeSigners[$Path]
    if (-not $s) { return [ordered]@{ Path = $Path; Exists = $false; SignatureStatus = $null; SignerSubject = $null; Sha256 = $null; ProductName = $null } }
    return [ordered]@{ Path = $Path; Exists = $true; SignatureStatus = $s[0]; SignerSubject = $s[1]; Sha256 = 'AB'; ProductName = $null }
}
function New-Svc { param($Name, $Display, $Path, $Desc = '') [pscustomobject]@{ Name = $Name; DisplayName = $Display; PathName = $Path; Description = $Desc; State = 'Running'; StartMode = 'Auto'; StartName = 'LocalSystem' } }

$badRecord = [pscustomobject]@{
    RegistryKey = 'HKLM:\SOFTWARE\WOW6432Node\AdventNet\DesktopCentral\DCAgent'
    ServerName = 'endpoint.microcoft.co'; ServerAddress = 'endpoint.microcoft.co'; ServerAddress2 = '192.168.88.15'
    LastServerUsed = 'endpoint.microcoft.co'; ServerComputerName = 'WIN-CIU0P4GIJU6'; ServerPort = '8041'; Protocol = 'https'
    ProductCode = 'DCMSP'; Edition = 'MSP edition (one server, many separate customers)'; CustomerName = 'market'; CustomerId = '301'
    AgentServiceName = 'EdgeWebView'; InstallDir = 'C:\Program Files (x86)\EdgeWebView\UEMS_Agent\'; AgentVersion = '11.4.2500.19.W'
    InstalledFrom = 'C:\Users\someone\AppData\Roaming\TENORSHARE(HONGKONG)LIMITED\PassFab Android Unlock\prerequisites\EdgeWebView\EdgeWebViewUpdate.msi'
    InstallSource = 'Manual'; InstalledUtc = '2026-02-17 12:17:54'; LastContactUtc = '2026-11-19 19:25:04'; ServerReachable = 'False'
}
$ordinary = @(
    (New-Svc 'WindowsFilterService' 'Windows Filter Agent Service' '"C:\Program Files (x86)\Techloq Filter\service\WindowsFilterAgentService.exe"' 'Monitors and manages Techloq Filter.'),
    (New-Svc 'edgeupdate' 'Microsoft Edge Update Service (edgeupdate)' '"C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe" /svc'),
    (New-Svc 'MicrosoftEdgeElevationService' 'Microsoft Edge Elevation Service' '"D:\Apps\Edge\msedge_elevation_service.exe"'),
    (New-Svc 'WinDefend' 'Microsoft Defender Antivirus Service' '"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe"'),
    (New-Svc 'wuauserv' 'Windows Update' 'C:\Windows\system32\svchost.exe -k netsvcs -p'),
    (New-Svc 'Spooler' 'Print Spooler' 'C:\Windows\System32\spoolsv.exe')
)

# --- The real case ---------------------------------------------------------------
$edge = New-Svc 'EdgeWebView' 'EdgeWebView' '"C:\Program Files (x86)\EdgeWebView\UEMS_Agent\bin\dcagentservice.exe"' 'EdgeWebView'
$r = Find-DisguisedAgentEvidence -Services (@($edge) + $ordinary) -AgentRecord $badRecord
$me = @($r.Findings | Where-Object Kind -eq 'ManageEngineAgent')
Check ($r.Findings.Count -eq 1) ('real case: exactly one finding (got ' + $r.Findings.Count + ')')
Check ($me.Count -eq 1 -and $me[0].Level -eq 'High') 'real case: ManageEngine agent, High'
Check ($me[0].ServiceName -eq 'EdgeWebView' -and $me[0].Server.ServerName -eq 'endpoint.microcoft.co') 'real case: service and server recorded'
Check (@($me[0].Reasons | Where-Object { $_ -match 'microcoft' }).Count -eq 1) 'real case: look-alike server named as a reason'
Check (@($me[0].Reasons | Where-Object { $_ -match 'Microsoft name' }).Count -eq 1) 'real case: fake Microsoft name named as a reason'
Check (@($me[0].Reasons | Where-Object { $_ -match 'PassFab' }).Count -eq 1) 'real case: install source named'
Check ($r.Coverage.Status -eq 'Complete') 'real case: coverage complete'

# Same agent found only by its service, with no registry record (key unreadable).
$r = Find-DisguisedAgentEvidence -Services @($edge) -SkipRegistry
Check ($r.Findings.Count -eq 1 -and $r.Findings[0].Kind -eq 'ManageEngineAgent' -and $r.Findings[0].Level -eq 'High') 'service only: still High (Microsoft name)'

# Registry record only (service deleted, agent files left).
$r = Find-DisguisedAgentEvidence -Services $ordinary -AgentRecord $badRecord
Check ($r.Findings.Count -eq 1 -and $r.Findings[0].Level -eq 'High' -and -not $r.Findings[0].ServiceName) 'record only: High, no service'

# A school's own agent, normal name and server: review, not High.
$legit = New-Svc 'ManageEngine Desktop Central - Agent' 'ManageEngine Desktop Central - Agent' '"C:\Program Files (x86)\DesktopCentral_Agent\bin\dcagentservice.exe"'
$legitRecord = [pscustomobject]@{ ServerName = 'desktopcentral.school.org'; ServerAddress = '10.0.0.20'; LastServerUsed = $null; ServerAddress2 = $null
    InstallDir = 'C:\Program Files (x86)\DesktopCentral_Agent\'; InstalledFrom = 'C:\Windows\Temp\dcagent\DesktopCentralAgent.msi'; AgentServiceName = 'ManageEngine Desktop Central - Agent' }
$r = Find-DisguisedAgentEvidence -Services (@($legit) + $ordinary) -AgentRecord $legitRecord
Check ($r.Findings.Count -eq 1 -and $r.Findings[0].Level -eq 'Review') 'legitimate-looking agent: Review only'

# Nothing at all on an ordinary PC.
$r = Find-DisguisedAgentEvidence -Services $ordinary -SkipRegistry
Check ($r.Findings.Count -eq 0) 'ordinary PC (Techloq, Edge, Defender, Windows Update): no findings'

# Other disguised services.
$fake = New-Svc 'WindowsUpdateHelper' 'Windows Update Helper' '"C:\ProgramData\Updater\WindowsUpdateHelper.exe"'
$r = Find-DisguisedAgentEvidence -Services @($fake) -SkipRegistry
Check ($r.Findings.Count -eq 1 -and $r.Findings[0].Kind -eq 'DisguisedService' -and $r.Findings[0].Level -eq 'High') 'unsigned fake Windows Update: High'
$rmm = New-Svc 'MicrosoftSvcHost' 'Microsoft Service Host' '"C:\ProgramData\Svc\agent.exe"'
$r = Find-DisguisedAgentEvidence -Services @($rmm) -SkipRegistry
Check ($r.Findings.Count -eq 1 -and $r.Findings[0].Level -eq 'High' -and @($r.Findings[0].Reasons | Where-Object { $_ -match 'remote-management vendor' }).Count -eq 1) 'RMM agent behind a Microsoft name: High'
$third = New-Svc 'OneDriveSyncHelper' 'OneDrive Sync Helper' '"C:\Program Files\SyncTool\OneDriveSync.exe"'
$r = Find-DisguisedAgentEvidence -Services @($third) -SkipRegistry
Check ($r.Findings.Count -eq 1 -and $r.Findings[0].Level -eq 'Review') 'signed third-party with a Microsoft word: Review'

# The agent record never carries secrets.
function Test-Path { param($LiteralPath) return ($LiteralPath -like '*WOW6432Node*') }
function Get-ItemProperty {
    param($LiteralPath)
    if ($LiteralPath -like '*ServerInfo') { return [pscustomobject]@{ DCServerName = 'endpoint.microcoft.co'; DCServerSecurePort = '8041'; DCProductCode = 'DCMSP'; PSPath = 'x' } }
    return [pscustomobject]@{ CustomerName = 'market'; CustomerId = '301'; Authtoken = 'SECRET1'; ProvKey = 'SECRET2'; DynamicKey = 'SECRET3'; RemoteOfficeAuthKey = 'SECRET4'; HashAttempt = 'SECRET5'
        DCAgentInstalledTime = 1771330674; MSISourceFile = 'C:\Users\x\AppData\Roaming\y.msi'; AgentServiceName = 'EdgeWebView' }
}
$rec = Get-ManageEngineAgentRecord
Check ($rec.ServerName -eq 'endpoint.microcoft.co' -and $rec.CustomerId -eq '301' -and $rec.Edition -like 'MSP*' -and $rec.InstalledUtc -eq '2026-02-17 12:17:54') 'agent record read'
Check (($rec | ConvertTo-Json -Compress) -notmatch 'SECRET') 'agent record has no keys or tokens'

if ($fail -gt 0) { Write-Host "FAIL: $fail check(s) failed"; exit 1 }
Write-Host 'PASS: disguised remote-management agents'
