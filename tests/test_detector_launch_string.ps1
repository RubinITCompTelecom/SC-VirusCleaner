# A renamed ScreenConnect copy (service, folder and exe renamed, any signature)
# is still found by the launch string it must be started with.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $repoRoot 'detect-remote-access.ps1'), [ref]$tokens, [ref]$errors)
foreach ($name in @('Test-AnyLike','Get-ScIdentifier','Get-ScParamCandidate','Get-ScParameterPair','ConvertFrom-ScParamBlob','Test-ScLaunchBlob','Test-ScLaunchString','Get-ScParamBlobRank','Find-ScParamBlob','Get-LaunchExePath','Get-Sha256Hex','Get-ConnectionsForPids','Get-FileFacts','Invoke-ScreenConnectModule')) {
    $f = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
    if (-not $f) { throw "function $name not found" }
    . ([scriptblock]::Create($f.Extent.Text))
}
$assign = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$ScKnownKeys' }, $true)
. ([scriptblock]::Create($assign.Extent.Text))
$assign = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$script:BlobRegex' }, $true)
. ([scriptblock]::Create($assign.Extent.Text))
function Write-Log { param([string]$Message, [string]$Color) }
function Get-NetTCPConnection { [CmdletBinding()] param() return @() }

$failures = 0
function Check {
    param([string]$Name, [bool]$Ok)
    if ($Ok) { Write-Host "PASS: $Name" } else { Write-Host "FAIL: $Name"; $script:failures++ }
}

$target = @{ servicePatterns = @('ScreenConnect*'); pathPatterns = @(); uninstallPatterns = @(); processPatterns = @('ScreenConnect.*') }
$guid = '99999999-8888-7777-6666-555555555555'
$launch = "?e=Access&y=Guest&h=relay.badguy.example&p=443&s=$guid&k=ZZZZ&c1=x"
$renamedExe = 'C:\ProgramData\WinUpdateHelper\updhelper.exe'

function New-Svc { param($Name, $Path) [pscustomobject]@{ Name = $Name; DisplayName = $Name; PathName = $Path; State = 'Running'; StartMode = 'Auto'; StartName = 'LocalSystem'; ProcessId = 0; Description = '' } }
function New-Proc { param($ProcId, $Name, $Exe, $Cmd) [pscustomobject]@{ ProcessId = $ProcId; ParentProcessId = 1; Name = $Name; ExecutablePath = $Exe; CommandLine = $Cmd; CreationDate = $null } }

# 1. Renamed service + its process, plus a second (user-session) process in the same folder.
$services = @(
    (New-Svc 'WinUpdateHelper' ('"' + $renamedExe + '" "' + $launch + '"')),
    (New-Svc 'Spooler' 'C:\Windows\System32\spoolsv.exe')
)
$processes = @(
    (New-Proc 500 'updhelper.exe' $renamedExe ('"' + $renamedExe + '" "' + $launch + '"')),
    (New-Proc 501 'helperui.exe' 'C:\ProgramData\WinUpdateHelper\helperui.exe' ('"C:\ProgramData\WinUpdateHelper\helperui.exe" "' + $launch + '"')),
    (New-Proc 600 'chrome.exe' 'C:\Program Files\Google\Chrome\chrome.exe' 'chrome.exe --type=renderer')
)
$r = Invoke-ScreenConnectModule -Services $services -Processes $processes -UninstallEntries @() -Events @() -Target $target -RawDir ''
$inst = @($r.Instances)
Check 'renamed service and its processes make exactly one instance' ($inst.Count -eq 1)
$i = $inst[0]
Check 'instance is marked Renamed' ($i.Renamed -eq $true)
Check 'service is recorded' ($i.ServiceName -eq 'WinUpdateHelper')
Check 'relay host parsed from the launch string' ($i.RelayHost -eq 'relay.badguy.example' -and $i.RelayPort -eq '443')
Check 'session id parsed' ($i.SessionId -eq $guid)
Check 'executable recorded' ($i.MainExe -eq $renamedExe)
Check 'both processes in the folder are attached' (@($i.Processes).Count -eq 2)
Check 'sources say launch string' ((@($i.Sources) -join ',') -eq 'launch-string (service),launch-string (process)')
Check 'no install directory is set (removal must not take a whole folder)' (-not $i.InstallDir)

# 2. Process only (no service).
$r = Invoke-ScreenConnectModule -Services @() -Processes @((New-Proc 700 'notes.exe' 'C:\Users\u\AppData\Local\Temp\x\notes.exe' ('notes.exe ' + $launch))) -UninstallEntries @() -Events @() -Target $target -RawDir ''
Check 'renamed process without a service is found' (@($r.Instances).Count -eq 1 -and @($r.Instances)[0].Renamed -and @($r.Instances)[0].RelayHost -eq 'relay.badguy.example')

# 3. A normally named install is not reported twice and not marked Renamed.
$named = 'C:\Program Files (x86)\ScreenConnect Client (a1b2c3d4e5f6a7b8)\ScreenConnect.ClientService.exe'
$r = Invoke-ScreenConnectModule -Services @((New-Svc 'ScreenConnect Client (a1b2c3d4e5f6a7b8)' ('"' + $named + '" "' + $launch + '"'))) -Processes @((New-Proc 800 'ScreenConnect.ClientService.exe' $named ('"' + $named + '" "' + $launch + '"'))) -UninstallEntries @() -Events @() -Target $target -RawDir ''
Check 'named install stays one instance' (@($r.Instances).Count -eq 1)
Check 'named install is not marked Renamed' (@($r.Instances)[0].Renamed -eq $false)

# 4. Strictness: strings that only look similar are ignored.
$near = @(
    '"C:\x\a.exe" "?e=Access&h=relay.example&p=443&k=ZZ"',                       # no s=
    ('"C:\x\a.exe" "?e=Access&h=relay.example&s=not-a-guid&k=ZZ"'),               # s= not a GUID
    ('"C:\x\a.exe" "?e=Update&h=relay.example&s=' + $guid + '"'),                 # unknown session type
    ('"C:\x\a.exe" "?e=Access&h=&s=' + $guid + '"'),                              # empty relay host
    'https://example.com/page?a=1&b=2&c=3'                                         # ordinary query string
)
$svcs = @(); $n = 0
foreach ($t in $near) { $n++; $svcs += New-Svc ("Other$n") $t }
$r = Invoke-ScreenConnectModule -Services $svcs -Processes @() -UninstallEntries @() -Events @() -Target $target -RawDir ''
Check 'look-alike strings are not reported' (@($r.Instances).Count -eq 0)

# 5. URL-encoded launch string (as in .config files and some ImagePaths).
$enc = "?e=Support&y=Guest&h=relay%2Ebad%2Eexample&p=8041&s=$guid&k=ZZZZ"
$r = Invoke-ScreenConnectModule -Services @((New-Svc 'Helper2' ('"C:\h\h.exe" "' + $enc + '"'))) -Processes @() -UninstallEntries @() -Events @() -Target $target -RawDir ''
Check 'url-encoded launch string is found' (@($r.Instances).Count -eq 1 -and @($r.Instances)[0].RelayHost -eq 'relay.bad.example')

# 6. Removal refuses a renamed copy, with a plain reason.
$rast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $repoRoot 'remove-screenconnect.ps1'), [ref]$tokens, [ref]$errors)
foreach ($name in @('Get-EntryPropertySafe','Expand-Env','Get-ScreenConnectIdentity','Get-PathBinaryLeaf','Get-PathBinaryPath','Test-ScreenConnectInstance')) {
    $f = $rast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
    . ([scriptblock]::Create($f.Extent.Text))
}
$script:ScIdentityCache = $null
$Execute = $false
$planEntry = [pscustomobject]@{ Key = 'renamed:svc:WinUpdateHelper'; Renamed = $true; ServiceName = 'WinUpdateHelper'; ServiceImagePath = ('"' + $renamedExe + '" "' + $launch + '"'); MainExe = $renamedExe }
$v = Test-ScreenConnectInstance -Instance $planEntry
Check 'removal does not verify a renamed copy' (-not $v.Verified)
Check 'removal says it is a renamed copy to remove by hand' ((@($v.Reasons) -join ' ') -match 'renamed copy' -and (@($v.Reasons) -join ' ') -match 'by hand')

if ($failures) { throw "$failures launch-string detection check(s) failed" }
Write-Host 'PASS: launch-string detection'
