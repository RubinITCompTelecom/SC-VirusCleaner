# The removal confirmation shows ScreenConnect installer files as tick boxes (all ticked) and sends
# the engine its own "y", or "y skip <numbers>" for the files the technician unticked.
# Uses the real dialog builder and the real prompt handler; nothing is removed.
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationFramework
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $repo 'gui/Start-CleanupGui.ps1'), [ref]$null, [ref]$null)
foreach ($name in @('New-DialogWindow', 'Update-ReviewSummary', 'Resolve-Prompt', 'Get-RemovalPlanText', 'Get-InstallerFileChecks', 'Get-RemoveConfirmAnswer')) {
    $fn = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
    if (-not $fn) { throw ('function not found in Start-CleanupGui.ps1: ' + $name) }
    . ([scriptblock]::Create($fn.Extent.Text))
}
$fails = 0
function Check([bool]$Ok, [string]$Message) {
    if ($Ok) { Write-Host ('PASS: ' + $Message) -ForegroundColor Green } else { $script:fails++; Write-Host ('FAIL: ' + $Message) -ForegroundColor Red }
}
$win = New-Object Windows.Window
function Get-Brush { param($Name) return [Windows.Media.Brushes]::Black }
$script:Styles = @{}
function Set-ButtonStyle { param($Button, $Variant) $script:Styles[[string]$Button.Content] = $Variant }
function Add-ConsoleNote { param($Text) }
function Send-GuiAnswer { param($Child, $Text) $script:Sent = $Text }
$script:Child = [pscustomobject]@{}
$script:Session = [pscustomobject]@{ FindingsJson = 'x:\findings.json'; Answers = @{ KeepIdentifiers = @('bbbb2222') } }

$script:View = $null
function Get-GuiFindingsView { param([string]$Path) return $script:View }
function New-View([int]$Instances, [int]$Files) {
    $inst = @(for ($i = 1; $i -le $Instances; $i++) { [pscustomobject]@{ Identifier = ('aaaa111' + $i); Relay = ('relay' + $i + '.example:8041') } })
    if ($Instances -ge 2) { $inst[1].Identifier = 'bbbb2222' }
    $names = @('ScreenConnect.Client.exe', 'ScreenConnect.ClientSetup (1).exe', 'ScreenConnect.ClientSetup.exe', 'ScreenConnect.ClientSetup.msi')
    $fl = @(for ($i = 1; $i -le $Files; $i++) { [pscustomobject]@{ Number = $i; Path = ('C:\Users\Admin\Downloads\' + $names[$i - 1]) } })
    return [pscustomobject]@{ Available = $true; Instances = $inst; InstallerFiles = $fl }
}

# Show-Dialog stand-in: builds the REAL dialog from what the handler passes, checks it, then returns
# the canned answer (ticks applied to the real tick boxes).
$script:Answer = $null; $script:Untick = @(); $script:Dialog = $null
function Show-Dialog {
    param($Id, $Title, $Message, $Detail = '', $Buttons, $Checks = @(), [switch]$TextInput, $ChecksLabel = '')
    $script:Styles = @{}
    $dw = New-DialogWindow -Title $Title -Message $Message -Detail $Detail -Buttons $Buttons -Checks $Checks -ChecksLabel $ChecksLabel
    $script:Dialog = [pscustomobject]@{ Window = $dw; Message = $Message; Detail = $Detail; Label = $ChecksLabel; Styles = $script:Styles.Clone()
        Count = $dw.Tag.Checks.Count; AllTicked = (@($dw.Tag.Checks.Values | Where-Object { -not $_.IsChecked }).Count -eq 0)
        Texts = @($Checks | ForEach-Object { $_.Text }) }
    foreach ($k in $script:Untick) { $dw.Tag.Checks[$k].IsChecked = $false }
    $values = @{}
    foreach ($k in $dw.Tag.Checks.Keys) { $values[$k] = [bool]$dw.Tag.Checks[$k].IsChecked }
    $dw.Close()
    if ($null -eq $script:Answer) { return $null }
    return [pscustomobject]@{ Value = $script:Answer; Checks = $values }
}
$pending = [pscustomobject]@{ Kind = 'Known'; Row = [pscustomobject]@{ Id = 'RemoveConfirm'; Accept = 'y'; Refuse = 'n' } }

$ui = @{ ReviewSummary = New-Object Windows.Controls.TextBlock; BtnReviewContinue = New-Object Windows.Controls.Button }
$script:KeepRows = @(@{ Keep = @{ IsChecked = $true } })
$script:ReviewHasInstallers = $false
Update-ReviewSummary
Check ($ui.BtnReviewContinue.Content -eq 'Skip removal') 'keeping everything skips removal'
$script:ReviewHasInstallers = $true
Update-ReviewSummary
Check ($ui.BtnReviewContinue.Content -eq 'Review installer files') 'keeping all instances still allows installer review'
$script:KeepRows[0].Keep.IsChecked = $false
Update-ReviewSummary
Check ($ui.BtnReviewContinue.Content -eq 'Review removal') 'removing an instance requires review'

Write-Host 'Installer files only (the case in the field screenshot)' -ForegroundColor Cyan
$script:View = New-View 0 4
$script:Answer = 'ok'; $script:Untick = @(); $script:CloseLock = $false
Resolve-Prompt $pending
Check ($script:Dialog.Count -eq 4 -and $script:Dialog.AllTicked) 'one tick box per installer file, all ticked by default'
Check ($script:Dialog.Texts[0] -eq 'C:\Users\Admin\Downloads\ScreenConnect.Client.exe' -and $script:Dialog.Texts[3] -like '*ClientSetup.msi') 'each tick box shows the file''s full path'
Check ($script:Dialog.Label -match 'ticked = quarantine') 'the tick boxes are labelled'
Check ($null -eq $script:Dialog.Window.Tag.Text -and $script:Dialog.Message -match 'Click Quarantine selected files to confirm' -and $script:Dialog.Message -notmatch 'Type REMOVE') 'nothing to type: the message says click Quarantine selected files and there is no text box'
Check ([string]::IsNullOrEmpty($script:Dialog.Detail) -and $script:Dialog.Message -notmatch 'instances marked REMOVE') 'no instance list and no instance wording when only installer files were found'
$btns = @($script:Dialog.Window.Content.Children[$script:Dialog.Window.Content.Children.Count - 1].Children)
Check ($btns.Count -eq 2 -and [string]$btns[0].Content -eq 'Quarantine selected files' -and $btns[0].IsEnabled) 'the quarantine button works with one click (enabled, not gated on a word)'
Check ($script:Dialog.Styles['Quarantine selected files'] -eq 'Danger' -and $script:Dialog.Styles['Skip quarantine'] -eq 'Secondary') 'Quarantine is red and Skip quarantine stays neutral'
Check ($script:Sent -ceq 'y' -and $script:CloseLock) 'all ticked: the engine gets its own y'

$script:Untick = @('InstallerFile2', 'InstallerFile4'); $script:CloseLock = $false
Resolve-Prompt $pending
Check ($script:Sent -ceq 'y skip 2,4' -and $script:CloseLock) 'files 2 and 4 unticked: the engine gets "y skip 2,4"'

$script:Untick = @('InstallerFile1', 'InstallerFile2', 'InstallerFile3', 'InstallerFile4')
Resolve-Prompt $pending
$actions = $script:Dialog.Window.Content.Children[1].Children
Check (-not $actions[0].IsEnabled -and $actions[1].IsEnabled -and $script:Sent -ceq 'n') 'empty selection cannot approve quarantine'
$script:Dialog.Window.Tag.Checks['InstallerFile1'].IsChecked = $true
Check ($actions[0].IsEnabled) 'selecting a file again enables removal'

$script:Answer = 'cancel'; $script:Untick = @(); $script:CloseLock = $false
Resolve-Prompt $pending
Check ($script:Sent -ceq 'n' -and -not $script:CloseLock) 'cancelling sends n'
$script:Answer = $null
Resolve-Prompt $pending
Check ($script:Sent -ceq 'n') 'closing the box: the engine gets n, never yes'

$script:Session.Answers.KeepIdentifiers = @('aaaa1111','bbbb2222')
$script:View = New-View 2 2
$script:Answer = 'skip'; $script:Untick = @('InstallerFile1','InstallerFile2')
Resolve-Prompt $pending
Check ($script:Dialog.Message -match 'will be kept' -and $script:Dialog.Message -notmatch 'will be removed' -and $script:Dialog.Window.Title -eq 'Confirm installer quarantine') 'kept instances are not described as removal targets'
Check ($script:Sent -ceq 'n keep' -and -not $script:CloseLock) 'Skip quarantine records the decision without authorizing removal'
$script:Session.Answers.KeepIdentifiers = @('bbbb2222')

Write-Host 'Instances and installer files' -ForegroundColor Cyan
$script:View = New-View 2 2
$script:Answer = 'ok'; $script:Untick = @('InstallerFile1')
Resolve-Prompt $pending
Check ($script:Dialog.Detail -match 'REMOVE relay1\.example:8041' -and $script:Dialog.Detail -match 'KEEP\s+relay2\.example:8041' -and $script:Dialog.Detail -notmatch 'installer file') 'instances keep their REMOVE / KEEP list; installer files are not in that list'
Check ($script:Dialog.Message -match 'instances marked REMOVE' -and $script:Dialog.Message -match 'Untick a file') 'the message covers both instances and installer files'
Check ($script:Sent -ceq 'y skip 1') 'file 1 unticked: "y skip 1"'

Write-Host 'Instances only' -ForegroundColor Cyan
$script:View = New-View 1 0
$script:Untick = @()
Resolve-Prompt $pending
Check ($script:Dialog.Count -eq 0 -and [string]::IsNullOrEmpty($script:Dialog.Label)) 'no tick boxes and no label when there are no installer files'
Check ($script:Sent -ceq 'y') 'instances only: the engine gets y, as before'

Write-Host 'The numbers the window sends are the numbers the engine prints' -ForegroundColor Cyan
$core = Join-Path $repo 'gui/Gui.Core.psm1'
Import-Module $core -Force -DisableNameChecking
$tmp = Join-Path $env:TEMP ('scc-gui-inst-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $tmp -Force
try {
    $doc = [ordered]@{ ScreenConnect = [ordered]@{ Instances = @(); InstallerFiles = @(
                [ordered]@{ Path = 'C:\Users\a\Downloads\one.exe' }, [ordered]@{ Path = '' }, [ordered]@{ Path = 'C:\Users\a\Downloads\three.exe' }) } }
    $fj = Join-Path $tmp 'findings.json'
    $doc | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $fj -Encoding UTF8
    $real = Gui.Core\Get-GuiFindingsView -Path $fj
    $nums = @($real.InstallerFiles | ForEach-Object { [string]$_.Number + '=' + $_.Path }) -join '|'
    Check ($nums -eq '1=C:\Users\a\Downloads\one.exe|2=(no path recorded)|3=C:\Users\a\Downloads\three.exe') 'a file without a path keeps its place, so later numbers do not shift'
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}

$win.Close()
if ($fails -gt 0) { Write-Host ("$fails check(s) failed") -ForegroundColor Red; exit 1 }
Write-Host 'All installer-file confirmation checks passed.' -ForegroundColor Green
exit 0
