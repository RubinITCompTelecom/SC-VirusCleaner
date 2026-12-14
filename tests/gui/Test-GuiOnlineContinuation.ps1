# Exercise continuation choices before any engine, scanner or run-folder creation.
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$ToolRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$RitRoot = 'C:\ContinuationTestNotCreated'
Import-Module (Join-Path $ToolRoot 'gui/Gui.Core.psm1') -Force
$ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $ToolRoot 'gui/Start-CleanupGui.ps1'), [ref]$null, [ref]$null)
$fn = $ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Start-Run'}, $true)
. ([scriptblock]::Create($fn.Extent.Text))
$ui = @{CbShare=[pscustomobject]@{IsChecked=$true}}
$script:AutoStart = $false; $script:TestMode = $true
$script:Prior = [pscustomobject]@{RunRoot='C:\CompletedOfflineRun'; FindingsJson='C:\CompletedOfflineRun\detect\findings.json'}
function Get-TestAnswer { param($Id) return $null }
function Find-GuiPriorRun { param($Session) return $script:Prior }
function Show-Dialog {
    param($Id,$Title,$Message,$Detail,$Buttons)
    if ($Id -eq 'GoOnline') {
        $script:OnlineAsked++; $script:OnlineMessage = $Message; $script:OnlineButtons = $Buttons
        return $script:OnlineResponse
    }
    if ($Id -ne 'ContinuePrior') { throw 'Unexpected dialog' }
    $script:Message = $Message; $script:Buttons = $Buttons
    return $script:Response
}
function Initialize-GuiRunRoot {
    param($Session,$Prior)
    $script:InitCalls++; $script:BoundPrior = $Prior
    # Stop at the initialization boundary: no run folder or child is created.
    throw 'TEST: initialization boundary reached'
}
function Add-ConsoleNote { param($Text) }
function Check { param([bool]$Ok,[string]$Message) if (-not $Ok) { throw $Message }; Write-Host ('PASS: ' + $Message) }
$script:Response = [pscustomobject]@{Value='continue'}; $script:InitCalls = 0
$script:OnlineResponse = [pscustomobject]@{Value='online'}; $script:OnlineAsked = 0
Start-Run Online
Check ($script:InitCalls -eq 1 -and $script:BoundPrior -eq $script:Prior) 'Continue uses the completed Offline run'
Check (($script:Buttons.Text -join '|') -ceq 'Continue rest of the scan|Cancel') 'buttons offer only Continue rest of the scan and Cancel'
Check ($script:OnlineAsked -eq 1 -and $script:OnlineMessage.Contains('Please put the machine online now')) 'after Continue rest of the scan it asks to put the machine online'
Check (($script:OnlineButtons.Text -join '|') -ceq 'It is online - continue|Cancel') 'the online popup offers It is online - continue and Cancel'
Check ($script:Message.Contains('Continuing it online is the default thing to do after the first Offline scan')) 'prompt states continuing online is the default after Offline'
Check ($script:Message.Contains('The updated report is shared at the end.')) 'continuation explains sharing when ticked'
Check ($script:Message.Contains('ScreenConnect detection and removal are not repeated.') -and $script:Message.Contains('KVRT can run again.')) 'prompt explains completed cleanup and optional scanner reruns'
$ui.CbShare.IsChecked = $false
Start-Run Online
Check ($script:Message.Contains('The updated report stays local because sharing is unticked.')) 'unticked sharing has its own explanation'
foreach ($choice in @($null,'cancel','new','unexpected')) {
    $script:Response = $(if ($null -eq $choice) { $null } else { [pscustomobject]@{Value=$choice} })
    $script:InitCalls = 0
    Start-Run Online
    Check ($script:InitCalls -eq 0) 'close, cancel or unknown choice starts nothing'
}
$script:Response = [pscustomobject]@{Value='continue'}
foreach ($choice in @($null,'cancel','unexpected')) {
    $script:OnlineResponse = $(if ($null -eq $choice) { $null } else { [pscustomobject]@{Value=$choice} })
    $script:InitCalls = 0
    Start-Run Online
    Check ($script:InitCalls -eq 0) 'closing or cancelling the put-the-machine-online popup starts nothing'
}
