# Exercise optional steps with real WPF controls and no staged scanners.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
Add-Type -AssemblyName PresentationFramework
$ast = [Management.Automation.Language.Parser]::ParseFile((Resolve-Path (Join-Path $PSScriptRoot '../../gui/Start-CleanupGui.ps1')),[ref]$null,[ref]$null)
foreach ($n in 'Resolve-Ask','New-DialogWindow') {
    $f = $ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $n}, $true)
    . ([scriptblock]::Create($f.Extent.Text))
}
$win = New-Object Windows.Window
function Get-Brush {param($Name) [Windows.Media.Brushes]::Black}
function Set-ButtonStyle {param($Button, $Variant)}
function Add-ConsoleNote {param($Text)}
function Set-GuiAnswer {param($Session, $Ask, $Values) if ($Values.Values -contains $true) { throw 'skip enabled an option' }}
function Show-Dialog {
    param($Id, $Title, $Message, $Buttons, $Checks)
    $dialog = New-DialogWindow -Title $Title -Message $Message -Buttons $Buttons -Checks $Checks
    $actions = $dialog.Content.Children[1].Children
    $choices = $dialog.Tag.Checks
    if ($actions[0].IsEnabled -or $actions[1].Content -notlike 'Skip*') { throw "bad initial state for $Id" }
    if ($Id -eq 'PowerRepair') {
        $choices.PowerRepair.IsChecked = $true
        if (-not $actions[0].IsEnabled -or -not $choices.ResetGpo.IsEnabled) { throw 'repair not enabled' }
        $choices.ResetGpo.IsChecked = $true
        $choices.PowerRepair.IsChecked = $false
        if ($actions[0].IsEnabled -or $choices.ResetGpo.IsChecked -or $choices.ResetGpo.IsEnabled) { throw 'reset still enabled' }
    }
    $dialog.Close()
    return [pscustomobject]@{Value = 'skip' }
}
$script:Session = @{ ToolRoot = (Join-Path $env:TEMP ([guid]::NewGuid().ToString())); Phase = 'OFFLINE' }
foreach ($id in 'PowerRepair','Scanners') {
    if (-not (Resolve-Ask @{Ask = $id})) { throw $id}
    Write-Output "PASS $id"
}
$win.Close()