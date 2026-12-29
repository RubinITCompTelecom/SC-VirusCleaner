<#
  Start-CleanupGui.ps1 - the SC-VirusCleaner window (docs/14-gui-architecture.md).

  A third front end, not a third engine: every step is a child powershell.exe running the same
  script START-HERE.bat runs, with the same arguments, one at a time. This file only wires
  controls, one DispatcherTimer and a few dialogs to gui\Gui.Core.psm1. It contains no
  detection, snapshot, removal, scanner, persistence or report logic, loads no engine module
  and runs no engine code in this process.

  The start panel toggles between the Offline half (no internet), the Online half, Detect only and
  Stage tools - the same modes as START-HERE-OFFLINE.bat, START-HERE-ONLINE.bat and
  START-HERE.bat --stage (the full run is not offered: it is Offline then Online). The
  technician is asked the same questions the
  batch file asks. Rules that never bend:
    * an approving answer is written to a child ONLY as the direct result of the technician's
      own click or typing in a dialog that names what is being approved;
    * closing a dialog (window X) sends the engine's REFUSING answer, never yes;
    * removal needs the technician to type the word REMOVE, then the script's own y/N follows;
    * nothing is remembered between runs and there is no unattended mode.

  COPIED INTO remote-diagnostics\gui\ (rinv-ai repo, 2026-11-15) for the Remote Diagnostics window: the DPI block, Set-GuiTheme / Get-Brush, the dialog primitive, the console pane, Show-Banner, fit-to-screen / compact layout, footer links and the unhandled-exception handler.
  Kept in sync by hand - when changing those parts here, check the copy there too.

  Started by START-HERE-GUI.bat (elevated, -STA). Windows PowerShell 5.1, pure ASCII, no BOM.

  Test hooks (tests\gui only): -LoadOnly loads the XAML, checks every named control and exits.
  -AutoStart -ResultPath <file> starts a run without a click, writes the final window state to the
  file and closes; it opens nothing and copies nowhere near the real Desktop. -AutoStart for any
  mode other than Detect additionally needs SCC_GUI_TEST=1 and SCC_GUI_TEST_ANSWERS=<json file>,
  which stands in for the technician's clicks; a dialog with no entry there behaves as if it was
  closed with the window X (the refusing answer). -AllowNotElevated lets tests run without admin.
#>
param(
    [string]$ToolRoot = (Split-Path -Parent $PSScriptRoot),
    [string]$RitRoot = 'C:\RIT-SCC',
    [switch]$AllowNotElevated,
    [switch]$LoadOnly,
    [switch]$AutoStart,
    [string]$Mode = '',
    [string]$ResultPath = '',
    [int]$HoldSeconds = 0,
    [string]$RenderPng = '',
    # Light or dark design tokens; System follows the Windows app-mode setting.
    [ValidateSet('System', 'Light', 'Dark')][string]$Theme = 'System',
    # Builds the real dialogs without showing them and checks the typed-word gate and the design tokens.
    [switch]$SelfTest,
    # Test hooks (non-elevated test windows only): open at this size in device-independent pixels, e.g.
    # 910x480 = a 1366x768 laptop at 150%, and render -RenderPng at this scale (1.5 = 150%).
    [string]$TestSize = '',
    [double]$RenderScale = 1.0
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# WPF needs a single-threaded apartment. The launcher passes -STA; if this was started some other way, restart once.
if ([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
    # Forward every parameter that was given, whatever it is, so a new parameter cannot be forgotten here.
    $again = @('-NoLogo', '-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    foreach ($kv in $PSBoundParameters.GetEnumerator()) {
        if ($kv.Value -is [System.Management.Automation.SwitchParameter]) { if ($kv.Value.IsPresent) { $again += ('-' + $kv.Key) } }
        else { $again += @(('-' + $kv.Key), [string]$kv.Value) }
    }
    & (Join-Path $PSHOME 'powershell.exe') @again
    exit $LASTEXITCODE
}

# ---- screen scaling ------------------------------------------------------------------------------
# powershell.exe starts DPI-unaware and WPF then makes it only "system aware": sharp on the monitor the
# PC signed in with, but bitmap-stretched (blurry) on a monitor with a different scale, or after the
# scale was changed without signing out. So, BEFORE WPF loads: ask Windows for per-monitor awareness
# (v2) and tell WPF to re-lay itself out when the window moves to another DPI. Either step failing just
# leaves the window system aware, as it was.
# The Win32 calls are declared in memory with Reflection.Emit, NOT Add-Type -TypeDefinition: that starts
# the C# compiler (csc.exe) and writes to %TEMP%, more than a second of every start. If this fails the
# window stays system DPI aware and shows no power warning; it still runs.
$script:Native = $null
try {
    $nativeName = New-Object System.Reflection.AssemblyName 'SccGuiNative'
    $nativeType = [AppDomain]::CurrentDomain.DefineDynamicAssembly($nativeName, [System.Reflection.Emit.AssemblyBuilderAccess]::Run).DefineDynamicModule('SccGuiNative').DefineType('SccGuiNative', 'Public, Abstract, Sealed')
    foreach ($def in @(
            @('SetProcessDpiAwarenessContext', 'user32.dll', [bool], @([IntPtr])),
            # Only to put the launcher's console behind the window (Show-MainInFront).
            @('GetConsoleWindow', 'kernel32.dll', [IntPtr], @()),
            @('SetWindowPos', 'user32.dll', [bool], @([IntPtr], [IntPtr], [int], [int], [int], [int], [uint32])),
            # SYSTEM_POWER_STATUS is 12 bytes: [0] AC line (0 = on battery), [2] battery percent (255 = unknown).
            @('GetSystemPowerStatus', 'kernel32.dll', [bool], @([byte[]])))) {
        $method = $nativeType.DefinePInvokeMethod($def[0], $def[1], 'Public, Static, PinvokeImpl', 'Standard', $def[2], [type[]]$def[3], 'Winapi', 'Auto')
        $method.SetImplementationFlags('PreserveSig')
    }
    $script:Native = $nativeType.CreateType()
} catch { }
$script:DpiMode = 'system (WPF default)'
try {
    [AppContext]::SetSwitch('Switch.System.Windows.DoNotScaleForDpiChanges', $false)
    if ($script:Native::SetProcessDpiAwarenessContext([IntPtr](-4))) { $script:DpiMode = 'per-monitor v2' }
} catch { }

# ---- power: is the mains connected (script-gui kit 2026-12-10.1) -------------------------------------
# Read-only: GetSystemPowerStatus only. Nothing here changes a power setting or keeps Windows awake.
$script:PowerApi = ($null -ne $script:Native)

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
Import-Module (Join-Path $PSScriptRoot 'Gui.Core.psm1') -Force

$script:Version = 'dev'
try { $script:Version = ([IO.File]::ReadAllText((Join-Path $ToolRoot 'VERSION'))).Trim() } catch { }

# ---- elevation: the launcher elevates once; the window never asks again ----------------------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $AllowNotElevated) {
    [void][System.Windows.MessageBox]::Show("This window must run as administrator.`n`nClose it and start START-HERE-GUI.bat, which asks for administrator rights once.", 'SC-VirusCleaner', 'OK', 'Warning')
    exit 1
}

# ---- load the window --------------------------------------------------------------------------
$xamlText = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'MainWindow.xaml'))
$win = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader ([xml]$xamlText)))
$ui = @{}
$controlNames = 'TitleText', 'InfoText', 'RunText', 'BtnInstructions', 'InstructionsCard', 'BtnInstructionsCard', 'BtnOpenRitRoot', 'BtnUpdate', 'StepperHost', 'StartPanel',
'RbOffline', 'RbOnline', 'RbDetect', 'RbStage', 'SharePanel', 'CbShare', 'BtnStart', 'PriorRunsText',
'RunPanel', 'StatusTitle', 'StatusDetail', 'Busy', 'Banner', 'BannerText', 'ReviewBar', 'ReviewSummary', 'BtnReviewContinue',
'CardsHost', 'BtnOpenReport', 'BtnOpenRun', 'BtnRestart', 'BtnNewRun', 'BtnContinueOnline', 'BtnCopy', 'BtnOpenLog', 'ConsoleBox',
'RowConsole', 'ColStepper', 'LinkRubinIt', 'LinkPupontech', 'BtnRatBlocker', 'RatBlockerPanel', 'RatBlockerTitle', 'RatBlockerText', 'RootGrid', 'HeaderCard', 'StatusCard',
'ScanControls', 'BtnPauseScan', 'BtnStopScan', 'ScanControlHint', 'PowerWarning', 'PowerWarningTitle', 'PowerWarningDetail'
$missing = @()
foreach ($n in $controlNames) {
    $c = $win.FindName($n)
    if ($null -eq $c) { $missing += $n } else { $ui[$n] = $c }
}
if ($missing.Count -gt 0) {
    Write-Host ('Window is missing controls: ' + ($missing -join ', ')) -ForegroundColor Red
    exit 1
}
if ($LoadOnly) { Write-Host ('LOAD_OK controls=' + $controlNames.Count); exit 0 }

# ---- state -------------------------------------------------------------------------------------
$script:Session = $null
$script:Action = $null
$script:Child = $null
$script:InDialog = $false
$script:InstructionsWindow = $null
$script:Finished = $false
$script:StepRows = @{}
$script:LogPath = ''
$script:KeepRows = @()
$script:ReviewHasInstallers = $false
$script:CloseLock = $false
$script:ScanPauseRequested = $false
$script:ScanWaiting = $false
$script:DlgValue = $null
$script:DlgChecks = @{}
$script:DlgText = $null
$script:ConsoleSaved = Set-GuiConsoleEncoding
$script:PowerCheckedAt = 0
$script:ShareUrl = ''
# The share step printed "MICROBIN UPLOAD: skipped; ..." (ticked, but no server configured): its reason.
$script:ShareSkipped = ''
# Characters in the console pane, counted as they are appended (reading .Text copies the whole pane).
$script:ConsoleChars = 0
$script:SessionWriteWarned = $false
# The modes the window offers and their labels come from gui\steps.json ("Window": true), the one list.
# The core also knows 'Full' (START-HERE.bat with no flag), but in the window it would only repeat
# Offline followed by Online, so it is not offered (owner, 2026-11-10).
$script:ModeLabels = @{}
foreach ($m in (Get-GuiWindowModes)) { $script:ModeLabels[$m.Name] = $m.Label }
# The one-go run is never a start-panel choice: the Online half switches to it only when this PC has
# no finished offline-half run and the technician chooses "Clean up first, then scan" (Start-Run).
$script:OneGoLabel = 'Online: cleanup first, then scanners (no offline run to continue)'

# Test hooks: canned dialog answers stand in for the technician's clicks (tests\gui only).
# They are honoured ONLY in a window that is NOT elevated. Nothing the engine does to the PC can
# succeed without administrator rights (preflight refuses, and the remover, services and Program
# Files need admin), so a canned answer can never approve a real removal - there is no unattended
# mode (docs/06 rule 2, docs/14 section 8). START-HERE-GUI.bat always runs the window elevated, so
# in a real run the hook does not exist. The same gate covers -RenderPng and -HoldSeconds.
$script:TestAnswers = $null
$script:TestHooksAllowed = (-not $isAdmin) -and [bool]$ResultPath
if ($script:TestHooksAllowed -and $env:SCC_GUI_TEST -eq '1' -and $env:SCC_GUI_TEST_ANSWERS -and (Test-Path -LiteralPath $env:SCC_GUI_TEST_ANSWERS)) {
    $script:TestAnswers = [IO.File]::ReadAllText($env:SCC_GUI_TEST_ANSWERS) | ConvertFrom-Json
}
$script:TestMode = ($null -ne $script:TestAnswers) -and $script:TestHooksAllowed
if (-not $script:TestHooksAllowed) { $HoldSeconds = 0; $RenderPng = ''; $TestSize = ''; $RenderScale = 1.0 }
$startMode = $(if ($Mode) { $Mode } else { 'Detect' })
if (-not $script:ModeLabels.ContainsKey($startMode)) {
    Write-Host ('Unknown or unsupported mode for this window: ' + $startMode + ' (use Offline, Online, Detect or Stage).') -ForegroundColor Red
    exit 2
}
$script:AutoStart = ($AutoStart -and $ResultPath -and ($startMode -eq 'Detect' -or $script:TestMode))

function Get-TestAnswer {
    param([string]$Id)
    if (-not $script:TestMode) { return $null }
    $p = $script:TestAnswers.PSObject.Properties[$Id]
    if ($p) { return $p.Value }
    return $null
}

function Get-Brush {
    # A design token from MainWindow.xaml ("Brush.<Tone>"). Never a literal colour: the token set is the
    # one place colours live, and it swaps as a whole for the dark theme. An unknown token throws.
    param([string]$Tone)
    return $win.FindResource('Brush.' + $Tone)
}

function Set-GuiTheme {
    # Light is what the XAML defines. Dark replaces every Brush.* token with the Theme.Dark set before any
    # element is built, so everything that uses the tokens (XAML via DynamicResource, code via Get-Brush)
    # follows. System = the Windows "app mode" setting (Settings > Personalization > Colors).
    param([string]$Name)
    $useDark = $false
    if ($Name -eq 'Dark') { $useDark = $true }
    elseif ($Name -eq 'System') {
        try {
            $v = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize' -Name 'AppsUseLightTheme' -ErrorAction Stop
            $useDark = ([int]$v.AppsUseLightTheme -eq 0)
        } catch { $useDark = $false }
    }
    if ($useDark) {
        $dark = $win.Resources['Theme.Dark']
        foreach ($k in @($dark.Keys)) { $win.Resources[$k] = $dark[$k] }
    }
    $script:ThemeName = $(if ($useDark) { 'Dark' } else { 'Light' })
}
Set-GuiTheme $Theme

function Set-ButtonStyle {
    # Buttons the script builds use the same component styles as the XAML ones.
    param($Button, [string]$Variant = 'Secondary')
    $Button.Style = $win.FindResource('Button.' + $Variant)
}

function Write-GuiLogText {
    param([string]$Text)
    if (-not $script:LogPath) { return }
    try { [IO.File]::AppendAllText($script:LogPath, $Text + "`r`n", (New-Object System.Text.UTF8Encoding($false))) } catch { }
}

function Add-ConsoleLines {
    param([string[]]$Lines)
    if (@($Lines).Count -eq 0) { return }
    $text = (@($Lines) -join "`r`n") + "`r`n"
    $ui.ConsoleBox.AppendText($text)
    # The length is counted here, not read from .Text: .Text builds a copy of the whole pane on every read.
    $script:ConsoleChars += $text.Length
    if ($script:ConsoleChars -gt 400000) {
        # Cap the pane: keep the newest half. The full output is in gui-console.log.
        $ui.ConsoleBox.Text = $ui.ConsoleBox.Text.Substring(200000)
        $script:ConsoleChars = $ui.ConsoleBox.Text.Length
    }
    $ui.ConsoleBox.ScrollToEnd()
    Write-GuiLogText ((@($Lines)) -join "`r`n")
}

function Add-ConsoleNote {
    param([string]$Text)
    Add-ConsoleLines @('[GUI] ' + $Text)
}

# ---- power warning (script-gui kit 2026-12-06.1) -----------------------------------------------
function Get-PowerSnapshot {
    # OnBattery is true only when Windows says the mains is disconnected. A desktop, or a state Windows
    # does not know, is not a warning.
    if (-not $script:PowerApi) { return [pscustomobject]@{ OnBattery = $false; Percent = $null } }
    $status = New-Object byte[] 12
    if (-not $script:Native::GetSystemPowerStatus($status)) { return [pscustomobject]@{ OnBattery = $false; Percent = $null } }
    return [pscustomobject]@{ OnBattery = ($status[0] -eq 0); Percent = $(if ($status[2] -le 100) { [int]$status[2] } else { $null }) }
}

function Set-PowerWarning {
    param([bool]$OnBattery, $Percent = $null)
    if (-not $OnBattery) { $ui.PowerWarning.Visibility = 'Collapsed'; return }
    $ui.PowerWarningDetail.Text = 'Plug in the charger now' + $(if ($null -ne $Percent) { ' (battery ' + $Percent + '%)' } else { '' }) + '. A removal or scan that loses power stops halfway.'
    $ui.PowerWarning.Visibility = 'Visible'
}

function Update-PowerWarning {
    # Asked of Windows at most every 2 seconds, from the window's one timer. Display only.
    $now = [Environment]::TickCount
    if ($script:PowerCheckedAt -ne 0 -and [Math]::Abs($now - $script:PowerCheckedAt) -lt 2000) { return }
    $script:PowerCheckedAt = $now
    try { $p = Get-PowerSnapshot; Set-PowerWarning -OnBattery $p.OnBattery -Percent $p.Percent } catch { }
}

# ---- stepper -----------------------------------------------------------------------------------
function Get-NotInModeReason {
    # Why a step of the guided runner does not run in the chosen mode (design 6: "A skipped step says why").
    param([string]$ModeName, $Step)
    $phases = @($Step.Phases)
    switch ($ModeName) {
        'Offline' { if ($phases -contains 'ONLINE') { return 'needs internet - run Part 3 (Online)' }; return 'not part of Part 2 (Offline)' }
        'Online' { if ($phases -contains 'OFFLINE') { return 'done by Part 2 (Offline)' }; return 'not part of Part 3 (Online)' }
        'Detect' { return 'not in Detect only (it changes nothing)' }
        'Stage' { return 'not in Part 1 (Stage tools, downloads only)' }
        'Full' { return 'only used when continuing an offline run' }
        default { return 'not in this mode' }
    }
}

function Initialize-Stepper {
    # Every step of the guided runner, in its order. Steps the chosen mode does not run stay listed,
    # greyed, with the reason.
    param($Plan, [string]$ModeName)
    $ui.StepperHost.Children.Clear()
    $script:StepRows = @{}
    $inMode = @{}
    foreach ($e in $Plan) { $inMode[$e.StepId] = $e }
    $seen = @{}
    foreach ($step in @((Get-GuiCatalog).Steps)) {
        $id = [string]$step.Id
        if ($seen.ContainsKey($id)) { continue }
        $seen[$id] = $true
        # A step the mode runs shows its plan title (the share step reads differently when sharing is unticked).
        $e = $(if ($inMode.ContainsKey($id)) { $inMode[$id] } else { [pscustomobject]@{ StepId = $id; StepTitle = [string]$step.Title } })
        $outside = -not $inMode.ContainsKey($id)
        # A row: a status dot, the step number and title, and the state underneath. Rounded, borderless
        # until the step is the one running or waiting, which gets an outline in its state colour.
        $border = New-Object System.Windows.Controls.Border
        $border.Padding = New-Object System.Windows.Thickness(10, 7, 10, 7)
        $border.Margin = New-Object System.Windows.Thickness(0, 0, 0, 3)
        $border.CornerRadius = New-Object System.Windows.CornerRadius(8)
        $border.BorderThickness = New-Object System.Windows.Thickness(1)
        $border.BorderBrush = [System.Windows.Media.Brushes]::Transparent
        $dock = New-Object System.Windows.Controls.DockPanel
        $dot = New-Object System.Windows.Shapes.Ellipse
        $dot.Width = 9; $dot.Height = 9; $dot.Margin = New-Object System.Windows.Thickness(0, 5, 10, 0); $dot.VerticalAlignment = 'Top'
        [System.Windows.Controls.DockPanel]::SetDock($dot, 'Left')
        $sp = New-Object System.Windows.Controls.StackPanel
        $title = New-Object System.Windows.Controls.TextBlock
        $title.Text = $e.StepId + '  ' + $e.StepTitle
        $title.TextWrapping = 'Wrap'
        $title.FontWeight = 'SemiBold'
        $title.Foreground = Get-Brush 'Foreground'
        $state = New-Object System.Windows.Controls.TextBlock
        $state.TextWrapping = 'Wrap'
        $state.FontSize = 11.5
        $state.Margin = New-Object System.Windows.Thickness(0, 1, 0, 0)
        [void]$sp.Children.Add($title); [void]$sp.Children.Add($state)
        [void]$dock.Children.Add($dot); [void]$dock.Children.Add($sp)
        $border.Child = $dock
        $reason = ''
        if ($outside) {
            $reason = Get-NotInModeReason -ModeName $ModeName -Step $step
            $title.Foreground = Get-Brush 'Subtle'; $title.FontWeight = 'Normal'
        }
        [void]$ui.StepperHost.Children.Add($border)
        $script:StepRows[$e.StepId] = [pscustomobject]@{ Border = $border; State = $state; Dot = $dot; OutsideReason = $reason }
    }
}

function Update-Stepper {
    foreach ($id in @($script:StepRows.Keys)) {
        $row = $script:StepRows[$id]
        if ($row.OutsideReason) {
            $row.State.Text = 'skipped in this mode - ' + $row.OutsideReason
            $row.State.Foreground = Get-Brush 'Subtle'
            $row.Border.Background = [System.Windows.Media.Brushes]::Transparent
            $row.Border.BorderBrush = [System.Windows.Media.Brushes]::Transparent
            $row.Dot.Fill = [System.Windows.Media.Brushes]::Transparent
            $row.Dot.Stroke = Get-Brush 'Border'; $row.Dot.StrokeThickness = 1.5
            continue
        }
        $word = 'waiting'; $note = ''; $bg = ''; $fg = 'Muted'; $dotTone = 'BorderStrong'; $active = $false
        $res = $null
        if ($script:Session) {
            $calls = @($script:Session.Results | Where-Object { $_.StepId -eq $id })
            if ($calls.Count) {
                $rank = @{ Failed = 5; Resurrection = 4; Warn = 3; Cancelled = 2; Done = 1; Skipped = 0 }
                $res = $calls | Sort-Object { if ($rank.ContainsKey($_.Status)) { $rank[$_.Status] } else { -1 } } -Descending | Select-Object -First 1
            }
        }
        if ($script:Action -and $script:Action.StepId -eq $id) {
            $active = $true
            if ($script:Action.Kind -eq 'Ask') { $word = 'waiting for you'; $bg = 'WarningBg'; $fg = 'WarningFg' }
            else { $word = 'running'; $bg = 'InfoBg'; $fg = 'InfoFg' }
        }
        elseif ($res) {
            switch ($res.Status) {
                'Done' { $word = 'done'; $bg = 'SuccessBg'; $fg = 'SuccessFg' }
                'Warn' { $word = 'done with warning'; $bg = 'WarningBg'; $fg = 'WarningFg'; $note = $res.Message }
                'Failed' { $word = 'failed'; $bg = 'DangerBg'; $fg = 'DangerFg'; $note = $res.Message }
                'Cancelled' { $word = 'cancelled'; $bg = 'WarningBg'; $fg = 'WarningFg'; $note = $res.Message }
                'Skipped' { $word = 'skipped'; $bg = ''; $fg = 'Muted'; $note = $res.Message }
                'Resurrection' { $word = 'RESURRECTION found'; $bg = 'DangerBg'; $fg = 'DangerFg'; $note = $res.Message }
            }
            $dotTone = $(if ($fg -eq 'Muted') { 'Subtle' } else { $fg })
        }
        if ($active) { $dotTone = $fg }
        $row.State.Text = $word + $(if ($note) { ' - ' + $note } else { '' })
        $row.State.Foreground = Get-Brush $fg
        $row.Border.Background = $(if ($bg) { Get-Brush $bg } else { [System.Windows.Media.Brushes]::Transparent })
        $row.Border.BorderBrush = $(if ($active) { Get-Brush $fg } else { [System.Windows.Media.Brushes]::Transparent })
        $row.Dot.Fill = Get-Brush $dotTone
        $row.Dot.Stroke = $null
    }
}

# ---- dialogs -----------------------------------------------------------------------------------
function New-DialogWindow {
    # Builds (does not show) one modal dialog in the window's design tokens. See Show-Dialog.
    param(
        [string]$Title, [string]$Message, [string]$Detail = '', $Buttons,
        $Checks = @(), [switch]$TextInput, [string]$ChecksLabel = ''
    )
    $w = New-Object System.Windows.Window
    $w.Title = $Title; $w.SizeToContent = 'WidthAndHeight'; $w.MaxWidth = 660; $w.ResizeMode = 'NoResize'
    # Never taller than the screen: the content scrolls and the buttons stay in sight.
    $w.MaxHeight = [System.Windows.SystemParameters]::WorkArea.Height
    $w.ShowInTaskbar = $false; $w.WindowStartupLocation = 'CenterOwner'
    if ($win.IsLoaded) { $w.Owner = $win }
    # A dialog is its own window and does not see the main window's resources, so it gets a copy of
    # them (tokens already set to the current theme, plus the component styles that use them).
    foreach ($k in @($win.Resources.Keys)) { $w.Resources[$k] = $win.Resources[$k] }
    $w.Background = Get-Brush 'Background'; $w.Foreground = Get-Brush 'Foreground'
    $w.FontFamily = $win.FontFamily; $w.FontSize = $win.FontSize
    [System.Windows.Media.TextOptions]::SetTextFormattingMode($w, [System.Windows.Media.TextOptions]::GetTextFormattingMode($win))
    $sp = New-Object System.Windows.Controls.StackPanel
    $head = New-Object System.Windows.Controls.TextBlock
    $head.Text = $Title; $head.FontSize = 15; $head.FontWeight = 'SemiBold'; $head.Margin = New-Object System.Windows.Thickness(0, 0, 0, 8)
    $head.Foreground = Get-Brush 'Foreground'
    [void]$sp.Children.Add($head)
    $tb = New-Object System.Windows.Controls.TextBlock
    $tb.Text = $Message; $tb.TextWrapping = 'Wrap'; $tb.MaxWidth = 610; $tb.Foreground = Get-Brush 'Muted'
    [void]$sp.Children.Add($tb)
    if ($Detail) {
        $d = New-Object System.Windows.Controls.TextBox
        $d.Text = $Detail; $d.IsReadOnly = $true; $d.TextWrapping = 'Wrap'; $d.FontFamily = 'Consolas'; $d.FontSize = 12
        $d.MaxHeight = 200; $d.VerticalScrollBarVisibility = 'Auto'; $d.Margin = New-Object System.Windows.Thickness(0, 12, 0, 0)
        $d.Padding = New-Object System.Windows.Thickness(8, 6, 8, 6)
        $d.Background = Get-Brush 'SurfaceSunken'; $d.Foreground = Get-Brush 'Foreground'; $d.BorderBrush = Get-Brush 'Border'
        [void]$sp.Children.Add($d)
    }
    $tag = @{ Checks = @{}; Text = $null }
    $checkHost = $sp
    if (@($Checks).Count -gt 0) {
        if ($ChecksLabel) {
            $cl = New-Object System.Windows.Controls.TextBlock
            $cl.Text = $ChecksLabel; $cl.FontWeight = 'SemiBold'; $cl.TextWrapping = 'Wrap'; $cl.MaxWidth = 610
            $cl.Margin = New-Object System.Windows.Thickness(0, 14, 0, 0); $cl.Foreground = Get-Brush 'Foreground'
            [void]$sp.Children.Add($cl)
        }
        $checkHost = New-Object System.Windows.Controls.StackPanel
        $scroll = New-Object System.Windows.Controls.ScrollViewer
        $scroll.MaxHeight = 260; $scroll.MaxWidth = 610
        $scroll.VerticalScrollBarVisibility = 'Auto'; $scroll.HorizontalScrollBarVisibility = 'Disabled'
        $scroll.Content = $checkHost
        [void]$sp.Children.Add($scroll)
    }
    foreach ($c in @($Checks)) {
        $cb = New-Object System.Windows.Controls.CheckBox
        $label = New-Object System.Windows.Controls.TextBlock
        $label.Text = $c.Text; $label.TextWrapping = 'Wrap'
        $cb.Content = $label; $cb.HorizontalContentAlignment = 'Stretch'
        $cb.IsChecked = [bool]$c.Checked; $cb.IsEnabled = $(if ($c.PSObject.Properties['Enabled']) { [bool]$c.Enabled } else { $true })
        $cb.Margin = New-Object System.Windows.Thickness(0, 10, 0, 0); $cb.Foreground = Get-Brush 'Foreground'
        if ($c.PSObject.Properties['DependsOn'] -and $c.DependsOn) { $cb.Tag = [string]$c.DependsOn }
        $tag.Checks[[string]$c.Key] = $cb
        [void]$checkHost.Children.Add($cb)
    }
    foreach ($cb in @($tag.Checks.Values)) {
        if ($cb.Tag) {
            # a tick box that only makes sense when another is ticked (e.g. the GPO reset needs the repair)
            $parent = $tag.Checks[[string]$cb.Tag]
            $child = $cb
            $apply = { param($s, $e) $child.IsEnabled = [bool]$parent.IsChecked; if (-not $parent.IsChecked) { $child.IsChecked = $false } }.GetNewClosure()
            $parent.add_Checked($apply); $parent.add_Unchecked($apply)
            & $apply $null $null
        }
    }
    if ($TextInput) {
        $box = New-Object System.Windows.Controls.TextBox
        $box.Margin = New-Object System.Windows.Thickness(0, 12, 0, 0); $box.FontFamily = 'Consolas'; $box.FontSize = 13
        $box.Padding = New-Object System.Windows.Thickness(8, 6, 8, 6)
        $box.Background = Get-Brush 'Surface'; $box.Foreground = Get-Brush 'Foreground'; $box.BorderBrush = Get-Brush 'BorderStrong'
        $box.CaretBrush = Get-Brush 'Foreground'
        $tag.Text = $box
        [void]$sp.Children.Add($box)
    }
    $wp = New-Object System.Windows.Controls.WrapPanel
    $wp.Margin = New-Object System.Windows.Thickness(0, 18, 0, 0)
    foreach ($b in $Buttons) {
        $btn = New-Object System.Windows.Controls.Button
        $btn.Content = $b.Text; $btn.Tag = $b.Value
        $danger = $(if ($b -is [System.Collections.IDictionary]) { [bool]$b['Danger'] } else { [bool]($b.PSObject.Properties['Danger'] -and $b.Danger) })
        Set-ButtonStyle $btn $(if ($danger) { 'Danger' } else { 'Secondary' })
        $requiresSelection = $(if ($b -is [System.Collections.IDictionary]) { [bool]$b['RequiresSelection'] } else { [bool]($b.PSObject.Properties['RequiresSelection'] -and $b.RequiresSelection) })
        if ($requiresSelection) {
            $actionButton = $btn
            $choices = $tag.Checks.Values
            $refresh = {
                $actionButton.IsEnabled = $false
                foreach ($choice in $choices) {
                    if ($choice.IsEnabled -and $choice.IsChecked) { $actionButton.IsEnabled = $true; break }
                }
            }.GetNewClosure()
            foreach ($choice in $choices) {
                $choice.add_Checked($refresh)
                $choice.add_Unchecked($refresh)
            }
            & $refresh
        }
        $btn.add_Click({
                param($s, $e)
                $dw = [System.Windows.Window]::GetWindow($s)
                $script:DlgValue = [string]$s.Tag
                $script:DlgChecks = @{}
                foreach ($k in @($dw.Tag.Checks.Keys)) { $script:DlgChecks[$k] = [bool]$dw.Tag.Checks[$k].IsChecked }
                if ($dw.Tag.Text) { $script:DlgText = [string]$dw.Tag.Text.Text }
                $dw.Close()
            })
        [void]$wp.Children.Add($btn)
    }
    # Everything above the buttons scrolls; the buttons are always the last child of the root.
    $scrollAll = New-Object System.Windows.Controls.ScrollViewer
    $scrollAll.VerticalScrollBarVisibility = 'Auto'; $scrollAll.HorizontalScrollBarVisibility = 'Disabled'
    $scrollAll.MaxHeight = [Math]::Max(160, [System.Windows.SystemParameters]::WorkArea.Height - 150)
    $scrollAll.Content = $sp
    $root = New-Object System.Windows.Controls.StackPanel
    $root.Margin = New-Object System.Windows.Thickness(22, 18, 22, 18)
    [void]$root.Children.Add($scrollAll)
    [void]$root.Children.Add($wp)
    $w.Tag = $tag
    $w.Content = $root
    return $w
}

function Add-InstructionText {
    # README inline marks: **bold** and [text](address). A web address becomes a link; other links are plain text.
    param($Inlines, [string]$Text)
    foreach ($part in [regex]::Split($Text, '(\*\*.+?\*\*|\[[^\]]+\]\([^)]+\))')) {
        if (-not $part) { continue }
        if ($part -match '^\*\*(.+)\*\*$') {
            $Inlines.Add((New-Object System.Windows.Documents.Bold (New-Object System.Windows.Documents.Run $Matches[1])))
        } elseif ($part -match '^\[([^\]]+)\]\((https?://[^)]+)\)$') {
            $link = New-Object System.Windows.Documents.Hyperlink (New-Object System.Windows.Documents.Run $Matches[1])
            $link.NavigateUri = [uri]$Matches[2]; $link.Foreground = Get-Brush 'Primary'
            $link.add_RequestNavigate({
                    param($s, $e)
                    try { Start-Process -FilePath 'explorer.exe' -ArgumentList ('"' + $e.Uri.AbsoluteUri + '"') } catch { }
                    $e.Handled = $true
                })
            $Inlines.Add($link)
        } else {
            $Inlines.Add((New-Object System.Windows.Documents.Run ($part -replace '^\[([^\]]+)\]\([^)]+\)$', '$1')))
        }
    }
}

# Whether they open at startup (1 or 0) is a small file next to this script, so it travels with the folder on a USB
# stick. A new version starts without it and shows the instructions again.
$script:InstructionsChoiceFile = Join-Path $ToolRoot 'gui\instructions-at-startup.txt'
function Test-InstructionsAtStartup {
    try { return ([IO.File]::ReadAllText($script:InstructionsChoiceFile).Trim() -ne '0') } catch { return $true }
}
function Set-InstructionsAtStartup {
    param([bool]$Show)
    # A read-only stick cannot keep the choice: the instructions then simply show again next time.
    try { [IO.File]::WriteAllText($script:InstructionsChoiceFile, $(if ($Show) { '1' } else { '0' })) } catch { }
}

function New-InstructionsWindow {
    # Builds (does not show) the README steps as a reading window: text and pictures from this folder.
    $doc = New-Object System.Windows.Documents.FlowDocument
    $doc.Style = $win.FindResource('Instruction.Document')
    $doc.FontFamily = $win.FontFamily
    $blocks = @(Get-GuiInstructions -Path (Join-Path $ToolRoot 'README.md'))
    if ($blocks.Count -eq 0) {
        $blocks = @([pscustomobject]@{ Kind = 'Paragraph'; Text = 'README.md is missing from this copy of the tool, so the instructions cannot be shown. Download the newest release again.' })
    }
    foreach ($b in $blocks) {
        if ($b.Kind -eq 'Image') {
            try {
                $bmp = New-Object System.Windows.Media.Imaging.BitmapImage
                $bmp.BeginInit()
                $bmp.CacheOption = [System.Windows.Media.Imaging.BitmapCacheOption]::OnLoad
                $bmp.UriSource = [uri](Join-Path $ToolRoot ($b.Text -replace '/', '\'))
                $bmp.EndInit()
                $img = New-Object System.Windows.Controls.Image
                $img.Source = $bmp; $img.Stretch = 'Uniform'; $img.StretchDirection = 'DownOnly'
                $img.MaxWidth = $bmp.PixelWidth; $img.HorizontalAlignment = 'Left'
                [System.Windows.Automation.AutomationProperties]::SetName($img, $b.Alt)
                $doc.Blocks.Add((New-Object System.Windows.Documents.BlockUIContainer $img))
                continue
            } catch { $b = [pscustomobject]@{ Kind = 'Paragraph'; Text = ('(Picture: ' + $b.Alt + ')') } }
        }
        $p = New-Object System.Windows.Documents.Paragraph
        if ($b.Kind -eq 'Heading') { $p.Style = $win.FindResource('Instruction.Heading') }
        elseif ($b.Kind -eq 'Item') {
            $p.Style = $win.FindResource('Instruction.Item')
            $p.Inlines.Add((New-Object System.Windows.Documents.Run ($b.Marker + ' ')))
        } else { $p.Style = $win.FindResource('Instruction.Body') }
        Add-InstructionText $p.Inlines $b.Text
        $doc.Blocks.Add($p)
    }
    $viewer = New-Object System.Windows.Controls.FlowDocumentScrollViewer
    $viewer.Document = $doc; $viewer.VerticalScrollBarVisibility = 'Auto'
    $w = New-Object System.Windows.Window
    $w.Title = 'SC-VirusCleaner - Instructions'
    $wa = [System.Windows.SystemParameters]::WorkArea
    $w.Width = [Math]::Min(760, $wa.Width - 16); $w.Height = [Math]::Min(780, $wa.Height - 16)
    $w.WindowStartupLocation = 'CenterOwner'
    foreach ($k in @($win.Resources.Keys)) { $w.Resources[$k] = $win.Resources[$k] }
    $w.Background = Get-Brush 'Surface'; $w.Foreground = Get-Brush 'Foreground'
    $w.FontFamily = $win.FontFamily; $w.FontSize = $win.FontSize
    # Bottom bar, always in sight: the startup choice and one clear way back to the tool.
    $bar = New-Object System.Windows.Controls.DockPanel
    $bar.Margin = $win.FindResource('Space.Banner')
    [System.Windows.Controls.DockPanel]::SetDock($bar, 'Bottom')
    $close = New-Object System.Windows.Controls.Button
    $close.Content = 'Close and go to the tool'; $close.IsCancel = $true; $close.Margin = New-Object System.Windows.Thickness(12, 0, 0, 0)
    Set-ButtonStyle $close 'Primary'
    [System.Windows.Controls.DockPanel]::SetDock($close, 'Right')
    $close.add_Click({ param($s, $e) [System.Windows.Window]::GetWindow($s).Close() })
    $startup = New-Object System.Windows.Controls.CheckBox
    $startup.Content = 'Show these instructions every time the tool starts'
    $startup.Foreground = Get-Brush 'Foreground'; $startup.VerticalAlignment = 'Center'
    $startup.IsChecked = Test-InstructionsAtStartup
    $startup.add_Click({ param($s, $e) Set-InstructionsAtStartup ([bool]$s.IsChecked) })
    [void]$bar.Children.Add($close); [void]$bar.Children.Add($startup)
    $root = New-Object System.Windows.Controls.DockPanel
    # Step 1 of the README comes before staging, so it is pinned above the steps and never scrolls away.
    $first = New-Object System.Windows.Controls.Border
    $first.Style = $win.FindResource('Banner.DangerFullBleed')
    [System.Windows.Controls.DockPanel]::SetDock($first, 'Top')
    $firstText = New-Object System.Windows.Controls.StackPanel
    foreach ($line in @(@('Text.BannerTitle', 'FIRST: disconnect the other computer'),
            @('Text.BannerBody', 'Make sure the computer that was taken over is off the internet before you do anything else: unplug its network cable and turn its Wi-Fi off. Do the staging below on a different, clean computer.'))) {
        $t = New-Object System.Windows.Controls.TextBlock
        $t.Style = $win.FindResource($line[0]); $t.Text = $line[1]
        [void]$firstText.Children.Add($t)
    }
    $first.Child = $firstText
    [void]$root.Children.Add($first); [void]$root.Children.Add($bar); [void]$root.Children.Add($viewer)
    $w.Content = $root
    $w.Tag = @{ Viewer = $viewer; Startup = $startup; Close = $close; First = $first }
    return $w
}

function Show-MainInFront {
    # The launcher's console must stay open but never cover the tool. It goes to the back (1 = bottom,
    # 0x13 = do not move, resize or activate); Topmost on and off lifts the main window even when
    # Windows refuses it the focus.
    if (-not $win.IsVisible) { return }
    try { $console = $script:Native::GetConsoleWindow(); if ($console -ne [IntPtr]::Zero) { [void]$script:Native::SetWindowPos($console, [IntPtr]1, 0, 0, 0, 0, 0x13) } } catch { }
    $win.Topmost = $true; $win.Topmost = $false
    [void]$win.Activate()
}

function Show-Instructions {
    # Not modal: the steps stay open beside the run. One window; a second click brings it forward.
    if ($script:InstructionsWindow) { $script:InstructionsWindow.WindowState = 'Normal'; [void]$script:InstructionsWindow.Activate(); return }
    $w = New-InstructionsWindow
    if ($win.IsLoaded) { $w.Owner = $win }
    $w.add_Closed({ $script:InstructionsWindow = $null; Show-MainInFront })
    $script:InstructionsWindow = $w
    $w.Show()
}

function Show-Dialog {
    # One modal dialog primitive. Returns $null when it was closed with the window X (the caller then
    # sends the engine's REFUSING answer, never yes); otherwise an object with
    #   Value   the Value of the button that was clicked
    #   Checks  the tick boxes as a hashtable
    #   Text    what was typed, when -TextInput is used
    param(
        [string]$Id, [string]$Title, [string]$Message, [string]$Detail = '', $Buttons,
        $Checks = @(), [switch]$TextInput, [string]$ChecksLabel = ''
    )
    if ($script:TestMode) {
        $t = Get-TestAnswer $Id
        if ($null -eq $t) { return $null }
        # (PowerShell variables are case-insensitive: do not name this $checks, it would overwrite the -Checks parameter.)
        $ticked = @{}
        foreach ($c in @($Checks)) { $ticked[$c.Key] = [bool]$c.Checked }
        if ($t.PSObject.Properties['Checks']) { foreach ($p in $t.Checks.PSObject.Properties) { $ticked[$p.Name] = [bool]$p.Value } }
        return [pscustomobject]@{ Value = [string]$t.Value; Checks = $ticked; Text = $(if ($t.PSObject.Properties['Text']) { [string]$t.Text } else { '' }) }
    }
    $script:DlgValue = $null; $script:DlgChecks = @{}; $script:DlgText = $null
    $w = New-DialogWindow -Title $Title -Message $Message -Detail $Detail -Buttons $Buttons -Checks $Checks -TextInput:$TextInput -ChecksLabel $ChecksLabel
    $script:InDialog = $true
    try { [void]$w.ShowDialog() } finally { $script:InDialog = $false }
    if ($null -eq $script:DlgValue) { return $null }
    return [pscustomobject]@{ Value = $script:DlgValue; Checks = $script:DlgChecks; Text = $script:DlgText }
}

function Get-RecentConsole {
    param([int]$Count = 6)
    $lines = @($ui.ConsoleBox.Text -split "`r?`n" | Where-Object { $_.Trim() -ne '' })
    $take = [Math]::Min($Count, $lines.Count)
    if ($take -eq 0) { return '' }
    return (($lines[($lines.Count - $take)..($lines.Count - 1)]) -join "`r`n")
}

function Get-PersistenceCandidateChecks {
    # Translate only the current child's complete printed list. Never infer engine eligibility.
    param([string]$OutputText)
    $start = [regex]::Match($OutputText, '(?m)^\[1\] (?:ScheduledTask|RunKey|StartupFile)\r?$')
    if (-not $start.Success) { return }
    $list = $OutputText.Substring($start.Index).TrimEnd()
    $pattern = '(?m)^\[(?<Index>[1-9][0-9]*)\] (?:ScheduledTask|RunKey|StartupFile)\r?\n    Target: [^\r\n]+\r?\n    Command: [^\r\n]+\r?\n    Reason: [^\r\n]+'
    $rows = [regex]::Matches($list, $pattern)
    if ([regex]::Replace($list, $pattern, '').Trim().Length -ne 0) { return }
    $checks = @()
    foreach ($match in $rows) {
        if ([int]$match.Groups['Index'].Value -ne ($checks.Count + 1)) { return }
        $checks += [pscustomobject]@{ Key = $match.Groups['Index'].Value; Text = $match.Value; Checked = $false }
    }
    return $checks
}

function Get-RemovalPlanText {
    # The exact instances the confirmation covers: what the findings say, minus what the technician marked KEEP.
    # Installer files are not listed here: the confirmation shows them as tick boxes (Get-InstallerFileChecks).
    param($View)
    if (-not $View) { $View = Get-GuiFindingsView -Path $script:Session.FindingsJson }
    $keep = @($script:Session.Answers['KeepIdentifiers'] | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
    $lines = @()
    foreach ($i in $View.Instances) {
        $tag = $(if ($keep -contains $i.Identifier.ToLowerInvariant()) { 'KEEP   ' } else { 'REMOVE ' })
        $lines += ($tag + $(if ($i.Relay) { $i.Relay } else { '(no relay host)' }) + '   ' + $i.Identifier)
    }
    return ($lines -join "`r`n")
}

function Get-InstallerFileChecks {
    # One tick box per ScreenConnect installer file, all ticked (= quarantine). Key = the file's number in
    # the findings list, which is the number Invoke-ReviewAndRemove.ps1 expects after "y skip".
    param($View)
    $checks = @(@($View.InstallerFiles) | ForEach-Object { [pscustomobject]@{ Key = ('InstallerFile' + $_.Number); Text = $_.Path; Checked = $true; Number = $_.Number } })
    # Leftover folders follow, with the numbers the review prints after the installer files.
    $checks += @(@(if ($View -and $View.PSObject.Properties['LeftoverItems']) { $View.LeftoverItems }) | ForEach-Object { [pscustomobject]@{ Key = ('Leftover' + $_.Number); Text = ($_.Path + $(if ($_.Product) { '  (' + $_.Product + ' leftover folder)' } else { '' })); Checked = $true; Number = $_.Number } })
    # Hidden remote-control agents (ticked = uninstall and remove), after the leftover folders.
    $checks += @(@(if ($View -and $View.PSObject.Properties['AgentRemovals']) { $View.AgentRemovals }) | ForEach-Object { [pscustomobject]@{ Key = ('Agent' + $_.Number); Text = ('REMOVE hidden remote-control agent: ' + $_.InstallDir + $(if ($_.Server) { '  (reports to ' + $_.Server + ')' } else { '' })); Checked = $true; Number = $_.Number } })
    return $checks
}

function Get-RemoveConfirmAnswer {
    # The line sent to the engine's removal question: its own y, plus "skip" and the numbers of the
    # installer files the technician unticked (they stay where they are).
    param([string]$Accept, $FileChecks, $Ticked)
    $skip = @(@($FileChecks) | Where-Object { -not ($Ticked -and $Ticked[$_.Key]) } | ForEach-Object { [int]$_.Number })
    if ($skip.Count -eq 0) { return $Accept }
    return ($Accept + ' skip ' + ($skip -join ','))
}

function Resolve-Prompt {
    # Shows the dialog that names what is being asked and sends the technician's own answer.
    param($Pending)
    $child = $script:Child
    if ($Pending.Kind -eq 'Unknown') {
        $r = Show-Dialog -Id 'Unknown' -Title 'The tool is waiting for an answer' -Message ('The tool is waiting for an answer:' + "`r`n`r`n" + 'Type an answer and Send, or close this box to send an empty line (the tool''s own default). Choose "This is not a question" only if the tool is still working; this box comes back after a minute if it is still waiting.') -Detail $Pending.Text -TextInput -Buttons @(
            @{ Text = 'Send'; Value = 'send' }, @{ Text = 'This is not a question'; Value = 'skip' })
        if ($r -and $r.Value -eq 'skip') { Set-GuiPromptDismissed -Child $child -Text $Pending.Text; Add-ConsoleNote 'Marked as not a question; the tool keeps running.' }
        elseif ($r -and $r.Value -eq 'send') { Send-GuiAnswer -Child $child -Text $r.Text; Add-ConsoleNote 'Answer sent to the tool.' }
        else {
            # Window X: send the script's own default, an empty line (design 4.3 rule 2). Never a yes.
            Send-GuiAnswer -Child $child -Text ''
            Add-ConsoleNote 'Box closed: sent an empty line, the tool''s own default.'
        }
        return
    }
    $row = $Pending.Row
    $send = $row.Refuse
    switch ($row.Id) {
        'LowDisk' {
            $r = Show-Dialog -Id 'LowDisk' -Title 'Low disk space' -Message 'This PC is low on free disk space. The cleanup stores its evidence and quarantined files in the run folder. Continue anyway?' -Detail (Get-RecentConsole 5) -Buttons @(
                @{ Text = 'Continue anyway'; Value = $row.Accept }, @{ Text = 'Stop'; Value = $row.Refuse })
            if ($r) { $send = $r.Value }
        }
        'UacDisabled' {
            $r = Show-Dialog -Id 'UacDisabled' -Title 'UAC is disabled' -Message 'User Account Control is DISABLED on this PC. That is itself a security finding, and the scanners will likely fail to launch until it is enabled. Enable it (a restart is needed), or continue anyway.' -Detail (Get-RecentConsole 8) -Buttons @(
                @{ Text = 'UAC is now enabled'; Value = $row.Accept }, @{ Text = 'Force continue with UAC disabled'; Value = $row.Force }, @{ Text = 'Stop'; Value = $row.Refuse })
            if ($r) { $send = $r.Value }
        }
        'RemoveConfirm' {
            $view = Get-GuiFindingsView -Path $script:Session.FindingsJson
            $fileChecks = @(Get-InstallerFileChecks -View $view)
            $planText = Get-RemovalPlanText -View $view
            $keepIds = @($script:Session.Answers['KeepIdentifiers'])
            $filesOnly = $fileChecks.Count -gt 0 -and @($view.Instances | Where-Object { $keepIds -notcontains $_.Identifier }).Count -eq 0
            $agentCount = @(if ($view -and $view.PSObject.Properties['AgentRemovals']) { $view.AgentRemovals }).Count
            $msg = @()
            if ($filesOnly -and $agentCount -gt 0) {
                $title = 'Confirm removal'
                $approve = @{ Text = 'Remove selected'; Value = 'ok'; Danger = $true; RequiresSelection = $true }
                $decline = @{ Text = 'Skip removal'; Value = 'skip' }
                if ($planText) { $msg += 'All listed ScreenConnect instances will be kept.' }
            } elseif ($filesOnly) {
                $title = 'Confirm installer quarantine'
                $approve = @{ Text = 'Quarantine selected files'; Value = 'ok'; Danger = $true; RequiresSelection = $true }
                $decline = @{ Text = 'Skip quarantine'; Value = 'skip' }
                if ($planText) { $msg += 'All listed ScreenConnect instances will be kept.' }
            } else {
                $title = 'Confirm removal'
                $approve = @{ Text = 'Remove'; Value = 'ok'; Danger = $true }
                $decline = @{ Text = 'Skip removal'; Value = 'cancel' }
                if ($planText) { $msg += 'ScreenConnect will be removed from this PC for the instances marked REMOVE below. Instances marked KEEP are not touched.' }
            }
            if (@($view.InstallerFiles).Count -gt 0) { $msg += 'Ticked ScreenConnect installer files are moved to quarantine. Untick a file to leave it where it is.' }
            if (@(if ($view -and $view.PSObject.Properties['LeftoverItems']) { $view.LeftoverItems }).Count -gt 0) { $msg += 'Ticked leftover remote-tool folders (nothing installed or running from them) are moved to quarantine. Untick one to leave it.' }
            if ($agentCount -gt 0) { $msg += 'A ticked hidden remote-control agent is uninstalled: its services and driver are deleted, its folder goes to quarantine and its registry key is backed up, then removed. Untick it to leave it installed (for example if the customer''s own IT runs it).' }
            $msg += 'Files are quarantined, never deleted.'
            $r = Show-Dialog -Id 'RemoveConfirm' -Title $title `
                -Message (($msg -join ' ') + "`r`n`r`nClick " + $approve.Text + ' to confirm.') `
                -Detail $planText -Checks $fileChecks -ChecksLabel $(if ($agentCount -gt 0) { 'What to remove (ticked = remove or quarantine):' } elseif (@(if ($view -and $view.PSObject.Properties['LeftoverItems']) { $view.LeftoverItems }).Count -gt 0) { 'Installer files and leftover folders (ticked = quarantine):' } elseif ($fileChecks.Count -gt 0) { 'Installer files in user folders (ticked = quarantine):' } else { '' }) `
                -Buttons @($approve, $decline)
            if ($filesOnly -and $r -and $r.Value -eq 'skip') {
                # Record the keep decision without authorizing removal, even if the engine sees different targets.
                $send = 'n keep'
            } elseif ($r -and $r.Value -eq 'ok') {
                if ($filesOnly -and @($fileChecks | Where-Object { $r.Checks[$_.Key] }).Count -eq 0) { break }
                $send = Get-RemoveConfirmAnswer -Accept $row.Accept -FileChecks $fileChecks -Ticked $r.Checks
                $script:CloseLock = $true
            }
        }
        'MbInstallDone' {
            $r = Show-Dialog -Id 'MbInstallDone' -Title 'Malwarebytes installation' -Message 'Finish the Malwarebytes installation in its own window. This step will not continue automatically. When the installation is finished, click the button below.' -Buttons @(
                @{ Text = 'Installation finished'; Value = $row.Accept }, @{ Text = 'Cancel this scanner'; Value = $row.Refuse })
            if ($r) { $send = $r.Value }
        }
        'MbScanDone' {
            $r = Show-Dialog -Id 'MbScanDone' -Title 'Malwarebytes scan' -Message 'Finish the scan and any requested cleanup in Malwarebytes, then close its window. When that is done, click the button below.' -Buttons @(
                @{ Text = 'Scan finished and window closed'; Value = $row.Accept }, @{ Text = 'Cancel this scanner'; Value = $row.Refuse })
            if ($r) { $send = $r.Value }
        }
        'PersistIndices' {
            $script:PersistenceSelectionText = ''
            $checks = @(Get-PersistenceCandidateChecks -OutputText $script:PersistenceOutput)
            if ($checks.Count -eq 0) {
                Add-ConsoleNote 'Could not read the complete persistence candidate list. Removing nothing.'
                break
            }
            $r = Show-Dialog -Id 'PersistIndices' -Title 'Persistence cleanup - choose candidates' -Checks $checks `
                -Message 'Tick the entries to remove. Leave entries unticked to keep them. These are heuristic matches, not malware verdicts. Review your selection before removal.' `
                -Buttons @(@{ Text = 'Review selection'; Value = 'send'; RequiresSelection = $true }, @{ Text = 'Skip removal'; Value = 'skip' })
            if ($r -and $r.Value -eq 'send') {
                $selected = @($checks | Where-Object { $r.Checks[$_.Key] })
                $send = (@($selected | ForEach-Object { $_.Key }) -join ',')
                $script:PersistenceSelectionText = (@($selected | ForEach-Object { $_.Text }) -join "`r`n`r`n")
            }
        }
        'PersistRemove' {
            $targets = $script:PersistenceSelectionText
            $script:PersistenceSelectionText = ''
            if ([string]::IsNullOrWhiteSpace($targets)) { break }
            $r = Show-Dialog -Id 'PersistRemove' -Title 'Confirm persistence cleanup' `
                -Message 'These entries will be backed up and removed. Click Remove to confirm.' `
                -Detail $targets -Buttons @(@{ Text = 'Remove'; Value = 'ok'; Danger = $true }, @{ Text = 'Skip removal'; Value = 'cancel' })
            if ($r -and $r.Value -eq 'ok') { $send = 'REMOVE'; $script:CloseLock = $true }
        }
        default {
            Add-ConsoleNote ('This window has no dialog for the "' + $row.Id + '" question; refusing it.')
        }
    }
    Send-GuiAnswer -Child $child -Text $send
}

# ---- panels and findings -----------------------------------------------------------------------
function Show-Banner {
    param([string]$Text, [string]$Kind = 'info')
    $bg = 'SurfaceSunken'; $bd = 'Border'
    if ($Kind -eq 'ok') { $bg = 'SuccessBg'; $bd = 'SuccessBorder' }
    if ($Kind -eq 'warn') { $bg = 'WarningBg'; $bd = 'WarningBorder' }
    if ($Kind -eq 'bad') { $bg = 'DangerBg'; $bd = 'DangerBorder' }
    $fg = 'Foreground'
    if ($Kind -eq 'ok') { $fg = 'SuccessFg' }
    if ($Kind -eq 'warn') { $fg = 'WarningFg' }
    if ($Kind -eq 'bad') { $fg = 'DangerFg' }
    $ui.Banner.Background = Get-Brush $bg
    $ui.Banner.BorderBrush = Get-Brush $bd
    $ui.BannerText.Foreground = Get-Brush $fg
    $ui.BannerText.FontWeight = 'SemiBold'
    $ui.BannerText.Text = $Text
    $ui.Banner.Visibility = 'Visible'
    # The banner sits at the top of the findings scroll area: scroll back up, or a technician who had
    # scrolled down the findings would not see it.
    $scroll = $ui.Banner.Parent.Parent
    if ($scroll -is [System.Windows.Controls.ScrollViewer]) { $scroll.ScrollToTop() }
}

function Add-Fact {
    param($Panel, [string]$Label, [string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return }
    $tb = New-Object System.Windows.Controls.TextBlock
    $tb.TextWrapping = 'Wrap'
    $tb.Margin = New-Object System.Windows.Thickness(0, 1, 0, 1)
    $r1 = New-Object System.Windows.Documents.Run ($Label + ': '); $r1.FontWeight = 'SemiBold'; $r1.Foreground = Get-Brush 'Muted'
    $r2 = New-Object System.Windows.Documents.Run $Value
    [void]$tb.Inlines.Add($r1); [void]$tb.Inlines.Add($r2)
    [void]$Panel.Children.Add($tb)
}

function New-InstanceCard {
    # Neutral on purpose: this window never colours, ranks or labels a relay host as safe, known
    # or suspicious (design decision D4). The technician decides. With -Choose the card gets a
    # Remove / Keep pair (Remove is the default); the pair is recorded in $script:KeepRows.
    param($Inst, [int]$Total, [switch]$Choose)
    $b = New-Object System.Windows.Controls.Border
    $b.Style = $win.FindResource('Card')
    $b.Margin = New-Object System.Windows.Thickness(0, 0, 0, 10)
    $sp = New-Object System.Windows.Controls.StackPanel
    $lbl = New-Object System.Windows.Controls.TextBlock
    $lbl.Text = 'INSTANCE ' + $Inst.Number + ' OF ' + $Total + ' - RELAY HOST AND PORT'; $lbl.Style = $win.FindResource('Text.Overline')
    [void]$sp.Children.Add($lbl)
    $relay = New-Object System.Windows.Controls.TextBox
    $relay.IsReadOnly = $true; $relay.BorderThickness = New-Object System.Windows.Thickness(0); $relay.Background = [System.Windows.Media.Brushes]::Transparent
    $relay.FontSize = 24; $relay.FontWeight = 'SemiBold'; $relay.TextWrapping = 'Wrap'; $relay.Padding = New-Object System.Windows.Thickness(0)
    $relay.Foreground = Get-Brush 'Foreground'; $relay.Margin = New-Object System.Windows.Thickness(-2, 2, 0, 6)
    $relay.Text = $(if ($Inst.Relay) { $Inst.Relay } else { '(no relay host recorded)' })
    [void]$sp.Children.Add($relay)
    Add-Fact $sp 'Identifier' $Inst.Identifier
    Add-Fact $sp 'Session type' $Inst.SessionType
    Add-Fact $sp 'Service' ($Inst.ServiceName + $(if ($Inst.ServiceState) { ' (' + $Inst.ServiceState + ')' } else { '' }))
    Add-Fact $sp 'Signature' ($Inst.SignatureStatus + $(if ($Inst.SignerSubject) { ' - ' + $Inst.SignerSubject } else { '' }))
    Add-Fact $sp 'Installed (folder created, UTC)' $Inst.InstalledUtc
    Add-Fact $sp 'Install directory' $Inst.InstallDir
    if ($Choose) {
        $pair = New-Object System.Windows.Controls.StackPanel
        $pair.Orientation = 'Horizontal'; $pair.Margin = New-Object System.Windows.Thickness(0, 8, 0, 0)
        $rm = New-Object System.Windows.Controls.RadioButton
        $rm.Content = 'Remove (quarantine, never delete)'; $rm.IsChecked = $true; $rm.GroupName = ('inst' + $Inst.Number); $rm.Margin = New-Object System.Windows.Thickness(0, 0, 18, 0)
        $kp = New-Object System.Windows.Controls.RadioButton
        $kp.Content = 'Keep (this one is legitimate)'; $kp.GroupName = ('inst' + $Inst.Number)
        if (-not $Inst.KeepSelectable) {
            $kp.IsEnabled = $false
            $note = New-Object System.Windows.Controls.TextBlock
            $note.Text = '  Cannot be kept one at a time: its identifier is missing, repeated or contains a comma.'; $note.Foreground = Get-Brush 'WarningFg'; $note.FontSize = 12
        }
        $rm.add_Checked({ Update-ReviewSummary }); $kp.add_Checked({ Update-ReviewSummary })
        [void]$pair.Children.Add($rm); [void]$pair.Children.Add($kp)
        if (-not $Inst.KeepSelectable) { [void]$pair.Children.Add($note) }
        [void]$sp.Children.Add($pair)
        $script:KeepRows += [pscustomobject]@{ Inst = $Inst; Remove = $rm; Keep = $kp }
    }
    $b.Child = $sp
    return $b
}

function Show-Findings {
    param([switch]$Choose)
    $ui.CardsHost.Children.Clear()
    $script:KeepRows = @()
    $path = $script:Session.FindingsJson
    $view = Get-GuiFindingsView -Path $path
    if (-not $view.Available) {
        $tb = New-Object System.Windows.Controls.TextBlock
        $tb.Text = 'Findings are not available (' + $view.Error + ').'; $tb.TextWrapping = 'Wrap'
        [void]$ui.CardsHost.Children.Add($tb)
        return $view
    }
    $head = New-Object System.Windows.Controls.TextBlock
    $head.FontSize = 15; $head.FontWeight = 'SemiBold'; $head.Margin = New-Object System.Windows.Thickness(0, 0, 0, 8)
    $n = @($view.Instances).Count
    $manualCount = @($view.ManualReviewInstances).Count
    $reviewCount = [int]$view.ReviewFindingsCount
    $head.Text = if ($n -gt 0) {
        'ScreenConnect instances found: ' + $n
    } elseif ($manualCount -gt 0 -or $reviewCount -gt 0) {
        'No standard ScreenConnect instance found, but manual-review findings require attention.'
    } else {
        'No ScreenConnect instance was found.'
    }
    [void]$ui.CardsHost.Children.Add($head)
    if ($manualCount -gt 0) {
        $mh = New-Object System.Windows.Controls.TextBlock
        $mh.Text = 'Renamed ScreenConnect copies (' + $manualCount + ' - automatic removal skips these; remove by hand):'
        $mh.FontWeight = 'SemiBold'; $mh.TextWrapping = 'Wrap'; $mh.Foreground = Get-Brush 'DangerFg'; $mh.Margin = New-Object System.Windows.Thickness(0, 4, 0, 4)
        [void]$ui.CardsHost.Children.Add($mh)
        foreach ($mi in @($view.ManualReviewInstances)) {
            $mt = New-Object System.Windows.Controls.TextBlock
            $mt.Text = $mi.Identifier + $(if ($mi.ServiceName) { '  service=' + $mi.ServiceName } else { '' }) + $(if ($mi.Relay) { '  relay=' + $mi.Relay } else { '' }) + $(if ($mi.MainExe) { '  exe=' + $mi.MainExe } else { '' })
            $mt.TextWrapping = 'Wrap'; $mt.Foreground = Get-Brush 'Muted'; $mt.Margin = New-Object System.Windows.Thickness(12, 0, 0, 2)
            [void]$ui.CardsHost.Children.Add($mt)
        }
    }
    if ($reviewCount -gt 0) {
        $rfNote = New-Object System.Windows.Controls.TextBlock
        $rfNote.Text = 'Review-only ScreenConnect findings: ' + $reviewCount + ' (not auto-removed; see the HTML report).'
        $rfNote.TextWrapping = 'Wrap'; $rfNote.Foreground = Get-Brush 'DangerFg'; $rfNote.Margin = New-Object System.Windows.Thickness(0, 4, 0, 6)
        [void]$ui.CardsHost.Children.Add($rfNote)
    }
    if ($Choose -and $n -gt 0) {
        $hint = New-Object System.Windows.Controls.TextBlock
        $hint.TextWrapping = 'Wrap'; $hint.Margin = New-Object System.Windows.Thickness(0, 0, 0, 8); $hint.Foreground = Get-Brush 'Muted'
        $hint.Text = 'Check the relay host and the signature of each one. Every instance is set to Remove unless you mark it Keep. Nothing is removed until you confirm on the next screen.'
        [void]$ui.CardsHost.Children.Add($hint)
    }
    foreach ($inst in $view.Instances) { [void]$ui.CardsHost.Children.Add((New-InstanceCard -Inst $inst -Total $n -Choose:$Choose)) }
    if (@($view.InstallerFiles).Count -gt 0) {
        $ih = New-Object System.Windows.Controls.TextBlock
        $ih.Text = 'ScreenConnect installer files in user folders: ' + @($view.InstallerFiles).Count + ' (you choose which ones to quarantine when you confirm the removal)'
        $ih.FontWeight = 'SemiBold'; $ih.TextWrapping = 'Wrap'; $ih.Margin = New-Object System.Windows.Thickness(0, 6, 0, 4)
        [void]$ui.CardsHost.Children.Add($ih)
        foreach ($p in @($view.InstallerFiles)) {
            $it = New-Object System.Windows.Controls.TextBlock
            $it.Text = $p.Path; $it.TextWrapping = 'Wrap'; $it.Foreground = Get-Brush 'Muted'; $it.Margin = New-Object System.Windows.Thickness(12, 0, 0, 2)
            [void]$ui.CardsHost.Children.Add($it)
        }
    }
    if (@(if ($view -and $view.PSObject.Properties['LeftoverItems']) { $view.LeftoverItems }).Count -gt 0) {
        $lh = New-Object System.Windows.Controls.TextBlock
        $lh.Text = 'Leftover remote-tool folders: ' + @(if ($view -and $view.PSObject.Properties['LeftoverItems']) { $view.LeftoverItems }).Count + ' (nothing installed or running from them; you choose which ones to quarantine when you confirm)'
        $lh.FontWeight = 'SemiBold'; $lh.TextWrapping = 'Wrap'; $lh.Margin = New-Object System.Windows.Thickness(0, 6, 0, 4)
        [void]$ui.CardsHost.Children.Add($lh)
        foreach ($p in @(if ($view -and $view.PSObject.Properties['LeftoverItems']) { $view.LeftoverItems })) {
            $lt = New-Object System.Windows.Controls.TextBlock
            $lt.Text = $p.Path + $(if ($p.Product) { '  (' + $p.Product + ')' } else { '' }); $lt.TextWrapping = 'Wrap'; $lt.Foreground = Get-Brush 'Muted'; $lt.Margin = New-Object System.Windows.Thickness(12, 0, 0, 2)
            [void]$ui.CardsHost.Children.Add($lt)
        }
    }
    $alerts = @(
        if ($view.SignatureMismatchCount -gt 0) { "ScreenConnect signature hash mismatches: $($view.SignatureMismatchCount)." }
        if ($view.CampaignMatchCount -gt 0) { "ScreenConnect campaign matches: $($view.CampaignMatchCount)." }
    )
    foreach ($alert in $alerts) {
        $cm = New-Object System.Windows.Controls.TextBlock
        $cm.Text = $alert + ' See the report. Do not connect to this PC through ScreenConnect.'
        $cm.TextWrapping = 'Wrap'; $cm.Foreground = Get-Brush 'DangerFg'; $cm.Margin = New-Object System.Windows.Thickness(0, 0, 0, 8)
        [void]$ui.CardsHost.Children.Add($cm)
    }
    foreach ($da in @(if ($view -and $view.PSObject.Properties['DisguisedAgents']) { $view.DisguisedAgents })) {
        $dt = New-Object System.Windows.Controls.TextBlock
        $what = if ($da.Kind -eq 'ManageEngineAgent') { 'ManageEngine remote-management agent' } else { 'Service pretending to be part of Windows' }
        $dt.Text = $(if ($da.Level -eq 'High') { 'HIDDEN REMOTE CONTROL: ' } else { 'Check with the customer: ' }) + $what +
            $(if ($da.ServiceName) { " (service '" + $da.ServiceName + "')" } else { '' }) +
            $(if ($da.Server) { ', reports to ' + $da.Server } else { '' }) +
            $(if ($da.Level -eq 'High' -and $da.Kind -eq 'ManageEngineAgent' -and @(if ($view -and $view.PSObject.Properties['AgentRemovals']) { $view.AgentRemovals }).Count -gt 0) { '. Offered for removal when you confirm. Even after removal, do not trust this PC: wipe and reinstall Windows when you can; see the report.' } elseif ($da.Level -eq 'High') { '. Not removed by this tool: do not trust this PC. Wipe and reinstall Windows; see the report.' } else { '. Not removed by this tool; see the report.' })
        $dt.TextWrapping = 'Wrap'; $dt.Margin = New-Object System.Windows.Thickness(0, 0, 0, 8)
        $dt.Foreground = Get-Brush $(if ($da.Level -eq 'High') { 'DangerFg' } else { 'Muted' })
        if ($da.Level -eq 'High') { $dt.FontWeight = 'SemiBold' }
        [void]$ui.CardsHost.Children.Add($dt)
    }
    if ($view.ParseIssueCount -gt 0) {
        $pi = New-Object System.Windows.Controls.TextBlock
        $pi.Text = 'Parse problems: ' + $view.ParseIssueCount + ' (see the report).'; $pi.Foreground = Get-Brush 'DangerFg'; $pi.Margin = New-Object System.Windows.Thickness(0, 0, 0, 8)
        [void]$ui.CardsHost.Children.Add($pi)
    }
    if (@($view.OtherTargets).Count -gt 0) {
        $oh = New-Object System.Windows.Controls.TextBlock
        $oh.Text = 'Other remote-access products'; $oh.FontWeight = 'SemiBold'; $oh.Margin = New-Object System.Windows.Thickness(0, 6, 0, 4)
        [void]$ui.CardsHost.Children.Add($oh)
        foreach ($o in $view.OtherTargets) {
            $t = New-Object System.Windows.Controls.TextBlock
            $t.TextWrapping = 'Wrap'; $t.Margin = New-Object System.Windows.Thickness(0, 0, 0, 3)
            $t.Text = $o.Name + ' (' + $o.Count + ')'
            [void]$ui.CardsHost.Children.Add($t)
        }
    }
    return $view
}

function Update-ReviewSummary {
    if (-not $script:KeepRows -or @($script:KeepRows).Count -eq 0) { return }
    $keep = @($script:KeepRows | Where-Object { $_.Keep.IsChecked }).Count
    $rem = @($script:KeepRows).Count - $keep
    $summary = 'Remove ' + $rem + ', keep ' + $keep + '. '
    if ($rem -gt 0) {
        $ui.ReviewSummary.Text = $summary + 'You will confirm before removal.'
        $ui.BtnReviewContinue.Content = 'Review removal'
    } elseif ($script:ReviewHasInstallers) {
        $ui.ReviewSummary.Text = $summary + 'Choose which installer files to quarantine next.'
        $ui.BtnReviewContinue.Content = 'Review installer files'
    } else {
        $ui.ReviewSummary.Text = $summary + 'Nothing will be removed.'
        $ui.BtnReviewContinue.Content = 'Skip removal'
    }
}

function Show-Panel {
    param([string]$Which)
    $ui.StartPanel.Visibility = $(if ($Which -eq 'Start') { 'Visible' } else { 'Collapsed' })
    $ui.RunPanel.Visibility = $(if ($Which -eq 'Run') { 'Visible' } else { 'Collapsed' })
}

function Update-HeaderButtons {
    # The folder that holds every run (C:\RIT-SCC). The window never creates it; a run does.
    $ritExists = Test-Path -LiteralPath $RitRoot -PathType Container
    $ui.BtnOpenRitRoot.IsEnabled = [bool]$ritExists
    $ritTip = $RitRoot + ' is where this tool keeps its work on this PC. Every run gets its own folder in it ' +
        '(named after the PC) holding the logs, the before and after snapshots, what was found, the report, ' +
        'and anything removed (moved there, never deleted). The offline and online halves share one run folder.'
    $ui.BtnOpenRitRoot.ToolTip = $(if ($ritExists) { $ritTip } else { $ritTip + "`n`n" + $RitRoot + ' does not exist yet - the first run on this PC creates it.' })
    $has = ($script:Session -and $script:Session.RunRoot -and (Test-Path -LiteralPath $script:Session.RunRoot))
    $ui.BtnOpenRun.IsEnabled = [bool]$has
    $ui.BtnOpenLog.IsEnabled = [bool]($script:LogPath -and (Test-Path -LiteralPath $script:LogPath))
    $rep = $false
    if ($has) { $rep = Test-Path -LiteralPath (Expand-GuiTokens -Session $script:Session -Text '{ShareReport}') -PathType Leaf }
    $ui.BtnOpenReport.IsEnabled = [bool]$rep
}

# ---- asking the technician (the questions the batch file asks) ------------------------------------
function Resolve-Ask {
    # Returns $true when the answer is already in (the run can go on) and $false when the window now
    # waits for the technician (the keep/remove screen).
    param($A)
    $sess = $script:Session
    switch ($A.Ask) {
        'KeepSelection' {
            $view = Get-GuiFindingsView -Path $sess.FindingsJson
            if (-not $view.Available -or @($view.Instances).Count -eq 0) {
                Set-GuiAnswer -Session $sess -Ask 'KeepSelection' -Values @{ KeepIdentifiers = @() }
                return $true
            }
            $script:ReviewHasInstallers = (@($view.InstallerFiles).Count + @(if ($view -and $view.PSObject.Properties['LeftoverItems']) { $view.LeftoverItems }).Count + @(if ($view -and $view.PSObject.Properties['AgentRemovals']) { $view.AgentRemovals }).Count) -gt 0
            [void](Show-Findings -Choose)
            $ui.StatusTitle.Text = 'Step ' + $A.StepId + ': ' + $A.Title + ' - choose what to keep'
            $ui.StatusDetail.Text = 'Nothing has been removed. The run waits here for you.'
            $ui.Busy.IsIndeterminate = $false
            $ui.ReviewBar.Visibility = 'Visible'
            Update-ReviewSummary
            if ($script:TestMode) {
                $t = Get-TestAnswer 'KeepSelection'
                if ($t) { foreach ($id in @($t.Keep)) { foreach ($r in $script:KeepRows) { if ($r.Inst.Identifier -ieq [string]$id -and $r.Inst.KeepSelectable) { $r.Keep.IsChecked = $true } } } }
                Complete-Review
                return $true
            }
            return $false
        }
        'Scanners' {
            $avDir = Join-Path $sess.ToolRoot 'tools\AV'
            $kv = Test-Path -LiteralPath (Join-Path $avDir 'KVRT.exe'); $es = Test-Path -LiteralPath (Join-Path $avDir 'esetonlinescanner.exe')
            $offline = $sess.Phase -eq 'OFFLINE'
            if ($offline) { $es = $false }
            $scanMessage = 'Each scanner opens in its own window. Complete it, then return here. Choose the scans to run.'
            if ($offline) { $scanMessage = 'Run KVRT if it is already staged in this folder. Missing KVRT is skipped; nothing is downloaded. ESET and Malwarebytes run in Online mode. Complete the scan, then return here.' }
            $r = Show-Dialog -Id 'Scanners' -Title 'Antivirus scans' -Message $scanMessage -Checks @(
                [pscustomobject]@{ Key = 'ScanKvrt'; Text = 'KVRT' + $(if ($kv) { '' } else { '  (not staged - run the Online or Stage step first)' }); Checked = $kv; Enabled = $kv },
                [pscustomobject]@{ Key = 'ScanEset'; Text = $(if ($offline) { 'ESET Online Scanner (Online mode only)' } else { 'ESET Online Scanner' + $(if ($es) { '' } else { '  (not staged - run the Online or Stage step first)' }) }); Checked = $es; Enabled = $es },
                [pscustomobject]@{ Key = 'ScanMalwarebytes'; Text = $(if ($offline) { 'Malwarebytes (installation available in Online mode)' } else { 'Malwarebytes (installed through winget, then the official offline installer)' }); Checked = (-not $offline); Enabled = (-not $offline) }) `
                -Buttons @(@{ Text = 'Start selected scans'; Value = 'go'; RequiresSelection = $true }, @{ Text = 'Skip all scans'; Value = 'skip' })
            $vals = @{ ScanKvrt = $false; ScanEset = $false; ScanMalwarebytes = $false }
            if ($r -and $r.Value -eq 'go') { foreach ($k in @($vals.Keys)) { $vals[$k] = [bool]$r.Checks[$k] } }
            if (-not ($vals.ScanKvrt -or $vals.ScanEset -or $vals.ScanMalwarebytes)) { Add-ConsoleNote 'No antivirus scans selected. Continuing to persistence review and the remaining steps.' }
            Set-GuiAnswer -Session $sess -Ask 'Scanners' -Values $vals
            return $true
        }
        'OpenReview' {
            $r = Show-Dialog -Id 'OpenReview' -Title 'Persistence review windows' -Message 'Open the evidence and startup folders, Services and Task Scheduler so you can inspect what the persistence scan flagged? Nothing is changed by opening them.' -Buttons @(
                @{ Text = 'Open the review windows'; Value = 'y' }, @{ Text = 'Skip'; Value = 'n' })
            Set-GuiAnswer -Session $sess -Ask 'OpenReview' -Values @{ OpenReview = [bool]($r -and $r.Value -eq 'y') }
            return $true
        }
        'AvUninstall' {
            $r = Show-Dialog -Id 'AvUninstall' -Title 'Uninstall third-party antivirus' -Message 'Malwarebytes uses winget; other antivirus uninstallers open for you to drive. Nothing is uninstalled silently. Defender is excluded. Run the installed-AV uninstall now?' -Buttons @(
                @{ Text = 'Run the AV uninstall'; Value = 'y' }, @{ Text = 'Skip'; Value = 'n' })
            Set-GuiAnswer -Session $sess -Ask 'AvUninstall' -Values @{ Avu = [bool]($r -and $r.Value -eq 'y') }
            return $true
        }
        'PowerRepair' {
            $r = Show-Dialog -Id 'PowerRepair' -Title 'Power-options repair (optional)' -Message 'The repair is opt-in. Managed devices may need administrator approval.' -Checks @(
                [pscustomobject]@{ Key = 'PowerRepair'; Text = 'Repair missing power options now'; Checked = $false },
                [pscustomobject]@{ Key = 'ResetGpo'; Text = 'Back up, then reset local Group Policy folders'; Checked = $false; Enabled = $false; DependsOn = 'PowerRepair' }) `
                -Buttons @(@{ Text = 'Repair power options'; Value = 'go'; RequiresSelection = $true }, @{ Text = 'Skip'; Value = 'skip' })
            $on = [bool]($r -and $r.Value -eq 'go' -and $r.Checks['PowerRepair'])
            Set-GuiAnswer -Session $sess -Ask 'PowerRepair' -Values @{ PowerRepair = $on; ResetGpo = [bool]($on -and $r.Checks['ResetGpo']) }
            return $true
        }
        default { throw ('Unknown ask: ' + $A.Ask) }
    }
}

function Complete-Review {
    # The technician pressed Continue on the keep/remove screen (or the test hook did the same).
    $kept = @($script:KeepRows | Where-Object { $_.Keep.IsChecked -and $_.Inst.KeepSelectable } | ForEach-Object { $_.Inst.Identifier })
    Set-GuiAnswer -Session $script:Session -Ask 'KeepSelection' -Values @{ KeepIdentifiers = $kept }
    Add-ConsoleNote ('Keep selection: keep ' + $kept.Count + ', remove ' + (@($script:KeepRows).Count - $kept.Count) + '.')
    $ui.ReviewBar.Visibility = 'Collapsed'
    $script:Action = $null
    Update-Stepper
    if (-not $script:TestMode) { Move-Next }
}

# ---- get the latest version ----------------------------------------------------------------------
# The header button asks GitHub for the newest release. When it is newer than this copy, it runs the
# bundled install-latest.ps1 in its own console window: that script downloads the release zip, checks
# its SHA-256 digest, unpacks it to Desktop\SC-VirusCleaner\<version> and opens it. This window stays
# open, and nothing on the PC itself is changed.
$script:UpdateRepo = 'pupontech/SC-VirusCleaner'

function Test-NewerGuiRelease {
    param([string]$Current, [string]$Candidate)
    # Only offer upgrades for recognized release tags. Local builds may be ahead of GitHub.
    $ranks = @{ alpha = 1; beta = 2; rc = 3; '' = 4 }
    $versions = @()
    foreach ($tag in $Current, $Candidate) {
        if ($tag -notmatch '^([0-9]+\.[0-9]+\.[0-9]+)(?:-(alpha|beta|rc)\.([0-9]+))?$') { return $false }
        $core = [version]'0.0'
        $number = 0
        if (-not [version]::TryParse($Matches[1], [ref]$core)) { return $false }
        if ($Matches[3] -and -not [int]::TryParse($Matches[3], [ref]$number)) { return $false }
        $versions += [pscustomobject]@{ Core = $core; Rank = $ranks[[string]$Matches[2]]; Number = $number }
    }
    foreach ($field in 'Core','Rank','Number') {
        if ($versions[1].$field -ne $versions[0].$field) { return $versions[1].$field -gt $versions[0].$field }
    }
    return $false
}

function Invoke-ToolUpdate {
    if ($script:InDialog) { return }
    if ($script:Child -and -not $script:Child.Finished) {
        [void](Show-Dialog -Id 'UpdateBusy' -Title 'Get latest version' -Message 'A step is still running. Wait for the run to finish (or stop it), then get the latest version.' -Buttons @(@{ Text = 'OK'; Value = 'ok' }))
        return
    }
    $installer = Join-Path $ToolRoot 'install-latest.ps1'
    if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) {
        [void](Show-Dialog -Id 'UpdateNoInstaller' -Title 'Get latest version' -Message ('install-latest.ps1 is missing from this copy, so it cannot update itself. Download the newest release from github.com/' + $script:UpdateRepo + '/releases.') -Detail $installer -Buttons @(@{ Text = 'OK'; Value = 'ok' }))
        return
    }
    $latest = $null; $err = ''
    $win.Cursor = [System.Windows.Input.Cursors]::Wait
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $rel = Invoke-RestMethod -Uri ('https://api.github.com/repos/' + $script:UpdateRepo + '/releases/latest') -Headers @{ 'User-Agent' = 'SC-VirusCleaner-gui' } -UseBasicParsing -TimeoutSec 15 -ErrorAction Stop
        $latest = ([string]$rel.tag_name).TrimStart('v')
    } catch { $err = $_.Exception.Message }
    finally { $win.Cursor = $null }
    if (-not $latest) {
        Add-ConsoleNote ('Get latest version: GitHub could not be reached. ' + $err)
        [void](Show-Dialog -Id 'UpdateOffline' -Title 'Get latest version' -Message 'Could not reach GitHub to check for a newer version. This PC may be offline (expected during Part 2, Offline). Try again once it is online.' -Detail $err -Buttons @(@{ Text = 'OK'; Value = 'ok' }))
        return
    }
    if (-not (Test-NewerGuiRelease $script:Version $latest)) {
        $note = "No newer version confirmed. This copy is v$script:Version. GitHub lists v$latest."
        Add-ConsoleNote $note
        [void](Show-Dialog -Id 'UpdateCurrent' -Title 'Get latest version' -Message $note -Buttons @(@{ Text = 'OK'; Value = 'ok' }))
        return
    }
    $r = Show-Dialog -Id 'UpdateConfirm' -Title 'Get latest version' `
        -Message ('This copy is v' + $script:Version + '. The newest release is v' + $latest + '.' + "`r`n`r`n" +
            'Download v' + $latest + ' now? It is saved to Desktop\SC-VirusCleaner\v' + $latest + ' and opens in a new window when the download finishes (it asks for administrator rights again). This window stays open; close it once the new one is up.') -Buttons @(
        @{ Text = 'Download v' + $latest; Value = 'go' }, @{ Text = 'Cancel'; Value = 'cancel' })
    if (-not $r -or $r.Value -ne 'go') { return }
    # Run the installer in its own console so its progress and any error stay readable.
    $cmd = "try { & '" + $installer.Replace("'", "''") + "' } catch { Write-Host ('  [ERROR] ' + `$_.Exception.Message) -ForegroundColor Red }`r`n" +
        "Write-Host ''; Read-Host 'Press Enter to close this window'"
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
    try {
        Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -EncodedCommand ' + $enc) -ErrorAction Stop
        Add-ConsoleNote ('Get latest version: downloading v' + $latest + ' in a separate window.')
    } catch {
        Add-ConsoleNote ('Get latest version: could not start the download. ' + $_.Exception.Message)
    }
}

# ---- run control -------------------------------------------------------------------------------
function Get-SelectedMode {
    if ($ui.RbOnline.IsChecked) { return 'Online' }
    if ($ui.RbDetect.IsChecked) { return 'Detect' }
    if ($ui.RbStage.IsChecked) { return 'Stage' }
    return 'Offline'
}

function Set-PreviewMode {
    param([string]$ModeName)
    $tmp = New-GuiSession -Mode $ModeName -ToolRoot $ToolRoot -RitRoot $RitRoot
    Initialize-Stepper $tmp.Plan $ModeName
    $ui.InfoText.Text = 'PC: ' + $env:COMPUTERNAME + '     Mode: ' + $script:ModeLabels[$ModeName]
    Update-Stepper
}

function Start-Run {
    param([string]$ModeName)
    $script:Finished = $false
    $script:ScanPauseRequested = $false; $script:ScanWaiting = $false
    # A second run in the same window must never show the previous run's paste link.
    $script:ShareUrl = ''; $script:ShareSkipped = ''
    # The share tick box (Online only, ticked by default). Test hook: a canned "ShareReport" answer stands in for it.
    $share = [bool]$ui.CbShare.IsChecked
    $ta = Get-TestAnswer 'ShareReport'
    if ($null -ne $ta) { $share = [bool]$ta }
    $sess = New-GuiSession -Mode $ModeName -ToolRoot $ToolRoot -RitRoot $RitRoot -Interactive -Answers @{ ShareReport = $share }
    $prior = $null
    if ($ModeName -eq 'Online') {
        $prior = Find-GuiPriorRun -Session $sess
        if ($prior) {
            $r = Show-Dialog -Id 'ContinuePrior' -Title 'Continue the scan online' `
                -Message ('A completed Offline scan was found on this PC. Continuing it online is the default thing to do after the first Offline scan: it keeps the Offline evidence and folder, runs your chosen antivirus scanners, checks persistence again, and offers antivirus uninstall. It updates the combined report. ' + $(if ($share) { 'The updated report is shared at the end.' } else { 'The updated report stays local because sharing is unticked.' }) + "`r`n`r`n" +
                    'ScreenConnect detection and removal are not repeated. You choose the scans; KVRT can run again. Online may download tools. Cancel or close to start nothing.') `
                -Detail ('Completed Offline run: ' + $prior.RunRoot) -Buttons @(
                @{ Text = 'Continue rest of the scan'; Value = 'continue' }, @{ Text = 'Cancel'; Value = 'cancel' })
            if (-not $r -or $r.Value -ne 'continue') {
                Add-ConsoleNote 'No run started: the Online continuation choice was cancelled.'
                if ($script:AutoStart) { $win.Close() }
                return
            }
            # The Offline half ran with the PC off the network. The rest of the scan downloads the
            # scanners and shares the report, so the technician reconnects it now. Closing starts nothing.
            $r = Show-Dialog -Id 'GoOnline' -Title 'Put the machine online now' `
                -Message ('Please put the machine online now: plug the network cable back in or connect to Wi-Fi.' + "`r`n`r`n" +
                    'The rest of the scan downloads the antivirus scanners' + $(if ($share) { ' and shares the report at the end' } else { '' }) + ', so it needs the internet.') -Buttons @(
                @{ Text = 'It is online - continue'; Value = 'online' }, @{ Text = 'Cancel'; Value = 'cancel' })
            if (-not $r -or $r.Value -ne 'online') {
                Add-ConsoleNote 'No run started: the put-the-machine-online question was cancelled.'
                if ($script:AutoStart) { $win.Close() }
                return
            }
        } else {
            # No finished offline-half run on this PC (staging the tools does not make one). The Online
            # half has no removal step, so starting it here used to go straight to the scanners and the
            # cleanup never ran. Ask: clean up first (the one-go sequence START-HERE.bat runs: removal,
            # then the scanners), or scanners only. Closing the box starts nothing.
            $r = Show-Dialog -Id 'NoPriorRun' -Title 'The cleanup has not run on this PC' -Message ('No finished cleanup (Part 2, Offline) run was found for this PC, so Part 3 (Online) has nothing to continue. Part 1 (Stage tools) does not count as a cleanup.' + "`r`n`r`nClean up first? Detection and removal run first (you choose what to keep and click Remove), then the scanners. " + $(if ($share) { 'The report is shared at the end.' } else { 'The report stays on this PC (sharing is unticked).' })) -Buttons @(
                @{ Text = 'Clean up first, then scan'; Value = 'full' }, @{ Text = 'Scanners only'; Value = 'scan' })
            if (-not $r) { Add-ConsoleNote 'No run started: the cleanup-or-scanners question was closed.'; if ($script:AutoStart) { $win.Close() }; return }
            if ($r.Value -eq 'full') {
                $ModeName = 'Full'
                $sess = New-GuiSession -Mode $ModeName -ToolRoot $ToolRoot -RitRoot $RitRoot -Interactive -Answers @{ ShareReport = $share }
            }
        }
    }
    try {
        $run = Initialize-GuiRunRoot -Session $sess -Prior $prior
    } catch {
        # The offline half's run folder is created locked; when that fails nothing runs (fail closed).
        $msg = $_.Exception.Message
        Add-ConsoleNote ('No run started: ' + $msg)
        if (-not $script:TestMode) { [void][System.Windows.MessageBox]::Show(('No run was started.' + "`n`n" + $msg), 'SC-VirusCleaner', 'OK', 'Error') }
        if ($script:AutoStart) { $win.Close() }
        return
    }
    $script:Session = $sess
    Initialize-Stepper $sess.Plan $ModeName
    $script:LogPath = ''
    if ($run) {
        $logs = Join-Path (Expand-GuiTokens -Session $sess -Text '{ScanWorkDir}') 'logs'
        if (-not (Test-Path -LiteralPath $logs)) { $null = New-Item -ItemType Directory -Path $logs -Force }
        $script:LogPath = Join-Path $logs 'gui-console.log'
    }
    $ui.ConsoleBox.Clear()
    $script:ConsoleChars = 0
    $ui.CardsHost.Children.Clear()
    $ui.Banner.Visibility = 'Collapsed'
    $ui.ReviewBar.Visibility = 'Collapsed'
    $ui.BtnNewRun.Visibility = 'Collapsed'
    $ui.BtnContinueOnline.Visibility = 'Collapsed'
    $ui.BtnRestart.Visibility = 'Collapsed'
    $label = $(if ($ModeName -eq 'Full') { $script:OneGoLabel } else { $script:ModeLabels[$ModeName] })
    $ui.InfoText.Text = 'PC: ' + $env:COMPUTERNAME + '     Mode: ' + $label
    $ui.RunText.Text = $(if ($run) { 'Run folder: ' + $run } else { 'Run folder: none (this mode creates none)' })
    Show-Panel 'Run'
    Add-ConsoleNote ($label + $(if ($run) { '. Run folder: ' + $run } else { '' }))
    if ($sess.OnlineWorkDir) { Add-ConsoleNote ('This Online attempt: ' + $sess.OnlineWorkDir) }
    if ($sess.ScannerOnly) { Add-ConsoleNote 'No offline-half run is being continued: this is a scanner-only run. There is no report to share from it.' }
    Save-Session
    Update-Stepper
    Update-HeaderButtons
    Move-Next
}

function Update-ScanControls {
    $active = ($script:Child -and -not $script:Child.Finished -and (Test-GuiScanAction -Action $script:Action -CloseLock $script:CloseLock))
    $ui.ScanControls.Visibility = $(if ($active -or $script:ScanWaiting) { 'Visible' } else { 'Collapsed' })
    $ui.BtnPauseScan.Content = $(if ($script:ScanWaiting) { 'Resume' } elseif ($script:ScanPauseRequested) { 'Continue automatically' } else { 'Pause after scan' })
    $ui.ScanControlHint.Text = $(if ($script:ScanWaiting) { 'Paused between steps. Resume to continue, or Stop scan to end the run.' } elseif ($script:ScanPauseRequested) { 'Pause requested. The current scan finishes; the next step waits for Resume.' } else { 'Pause waits for this scan to finish. Stop cancels this tool scan and ends the run.' })
}

function Invoke-ScanPause {
    if ($script:InDialog -or $script:CloseLock) { return }
    if ($script:ScanWaiting) {
        $script:ScanWaiting = $false; $script:ScanPauseRequested = $false
        Add-ConsoleNote 'Resumed by the technician.'
        Update-ScanControls
        Move-Next
    } elseif ($script:Child -and (Test-GuiScanAction -Action $script:Action)) {
        $script:ScanPauseRequested = -not $script:ScanPauseRequested
        Add-ConsoleNote $(if ($script:ScanPauseRequested) { 'Pause requested after the current tool scan finishes.' } else { 'Pause request cleared; the run will continue automatically.' })
        Update-ScanControls
    }
}

function Continue-AfterScan {
    param($Action)
    if ($script:ScanPauseRequested -and -not $script:Session.Stopped -and (Test-GuiScanAction -Action $Action)) {
        $script:ScanWaiting = $true
        $ui.Busy.IsIndeterminate = $false
        $ui.StatusDetail.Text = 'Paused between steps. Click Resume to continue.'
        Add-ConsoleNote 'Paused after the tool scan. No later step will start until Resume.'
        Update-ScanControls
        return
    }
    Update-ScanControls
    Move-Next
}

function Invoke-ScanStop {
    if ($script:InDialog -or $script:CloseLock) { return }
    if (-not $script:ScanWaiting -and (-not $script:Child -or -not (Test-GuiScanAction -Action $script:Action))) { return }
    $wasWaiting = $script:ScanWaiting
    $message = $(if ($wasWaiting) { 'End this paused run? The completed scan results are kept. Later steps will not start.' } else { 'The current tool scan will be cancelled and the run will stop. Later removal, scanners and sharing will not start. Existing evidence is kept; interrupted output may be incomplete.' })
    $r = Show-Dialog -Id 'StopToolScan' -Title 'Stop this tool scan?' -Message $message -Buttons @(
        @{ Text = 'Stop scan and run'; Value = 'stop' }, @{ Text = 'Keep running'; Value = 'continue' })
    if (-not $r -or $r.Value -ne 'stop') { return }
    if ($script:Child) {
        Stop-GuiChild -Child $script:Child
        if (-not $script:Child.Process.WaitForExit(5000)) { Add-ConsoleNote 'The scan could not be stopped yet. It is still running; try again.'; return }
        [void](Complete-GuiAction -Session $script:Session -Action $script:Action -ExitCode 130 -Message 'Cancelled by the technician.')
        $last = $script:Session.Results[$script:Session.Results.Count - 1]
        $last.Status = 'Cancelled'; $last.Message = 'Cancelled by the technician; output may be incomplete.'
    }
    $script:Session.Stopped = $true
    $script:Session.StopMessage = $(if ($wasWaiting) { 'Stopped by the technician between steps. Completed scan results are kept; later steps did not run.' } else { 'Stopped by the technician. The tool scan was cancelled; later steps did not run.' })
    if ($script:Session.PipeRc -eq 0) { $script:Session.PipeRc = 130 }
    $script:Child = $null; $script:Action = $null
    $script:ScanPauseRequested = $false; $script:ScanWaiting = $false
    Add-ConsoleNote $script:Session.StopMessage
    Update-ScanControls
    Complete-Run
}

function Move-Next {
    # Starts the next call, or asks the next question, or finishes. Runs only on the UI thread and
    # only when no child is alive.
    while ($true) {
        Update-ScanControls
        $a = Get-GuiNextAction -Session $script:Session
        if (-not $a) { Complete-Run; return }
        $script:Action = $a
        if ($a.Kind -eq 'Ask') {
            Update-Stepper
            if (Resolve-Ask $a) { $script:Action = $null; continue }
            return
        }
        if ($a.Kind -eq 'Builtin') {
            Add-ConsoleNote ('Step ' + $a.StepId + ': ' + $a.Title)
            # Test mode (-ResultPath): open nothing and copy to a folder beside the result file, never the real Desktop.
            if ($ResultPath) { $rc = Invoke-GuiBuiltin -Session $script:Session -Action $a -NoOpen -DesktopDir (Split-Path -Parent $ResultPath) }
            else { $rc = Invoke-GuiBuiltin -Session $script:Session -Action $a }
            $o = Complete-GuiAction -Session $script:Session -Action $a -ExitCode $rc
            $script:Action = $null
            Add-ConsoleNote ('Step ' + $o.StepId + ' ' + $o.Status + $(if ($o.Message) { ': ' + $o.Message } else { '' }))
            Update-Stepper
            continue
        }
        $ui.StatusTitle.Text = 'Step ' + $a.StepId + ': ' + $a.Title
        $ui.StatusDetail.Text = ''
        $ui.Busy.IsIndeterminate = $true
        $ui.Busy.Visibility = 'Visible'
        # Steps marked Destructive in gui\steps.json (5 removal, 7 AV uninstall, 8a power repair) cannot be
        # closed while they run (design 7); persistence cleanup locks once REMOVE has been typed.
        $script:CloseLock = [bool]$a.Destructive
        Add-ConsoleLines @('', ('=== Step ' + $a.StepId + ': ' + $a.Title + ' ==='), ('> ' + [IO.Path]::GetFileName($a.ScriptPath) + ' ' + (ConvertTo-GuiArgString $a.Args)))
        try {
            $script:PersistenceOutput = ''; $script:PersistenceSelectionText = ''
            $script:Child = Start-GuiChild -ScriptPath $a.ScriptPath -ArgumentList $a.Args -WorkingDirectory $script:Session.ToolRoot
        } catch {
            Add-ConsoleNote ('Could not start ' + $a.ScriptPath + ': ' + $_.Exception.Message)
            [void](Complete-GuiAction -Session $script:Session -Action $a -ExitCode 1 -Message $_.Exception.Message)
            $script:Action = $null
            continue
        }
        Update-Stepper
        Update-ScanControls
        return
    }
}

function Complete-Run {
    $script:Action = $null
    $script:Child = $null
    $script:CloseLock = $false
    $script:Finished = $true
    $sess = $script:Session
    $script:ScanPauseRequested = $false; $script:ScanWaiting = $false
    Update-ScanControls
    # No full bar under "Finished": it read as a heading rule and as success after warnings.
    $ui.Busy.IsIndeterminate = $false
    $ui.Busy.Visibility = 'Collapsed'
    $ui.StatusTitle.Text = $(if ($sess.Stopped) { 'Stopped' } else { 'Finished' })
    $ui.StatusDetail.Text = ''
    Save-Session
    if ($sess.FindingsJson) { [void](Show-Findings) }
    Show-RunSummary $sess
    $resur = @($sess.Results | Where-Object { $_.Status -eq 'Resurrection' }).Count
    $warns = @($sess.Results | Where-Object { $_.Status -eq 'Warn' -or $_.Status -eq 'Failed' }).Count
    $n = 0
    $manualCount = 0
    $reviewCount = 0
    if ($sess.FindingsJson) {
        $finView = Get-GuiFindingsView -Path $sess.FindingsJson
        if ($finView -and $finView.Available) {
            $n = @($finView.Instances).Count
            $manualCount = @($finView.ManualReviewInstances).Count
            $reviewCount = [int]$finView.ReviewFindingsCount
        }
    }
    $tail = ''
    if ($sess.Mode -eq 'Detect') { $tail = ' To remove ScreenConnect, start over and choose Part 2 (Offline).' }
    elseif ($sess.Mode -eq 'Offline') { $tail = ' Nothing was downloaded or uploaded. Next, click Continue rest of the scan (the default next step after the first Offline scan; it asks you to put the PC online) or start Part 3 (Online) to run the scanners and share the report.' }
    # Stage tools: name what is missing even when a download step already warned.
    $stageMissing = @()
    if ($sess.Mode -eq 'Stage') {
        foreach ($pair in @(@('KVRT.exe','tools\AV\KVRT.exe'),@('esetonlinescanner.exe','tools\AV\esetonlinescanner.exe'))) {
            if (-not (Test-Path -LiteralPath (Join-Path $sess.ToolRoot $pair[1]) -PathType Leaf)) { $stageMissing += $pair[0] }
        }
    }
    if ($sess.Stopped) {
        Show-Banner ($sess.StopMessage + ' See the console output below and the log.') 'bad'
    } elseif ($resur -gt 0) {
        Show-Banner ('RESURRECTION DETECTED: items that were removed came back. See snapshot_diff.json in the run folder.' + $tail) 'bad'
    } elseif ($stageMissing.Count -gt 0) {
        Show-Banner ('Staging incomplete. Missing: ' + ($stageMissing -join ', ') + '. Fix the connection and run Part 1 (Stage tools) again before taking this folder to the client PC.') 'warn'
    } elseif ((Get-GuiFinalStatus $sess) -ne 0 -or $warns -gt 0) {
        $rc = Get-GuiFinalStatus $sess
        $who = $(if ($warns -eq 1) { '1 step' } elseif ($warns -gt 1) { [string]$warns + ' steps' } else { 'a step' })
        Show-Banner ('Finished, but ' + $who + ' reported a problem' + $(if ($rc -ne 0) { ' (exit code ' + $rc + ')' } else { '' }) + '. Check the marked steps in the list and the console output.' + $tail) 'warn'
    } elseif ($manualCount -gt 0 -or $reviewCount -gt 0) {
        $parts = @()
        if ($manualCount -gt 0) { $parts += ([string]$manualCount + ' renamed ScreenConnect copy(ies) require manual removal') }
        if ($reviewCount -gt 0) { $parts += ([string]$reviewCount + ' review-only finding(s) require inspection') }
        Show-Banner ('Finished, but manual action is required: ' + ($parts -join '; ') + '. See the report.' + $tail) 'warn'
    } elseif ($sess.Mode -eq 'Stage') {
        Show-Banner 'Staging finished. Copy this whole folder to the client PC, then run Part 2 (Offline) there.' 'ok'
    } else {
        Show-Banner ('Finished. ' + $n + ' ScreenConnect instance(s) were found on this PC.' + $(if ($sess.Mode -eq 'Detect') { ' Nothing was changed.' } else { '' }) + $tail) 'ok'
    }
    $ui.BtnNewRun.Visibility = 'Visible'
    # After the Offline half: one click to the Online half (it still confirms continuing the Offline scan).
    if ($sess.Mode -eq 'Offline' -and -not $sess.Stopped) { $ui.BtnContinueOnline.Visibility = 'Visible' }
    # The restart offer appears under the batch file's three conditions only.
    if ($sess.PowerRepairRan -and $sess.ReportRc -eq 0 -and $sess.ReportOpened -and -not $sess.Stopped) { $ui.BtnRestart.Visibility = 'Visible' }
    Update-Stepper
    Update-HeaderButtons
    if ($ResultPath) { Write-ResultFile }
    if ($ResultPath -and $RenderPng) { Save-WindowPng }
    if ($script:AutoStart) {
        if ($HoldSeconds -gt 0) {
            # Test hook: keep the finished window up long enough to look at.
            $script:HoldTimer = New-Object System.Windows.Threading.DispatcherTimer
            $script:HoldTimer.Interval = [TimeSpan]::FromSeconds($HoldSeconds)
            $script:HoldTimer.add_Tick({ $script:HoldTimer.Stop(); $win.Close() })
            $script:HoldTimer.Start()
        } else { $win.Close() }
    }
}

function Add-SummaryLine {
    param([string]$Label, [string]$Value, [string]$Tone = 'Foreground', [switch]$Selectable)
    $tb = New-Object System.Windows.Controls.TextBlock
    $tb.TextWrapping = 'Wrap'; $tb.Margin = New-Object System.Windows.Thickness(0, 2, 0, 2)
    $r1 = New-Object System.Windows.Documents.Run ($Label + ': '); $r1.FontWeight = 'SemiBold'
    [void]$tb.Inlines.Add($r1)
    if ($Selectable) {
        [void]$ui.CardsHost.Children.Add($tb)
        $box = New-Object System.Windows.Controls.TextBox
        $box.Text = $Value; $box.IsReadOnly = $true; $box.BorderThickness = New-Object System.Windows.Thickness(0); $box.Background = [System.Windows.Media.Brushes]::Transparent
        $box.Foreground = Get-Brush 'Foreground'; $box.CaretBrush = Get-Brush 'Foreground'
        [void]$ui.CardsHost.Children.Add($box)
        return
    }
    $r2 = New-Object System.Windows.Documents.Run $Value; $r2.Foreground = Get-Brush $Tone
    [void]$tb.Inlines.Add($r2)
    [void]$ui.CardsHost.Children.Add($tb)
}

function Show-RunSummary {
    # What the run's own artifacts say (design 6, panels 6d, 8 and 9). Read-only; nothing here is a verdict.
    param($Sess)
    $res = @{}
    $rank = @{ Failed = 5; Resurrection = 4; Warn = 3; Cancelled = 2; Done = 1; Skipped = 0 }
    foreach ($r in $Sess.Results) {
        if (-not $res.ContainsKey($r.StepId) -or -not $rank.ContainsKey($res[$r.StepId].Status) -or $rank[$r.Status] -gt $rank[$res[$r.StepId].Status]) { $res[$r.StepId] = $r }
    }
    $planIds = @($Sess.Plan | ForEach-Object { $_.StepId })
    $head = New-Object System.Windows.Controls.TextBlock
    $head.Text = 'Results'; $head.FontSize = 15; $head.FontWeight = 'SemiBold'; $head.Margin = New-Object System.Windows.Thickness(0, 12, 0, 6)
    [void]$ui.CardsHost.Children.Add($head)

    if ($planIds -contains '6d' -and $Sess.RunRoot) {
        $pv = Get-GuiPersistenceView -RunRoot (Expand-GuiTokens -Session $Sess -Text '{PersistWorkDir}')
        if (-not $pv.Available) { Add-SummaryLine 'Persistence check' ('not available (' + $pv.Error + ')') 'WarningFg' }
        else {
            $st = $pv.Status + $(if ($pv.RunStatus -and $pv.RunStatus -ne $pv.Status) { ', review ' + $pv.RunStatus } else { '' })
            Add-SummaryLine 'Persistence check' ($st + ' - ' + @($pv.Findings).Count + ' finding(s)') $(if ($pv.Status -eq 'Complete') { 'Foreground' } else { 'WarningFg' })
            if (@($pv.Findings).Count -gt 0) {
                $h = New-Object System.Windows.Controls.TextBlock
                $h.Text = 'Heuristic matches, not malware verdicts'; $h.FontStyle = 'Italic'; $h.Foreground = Get-Brush 'Muted'
                [void]$ui.CardsHost.Children.Add($h)
                $grid = New-Object System.Windows.Controls.Grid
                $grid.Margin = New-Object System.Windows.Thickness(0, 4, 0, 6)
                foreach ($w in 120, 2, 1) {
                    $cd = New-Object System.Windows.Controls.ColumnDefinition
                    $cd.Width = $(if ($w -eq 120) { New-Object System.Windows.GridLength 120 } else { New-Object System.Windows.GridLength $w, ([System.Windows.GridUnitType]::Star) })
                    [void]$grid.ColumnDefinitions.Add($cd)
                }
                $rowNo = 0
                foreach ($f in (@('Kind|Target|Reason') + @($pv.Findings | Select-Object -First 50 | ForEach-Object { [string]$_.Kind + '|' + [string]$_.Target + '|' + [string]$_.Reason }))) {
                    [void]$grid.RowDefinitions.Add((New-Object System.Windows.Controls.RowDefinition))
                    $cells = ([string]$f).Split([char]'|', 3)
                    for ($c = 0; $c -lt 3; $c++) {
                        $t = New-Object System.Windows.Controls.TextBlock
                        $t.Text = $(if ($c -lt $cells.Length) { $cells[$c] } else { '' }); $t.TextWrapping = 'Wrap'; $t.Margin = New-Object System.Windows.Thickness(0, 1, 8, 1); $t.FontSize = 12
                        if ($rowNo -eq 0) { $t.FontWeight = 'SemiBold' }
                        [System.Windows.Controls.Grid]::SetRow($t, $rowNo); [System.Windows.Controls.Grid]::SetColumn($t, $c)
                        [void]$grid.Children.Add($t)
                    }
                    $rowNo++
                }
                [void]$ui.CardsHost.Children.Add($grid)
                if (@($pv.Findings).Count -gt 50) { Add-SummaryLine 'More' ((@($pv.Findings).Count - 50).ToString() + ' further finding(s) are in the report') }
            }
        }
    }
    if ($planIds -contains '8c') {
        $d = $res['8c']
        if (-not $d) { Add-SummaryLine 'Before / after diff' 'not run' 'WarningFg' }
        else {
            switch ($d.Status) {
                'Done' { Add-SummaryLine 'Before / after diff' 'Clean - nothing that was removed came back' 'SuccessFg' }
                'Resurrection' { Add-SummaryLine 'Before / after diff' 'RESURRECTION DETECTED - see snapshot_diff.json' 'DangerFg' }
                'Skipped' { Add-SummaryLine 'Before / after diff' ('INCOMPLETE - ' + $d.Message) 'WarningFg' }
                default { Add-SummaryLine 'Before / after diff' ('diff failed - ' + $d.Message) 'DangerFg' }
            }
        }
    }
    foreach ($sid in '9b', '9o') {
        if ($planIds -notcontains $sid) { continue }
        $s = $res[$sid]
        if (-not $s) { Add-SummaryLine 'Report share' 'not reached' 'WarningFg'; continue }
        if ($s.Status -eq 'Skipped') { Add-SummaryLine 'Report share' ('not shared - ' + $s.Message) 'Muted' }
        elseif ($s.Status -eq 'Done' -and -not [bool]$Sess.Answers['ShareReport']) { Add-SummaryLine 'Report share' 'not shared - you unticked sharing. The report and connectwise-report.zip are on this PC only.' 'Muted' }
        elseif ($s.Status -ne 'Done') { Add-SummaryLine 'Report share' ('failed - ' + $s.Message + ' The local report is kept.') 'DangerFg' }
        elseif ($script:ShareSkipped) {
            if ($script:ShareSkipped -match 'MicroBin server URL') { Add-SummaryLine 'Report share' ('NOT shared - ' + $script:ShareSkipped + ' (microbin-url.txt beside the tool is empty). The report and connectwise-report.zip are on this PC only.') 'WarningFg' }
            else { Add-SummaryLine 'Report share' ('not shared - ' + $script:ShareSkipped + '. The report and connectwise-report.zip are on this PC only.') 'Muted' }
        }
        elseif ($script:ShareUrl) { Add-SummaryLine 'Report shared - paste link' $script:ShareUrl -Selectable }
        elseif ($Sess.Phase -eq 'OFFLINE') { Add-SummaryLine 'Report' 'package built on this PC, not uploaded (Part 3, Online, shares it)' 'Muted' }
        else { Add-SummaryLine 'Report share' 'done (no paste link was printed)' 'Muted' }
    }
}

function Write-ResultFile {
    # Test hook only (-ResultPath): the final window state, for tests\gui.
    try {
        $steps = [ordered]@{}
        foreach ($id in @($script:StepRows.Keys | Sort-Object)) { $steps[$id] = $script:StepRows[$id].State.Text }
        $doc = [ordered]@{
            Mode = $script:Session.Mode
            Steps = $steps; Banner = $ui.BannerText.Text; BannerVisible = ($ui.Banner.Visibility -eq 'Visible')
            CardChildren = $ui.CardsHost.Children.Count; Stopped = [bool]$script:Session.Stopped; FinalStatus = (Get-GuiFinalStatus $script:Session)
            RunRoot = $script:Session.RunRoot; FindingsJson = $script:Session.FindingsJson
            ConsoleChars = $ui.ConsoleBox.Text.Length; OpenReportEnabled = [bool]$ui.BtnOpenReport.IsEnabled
            RestartVisible = ($ui.BtnRestart.Visibility -eq 'Visible')
            ContinueOnlineVisible = ($ui.BtnContinueOnline.Visibility -eq 'Visible')
            DpiMode = $script:DpiMode; DpiScale = $script:DpiScale
            WindowWidth = $win.ActualWidth; WindowHeight = $win.ActualHeight
            CompactWidth = [bool]$script:Compact.Width; CompactHeight = [bool]$script:Compact.Height
            StepperWidth = $ui.ColStepper.ActualWidth; ConsoleHeight = $ui.RowConsole.ActualHeight
            TextMode = [string][System.Windows.Media.TextOptions]::GetTextFormattingMode($win)
            StartPanelVisible = ($ui.StartPanel.Visibility -eq 'Visible'); RunPanelVisible = ($ui.RunPanel.Visibility -eq 'Visible')
            KeepIdentifiers = @($script:Session.Answers['KeepIdentifiers'])
            ShareUrl = $script:ShareUrl
            ShareSkipped = $script:ShareSkipped
            ShareReport = [bool]$script:Session.Answers['ShareReport']
            # A TextBlock built from Runs (bold label + value) reports no .Text, so read its Runs.
            CardTexts = @($ui.CardsHost.Children | ForEach-Object {
                    if ($_ -is [System.Windows.Controls.TextBlock]) { $(if ($_.Inlines.Count -gt 0) { (@($_.Inlines | ForEach-Object { if ($_ -is [System.Windows.Documents.Run]) { $_.Text } }) -join '') } else { $_.Text }) }
                    elseif ($_ -is [System.Windows.Controls.TextBox]) { $_.Text } })
            Results = @($script:Session.Results | ForEach-Object { [ordered]@{ Step = $_.StepId; Status = $_.Status; ExitCode = $_.ExitCode; Message = $_.Message } })
        }
        ($doc | ConvertTo-Json -Depth 5) | Set-Content -LiteralPath $ResultPath -Encoding UTF8
    } catch { }
}

function Save-Session {
    # gui-session.json is display data; a failed write stops nothing but is said once.
    if (-not (Save-GuiSession $script:Session) -and -not $script:SessionWriteWarned) {
        $script:SessionWriteWarned = $true
        Add-ConsoleNote 'Could not write gui-session.json in the run folder (display data only; the run is not affected).'
    }
}

function Test-StepRetryable {
    param($Action)
    $p = $Action.Call.PSObject.Properties['Retry']
    return ($p -and [bool]$p.Value)
}

function Invoke-Tick {
    if ($script:InDialog -or -not $script:Child) { return }
    $u = Update-GuiChild -Child $script:Child
    if (@($u.Lines).Count -gt 0) {
        if ($script:Action -and $script:Action.Call.PSObject.Properties['Prompts'] -and @($script:Action.Call.Prompts) -contains 'PersistIndices') {
            $script:PersistenceOutput += (@($u.Lines) -join "`n") + "`n"
        }
        Add-ConsoleLines $u.Lines
        if ($script:Action -and ($script:Action.StepId -eq '9b' -or $script:Action.StepId -eq '9o')) {
            $url = Get-GuiShareUrl $u.Lines
            if ($url) { $script:ShareUrl = $url }
            $skip = Get-GuiShareSkipped $u.Lines
            if ($skip) { $script:ShareSkipped = $skip }
        }
    }
    if ($u.Exited) {
        $a = $script:Action
        $script:CloseLock = $false
        # A scanner whose launch failed, and the report share, may be run again (design 6). Nothing is
        # recorded for the failed attempt until the technician decides; the console keeps its output.
        if ([int]$u.ExitCode -ne 0 -and (Test-StepRetryable $a)) {
            $r = Show-Dialog -Id 'Retry' -Title ('Step ' + $a.StepId + ' did not finish cleanly') -Message ('"' + $a.Title + '" ended with exit code ' + $u.ExitCode + '. See the console output for why. Run this step again, or continue with the next one?') -Buttons @(
                @{ Text = 'Run it again'; Value = 'retry' }, @{ Text = 'Continue'; Value = 'continue' })
            if ($r -and $r.Value -eq 'retry') {
                Add-ConsoleNote ('Running step ' + $a.StepId + ' again at the technician''s request.')
                Add-ConsoleLines @('', ('=== Step ' + $a.StepId + ': ' + $a.Title + ' (again) ==='))
                $script:PersistenceOutput = ''; $script:PersistenceSelectionText = ''
                if ($a.StepId -in @('9b', '9o')) { $script:ShareUrl = $null; $script:ShareSkipped = $null }
                try {
                    $script:Child = Start-GuiChild -ScriptPath $a.ScriptPath -ArgumentList $a.Args -WorkingDirectory $script:Session.ToolRoot
                    $script:CloseLock = [bool]$a.Destructive
                    return
                } catch {
                    Add-ConsoleNote ('Could not restart step ' + $a.StepId + ': ' + $_.Exception.Message)
                }
            }
        }
        $o = Complete-GuiAction -Session $script:Session -Action $a -ExitCode ([int]$u.ExitCode)
        # Ticked, but the uploader had no server to send to: the run is not "shared".
        if ($a.StepId -eq '9o' -and $script:ShareSkipped) { $script:Session.Shared = $false }
        $script:Child = $null
        $script:Action = $null
        Add-ConsoleNote ('Step ' + $o.StepId + ' ended with exit code ' + $o.ExitCode + ' (' + $o.Status + ')' + $(if ($o.Message) { ': ' + $o.Message } else { '' }))
        Save-Session
        if ($a.StepId -eq '4' -and $script:Session.FindingsJson) { [void](Show-Findings) }
        Update-Stepper
        Update-HeaderButtons
        Continue-AfterScan -Action $a
        return
    }
    $elapsed = (Get-Date).ToUniversalTime() - $script:Child.StartedUtc
    $quiet = (Get-Date).ToUniversalTime() - $script:Child.LastOutputUtc
    $text = 'Running for ' + ('{0:00}:{1:00}' -f [int][Math]::Floor($elapsed.TotalMinutes), $elapsed.Seconds)
    if ($quiet.TotalMinutes -ge 2) { $text += ' - no output for ' + [int][Math]::Floor($quiet.TotalMinutes) + ' minutes (information only; the tool is never stopped automatically)' }
    $ui.StatusDetail.Text = $text
    $pp = Get-GuiPendingPrompt -Child $script:Child
    if ($pp) { Resolve-Prompt $pp }
    Update-ScanControls
}

# ---- self-test (no window is shown, nothing runs) -------------------------------------------------
if ($SelfTest) {
    $fails = New-Object System.Collections.ArrayList
    # The ScreenConnect removal confirmation is one click (no typed word): Remove is enabled, red, and there is no text box.
    $oneClick = New-DialogWindow -Title 'Confirm removal' -Message 'x' -Detail 'REMOVE a' -Buttons @(@{ Text = 'Remove'; Value = 'ok'; Danger = $true }, @{ Text = 'Skip removal'; Value = 'cancel' })
    $ocButtons = @($oneClick.Content.Children[$oneClick.Content.Children.Count - 1].Children)
    if (-not $ocButtons[0].IsEnabled -or $null -ne $oneClick.Tag.Text) { [void]$fails.Add('RemoveConfirm: the Remove button needs more than one click') }
    if ($ocButtons[0].Style -ne $win.FindResource('Button.Danger')) { [void]$fails.Add('RemoveConfirm: the Remove button is not styled as Danger') }
    if ($ocButtons[1].Style -eq $win.FindResource('Button.Danger')) { [void]$fails.Add('RemoveConfirm: the refusing button is styled as Danger') }
    $plain = New-DialogWindow -Title 'Plain' -Message 'x' -Buttons @(@{ Text = 'Continue'; Value = 'go' })
    if (-not @($plain.Content.Children[$plain.Content.Children.Count - 1].Children)[0].IsEnabled) { [void]$fails.Add('a plain dialog has its button disabled') }
    # A tall dialog (long detail, many tick boxes) fits the screen: its body scrolls, its buttons stay in sight.
    $tallChecks = @(for ($index = 0; $index -lt 80; $index++) { [pscustomobject]@{ Key = [string]($index + 1); Text = ('Item ' + $index); Checked = $false } })
    $tall = New-DialogWindow -Title 'Tall' -Message 'x' -Detail (@(1..60) -join "`r`n") -Buttons @(@{ Text = 'Go'; Value = 'go' }) -Checks $tallChecks
    if ($tall.Content.Children[0] -isnot [System.Windows.Controls.ScrollViewer] -or $tall.Content.Children[0].MaxHeight -gt [System.Windows.SystemParameters]::WorkArea.Height - 100 -or $tall.MaxHeight -gt [System.Windows.SystemParameters]::WorkArea.Height) { [void]$fails.Add('a tall dialog can grow past the screen, so its buttons could be out of sight') }
    if ($tall.Content.Children[$tall.Content.Children.Count - 1] -isnot [System.Windows.Controls.WrapPanel]) { [void]$fails.Add('the dialog buttons are not below the scrolling part') }
    # The Instructions window starts at the staging step and every picture it names is in this folder.
    $help = New-InstructionsWindow
    $helpBlocks = @($help.Tag.Viewer.Document.Blocks)
    $helpFirst = (New-Object System.Windows.Documents.TextRange $helpBlocks[0].ContentStart, $helpBlocks[0].ContentEnd).Text
    if ($helpFirst -notmatch '^2\. ') { [void]$fails.Add('the instructions do not start at the staging step: ' + $helpFirst) }
    if ($help.Tag.First.Child.Children[0].Text -notmatch 'disconnect the other computer') { [void]$fails.Add('the instructions do not say to disconnect the other computer first') }
    $helpPictures = @($helpBlocks | Where-Object { $_ -is [System.Windows.Documents.BlockUIContainer] }).Count
    if ($helpPictures -ne @(Get-GuiInstructions -Path (Join-Path $ToolRoot 'README.md') | Where-Object { $_.Kind -eq 'Image' }).Count -or $helpPictures -eq 0) { [void]$fails.Add('the instructions are missing pictures: ' + $helpPictures) }
    # The instructions are part of the design system: the shared document, paragraph, banner and text styles.
    if ($help.Tag.Viewer.Document.Style -ne $win.FindResource('Instruction.Document')) { [void]$fails.Add('the instructions page does not use the shared document style') }
    if ($help.Tag.First.Style -ne $win.FindResource('Banner.DangerFullBleed')) { [void]$fails.Add('the FIRST banner does not use the shared danger banner style') }
    if ($help.Tag.First.Child.Children[0].Style -ne $win.FindResource('Text.BannerTitle') -or $help.Tag.First.Child.Children[1].Style -ne $win.FindResource('Text.BannerBody')) { [void]$fails.Add('the FIRST banner text does not use the shared banner text styles') }
    $helpParas = @($helpBlocks | Where-Object { $_ -is [System.Windows.Documents.Paragraph] })
    if ($helpParas.Count -eq 0 -or @($helpParas | Where-Object { $null -eq $_.Style }).Count -gt 0) { [void]$fails.Add('an instructions paragraph does not use a shared Instruction.* style') }
    elseif ($helpParas[0].Style -ne $win.FindResource('Instruction.Heading')) { [void]$fails.Add('the first instructions heading does not use the shared heading style') }
    if ($ui.InstructionsCard.Style -ne $win.FindResource('Banner.Danger')) { [void]$fails.Add('the instructions card does not use the shared danger banner style') }
    # Power warning: big, red, with the battery level; gone once the charger is in.
    Set-PowerWarning -OnBattery $true -Percent 43
    if ($ui.PowerWarning.Visibility -ne 'Visible' -or $ui.PowerWarningDetail.Text -notmatch 'battery 43%') { [void]$fails.Add('the not-on-power warning is not shown when the PC runs on its battery') }
    if ([double]$ui.PowerWarningTitle.FontSize -lt 18 -or $ui.PowerWarningTitle.Text -cne 'THIS COMPUTER IS NOT CONNECTED TO POWER' -or $ui.PowerWarning.Background.Color -ne (Get-Brush 'DangerSolid').Color) { [void]$fails.Add('the not-on-power warning is not big and red') }
    Set-PowerWarning -OnBattery $false
    if ($ui.PowerWarning.Visibility -ne 'Collapsed') { [void]$fails.Add('the not-on-power warning stays after the charger is plugged in') }
    if (-not $script:PowerApi -or (Get-PowerSnapshot).OnBattery -isnot [bool]) { [void]$fails.Add('Windows could not be asked whether the mains is connected') }
    # Start is pinned below the list of modes, so it never scrolls out of sight.
    if ([System.Windows.Controls.DockPanel]::GetDock($ui.BtnStart) -ne 'Bottom' -or $ui.BtnStart.Parent -ne $ui.StartPanel) { [void]$fails.Add('the Start button is not pinned below the list of modes') }
    # Both palettes define the same tokens, and every token the script asks for exists.
    $light = @($win.Resources.Keys | Where-Object { ([string]$_).StartsWith('Brush.') } | ForEach-Object { [string]$_ } | Sort-Object)
    $dark = @($win.Resources['Theme.Dark'].Keys | Where-Object { $_ -is [string] -and $_.StartsWith('Brush.') } | Sort-Object)
    if (($light -join ',') -ne ($dark -join ',')) { [void]$fails.Add('light and dark palettes define different tokens') }
    $src = [IO.File]::ReadAllText($PSCommandPath)
    foreach ($m in [regex]::Matches($src, "Get-Brush '(\w+)'")) { if ($light -notcontains ('Brush.' + $m.Groups[1].Value)) { [void]$fails.Add('unknown token: ' + $m.Groups[1].Value) } }
    $resourceKeys = @($win.Resources.Keys)
    foreach ($m in [regex]::Matches($src, "FindResource\('([\w\.]+)'\)")) { if ($resourceKeys -notcontains $m.Groups[1].Value) { [void]$fails.Add('unknown style or token: ' + $m.Groups[1].Value) } }
    if ($RenderPng) {
        # Test hook: draw the removal confirmation (not shown) to a PNG, to look at the dialog design.
        $dw = New-DialogWindow -Title 'Confirm removal' `
            -Message ('ScreenConnect will be removed from this PC for the instances marked REMOVE below. Instances marked KEEP are not touched. Ticked ScreenConnect installer files are moved to quarantine. Untick a file to leave it where it is. Files are quarantined, never deleted.' + "`r`n`r`nClick Remove to confirm.") `
            -Detail ("REMOVE  evil.example.net:8041   aaaa1111aaaa1111`r`nKEEP    support.customer.example:443   bbbb2222bbbb2222") `
            -Checks @([pscustomobject]@{ Key = 'InstallerFile1'; Text = 'C:\Users\jdoe\Downloads\ScreenConnect.ClientSetup.exe'; Checked = $true },
                [pscustomobject]@{ Key = 'InstallerFile2'; Text = 'C:\Users\jdoe\Downloads\invoice.exe'; Checked = $false }) `
            -ChecksLabel 'Installer files in user folders (ticked = quarantine):' `
            -Buttons @(@{ Text = 'Remove'; Value = 'ok'; Danger = $true }, @{ Text = 'Skip removal'; Value = 'cancel' })
        $content = $dw.Content; $dw.Content = $null
        $frame = New-Object System.Windows.Controls.Border
        foreach ($k in @($dw.Resources.Keys)) { $frame.Resources[$k] = $dw.Resources[$k] }
        $frame.Background = Get-Brush 'Background'; $frame.Width = 640; $frame.Child = $content
        $frame.Measure((New-Object System.Windows.Size 640, ([double]::PositiveInfinity)))
        $frame.Arrange((New-Object System.Windows.Rect 0, 0, 640, $frame.DesiredSize.Height)); $frame.UpdateLayout()
        $rtb = New-Object System.Windows.Media.Imaging.RenderTargetBitmap 640, ([int][Math]::Ceiling($frame.ActualHeight)), 96, 96, ([System.Windows.Media.PixelFormats]::Pbgra32)
        $rtb.Render($frame)
        $enc = New-Object System.Windows.Media.Imaging.PngBitmapEncoder; $enc.Frames.Add([System.Windows.Media.Imaging.BitmapFrame]::Create($rtb))
        $fs = [IO.File]::Create($RenderPng); $enc.Save($fs); $fs.Close()
    }
    if ($fails.Count -eq 0) { Write-Host ('SELFTEST_OK tokens=' + $light.Count + ' theme=' + $script:ThemeName + ' dpi=' + $script:DpiMode); exit 0 }
    $fails | ForEach-Object { Write-Host ('SELFTEST_FAIL ' + $_) }
    exit 1
}

# ---- wiring --------------------------------------------------------------------------------------
$ui.BtnPauseScan.add_Click({ Invoke-ScanPause })
$ui.BtnStopScan.add_Click({ Invoke-ScanStop })
$channelLabel = $(if ($script:Version -match '(?i)(?:^|[.-])alpha(?:[.-]|$)') { 'ALPHA  ' } else { '' })
$ui.TitleText.Text = 'SC-VirusCleaner  ' + $channelLabel + 'v' + $script:Version
$win.Title = $ui.TitleText.Text
$ui.RbOffline.Tag = 'Offline'; $ui.RbOnline.Tag = 'Online'; $ui.RbDetect.Tag = 'Detect'; $ui.RbStage.Tag = 'Stage'
foreach ($rb in $ui.RbOffline, $ui.RbOnline, $ui.RbDetect, $ui.RbStage) {
    $rb.add_Checked({
            param($s, $e)
            if (-not $script:Session -or $script:Finished) { Set-PreviewMode ([string]$s.Tag) }
            # The share tick box belongs to the Online half only.
            $ui.SharePanel.Visibility = $(if ([string]$s.Tag -eq 'Online') { 'Visible' } else { 'Collapsed' })
        })
}
Set-PreviewMode 'Offline'
Update-HeaderButtons

try {
    $prior = @(Get-ChildItem -LiteralPath $RitRoot -Directory -ErrorAction Stop | Where-Object { $_.Name -like ($env:COMPUTERNAME + '-*') } | Sort-Object LastWriteTime -Descending | Select-Object -First 3)
    if ($prior.Count -gt 0) {
        $ui.PriorRunsText.Text = "Earlier runs on this PC (view only here; Online can continue a completed Offline run):`r`n" + (($prior | ForEach-Object { '  ' + $_.FullName + '   ' + $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm') }) -join "`r`n")
    }
} catch { }

$ui.BtnStart.add_Click({ Start-Run (Get-SelectedMode) })
$ui.BtnReviewContinue.add_Click({ Complete-Review })
$ui.BtnNewRun.add_Click({
        $script:Session = $null; $script:Action = $null; $script:Child = $null; $script:LogPath = ''; $script:Finished = $false
        $script:ShareUrl = ''; $script:ShareSkipped = ''
        $ui.RunText.Text = 'Run folder: none yet'
        Set-PreviewMode (Get-SelectedMode); Update-HeaderButtons; Show-Panel 'Start'
    })
$ui.BtnContinueOnline.add_Click({
        # Same reset as Start over, then the Online half. Start-Run confirms continuing the Offline scan and
        # says whether the report will be shared; cancelling there lands on the start screen with Online
        # selected, where the share box can be unticked.
        $script:Session = $null; $script:Action = $null; $script:Child = $null; $script:LogPath = ''; $script:Finished = $false
        $script:ShareUrl = ''; $script:ShareSkipped = ''
        $ui.RunText.Text = 'Run folder: none yet'
        $ui.RbOnline.IsChecked = $true
        Set-PreviewMode 'Online'; Update-HeaderButtons; Show-Panel 'Start'
        Start-Run 'Online'
    })
$ui.BtnRestart.add_Click({
        $ans = [System.Windows.MessageBox]::Show("The report was opened above. Restart closes apps without warning and may lose unsaved work.`n`nCommand: shutdown /r /t 0 /f`n`nRestart now?", 'SC-VirusCleaner', 'YesNo', 'Warning')
        if ($ans -eq 'Yes') { Start-Process -FilePath 'cmd.exe' -ArgumentList '/d /c "shutdown /r /t 0 /f"' }
    })
$ui.BtnUpdate.add_Click({ Invoke-ToolUpdate })
$ui.BtnInstructions.add_Click({ Show-Instructions })
$ui.BtnInstructionsCard.add_Click({ Show-Instructions })
$ui.BtnOpenRitRoot.add_Click({ if (Test-Path -LiteralPath $RitRoot -PathType Container) { Start-Process -FilePath 'explorer.exe' -ArgumentList ('"' + $RitRoot + '"') } })
$ui.BtnOpenRun.add_Click({ if ($script:Session -and $script:Session.RunRoot) { Start-Process -FilePath 'explorer.exe' -ArgumentList ('"' + $script:Session.RunRoot + '"') } })
$ui.BtnOpenReport.add_Click({ if ($script:Session) { $path = Expand-GuiTokens -Session $script:Session -Text '{ShareReport}'; if (Test-Path -LiteralPath $path -PathType Leaf) { Start-Process -FilePath $path } } })
$ui.BtnOpenLog.add_Click({ if ($script:LogPath -and (Test-Path -LiteralPath $script:LogPath)) { Start-Process -FilePath 'notepad.exe' -ArgumentList ('"' + $script:LogPath + '"') } })
$ui.BtnCopy.add_Click({ try { [System.Windows.Clipboard]::SetText($ui.ConsoleBox.Text) } catch { } })

$timer = New-Object System.Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromMilliseconds(250)
$timer.add_Tick({
        try { Update-PowerWarning; Invoke-Tick }
        catch {
            $msg = 'GUI error: ' + $_.Exception.Message
            try { Add-ConsoleNote $msg } catch { }
            $errDir = $(if ($script:Session -and $script:Session.RunRoot) { Join-Path $script:Session.RunRoot 'logs' } else { $env:TEMP })
            try { [IO.File]::AppendAllText((Join-Path $errDir 'gui-error.log'), (Get-Date -Format 's') + ' ' + $_.ToString() + "`r`n") } catch { }
        }
    })

$win.add_Closing({
        param($s, $e)
        # A message box pumps messages, so the 250 ms timer would keep ticking under it: a step could end,
        # the next one start and its prompt dialogs open behind this box. Pause the timer while the box is
        # up and start it again only when the close is cancelled.
        $timerWasOn = $timer.IsEnabled
        $timer.Stop()
        try {
            if ($script:Child -and -not $script:Child.Finished) {
                if ($script:CloseLock) {
                    [void][System.Windows.MessageBox]::Show('Removal or an uninstall is in progress. Closing now can leave the PC half cleaned. Wait for this step to finish.', 'SC-VirusCleaner', 'OK', 'Warning')
                    $e.Cancel = $true
                    return
                }
                # A scanner the technician is driving is left open when the window closes (design 7):
                # only the step's own powershell.exe is ended, never the scanner it started.
                $isScanner = ($script:Action -and @('6a', '6b', '6c') -contains $script:Action.StepId)
                if (-not $script:AutoStart) {
                    $q = $(if ($isScanner) { 'A scanner is still open. Close this window? The scanner window stays open; finish or close it yourself.' } else { 'A step is still running. Stop it and close? (Nothing has been approved for removal in this step yet.)' })
                    $ans = [System.Windows.MessageBox]::Show($q, 'SC-VirusCleaner', 'YesNo', 'Question')
                    if ($ans -ne 'Yes') { $e.Cancel = $true; return }
                }
                if ($isScanner) { Stop-GuiChild $script:Child -KeepDescendants } else { Stop-GuiChild $script:Child }
            } elseif ($script:Action -and $script:Action.Kind -eq 'Ask' -and -not $script:AutoStart) {
                $ans = [System.Windows.MessageBox]::Show('The run is waiting for your choice. Close the window? Nothing has been changed by this step yet.', 'SC-VirusCleaner', 'YesNo', 'Question')
                if ($ans -ne 'Yes') { $e.Cancel = $true }
            }
        } finally {
            if ($timerWasOn -and $e.Cancel) { $timer.Start() }
        }
    })

[System.Windows.Threading.Dispatcher]::CurrentDispatcher.add_UnhandledException({
        param($s, $e)
        try {
            $errDir = $(if ($script:Session -and $script:Session.RunRoot) { Join-Path $script:Session.RunRoot 'logs' } else { $env:TEMP })
            [IO.File]::AppendAllText((Join-Path $errDir 'gui-error.log'), (Get-Date -Format 's') + ' ' + $e.Exception.ToString() + "`r`n")
            [void][System.Windows.MessageBox]::Show(('The window hit an error and will keep running a running step untouched:' + "`n`n" + $e.Exception.Message), 'SC-VirusCleaner', 'OK', 'Warning')
        } catch { }
        $e.Handled = $true
    })

# ---- fit the screen ---------------------------------------------------------------------------------
# A 1366x768 laptop at 150% has about 910x480 device-independent pixels of work area: a fixed
# 1120x760 window (minimum 920x640) would hang off the screen. So the window is sized to the work area
# of the screen it opens on, and below 1000 wide / 660 high it switches to a compact layout (narrower
# step list, shorter console). A console height the technician dragged is kept until the window
# crosses the threshold again.
$script:Compact = @{ Width = $null; Height = $null }
$script:DpiScale = 1.0
function Set-WindowFitToScreen {
    $wa = [System.Windows.SystemParameters]::WorkArea
    $w = [Math]::Min(1120, $wa.Width - 16); $h = [Math]::Min(760, $wa.Height - 16)
    if ($TestSize -match '^(\d+)x(\d+)$') { $w = [double]$Matches[1]; $h = [double]$Matches[2] }
    $win.MinWidth = [Math]::Min(760, $w); $win.MinHeight = [Math]::Min(460, $h)
    $win.Width = $w; $win.Height = $h
}
function Update-CompactLayout {
    $narrow = ($win.ActualWidth -gt 0 -and $win.ActualWidth -lt 1000)
    $short = ($win.ActualHeight -gt 0 -and $win.ActualHeight -lt 660)
    if ($script:Compact.Width -ne $narrow) {
        $ui.ColStepper.Width = New-Object System.Windows.GridLength $(if ($narrow) { 212 } else { 268 })
        $script:Compact.Width = $narrow
    }
    if ($script:Compact.Height -ne $short) {
        # Short screens: tighter outer margin, header and status card, and a shorter console, so the
        # findings and the buttons under them keep room.
        $ui.RowConsole.Height = New-Object System.Windows.GridLength $(if ($short) { 88 } else { 170 })
        $ui.RootGrid.Margin = $(if ($short) { New-Object System.Windows.Thickness(10, 8, 10, 4) } else { New-Object System.Windows.Thickness(16, 16, 16, 8) })
        $ui.HeaderCard.Padding = $(if ($short) { New-Object System.Windows.Thickness(14, 6, 14, 6) } else { New-Object System.Windows.Thickness(18, 12, 18, 12) })
        $ui.HeaderCard.Margin = $(if ($short) { New-Object System.Windows.Thickness(0, 0, 0, 8) } else { New-Object System.Windows.Thickness(0, 0, 0, 12) })
        $ui.TitleText.FontSize = $(if ($short) { 16 } else { 19 })
        $ui.PowerWarningTitle.FontSize = $(if ($short) { 18 } else { 26 })
        $ui.StatusCard.Padding = $(if ($short) { New-Object System.Windows.Thickness(14, 6, 14, 8) } else { New-Object System.Windows.Thickness(16, 12, 16, 12) })
        $script:Compact.Height = $short
    }
    # The Remote Access Tool Blocker panel in the header. Short window: the sentence goes. Narrow window:
    # only the button stays, named after the tool, so the title and the PC / mode line next to it fit.
    # The header needs more width than the compact layout's 1000 for the title with its whole version.
    $tight = ($win.ActualWidth -gt 0 -and $win.ActualWidth -lt 1100)
    $ui.RatBlockerText.Visibility = $(if ($tight -or $short) { 'Collapsed' } else { 'Visible' })
    $ui.RatBlockerTitle.Visibility = $(if ($tight) { 'Collapsed' } else { 'Visible' })
    $ui.BtnRatBlocker.Content = $(if ($tight) { 'Remote Access Tool Blocker ' } else { 'Get the blocker ' }) + [char]0x2197
}
function Update-TextMode {
    # Display text is sharpest at 100%; at higher scales Ideal text looks better. Follows the monitor.
    try { $script:DpiScale = [System.Windows.Media.VisualTreeHelper]::GetDpi($win).DpiScaleX } catch { $script:DpiScale = 1.0 }
    $mode = $(if ($script:DpiScale -gt 1.01) { 'Ideal' } else { 'Display' })
    [System.Windows.Media.TextOptions]::SetTextFormattingMode($win, $mode)
}
Set-WindowFitToScreen
$win.add_SizeChanged({ Update-CompactLayout })
$win.add_DpiChanged({ Update-TextMode })

# Footer links open in the technician's normal browser: handed to Explorer, so the browser does not
# inherit this window's administrator rights.
foreach ($link in $ui.LinkRubinIt, $ui.LinkPupontech) {
    $link.add_RequestNavigate({
            param($s, $e)
            try { Start-Process -FilePath 'explorer.exe' -ArgumentList ('"' + $e.Uri.AbsoluteUri + '"') } catch { }
            $e.Handled = $true
        })
}
# The header's Remote Access Tool Blocker button: same rule, its page opens through Explorer.
$ui.BtnRatBlocker.add_Click({
        param($s, $e)
        try { Start-Process -FilePath 'explorer.exe' -ArgumentList ('"' + [string]$s.Tag + '"') } catch { }
    })

function Save-WindowPng {
    # Test hook: render THIS window's own visual tree to a PNG (never a screen capture).
    try {
        $win.UpdateLayout()
        $rs = [Math]::Max(1.0, $RenderScale)
        $rtb = New-Object System.Windows.Media.Imaging.RenderTargetBitmap ([int]($win.ActualWidth * $rs)), ([int]($win.ActualHeight * $rs)), (96 * $rs), (96 * $rs), ([System.Windows.Media.PixelFormats]::Pbgra32)
        $rtb.Render($win)
        $enc = New-Object System.Windows.Media.Imaging.PngBitmapEncoder
        $enc.Frames.Add([System.Windows.Media.Imaging.BitmapFrame]::Create($rtb))
        $fs = [IO.File]::Create($RenderPng); $enc.Save($fs); $fs.Close()
    } catch { }
}

$win.add_Loaded({
        Update-TextMode
        Update-CompactLayout
        $timer.Start()
        if ($script:AutoStart) { Start-Run $startMode }
        elseif ($ResultPath -and $RenderPng) {
            # Test hook (non-elevated only, like every hook): render the start screen once laid out, then close.
            [void]$win.Dispatcher.BeginInvoke([System.Windows.Threading.DispatcherPriority]::ContextIdle, [Action]{ Save-WindowPng; $win.Close() })
        }
        elseif (-not $ResultPath) {
            # Once the main window is drawn, so the instructions open on top of it.
            [void]$win.Dispatcher.BeginInvoke([System.Windows.Threading.DispatcherPriority]::ContextIdle, [Action]{ Show-MainInFront; if (Test-InstructionsAtStartup) { Show-Instructions } })
        }
    })

$exit = 0
try {
    [void]$win.ShowDialog()
} finally {
    $timer.Stop()
    if ($script:Child -and -not $script:Child.Finished) { Stop-GuiChild $script:Child }
    Restore-GuiConsoleEncoding $script:ConsoleSaved
}
# Exit 0 after a normal close (the run's own status is in gui-session.json). A non-zero exit
# means the window itself failed, which makes START-HERE-GUI.bat pause so the error can be read.
exit $exit
