<#
  detect-remote-access.ps1  -  SC-VirusCleaner detector (v1.7.57)

  Read-only. Detects remote-access agents on this machine, with a deep module
  for ScreenConnect / ConnectWise Control that tries to extract the INSTANCE
  IDENTITY (relay host, port, session type, server key) - the only thing that
  can tell an authorised install apart from a scammer's, since both are the
  same signed software.

  This detector's identity output is deliberately evidence-first. Its real job is
  to answer one question: "can we reliably pull the relay identity out of a live
  install?"
  So it deliberately captures RAW EVIDENCE (service ImagePath, the .config
  files verbatim) even when parsing succeeds, and reports parse FAILURES
  loudly, so the parser can be corrected from real-world output.

  Nothing is changed, stopped, deleted or quarantined. Detection only.

  Runs standalone: copy just this .ps1 anywhere and it works (targets.json is
  optional - the same defaults are embedded).

  Requires PowerShell 5.1+. Admin is NOT required, but without it some data
  (notably the System event log) may be unavailable; the report says so.
#>

param(
    # Where to write results. A timestamped subfolder is created under here.
    [string]$OutRoot = $(
        $desk = [Environment]::GetFolderPath('Desktop')
        if ([string]::IsNullOrWhiteSpace($desk)) { $desk = $env:TEMP }
        Join-Path $desk 'RemoteAccessScan'
    ),

    # Only scan these target ids (comma separated). Overrides targets.json.
    [string[]]$Target,

    # Scan every known target, not just the ones enabled in targets.json.
    [switch]$All,

    # Print the target list and exit.
    [switch]$ListTargets,

    # Alternate targets.json path.
    [string]$TargetsFile,

    # Skip zipping the output folder to the Desktop.
    [switch]$NoZip,

    # Don't wait for Enter at the end (for unattended / piped runs).
    [switch]$NoPause,

    # Optional MicroBin report share after detection (MicroBin only; no relay).
    # OFF by default: a standalone detect run uploads nothing unless the operator
    # passes -ShareReport. The server base URL comes from microbin-url.txt beside
    # the script unless -MicroBinUrl is given. -NoReportShare is still accepted
    # (sc-cleanup.ps1 / START-HERE.bat / the GUI pass it) and always wins.
    [string]$MicroBinUrl,
    [string]$MicroBinUploaderPasswordFile,
    [switch]$ShareReport,
    [switch]$NoReportShare,

    # Optional folder that receives a copy of the console transcript (saved
    # there as "detect-remote-access.log"). The guided runner (START-HERE.bat)
    # and sc-cleanup.ps1 pass the C:\RIT-SCC run root so the run folder keeps
    # the detection log with the other evidence; when unset, the copy goes into
    # this run's results folder. The timestamped Desktop original is preserved
    # either way.
    [string]$TranscriptCopyDir,

    # Run the parser against synthetic samples and exit. Proves the extraction
    # logic works without needing a live ScreenConnect install to hand.
    [switch]$SelfTest
)

$ErrorActionPreference = "Stop"
$ScriptVersion = "1.7.57"

# ---------------------------------------------------------------------------
# Embedded target defaults - keeps the script standalone if targets.json is
# absent. targets.json, when present, wins.
# ---------------------------------------------------------------------------
$DefaultTargetsJson = @'
{ "targets": [
  { "id":"screenconnect","name":"ScreenConnect / ConnectWise Control","enabled":true,"deep":true,
    "servicePatterns":["ScreenConnect*"],"processPatterns":["ScreenConnect.*"],
    "pathPatterns":["%ProgramFiles(x86)%\\ScreenConnect Client*","%ProgramFiles%\\ScreenConnect Client*","%ProgramData%\\ScreenConnect*"],
    "uninstallPatterns":["ScreenConnect*","ConnectWise Control*"] },
  { "id":"anydesk","name":"AnyDesk","enabled":false,"deep":false,
    "servicePatterns":["AnyDesk*"],"processPatterns":["AnyDesk*"],
    "pathPatterns":["%ProgramFiles(x86)%\\AnyDesk*","%ProgramFiles%\\AnyDesk*","%ProgramData%\\AnyDesk*","%APPDATA%\\AnyDesk*"],
    "uninstallPatterns":["AnyDesk*"] },
  { "id":"teamviewer","name":"TeamViewer","enabled":false,"deep":false,
    "servicePatterns":["TeamViewer*"],"processPatterns":["TeamViewer*","tv_*"],
    "pathPatterns":["%ProgramFiles(x86)%\\TeamViewer*","%ProgramFiles%\\TeamViewer*"],
    "uninstallPatterns":["TeamViewer*"] },
  { "id":"ultraviewer","name":"UltraViewer","enabled":false,"deep":false,
    "servicePatterns":["UltraViewer*"],"processPatterns":["UltraViewer*"],
    "pathPatterns":["%ProgramFiles(x86)%\\UltraViewer*","%ProgramFiles%\\UltraViewer*"],
    "uninstallPatterns":["UltraViewer*"] },
  { "id":"supremo","name":"Supremo","enabled":false,"deep":false,
    "servicePatterns":["Supremo*"],"processPatterns":["Supremo*"],
    "pathPatterns":["%ProgramFiles(x86)%\\Supremo*","%ProgramFiles%\\Supremo*","%APPDATA%\\Supremo*"],
    "uninstallPatterns":["Supremo*"] },
  { "id":"rustdesk","name":"RustDesk","enabled":false,"deep":false,
    "servicePatterns":["RustDesk*"],"processPatterns":["rustdesk*"],
    "pathPatterns":["%ProgramFiles%\\RustDesk*","%ProgramFiles(x86)%\\RustDesk*","%APPDATA%\\RustDesk*"],
    "uninstallPatterns":["RustDesk*"] },
  { "id":"splashtop","name":"Splashtop (incl. SOS)","enabled":false,"deep":false,
    "servicePatterns":["SplashtopRemoteService*","Splashtop*"],"processPatterns":["SR*Service*","Splashtop*","strwinclt*"],
    "pathPatterns":["%ProgramFiles(x86)%\\Splashtop*","%ProgramFiles%\\Splashtop*"],
    "uninstallPatterns":["Splashtop*"] },
  { "id":"logmein","name":"LogMeIn / GoTo (incl. Rescue)","enabled":false,"deep":false,
    "servicePatterns":["LMIGuardian*","LogMeIn*"],"processPatterns":["LogMeIn*","LMI*","Support-LogMeInRescue*"],
    "pathPatterns":["%ProgramFiles(x86)%\\LogMeIn*","%ProgramFiles%\\LogMeIn*"],
    "uninstallPatterns":["LogMeIn*","GoTo*"] },
  { "id":"zohoassist","name":"Zoho Assist","enabled":false,"deep":false,
    "servicePatterns":["ZohoMeeting*","Zoho*"],"processPatterns":["ZA*","Zoho*"],
    "pathPatterns":["%ProgramFiles(x86)%\\ZohoMeeting*","%ProgramFiles%\\ZohoMeeting*"],
    "uninstallPatterns":["Zoho Assist*","Zoho*"] },
  { "id":"atera","name":"Atera / AteraAgent","enabled":false,"deep":false,
    "servicePatterns":["AteraAgent*"],"processPatterns":["AteraAgent*"],
    "pathPatterns":["%ProgramFiles(x86)%\\ATERA Networks*","%ProgramFiles%\\ATERA Networks*"],
    "uninstallPatterns":["Atera*"] },
  { "id":"dwagent","name":"DWAgent / DWService","enabled":false,"deep":false,
    "servicePatterns":["DWAgent*"],"processPatterns":["dwagent*"],
    "pathPatterns":["%ProgramFiles%\\DWAgent*","%ProgramFiles(x86)%\\DWAgent*"],
    "uninstallPatterns":["DWAgent*","DWService*"] },
  { "id":"meshagent","name":"MeshCentral agent","enabled":false,"deep":false,
    "servicePatterns":["Mesh Agent*","MeshAgent*"],"processPatterns":["MeshAgent*"],
    "pathPatterns":["%ProgramFiles%\\Mesh Agent*","%ProgramFiles(x86)%\\Mesh Agent*"],
    "uninstallPatterns":["Mesh Agent*","MeshCentral*"] },
  { "id":"netsupport","name":"NetSupport Manager","enabled":false,"deep":false,
    "servicePatterns":["Client32*","NetSupport*"],"processPatterns":["client32*","pcicfgui*"],
    "pathPatterns":["%ProgramFiles(x86)%\\NetSupport*","%ProgramFiles%\\NetSupport*"],
    "uninstallPatterns":["NetSupport*"] },
  { "id":"remoteutilities","name":"Remote Utilities","enabled":false,"deep":false,
    "servicePatterns":["RManService*","Remote Utilities*"],"processPatterns":["rutserv*","rfusclient*"],
    "pathPatterns":["%ProgramFiles(x86)%\\Remote Utilities*","%ProgramFiles%\\Remote Utilities*"],
    "uninstallPatterns":["Remote Utilities*"] },
  { "id":"vnc","name":"VNC family (Ultra/Tight/Real/TigerVNC)","enabled":false,"deep":false,
    "servicePatterns":["uvnc*","tvnserver*","vncserver*","RealVNC*"],"processPatterns":["winvnc*","tvnserver*","vncserver*"],
    "pathPatterns":["%ProgramFiles%\\uvnc*","%ProgramFiles%\\TightVNC*","%ProgramFiles%\\RealVNC*","%ProgramFiles(x86)%\\uvnc*","%ProgramFiles(x86)%\\TightVNC*","%ProgramFiles(x86)%\\RealVNC*"],
    "uninstallPatterns":["*VNC*"] },
  { "id":"manageengine","name":"ManageEngine Endpoint Central (UEMS / Desktop Central)","enabled":false,"deep":false,
    "servicePatterns":["ManageEngine*","DesktopCentral*","UEMS*","ME_*Agent*"],"processPatterns":["dcagentservice*","dcagenttrayicon*","DCProcessMonitor*","dcondemand*","dcprocmon*"],
    "pathPatterns":["%ProgramFiles(x86)%\\ManageEngine*","%ProgramFiles%\\ManageEngine*","%ProgramFiles(x86)%\\DesktopCentral_Agent*","%ProgramFiles%\\DesktopCentral_Agent*"],
    "uninstallPatterns":["ManageEngine*","*Endpoint Central*","*Desktop Central*","*UEMS*Agent*"] }
] }
'@

# ---------------------------------------------------------------------------
# ScreenConnect launch-parameter key map.
#
# ASSUMED, NOT CONFIRMED - this map is exactly what the PoC exists to test.
# Any key not listed here is preserved verbatim under UnknownParams so we can
# learn the real meaning from live output instead of guessing.
# ---------------------------------------------------------------------------
$ScKnownKeys = @{
    'e'  = 'SessionType'      # Access (unattended) / Support (one-shot) / Meeting
    'y'  = 'Role'             # typically Guest
    'h'  = 'RelayHost'        # THE decision key
    'p'  = 'RelayPort'        # default believed to be 8041
    's'  = 'SessionId'
    'k'  = 'ServerPublicKey'  # encoded; corroborates the host
    'c1' = 'Custom1'; 'c2' = 'Custom2'; 'c3' = 'Custom3'; 'c4' = 'Custom4'
    'c5' = 'Custom5'; 'c6' = 'Custom6'; 'c7' = 'Custom7'; 'c8' = 'Custom8'
}

# ---------------------------------------------------------------------------
# Known campaign indicators (data, not logic).
#
# SCKit / RelayTrap, first seen 2026-11-11 17:47 UTC: stolen ScreenConnect
# panel access pushes a SECOND, rogue ScreenConnect client to every endpoint
# with Run Command, persists with a TrapWatch task and a RelayTrap folder, and
# tries to ride a technician's session back to the technician's own PC.
# Sources: Huntress (r/msp thread 2026-11-11 and blog, updated 2026-11-13),
# Blackpoint (same thread), Inception Security citing Sophos (2026-11-16).
#
# indicators.json merges campaigns by name. Legacy single lists still work.
# No match is not a clean bill of health:
# the kit has a cleanup stage that deletes its own task, folder and Run key,
# which is why the event-log checks below exist.
# ---------------------------------------------------------------------------
$DefaultIndicatorsJson = @'
{
  "schema": 2,
  "shared": {
    "usualRelayPorts": [
      443,
      8041
    ],
    "dynamicDnsSuffixes": [
      "gotdns.org",
      "homedns.org",
      "dyndns.org",
      "ddns.net",
      "duckdns.org",
      "no-ip.org",
      "no-ip.biz",
      "hopto.org",
      "zapto.org",
      "servebeer.com",
      "serveftp.com",
      "sytes.net",
      "myftp.org",
      "freedns.afraid.org"
    ]
  },
  "campaigns": [
    {
      "name": "SCKit / RelayTrap ScreenConnect campaign",
      "asOf": "2026-12-10",
      "rogueClientIds": [
        "2588ef5c15954b10",
        "ed630cc2c873b091",
        "de362a425905bcc4",
        "d905b2b1b165d0a9",
        "4b8f4089ddaac6a9",
        "df1f7ef0cfacd0d8"
      ],
      "customPropertyPrefixes": [
        "Exploited"
      ],
      "relayHosts": [
        "newnewnew.gotdns.org",
        "soxnewwork.homedns.org",
        "payproofkit.com",
        "cdn007-digitaldownloads.com",
        "mo7sen.dev",
        "007.from-ak.com"
      ],
      "relayIps": [
        "185.99.255.28",
        "155.94.150.39",
        "185.241.211.197"
      ],
      "taskNames": [
        "TrapWatch"
      ],
      "runValueNames": [
        "RelayTrapLiteAlert"
      ],
      "runValueDataPatterns": [
        "RelayTrap",
        "sckit-"
      ],
      "folders": [
        "%ProgramData%\\RelayTrap"
      ],
      "tempPatterns": [
        "sckit-*"
      ],
      "fileNames": [
        "Panel-Lateral.ps1",
        "Panel-Lateral-free.ps1",
        "runnew.cmd",
        "Run-Lateral-Full.bat",
        "ToolboxRelayUploader.exe",
        "Stage0Loader.ps1",
        "TrapWatch.ps1",
        "Lite-Alert.ps1",
        "LabConfig.ps1",
        "Lab-context.json",
        "RelayTrap.cs",
        "RelayTrap.exe",
        "Release-Machine.cmd",
        "Recover-ExecutionPolicy.cmd",
        "TRAP-PROOF.bat",
        "Stop-LabTrap.bat",
        "sckit-run.bat",
        "sckit-decoder.ps1",
        "RELAY-TRAP-PROOF.txt"
      ],
      "processNames": [
        "RelayTrap.exe",
        "ToolboxRelayUploader.exe"
      ],
      "installerNames": [
        "ScreenConnect.ClientSetup",
        "UpdateConnect.ClientSetup"
      ],
      "scriptStrings": [
        "EadF.php",
        "payproofkit",
        "mo7sen",
        "cdn007-digitaldownloads",
        "RelayTrapLiteAlert",
        "TrapWatch",
        "ProgramData\\RelayTrap",
        "sckit-run",
        "sckit-decoder",
        "c=Exploited"
      ],
      "source": "https://www.connectwise.com/company/trust/advisories"
    }
  ]
}
'@

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
$script:LogLines = New-Object System.Collections.ArrayList

function Write-Log {
    param([string]$Message, [string]$Color = "Gray", [switch]$NoConsole)
    $stamp = (Get-Date).ToString("HH:mm:ss")
    [void]$script:LogLines.Add("[$stamp] $Message")
    if (-not $NoConsole) { Write-Host $Message -ForegroundColor $Color }
}

function Write-Section {
    param([string]$Title)
    Write-Host ""
    Write-Host ("-" * 70) -ForegroundColor DarkCyan
    Write-Host "  $Title" -ForegroundColor Cyan
    Write-Host ("-" * 70) -ForegroundColor DarkCyan
    [void]$script:LogLines.Add("")
    [void]$script:LogLines.Add("=== $Title ===")
}

function Test-ReportShareRequested {
    # Sharing is opt-in (review #8): only an explicit -ShareReport uploads, and
    # -NoReportShare always suppresses it.
    param([switch]$ShareReport, [switch]$NoReportShare)
    return ([bool]$ShareReport -and -not [bool]$NoReportShare)
}

function Invoke-ReportUploader {
    param(
        [string]$FindingsPath,
        [string]$OutputDirectory
    )
    $uploadScript = Join-Path $PSScriptRoot 'Submit-ConnectWiseReport.ps1'
    if (-not (Test-Path -LiteralPath $uploadScript)) {
        Write-Log ("  ! Report uploader not found: " + $uploadScript) "Yellow"
        return 1
    }
    $runner = $null
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $runner = Get-Command powershell.exe -ErrorAction SilentlyContinue
    } else {
        $runner = Get-Command pwsh -ErrorAction SilentlyContinue
    }
    if (-not $runner) { $runner = Get-Command powershell.exe -ErrorAction SilentlyContinue }
    if (-not $runner) {
        Write-Log "  ! No PowerShell child-process host found for report upload." "Yellow"
        return 1
    }
    $runnerPath = if ($runner.Source) { $runner.Source } else { $runner.Path }
    if (-not $runnerPath) {
        Write-Log "  ! PowerShell child-process host has no executable path." "Yellow"
        return 1
    }
    $arguments = @('-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $uploadScript, '-FindingsJson', $FindingsPath, '-WorkDir', $OutputDirectory)
    if ($MicroBinUrl) { $arguments += @('-MicroBinUrl', $MicroBinUrl) }
    if ($MicroBinUploaderPasswordFile) { $arguments += @('-MicroBinUploaderPasswordFile', $MicroBinUploaderPasswordFile) }
    try {
        $output = & $runnerPath @arguments 2>&1
        $rc = $LASTEXITCODE
        foreach ($line in @($output)) {
            if ($line) { Write-Log ("  Upload: " + ([string]$line).Trim()) "Gray" }
        }
        return $rc
    } catch {
        Write-Log ("  ! Report uploader failed to start: " + $_.Exception.Message) "Yellow"
        return 1
    }
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Get-Sha256Hex {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $null }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
        $hash  = $sha.ComputeHash($bytes)
        return (($hash | ForEach-Object { $_.ToString("x2") }) -join "")
    } finally { $sha.Dispose() }
}

$script:UserProfileCache = $null

function Expand-Env {
    param([string]$Path)
    if (-not $Path) { return $Path }
    return [System.Environment]::ExpandEnvironmentVariables($Path)
}

function Get-UserProfileRoots {
    # Every real user profile on the PC (not just the account running this
    # script, which is the elevating technician, not the person whose PC it is).
    # Same approach as Persistence.Inventory.psm1: ProfileList gives SID + folder,
    # HKEY_USERS\<SID> is the hive when it is loaded. Hives are never mounted
    # here (read-only); an unloaded profile gets Loaded = $false and a warning.
    param(
        [string]$ProfileListPath = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList',
        [string]$HiveRootPrefix  = 'Registry::HKEY_USERS'
    )
    $profiles = New-Object System.Collections.ArrayList
    try {
        if (Test-Path -LiteralPath $ProfileListPath) {
            foreach ($key in @(Get-ChildItem -LiteralPath $ProfileListPath -ErrorAction Stop)) {
                $sid = [string]$key.PSChildName
                if ($sid -notmatch '^S-1-(5-21|12-1)-') { continue }
                try {
                    $img = [string](Get-ItemProperty -LiteralPath $key.PSPath -Name ProfileImagePath -ErrorAction Stop).ProfileImagePath
                } catch { continue }
                $folder = [System.Environment]::ExpandEnvironmentVariables($img)
                if (-not $folder) { continue }
                $root = $HiveRootPrefix + '\' + $sid
                $profilePaths = @{ AppData = (Join-Path $folder 'AppData\Roaming'); LocalAppData = (Join-Path $folder 'AppData\Local') }
                $shellKey = $null
                try {
                    $shellKey = Get-Item -LiteralPath ($root + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders') -ErrorAction Stop
                    foreach ($pair in @(@('AppData','AppData'), @('LocalAppData','Local AppData'))) {
                        # The provider expands REG_EXPAND_SZ with the admin's environment;
                        # read the raw value and expand USERPROFILE for this victim instead.
                        $rawPath = [string]$shellKey.GetValue($pair[1], $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                        if ($rawPath) {
                            $rawPath = $rawPath -ireplace '%USERPROFILE%', ($folder -replace '\$', '$$$$')
                            $profilePaths[$pair[0]] = [Environment]::ExpandEnvironmentVariables($rawPath)
                        }
                    }
                } catch { } finally { if ($null -ne $shellKey) { $shellKey.Close() } }
                [void]$profiles.Add([PSCustomObject]@{
                    Sid         = $sid
                    Name        = (Split-Path -Path $folder -Leaf)
                    ProfilePath = $folder
                    HiveRoot    = $root
                    Loaded      = [bool](Test-Path -LiteralPath $root)
                    AppData     = $profilePaths.AppData
                    LocalAppData = $profilePaths.LocalAppData
                })
            }
        }
    } catch {
        Write-Log "  ! Could not enumerate user profiles: $($_.Exception.Message)" "Yellow"
    }
    return $profiles.ToArray()
}

function Get-PatternExpansions {
    # A path pattern as it applies to every user: %APPDATA% / %LOCALAPPDATA% /
    # %USERPROFILE% become each profile's own folder; the current process's
    # own expansion is kept too (covers a profile missing from ProfileList).
    param([string]$Pattern, $Profiles = $null)
    $out = New-Object System.Collections.Generic.List[string]
    $out.Add((Expand-Env $Pattern))
    if ($Pattern -match '(?i)%(APPDATA|LOCALAPPDATA|USERPROFILE)%') {
        if ($null -eq $Profiles) { $Profiles = @(Get-UserProfileRoots) }
        foreach ($p in $Profiles) {
            $s = $Pattern -replace '(?i)%LOCALAPPDATA%', ($p.LocalAppData -replace '\$', '$$$$')
            $s = $s -replace '(?i)%APPDATA%', ($p.AppData -replace '\$', '$$$$')
            $s = $s -replace '(?i)%USERPROFILE%', ($p.ProfilePath -replace '\$', '$$$$')
            $e = Expand-Env $s
            if (-not $out.Contains($e)) { $out.Add($e) }
        }
    }
    return $out.ToArray()
}

function Get-DirsMatching {
    # Wildcard directory match without relying on Get-Item wildcard escaping,
    # which trips over paths like "Program Files (x86)".
    param([string]$Pattern)
    if ($Pattern -match '(?i)%(APPDATA|LOCALAPPDATA|USERPROFILE)%' -and $null -eq $script:UserProfileCache) {
        $script:UserProfileCache = @(Get-UserProfileRoots)
    }
    $found = @{}
    foreach ($expanded in (Get-PatternExpansions $Pattern $script:UserProfileCache)) {
        foreach ($d in (Get-DirsMatchingExpanded $expanded)) { $found[$d.FullName] = $d }
    }
    return @($found.Keys | Sort-Object | ForEach-Object { $found[$_] })
}

function Get-DirsMatchingExpanded {
    param([string]$expanded)
    $parent   = Split-Path -Path $expanded -Parent
    $leaf     = Split-Path -Path $expanded -Leaf
    if (-not $parent -or -not (Test-Path -LiteralPath $parent)) { return @() }
    try {
        return @(Get-ChildItem -LiteralPath $parent -Directory -ErrorAction SilentlyContinue |
                 Where-Object { $_.Name -like $leaf })
    } catch { return @() }
}

function Test-AnyLike {
    param([string]$Value, [string[]]$Patterns)
    if (-not $Value -or -not $Patterns) { return $false }
    foreach ($p in $Patterns) { if ($Value -like $p) { return $true } }
    return $false
}

# ---------------------------------------------------------------------------
# ScreenConnect parameter-blob extraction
#
# Deliberately assumption-light: rather than hunting for keys we think exist,
# find any run of 3+ "key=value&" pairs and keep the longest one that looks
# like a client launch string. If our key map is wrong, we still capture the
# data and can fix the map later.
# ---------------------------------------------------------------------------
$script:BlobRegex = [regex]'(?i)(?:[a-z][a-z0-9]{0,3}=[^&\s"''<>\)]*&){2,}[a-z][a-z0-9]{0,3}=[^&\s"''<>\)]*'

function Get-ScParamCandidate {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return @() }
    $norm = $Text -ireplace '&amp;', '&'
    $out = New-Object System.Collections.ArrayList
    $seen = @{}

    function Add-Cand {
        param([string]$Val)
        if ([string]::IsNullOrWhiteSpace($Val)) { return }
        $v = $Val.Trim()
        if ($seen.ContainsKey($v)) { return }
        $seen[$v] = $true
        [void]$out.Add($v)
    }

    # Quoted / XML-attribute spans may contain spaces or parentheses inside
    # custom properties (e.g. c1=Acme IT or c=Site (East)). Track matched
    # ranges so the unquoted regex pass does not re-slice a quoted blob.
    $quotedRanges = New-Object System.Collections.ArrayList
    foreach ($qm in [regex]::Matches($norm, '(?:"([^"\r\n<>]{12,})"|''([^''\r\n<>]{12,})'')')) {
        $inner = if ($qm.Groups[1].Success) { $qm.Groups[1].Value } else { $qm.Groups[2].Value }
        $inner = $inner.Trim()
        $qIdx = $inner.IndexOf('?')
        if ($qIdx -ge 0 -and $inner.Substring($qIdx) -match '(?i)^\??[a-z][a-z0-9]{0,3}=[^&\r\n<>]*&[a-z][a-z0-9]{0,3}=[^&\r\n<>]*&[a-z][a-z0-9]{0,3}=') {
            Add-Cand $inner.Substring($qIdx)
            [void]$quotedRanges.Add(@($qm.Index, ($qm.Index + $qm.Length)))
        } elseif ($inner -match '(?i)^[a-z][a-z0-9]{0,3}=[^&\r\n<>]*&[a-z][a-z0-9]{0,3}=[^&\r\n<>]*&[a-z][a-z0-9]{0,3}=') {
            Add-Cand $inner
            [void]$quotedRanges.Add(@($qm.Index, ($qm.Index + $qm.Length)))
        }
    }

    # Unquoted runs stop at whitespace/quotes/angle-brackets/closing-paren so
    # unquoted Event 7045 messages never swallow trailing event text.
    foreach ($m in $script:BlobRegex.Matches($norm)) {
        $insideQuoted = $false
        foreach ($qr in @($quotedRanges)) {
            if ($m.Index -ge $qr[0] -and ($m.Index + $m.Length) -le $qr[1]) { $insideQuoted = $true; break }
        }
        if (-not $insideQuoted) { Add-Cand $m.Value }
    }
    return @($out.ToArray())
}

function Get-ScParameterPair {
    param([string]$Blob)
    $pairs = New-Object System.Collections.ArrayList
    if ([string]::IsNullOrEmpty($Blob)) { return @() }
    $b = ($Blob -ireplace '&amp;', '&').Trim().TrimStart('?').TrimStart('&')
    foreach ($pair in ($b -split '&')) {
        if ([string]::IsNullOrEmpty($pair)) { continue }
        $idx = $pair.IndexOf('=')
        if ($idx -lt 1) { continue }
        $k = $pair.Substring(0, $idx)
        $v = $pair.Substring($idx + 1)
        try { $v = [System.Uri]::UnescapeDataString($v) } catch { }
        [void]$pairs.Add([PSCustomObject]@{ Key = $k; Value = $v })
    }
    return @($pairs.ToArray())
}

function ConvertFrom-ScParamBlob {
    param([string]$Blob)
    $out = [ordered]@{}
    if ([string]::IsNullOrEmpty($Blob)) { return $out }
    foreach ($p in @(Get-ScParameterPair -Blob $Blob)) {
        # Preserve a non-empty value if a later repeated key (like trailing &c=) is empty.
        if ($out.Contains($p.Key) -and -not [string]::IsNullOrEmpty([string]$out[$p.Key]) -and [string]::IsNullOrEmpty([string]$p.Value)) {
            continue
        }
        $out[$p.Key] = $p.Value
    }
    return $out
}

function Test-ScLaunchBlob {
    # Validates a single already-extracted parameter blob directly (without
    # re-running Get-ScParamCandidate, so spaces/parens inside quoted custom
    # properties are preserved). Requires e=Access|Support|Meeting, non-empty
    # h=, GUID s=, and no conflicting duplicate identity keys.
    param([string]$Blob)
    if ([string]::IsNullOrEmpty($Blob)) { return $false }
    $pairs = @{}
    foreach ($p in @(Get-ScParameterPair -Blob $Blob)) {
        $k = $p.Key.ToLowerInvariant()
        if ($k -in @('e', 'h', 'p', 's')) {
            if ($pairs.ContainsKey($k) -and $pairs[$k] -ne $p.Value) { return $false }
        }
        if (-not $pairs.ContainsKey($k)) { $pairs[$k] = $p.Value }
    }
    if (-not $pairs.ContainsKey('e') -or $pairs['e'] -notmatch '^(?i)(Access|Support|Meeting)$') { return $false }
    if (-not $pairs.ContainsKey('h') -or [string]::IsNullOrWhiteSpace($pairs['h'])) { return $false }
    if (-not $pairs.ContainsKey('s') -or $pairs['s'] -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { return $false }
    return $true
}

function Test-ScLaunchString {
    # Returns the launch string when $Text carries a real ScreenConnect
    # client launch string, else $null. Strict on purpose, because it is
    # used on EVERY service and process, whatever they are called.
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $null }
    foreach ($cand in @(Get-ScParamCandidate -Text $Text)) {
        if (Test-ScLaunchBlob -Blob $cand) { return $cand }
    }
    return $null
}

function Get-ScParamBlobRank {
    param([string]$Blob)
    if ([string]::IsNullOrEmpty($Blob)) { return 0 }
    if (Test-ScLaunchBlob -Blob $Blob) { return 3 }
    $norm = $Blob -ireplace '&amp;', '&'
    if ($norm -match '(?i)(^|[?&])h=[^&]+' -or $norm -match '(?i)(^|[?&])e=(Access|Support|Meeting)(&|$)') { return 2 }
    return 1
}

function Find-ScParamBlob {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $null }
    $cands = @(Get-ScParamCandidate -Text $Text)
    if ($cands.Count -eq 0) { return $null }

    $best = $null
    $bestRank = 0
    foreach ($c in $cands) {
        $rank = Get-ScParamBlobRank -Blob $c
        if ($rank -gt $bestRank -or ($rank -eq $bestRank -and ($null -eq $best -or $c.Length -gt $best.Length))) {
            $best = $c
            $bestRank = $rank
        }
    }
    return $best
}

function Get-LaunchExePath {
    # The executable part of a service ImagePath or command line.
    # Normalizes \??\, \SystemRoot\, and bare System32\ prefixes when present.
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $t = $Text.Trim()
    $raw = $null
    if ($t.StartsWith('"')) {
        $end = $t.IndexOf('"', 1)
        if ($end -gt 1) { $raw = $t.Substring(1, $end - 1) }
    } else {
        $m = [regex]::Match($t, '(?i)^(.+?\.(exe|com))(\s|$)')
        if ($m.Success) { $raw = $m.Groups[1].Value }
    }
    if (-not $raw) { return $null }
    $raw = [System.Environment]::ExpandEnvironmentVariables($raw.Trim())
    $winDir = if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }
    if ($raw -match '^\\\?\?\\([A-Za-z]:\\.*)$') { $raw = $Matches[1] }
    elseif ($raw -match '(?i)^\\SystemRoot\\(.*)$') { $raw = Join-Path $winDir $Matches[1] }
    elseif ($raw -match '(?i)^System32\\(.*)$') { $raw = Join-Path $winDir $raw }
    return $raw
}

function Get-ScIdentifier {
    # "ScreenConnect Client (a1b2c3d4e5f6)" -> "a1b2c3d4e5f6"
    param([string]$Text)
    if (-not $Text) { return $null }
    $m = [regex]::Match($Text, '(?i)ScreenConnect Client \(([^)]+)\)')
    if ($m.Success) { return $m.Groups[1].Value }
    return $null
}

function Get-FileFacts {
    param([string]$Path)
    $f = [ordered]@{
        Path = $Path; Exists = $false; SizeBytes = $null
        CreatedUtc = $null; ModifiedUtc = $null
        FileVersion = $null; ProductName = $null; CompanyName = $null
        Sha256 = $null; SignatureStatus = $null; SignerSubject = $null
        SignatureStatusMessage = $null; SignerThumbprint = $null; SignerIssuer = $null
        SignerNotBeforeUtc = $null; SignerNotAfterUtc = $null
    }
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $f }
    $f.Exists = $true
    try {
        $item = Get-Item -LiteralPath $Path
        $f.SizeBytes   = $item.Length
        $f.CreatedUtc  = $item.CreationTimeUtc.ToString("yyyy-MM-dd HH:mm:ss")
        $f.ModifiedUtc = $item.LastWriteTimeUtc.ToString("yyyy-MM-dd HH:mm:ss")
        $f.FileVersion = $item.VersionInfo.FileVersion
        $f.ProductName = $item.VersionInfo.ProductName
        $f.CompanyName = $item.VersionInfo.CompanyName
    } catch { }
    try { $f.Sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash } catch { }
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $f.SignatureStatus = $sig.Status.ToString()
        $f.SignatureStatusMessage = $sig.StatusMessage
        $cert = $sig.SignerCertificate
        if ($cert) {
            $f.SignerSubject = $cert.Subject
            $f.SignerThumbprint = $cert.Thumbprint
            $f.SignerIssuer = $cert.Issuer
            $f.SignerNotBeforeUtc = $cert.NotBefore.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
            $f.SignerNotAfterUtc = $cert.NotAfter.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
        }
    } catch {
        $f.SignatureStatusMessage = $_.Exception.Message
    }
    return $f
}

# --- BEGIN SHARED BLOCK: ScreenConnect installer files ------------------------
# Kept byte-identical in detect-remote-access.ps1 and remove-screenconnect.ps1
# (tests\test_installer_file_quarantine.ps1 checks it). Detection lists the
# installer files, the plan carries them, and removal re-checks each one with
# this same code before it is moved to quarantine.
function Test-ScLocalFileAvailable {
    # Returns $true when the file is locally materialized and not a reparse
    # point or cloud-only placeholder (OneDrive Offline 0x1000, RecallOnOpen
    # 0x40000, RecallOnDataAccess 0x400000). Uses integer bitmasks for .NET
    # Framework 4.x / PS 5.1 compatibility.
    param([Parameter(Mandatory = $true)][AllowNull()]$Item)
    if ($null -eq $Item) { return $false }
    $attrInt = [int]$Item.Attributes
    if (($attrInt -band [int][System.IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
    if (($attrInt -band 0x441000) -ne 0) { return $false }
    return $true
}

function Get-ScInstallerScanRoots {
    <#
        The standard folders of every user profile on this PC, plus Public,
        where a downloaded or e-mailed ScreenConnect installer is left behind:
        Downloads, Desktop, Documents and the user's Temp folder. Paths come
        from each profile's own folder (ProfileList), never from the account
        running the tool, which is the elevating technician. A Desktop,
        Documents or Downloads folder moved elsewhere on a local drive (for
        example into OneDrive) is added when that user's registry hive is
        loaded. Returns { Path; Owner; Folder } for existing, non-reparse
        directories only.
    #>
    param(
        [string]$ProfileListPath = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList',
        [string]$HiveRootPrefix = 'Registry::HKEY_USERS',
        [string]$PublicPath = $env:PUBLIC
    )
    $candidates = New-Object System.Collections.ArrayList
    if (Test-Path -LiteralPath $ProfileListPath) {
        foreach ($key in @(Get-ChildItem -LiteralPath $ProfileListPath -ErrorAction SilentlyContinue)) {
            $sid = [string]$key.PSChildName
            if ($sid -notmatch '^S-1-(5-21|12-1)-') { continue }
            $folder = $null
            try {
                $image = [string](Get-ItemProperty -LiteralPath $key.PSPath -Name ProfileImagePath -ErrorAction Stop).ProfileImagePath
                $folder = [Environment]::ExpandEnvironmentVariables($image)
            } catch { continue }
            if (-not $folder) { continue }
            $owner = Split-Path -Path $folder -Leaf
            foreach ($sub in @('Downloads', 'Desktop', 'Documents', 'AppData\Local\Temp')) {
                [void]$candidates.Add([PSCustomObject]@{ Path = (Join-Path $folder $sub); Owner = $owner; Folder = (Split-Path -Path $sub -Leaf) })
            }
            $shellKey = $null
            try {
                $shellKey = Get-Item -LiteralPath ($HiveRootPrefix + '\' + $sid + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders') -ErrorAction Stop
                foreach ($pair in @(@('Desktop', 'Desktop'), @('Personal', 'Documents'), @('{374DE290-123F-4565-9164-39C4925E467B}', 'Downloads'))) {
                    # Read the raw value and expand USERPROFILE for this user,
                    # not with the technician's environment.
                    $raw = [string]$shellKey.GetValue($pair[0], $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    if (-not $raw) { continue }
                    $raw = $raw -ireplace '%USERPROFILE%', ($folder -replace '\$', '$$$$')
                    $expanded = [Environment]::ExpandEnvironmentVariables($raw)
                    # Local drives only: a folder redirected to a network share
                    # is not walked or moved from here.
                    if ($expanded -match '^[A-Za-z]:\\') {
                        [void]$candidates.Add([PSCustomObject]@{ Path = $expanded; Owner = $owner; Folder = $pair[1] })
                    }
                }
            } catch { } finally { if ($null -ne $shellKey) { $shellKey.Close() } }
        }
    }
    if (-not $PublicPath) { $PublicPath = Join-Path ([string]$env:SystemDrive + '\') 'Users\Public' }
    foreach ($sub in @('Downloads', 'Desktop', 'Documents')) {
        [void]$candidates.Add([PSCustomObject]@{ Path = (Join-Path $PublicPath $sub); Owner = 'Public'; Folder = $sub })
    }
    $seen = @{}
    $roots = New-Object System.Collections.ArrayList
    foreach ($c in $candidates) {
        $full = $null
        try { $full = [System.IO.Path]::GetFullPath([string]$c.Path).TrimEnd([char[]]@([char]92, [char]47)) } catch { continue }
        if (-not $full -or $seen.ContainsKey($full.ToLowerInvariant())) { continue }
        $seen[$full.ToLowerInvariant()] = $true
        $item = Get-Item -LiteralPath $full -Force -ErrorAction SilentlyContinue
        if (-not $item -or -not $item.PSIsContainer) { continue }
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
        [void]$roots.Add([PSCustomObject]@{ Path = $full; Owner = $c.Owner; Folder = $c.Folder })
    }
    return $roots.ToArray()
}

function Get-ScInstallerProductName {
    # The product name the file states about itself: version info for an .exe,
    # the ProductName property for an .msi. Empty when it cannot be read.
    param([Parameter(Mandatory = $true)][string]$Path)
    if ($Path -match '(?i)\.msi$') {
        $installer = $null; $db = $null; $view = $null; $record = $null
        try {
            $installer = New-Object -ComObject WindowsInstaller.Installer
            # Mode 0 = read-only.
            $db = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, @($Path, 0))
            $view = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @('SELECT `Value` FROM `Property` WHERE `Property` = ''ProductName'''))
            [void]$view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null)
            $record = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
            if ($null -eq $record) { return '' }
            return [string]$record.GetType().InvokeMember('StringData', 'GetProperty', $null, $record, 1)
        } catch {
            return ''
        } finally {
            # Release every handle so the file can be moved afterwards.
            if ($null -ne $view) { try { [void]$view.GetType().InvokeMember('Close', 'InvokeMethod', $null, $view, $null) } catch { } }
            foreach ($com in @($record, $view, $db, $installer)) {
                if ($null -ne $com) { try { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($com) } catch { } }
            }
            [System.GC]::Collect()
            [System.GC]::WaitForPendingFinalizers()
        }
    }
    try {
        $info = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
        return ((@($info.ProductName, $info.FileDescription, $info.OriginalFilename, $info.InternalName) | Where-Object { $_ }) -join ' | ')
    } catch { return '' }
}

function Test-ScInstallerFile {
    <#
        Is this .exe or .msi a ScreenConnect installer or client? Yes when
          (1) its file name says ScreenConnect (or ConnectWise Control),
              whatever its signature: an intruder's copy can be unsigned,
              altered or signed with the revoked ConnectWise certificate; or
          (2) it is signed by ConnectWise/ScreenConnect AND its own product
              data says ScreenConnect. That catches a renamed copy
              (invoice.exe) and leaves other ConnectWise products (Automate,
              RMM agents) alone.
        Files with weaker indicators (renamed with ScreenConnect metadata but
        no ConnectWise signature, UpdateConnect.ClientSetup alias alone, or
        cloud-only placeholders matching the name) return IsInstaller = $false
        and ReviewOnly = $true so removal never widens automatically.
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [switch]$CloudOnly
    )
    $result = [ordered]@{ IsInstaller = $false; ReviewOnly = $false; ReviewReason = ''; MatchedBy = ''; SignatureStatus = ''; SignerSubject = ''; ProductName = '' }
    $leaf = [System.IO.Path]::GetFileName($Path)
    if ($leaf -notmatch '(?i)\.(exe|msi)$') { return [PSCustomObject]$result }
    $nameSaysSc = ($leaf -match '(?i)screen\s*connect|connectwise[ ._-]*control')
    $aliasSaysSc = ($leaf -match '(?i)updateconnect[ ._-]*clientsetup')
    if ($CloudOnly) {
        if ($nameSaysSc -or $aliasSaysSc) {
            $result.ReviewOnly = $true
            $result.ReviewReason = 'cloud-only placeholder file (not downloaded locally)'
            $result.MatchedBy = if ($nameSaysSc) { 'file name (cloud-only placeholder)' } else { 'installer alias (cloud-only placeholder)' }
        }
        return [PSCustomObject]$result
    }
    $result.ProductName = [string](Get-ScInstallerProductName -Path $Path)
    $metaSaysSc = ($result.ProductName -match '(?i)ScreenConnect')
    # Reading a signature hashes the whole file and is slow (a Downloads
    # folder full of installers took minutes), so it is read only for a file
    # whose name, alias, or product data already says ScreenConnect.
    if (-not $nameSaysSc -and -not $aliasSaysSc -and -not $metaSaysSc) { return [PSCustomObject]$result }
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $result.SignatureStatus = [string]$sig.Status
        if ($sig.SignerCertificate) { $result.SignerSubject = [string]$sig.SignerCertificate.Subject }
    } catch {
        $result.SignatureStatus = 'Unreadable'
    }
    if ($nameSaysSc) {
        $result.IsInstaller = $true
        $result.MatchedBy = 'file name'
    } elseif (($result.SignerSubject -match '(?i)ConnectWise|ScreenConnect') -and $metaSaysSc) {
        $result.IsInstaller = $true
        $result.MatchedBy = 'ConnectWise signature and ScreenConnect product name (renamed file)'
    } elseif ($metaSaysSc) {
        $result.ReviewOnly = $true
        $result.ReviewReason = 'ScreenConnect product metadata without ConnectWise signature (renamed file)'
        $result.MatchedBy = 'product metadata (unverified signer)'
    } elseif ($aliasSaysSc) {
        $result.ReviewOnly = $true
        $result.ReviewReason = 'known campaign installer alias (UpdateConnect.ClientSetup)'
        $result.MatchedBy = 'campaign installer alias'
    }
    return [PSCustomObject]$result
}

function Find-ScInstallerFiles {
    <#
        Walks each scan root (the folder itself and two levels of subfolders,
        never through a junction or symbolic link) for .exe and .msi files up
        to 200 MB and returns the ones Test-ScInstallerFile identifies, with
        the SHA256 the removal re-checks before it moves anything.
        When -ReviewFindings is passed, review-only installer hits (cloud-only
        placeholders, unsigned renamed metadata matches, campaign aliases, or
        locked files whose SHA256 failed) are appended there instead of
        entering the eligible installer list.
    #>
    param(
        [object[]]$Roots,
        [int]$MaxDepth = 2,
        [long]$MaxBytes = 200MB,
        [System.Collections.ArrayList]$ReviewFindings = $null
    )
    $found = New-Object System.Collections.ArrayList
    $seen = @{}
    foreach ($root in @($Roots)) {
        if ($null -eq $root -or -not $root.Path) { continue }
        $queue = New-Object System.Collections.Queue
        $queue.Enqueue([PSCustomObject]@{ Dir = [string]$root.Path; Depth = 0 })
        while ($queue.Count -gt 0) {
            $next = $queue.Dequeue()
            $children = @()
            try { $children = @(Get-ChildItem -LiteralPath $next.Dir -Force -ErrorAction Stop) } catch { continue }
            foreach ($child in $children) {
                $attrInt = [int]$child.Attributes
                $isReparse = (($attrInt -band [int][System.IO.FileAttributes]::ReparsePoint) -ne 0)
                $isCloudOnly = (($attrInt -band 0x441000) -ne 0)
                if ($child.PSIsContainer) {
                    if ($isReparse -or $isCloudOnly) { continue }
                    if ($next.Depth -lt $MaxDepth) { $queue.Enqueue([PSCustomObject]@{ Dir = $child.FullName; Depth = ($next.Depth + 1) }) }
                    continue
                }
                if ($child.Name -notmatch '(?i)\.(exe|msi)$') { continue }
                if ($isReparse -and -not $isCloudOnly) { continue }
                if (-not $isCloudOnly -and ($child.Length -le 0 -or $child.Length -gt $MaxBytes)) { continue }
                $key = $child.FullName.ToLowerInvariant()
                if ($seen.ContainsKey($key)) { continue }
                $seen[$key] = $true
                if ($isCloudOnly) {
                    $match = Test-ScInstallerFile -Path $child.FullName -CloudOnly
                } else {
                    if (-not (Test-ScLocalFileAvailable -Item $child)) { continue }
                    $match = Test-ScInstallerFile -Path $child.FullName
                }
                if ($match.ReviewOnly) {
                    if ($null -ne $ReviewFindings) {
                        [void]$ReviewFindings.Add([PSCustomObject]@{
                            Kind               = 'Installer'
                            Source             = 'UserFolder'
                            Identity           = $child.Name
                            Path               = $child.FullName
                            Owner              = $root.Owner
                            Folder             = $root.Folder
                            MatchedBy          = @($match.MatchedBy)
                            Reason             = $match.ReviewReason
                            SignatureStatus    = $match.SignatureStatus
                            SignerSubject      = $match.SignerSubject
                            ProductName        = $match.ProductName
                            ModifiedUtc        = $child.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm:ss')
                        })
                    }
                    continue
                }
                if (-not $match.IsInstaller) { continue }
                $sha = $null
                try { $sha = (Get-FileHash -LiteralPath $child.FullName -Algorithm SHA256 -ErrorAction Stop).Hash } catch { }
                if (-not $sha) {
                    if ($null -ne $ReviewFindings) {
                        [void]$ReviewFindings.Add([PSCustomObject]@{
                            Kind               = 'Installer'
                            Source             = 'UserFolder'
                            Identity           = $child.Name
                            Path               = $child.FullName
                            Owner              = $root.Owner
                            Folder             = $root.Folder
                            MatchedBy          = @($match.MatchedBy)
                            Reason             = 'SHA256 could not be computed (file may be locked); excluded from automatic quarantine'
                            SignatureStatus    = $match.SignatureStatus
                            SignerSubject      = $match.SignerSubject
                            ProductName        = $match.ProductName
                            ModifiedUtc        = $child.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm:ss')
                        })
                    }
                    continue
                }
                [void]$found.Add([PSCustomObject]@{
                    Path            = $child.FullName
                    Owner           = $root.Owner
                    Folder          = $root.Folder
                    SizeBytes       = $child.Length
                    ModifiedUtc     = $child.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm:ss')
                    Sha256          = $sha
                    MatchedBy       = $match.MatchedBy
                    SignatureStatus = $match.SignatureStatus
                    SignerSubject   = $match.SignerSubject
                    ProductName     = $match.ProductName
                })
            }
        }
    }
    return $found.ToArray()
}
# --- END SHARED BLOCK: ScreenConnect installer files --------------------------

function Get-ScInstallerIdentity {
    # Enrich only matched installers. A strict launch in the file takes
    # precedence over the download URL, which can omit the session GUID.
    param($InstallerFiles, [int]$BudgetSeconds = 30, [ValidateRange(1,33554432)][int]$MaxBytes = 32MB)
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $cov = [pscustomobject]@{ Collector = 'InstallerIdentity'; Status = 'Complete'; ItemsRead = 0
        Limit = "Per file: $MaxBytes bytes, total: $BudgetSeconds seconds"; Truncated = $false; Error = $null }
    $marker = [regex]'(?i)(?<![a-z0-9_])e=(Access|Support|Meeting)'
    $buffer = New-Object byte[] (1MB)
    foreach ($installer in $InstallerFiles) {
        if ($timer.Elapsed.TotalSeconds -ge $BudgetSeconds) { $cov.Truncated = $true; break }
        $blob = $null
        try {
            $item = Get-Item -LiteralPath $installer.Path -Force -ErrorAction Stop
            if (-not (Test-ScLocalFileAvailable -Item $item)) { throw 'Installer is a placeholder or reparse point.' }
            $stream = [IO.File]::OpenRead($item.FullName)
            try {
                $limit = [Math]::Min($stream.Length, [long]$MaxBytes)
                if ($stream.Length -gt $limit) { $cov.Truncated = $true }
                while ($stream.Position -lt $limit) {
                    if ($timer.Elapsed.TotalSeconds -ge $BudgetSeconds) { $cov.Truncated = $true; break }
                    $size = [int][Math]::Min([long]$buffer.Length, ($limit - $stream.Position))
                    $read = $stream.Read($buffer, 0, $size)
                    if ($read -ne $size) { throw 'Short read while inspecting installer.' }
                    # Decode both byte alignments. Latin-1 keeps non-ASCII bytes
                    # distinct from printable ASCII, including question marks.
                    foreach ($offset in -1, 0, 1) {
                        if ($offset -lt 0) { $text = [Text.Encoding]::GetEncoding(28591).GetString($buffer, 0, $read) }
                        else { $text = [Text.Encoding]::Unicode.GetString($buffer, $offset, $read - $offset - (($read - $offset) % 2)) }
                        if (-not $marker.IsMatch($text)) { continue }
                        $text = $text -replace '[^\x20-\x7e]', [char]10
                        # Keep adversarial binary input out of the general parser.
                        # The 16 KB overlap covers an 8K-character UTF-16 string.
                        $hit = $marker.Match($text)
                        while ($hit.Success) {
                            if ($timer.Elapsed.TotalSeconds -ge $BudgetSeconds) { $cov.Truncated = $true; break }
                            $start = $text.LastIndexOf([char]10, $hit.Index) + 1
                            $end = $text.IndexOf([char]10, $hit.Index)
                            if ($end -lt 0) {
                                if ($stream.Position -lt $stream.Length) { break }
                                if ($offset -ge 0 -and ($read - $offset) % 2) { $cov.Truncated = $true; break }
                                $end = $text.Length
                            }
                            if ($end - $start -gt 8KB) { $cov.Truncated = $true }
                            else { $blob = Test-ScLaunchString -Text $text.Substring($start, $end - $start) }
                            if ($blob -or $end -eq $text.Length) { break }
                            $hit = $marker.Match($text, $end + 1)
                        }
                        if ($blob) { break }
                    }
                    if ($blob -or $stream.Position -ge $limit) { break }
                    $stream.Position -= 16KB
                }
                $cov.ItemsRead++
            } finally { $stream.Dispose() }
        } catch { $cov.Error = $_.Exception.Message }
        $fromUrl = -not $blob
        if ($fromUrl) {
            $url = [string]$installer.HostUrl
            # The ADS reader retains at most 400 characters. Never hash a possibly clipped key.
            if ($url.Length -ge 400) { $cov.Truncated = $true; continue }
            $uri = $null
            if (-not [uri]::TryCreate($url, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -notin 'https','http') { continue }
            # Validate the whole query before converting it to a last-value-wins map.
            $blob = $uri.Query
            $seenIdentity = @{}
            $ambiguous = $false
            # The shared parser skips bare keys such as '&h', so reject any
            # segment without a named value before it is parsed.
            foreach ($segment in ($blob.TrimStart('?') -split '&')) {
                if ($segment -and $segment.IndexOf('=') -lt 1) { $ambiguous = $true; break }
            }
            if ($ambiguous) { continue }
            foreach ($pair in @(Get-ScParameterPair -Blob $blob)) {
                if ($pair.Key -match '%') { $ambiguous = $true; break }
                if ($pair.Key -notin 'e','h','p','s','k') { continue }
                if ($seenIdentity.ContainsKey($pair.Key)) { $ambiguous = $true; break }
                $seenIdentity[$pair.Key] = $true
            }
            if ($ambiguous) { continue }
        }
        if (-not $blob) { continue }
        $map = ConvertFrom-ScParamBlob -Blob $blob
        if ([uri]::CheckHostName([string]$map.h) -eq 'Unknown') { continue }
        # Generic download parameters (especially h=) can be private tokens.
        if ($fromUrl) {
            if ($map.e -notin 'Access','Support','Meeting' -or [string]$map.h -notmatch '[.:]') { continue }
            if ($seenIdentity.ContainsKey('s')) {
                if (-not (Test-ScLaunchBlob $blob)) { continue }
            } elseif ($map.p -notmatch '^[0-9]{1,5}$' -or [int]$map.p -lt 1 -or [int]$map.p -gt 65535) { continue }
        }
        $port = 0
        $identity = [ordered]@{
            EmbeddedIdentitySource = $(if ($fromUrl) { 'DownloadUrl' } else { 'Installer' })
            EmbeddedRelayHost = [string]$map.h
            EmbeddedPort = $(if ([int]::TryParse($map.p, [ref]$port) -and $port -ge 1 -and $port -le 65535) { $port })
            EmbeddedSessionType = $(if ($map.e -in 'Access','Support','Meeting') { [string]$map.e })
            EmbeddedKeyFingerprint = $(if ($map.k) { (Get-Sha256Hex $map.k).Substring(0,16) })
        }
        $installer | Add-Member -NotePropertyMembers $identity -Force
    }
    if ($cov.Error -and -not $cov.ItemsRead) { $cov.Status = 'Unavailable' }
    elseif ($cov.Error -or $cov.Truncated) { $cov.Status = 'Partial' }
    return $cov
}

function Get-ScZoneIdentifier {
    # Reads bounded Mark-of-the-Web (Zone.Identifier ADS) from a matched local
    # file. Returns ZoneId, HostUrl, ReferrerUrl (nulls when absent/FAT32).
    param([Parameter(Mandatory = $true)][string]$Path)
    $z = [ordered]@{ ZoneId = $null; HostUrl = $null; ReferrerUrl = $null }
    try {
        $lines = @(Get-Content -LiteralPath $Path -Stream 'Zone.Identifier' -TotalCount 20 -ErrorAction Stop)
        foreach ($line in $lines) {
            $s = ([string]$line).Trim()
            $eq = $s.IndexOf('=')
            if ($eq -lt 1) { continue }
            $k = $s.Substring(0, $eq).Trim()
            $v = $s.Substring($eq + 1).Trim()
            if ($k -ieq 'ZoneId') { $z.ZoneId = $v }
            elseif ($k -ieq 'HostUrl') { $z.HostUrl = if ($v.Length -gt 400) { $v.Substring(0, 400) } else { $v } }
            elseif ($k -ieq 'ReferrerUrl') { $z.ReferrerUrl = if ($v.Length -gt 400) { $v.Substring(0, 400) } else { $v } }
        }
    } catch { }
    return [PSCustomObject]$z
}

# ---------------------------------------------------------------------------
# System inventory (collected once, reused by every target)
# ---------------------------------------------------------------------------
function Get-AllServices {
    try {
        return @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop |
            Select-Object Name, DisplayName, PathName, State, StartMode, StartName, ProcessId, Description)
    } catch {
        Write-Log "  ! Could not enumerate services: $($_.Exception.Message)" "Yellow"
        return @()
    }
}

function Get-AllProcesses {
    try {
        return @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop |
            Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate)
    } catch {
        Write-Log "  ! Could not enumerate processes: $($_.Exception.Message)" "Yellow"
        return @()
    }
}

function Get-AllUninstallEntries {
    # Machine-wide roots, then the Uninstall key of EVERY loaded user hive (not
    # just the technician's HKCU). UserSid / UserName are $null for HKLM rows.
    param($Profiles = $null)
    $roots = New-Object System.Collections.ArrayList
    foreach ($r in @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
    )) { [void]$roots.Add([PSCustomObject]@{ Path = $r; Sid = $null; User = $null }) }
    if ($null -eq $Profiles) {
        if ($null -eq $script:UserProfileCache) { $script:UserProfileCache = @(Get-UserProfileRoots) }
        $Profiles = $script:UserProfileCache
    }
    foreach ($p in @($Profiles)) {
        if (-not $p.Loaded) {
            Write-Log ("  ! User {0} ({1}): registry hive not loaded, per-user installed programs not read" -f $p.Name, $p.Sid) "Yellow"
            continue
        }
        [void]$roots.Add([PSCustomObject]@{ Path = ($p.HiveRoot + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'); Sid = $p.Sid; User = $p.Name })
    }
    # Keep the old behaviour as a fallback when the running account has no
    # loaded ProfileList entry (e.g. SYSTEM, or ProfileList unreadable).
    $curSid = $null
    try { $curSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value } catch { }
    if ($curSid -and -not @($Profiles | Where-Object { $_.Loaded -and $_.Sid -eq $curSid })) {
        [void]$roots.Add([PSCustomObject]@{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'; Sid = $curSid; User = $env:USERNAME })
    }
    $out = New-Object System.Collections.ArrayList
    foreach ($rootSpec in $roots) {
        $r = $rootSpec.Path
        if (-not (Test-Path -LiteralPath $r)) { continue }
        try {
            foreach ($k in (Get-ChildItem -LiteralPath $r -ErrorAction SilentlyContinue)) {
                try {
                    $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
                    if (-not ($p.DisplayName -or $p.InstallLocation -or $p.UninstallString)) { continue }
                    [void]$out.Add([PSCustomObject]@{
                        RegistryKey          = ($k.PSPath -replace '^Microsoft\.PowerShell\.Core\\Registry::', '')
                        UserSid              = $rootSpec.Sid
                        UserName             = $rootSpec.User
                        KeyName              = $k.PSChildName
                        DisplayName          = $p.DisplayName
                        SystemComponent      = $p.SystemComponent
                        DisplayVersion       = $p.DisplayVersion
                        Publisher            = $p.Publisher
                        InstallDate          = $p.InstallDate
                        InstallLocation      = $p.InstallLocation
                        DisplayIcon          = $p.DisplayIcon
                        UninstallString      = $p.UninstallString
                        QuietUninstallString = $p.QuietUninstallString
                    })
                } catch { }
            }
        } catch { }
    }
    return $out.ToArray()
}

function Get-ServiceInstallEvents {
    # Event ID 7045 = "A service was installed in the system". Survives the
    # agent being uninstalled, so it can show a removed instance and when it
    # arrived. Needs admin on most builds. Kept self-contained so standalone
    # AST tests can extract it without extra helper dependencies.
    param([int]$MaxEvents = 10000)
    $script:ServiceInstallEventCoverage = [PSCustomObject]@{
        Collector          = 'EventLog:System/7045'
        Status             = 'Complete'
        Limit              = $MaxEvents
        EventsRead         = 0
        OldestEventReadUtc = $null
        NewestEventReadUtc = $null
        Truncated          = $false
        Error              = $null
    }
    try {
        $evts = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045 } -MaxEvents ($MaxEvents + 1) -ErrorAction Stop)
        $truncated = $false
        if ($evts.Count -gt $MaxEvents) {
            $truncated = $true
            $evts = @($evts | Select-Object -First $MaxEvents)
        }
        $out = New-Object System.Collections.ArrayList
        $oldest = $null
        $newest = $null
        foreach ($ev in $evts) {
            $tUtc = $null
            if ($ev.TimeCreated) {
                $dt = $ev.TimeCreated.ToUniversalTime()
                if ($null -eq $oldest -or $dt -lt $oldest) { $oldest = $dt }
                if ($null -eq $newest -or $dt -gt $newest) { $newest = $dt }
                $tUtc = $dt.ToString("yyyy-MM-dd HH:mm:ss")
            }
            $svcName = $null; $imgPath = $null; $svcType = $null; $startType = $null; $acctName = $null
            $props = $null
            try { $props = @($ev.Properties) } catch { $props = @() }
            if ($props.Count -ge 2) {
                try { $svcName   = [string]$props[0].Value } catch { }
                try { $imgPath   = [string]$props[1].Value } catch { }
                if ($props.Count -ge 3) { try { $svcType   = [string]$props[2].Value } catch { } }
                if ($props.Count -ge 4) { try { $startType = [string]$props[3].Value } catch { } }
                if ($props.Count -ge 5) { try { $acctName  = [string]$props[4].Value } catch { } }
            }
            if (-not $svcName -and -not $imgPath) {
                try {
                    if ($ev.PSObject.Methods['ToXml']) {
                        [xml]$x = $ev.ToXml()
                        foreach ($d in @($x.Event.EventData.Data)) {
                            $dn = [string]$d.Name
                            $dv = [string]$d.'#text'
                            if ($dn -eq 'ServiceName') { $svcName = $dv }
                            elseif ($dn -eq 'ImagePath') { $imgPath = $dv }
                            elseif ($dn -eq 'ServiceType') { $svcType = $dv }
                            elseif ($dn -eq 'StartType') { $startType = $dv }
                            elseif ($dn -eq 'AccountName') { $acctName = $dv }
                        }
                    }
                } catch { }
            }
            $recId = $null
            try { $recId = $ev.RecordId } catch { }
            $msg = ''
            try { $msg = ([string]$ev.Message -replace '\s+', ' ').Trim() } catch { }
            [void]$out.Add([PSCustomObject]@{
                TimeUtc     = $tUtc
                RecordId    = $recId
                ServiceName = $svcName
                ImagePath   = $imgPath
                ServiceType = $svcType
                StartType   = $startType
                AccountName = $acctName
                Message     = $msg
            })
        }
        $script:ServiceInstallEventCoverage.EventsRead = $out.Count
        $script:ServiceInstallEventCoverage.Truncated  = $truncated
        $script:ServiceInstallEventCoverage.Status     = if ($truncated) { 'Partial' } else { 'Complete' }
        if ($oldest) { $script:ServiceInstallEventCoverage.OldestEventReadUtc = $oldest.ToString("yyyy-MM-dd HH:mm:ss") }
        if ($newest) { $script:ServiceInstallEventCoverage.NewestEventReadUtc = $newest.ToString("yyyy-MM-dd HH:mm:ss") }
        return @($out.ToArray())
    } catch {
        if ($_.FullyQualifiedErrorId -notmatch '(^|,)NoMatchingEventsFound(,|$)') {
            $script:EventLogError = $_.Exception.Message
            $script:ServiceInstallEventCoverage.Status = 'Unavailable'
            $script:ServiceInstallEventCoverage.Error  = $_.Exception.Message
        }
        return @()
    }
}

function Get-ConnectionsForPids {
    param([int[]]$Pids)
    if (-not $Pids -or $Pids.Count -eq 0) { return @() }
    try {
        return @(Get-NetTCPConnection -ErrorAction Stop |
            Where-Object { $Pids -contains $_.OwningProcess } |
            ForEach-Object {
                [PSCustomObject]@{
                    LocalAddress  = $_.LocalAddress
                    LocalPort     = $_.LocalPort
                    RemoteAddress = $_.RemoteAddress
                    RemotePort    = $_.RemotePort
                    State         = $_.State.ToString()
                    OwningProcess = $_.OwningProcess
                }
            })
    } catch { return @() }
}

# ---------------------------------------------------------------------------
# Campaign indicators: per-instance warnings and the leftover/history check
# ---------------------------------------------------------------------------
function Get-ScIndicators {
    param([string]$OverridePath)
    $defaults = $DefaultIndicatorsJson | ConvertFrom-Json
    $shared = $defaults.shared
    $campaigns = [ordered]@{}
    foreach ($list in $defaults.campaigns) {
        $list | Add-Member Citation $list.source
        $list.source = 'built-in list'
        $campaigns[$list.name] = $list
    }
    if ($OverridePath -and (Test-Path -LiteralPath $OverridePath)) {
        try {
            $doc = Get-Content -LiteralPath $OverridePath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            $pending = @()
            if ($doc.schema -eq 2) {
                if ($doc.campaigns -isnot [array] -or -not $doc.campaigns.Count) { throw 'Expected campaigns' }
                $pending = $doc.campaigns
                $settings = $doc.shared
            } elseif (-not $doc.schema -or $doc.schema -eq 1) {
                # Schema 1 used the local file path as provenance.
                if (-not $doc.rogueClientIds) { throw 'Incomplete legacy list' }
                if (-not $doc.name) { $doc | Add-Member -NotePropertyName name -NotePropertyValue 'Legacy override' -Force }
                $doc | Add-Member -NotePropertyName Source -NotePropertyValue $OverridePath -Force
                $pending = @($doc)
                $settings = $doc
            } else { throw 'Unsupported schema' }
            if ($null -ne $settings.usualRelayPorts -and ($settings.usualRelayPorts -isnot [array] -or
                @($settings.usualRelayPorts | Where-Object { $_ -notmatch '^\d{1,5}$' -or [int]$_ -lt 1 -or [int]$_ -gt 65535 }).Count)) { throw 'Invalid ports' }
            if ($null -ne $settings.dynamicDnsSuffixes -and ($settings.dynamicDnsSuffixes -isnot [array] -or
                @($settings.dynamicDnsSuffixes | Where-Object { $_ -isnot [string] -or -not $_.Trim() }).Count)) { throw 'Invalid dynamic DNS list' }
            foreach ($list in $pending) {
                if ($list.name -isnot [string] -or [string]::IsNullOrWhiteSpace($list.name) -or $list.source -isnot [string] -or [string]::IsNullOrWhiteSpace($list.source)) { throw 'Missing campaign name or source' }
                if ($doc.schema -eq 2 -and $list.source -notmatch '^https?://\S+$') { throw 'Expected a source URL' }
                $hasIndicators = $false
                foreach ($field in $defaults.campaigns[0].PSObject.Properties.Name) {
                    if ($field -in 'name','asOf','source','Citation') { continue }
                    if ($null -eq $list.$field) {
                        $list | Add-Member -NotePropertyName $field -NotePropertyValue @() -Force
                    } elseif ($list.$field -isnot [array] -or @($list.$field | Where-Object { $_ -isnot [string] -or -not $_.Trim() }).Count) {
                        throw "Invalid $field"
                    } elseif ($list.$field.Count) { $hasIndicators = $true }
                }
                if (-not $hasIndicators) { throw 'Empty campaign' }
            }
            # Commit only after validating the whole override.
            foreach ($list in $pending) { $campaigns[$list.name] = $list }
            if ($settings.usualRelayPorts) { $shared.usualRelayPorts = $settings.usualRelayPorts }
            if ($settings.dynamicDnsSuffixes) { $shared.dynamicDnsSuffixes = $settings.dynamicDnsSuffixes }
        } catch {
            Write-Log "  ! indicators.json is unreadable or incomplete - using the built-in list" "Yellow"
        }
    }
    foreach ($list in $campaigns.psbase.Values) {
        foreach ($field in 'dynamicDnsSuffixes','usualRelayPorts') {
            $list | Add-Member -NotePropertyName $field -NotePropertyValue $shared.$field -Force
        }
        $list
    }
}

function Get-ScHexIds {
    # Every "(16 hex)" in the texts, lower case. A ScreenConnect client keeps
    # its instance id in parentheses in its service and folder names even when
    # the rest is renamed ("Windows Update Agent (de362a425905bcc4)").
    param([string[]]$Texts)
    $ids = New-Object System.Collections.ArrayList
    foreach ($t in @($Texts)) {
        if (-not $t) { continue }
        foreach ($m in [regex]::Matches([string]$t, '\(([0-9a-fA-F]{16})\)')) {
            $v = $m.Groups[1].Value.ToLowerInvariant()
            if ($ids -notcontains $v) { [void]$ids.Add($v) }
        }
    }
    return @($ids.ToArray())
}

function Test-ScHostInList {
    # Exact host or a subdomain of a listed host (sc.payproofkit.com matches payproofkit.com).
    param([string]$HostName, $List)
    if (-not $HostName) { return $false }
    $h = $HostName.Trim().TrimEnd('.').ToLowerInvariant()
    foreach ($item in @($List)) {
        if (-not $item) { continue }
        $i = ([string]$item).Trim().TrimEnd('.').ToLowerInvariant()
        if ($h -eq $i -or $h.EndsWith('.' + $i)) { return $true }
    }
    return $false
}

function Get-ScInstanceWarnings {
    <#
        Facts about one instance that point at an intruder. Level High = a
        published campaign indicator matched or a signature hash failed.
        Level Review = a sign worth a
        look, not proof (the customer's own IT can use an IP address relay).
        Never changes the instance or the removal decision.
    #>
    param($Instance, $Indicators, $AllInstances)
    if (@($Indicators).Count -gt 1) {
        $seen = @{}
        $warnings = @(foreach ($list in $Indicators) {
            foreach ($warning in @(Get-ScInstanceWarnings $Instance $list $AllInstances)) {
                if (-not $seen[$warning.Text]) { $seen[$warning.Text] = $true; $warning }
            }
        })
        $matchedRelay = $warnings.Code -contains 'IocRelay'
        return @($warnings | Where-Object { -not ($matchedRelay -and $_.Code -in 'IpRelay','DynamicDnsRelay') })
    }
    $w = New-Object System.Collections.ArrayList
    function Add-W { param($Level, $Code, $Text) [void]$w.Add([PSCustomObject]@{ Level = $Level; Code = $Code; Text = $Text }) }

    $exe = $null
    if ($Instance.File) {
        $file = $Instance.File
        $exe = $file.Path
        $message = $Instance.SignatureDetails.SignatureStatusMessage
        switch ([string]$file.SignatureStatus) {
            'HashMismatch' { Add-W 'High' 'TamperedBinary' 'The executable hash does not match its signature.' }
            'NotSigned' { Add-W 'Review' 'UnsignedBinary' 'The main executable has no signature.' }
            'Valid' {
                if ($file.SignerSubject -notmatch '(?:^|,\s*)(?:CN|O)="?ConnectWise(?:\s*(?:,|\\,)?\s*LLC)?"?(?:,|$)') {
                    Add-W 'Review' 'NonConnectWiseSigner' 'The valid signer differs from ConnectWise. On-premises servers can sign with their own certificate. Check the signer with the owner.'
                }
            }
            default {
                if ($file.SignatureStatus -or $message) {
                    Add-W 'Review' 'SignatureNotTrusted' ("Signature check: $($file.SignatureStatus) $message")
                }
            }
        }
    }
    if ($Instance.RelayHost -match '(^|\.)xn--[^.]+') {
        Add-W 'Review' 'PunycodeRelay' 'The relay uses an encoded international domain name. Verify the spelling with the owner.'
    }
    $ports = if ($Indicators.usualRelayPorts) { $Indicators.usualRelayPorts } else { 443, 8041 }
    if ($Instance.RelayPort -and $ports -notcontains [string]$Instance.RelayPort) {
        Add-W 'Review' 'UnusualPort' ("Check the unusual relay port $($Instance.RelayPort) with the owner.")
    }
    $ids = @(Get-ScHexIds @([string]$Instance.Identifier, [string]$Instance.ServiceName, [string]$Instance.ServiceDisplayName,
                            [string]$Instance.ServiceImagePath, [string]$Instance.InstallDir, [string]$Instance.MainExe, [string]$exe))
    if ($Instance.Identifier -and $ids -notcontains ([string]$Instance.Identifier).ToLowerInvariant()) { $ids += ([string]$Instance.Identifier).ToLowerInvariant() }
    foreach ($id in $ids) {
        if (@($Indicators.rogueClientIds) -contains $id) {
            Add-W 'High' 'RogueClientId' ("Client id $id is a published rogue id of the $($Indicators.name).")
        }
    }

    $values = New-Object System.Collections.ArrayList
    $seenValues = @{}
    if ($Instance.AllParams) {
        foreach ($k in @($Instance.AllParams.Keys)) {
            $sv = [string]$Instance.AllParams[$k]
            if ($sv -and -not $seenValues.ContainsKey($sv)) { $seenValues[$sv] = $true; [void]$values.Add($sv) }
        }
    }
    if ($Instance.CustomProperties) {
        foreach ($k in @($Instance.CustomProperties.Keys)) {
            $sv = [string]$Instance.CustomProperties[$k]
            if ($sv -and -not $seenValues.ContainsKey($sv)) { $seenValues[$sv] = $true; [void]$values.Add($sv) }
        }
    }
    $cpvProp = $Instance.PSObject.Properties['CustomPropertyValues']
    $cpvList = if ($Instance -is [System.Collections.IDictionary] -and $Instance.Contains('CustomPropertyValues')) { $Instance['CustomPropertyValues'] } elseif ($cpvProp) { $cpvProp.Value } else { @() }
    foreach ($sv in @($cpvList)) {
        $s = [string]$sv
        if ($s -and -not $seenValues.ContainsKey($s)) { $seenValues[$s] = $true; [void]$values.Add($s) }
    }
    foreach ($v in @($values)) {
        foreach ($pfx in @($Indicators.customPropertyPrefixes)) {
            if ($v -and $v.StartsWith([string]$pfx, [System.StringComparison]::OrdinalIgnoreCase)) {
                Add-W 'High' 'ExploitedTag' ("A launch property is '$v'. The $($Indicators.name) tags each install it pushes with '$pfx<number>'.")
                break
            }
        }
    }

    $relay = [string]$Instance.RelayHost
    if ($relay) {
        if ((Test-ScHostInList $relay $Indicators.relayHosts) -or (@($Indicators.relayIps) -contains $relay.Trim())) {
            Add-W 'High' 'IocRelay' ("Relay $relay is a published relay of the $($Indicators.name).")
        } elseif ($relay -match '^\d{1,3}(\.\d{1,3}){3}$') {
            Add-W 'Review' 'IpRelay' ("Relay $relay is a bare IP address. ScreenConnect Cloud relays are host names (*.screenconnect.com); check who owns this address.")
        } elseif (Test-ScHostInList $relay $Indicators.dynamicDnsSuffixes) {
            Add-W 'Review' 'DynamicDnsRelay' ("Relay $relay is on a free dynamic-DNS domain. Attackers use these; an IT company rarely does.")
        }
    }
    foreach ($c in @($Instance.Connections)) {
        if ($c -and (@($Indicators.relayIps) -contains [string]$c.RemoteAddress)) {
            Add-W 'High' 'IocConnection' ("Live connection to $($c.RemoteAddress):$($c.RemotePort), a published $($Indicators.name) address.")
        }
    }

    if (($Instance -is [System.Collections.IDictionary] -and $Instance['SystemComponent'] -eq 1) -or
        ($Instance.PSObject.Properties['SystemComponent'] -and $Instance.SystemComponent -eq 1)) {
        Add-W 'Review' 'HiddenFromProgramsList' 'An uninstall entry has SystemComponent=1 and is hidden from the programs list.'
    }

    $display = [string]$Instance.ServiceDisplayName
    if (-not $display) { $display = [string]$Instance.ServiceName }
    if ($display -match '(?i)^(Windows|Microsoft)\b') {
        Add-W 'Review' 'SystemLookalikeName' ("The service is called '$display', a Windows-like name. SCKit installed its client as 'Windows Update Agent (...)'.")
    }

    $others = @($AllInstances | Where-Object { $_ -and -not [object]::ReferenceEquals($_, $Instance) -and $_.Key -ne $Instance.Key })
    $running = @($others | Where-Object { [string]$_.ServiceState -eq 'Running' })
    if ($Instance.ServiceName -and [string]$Instance.ServiceState -ne 'Running' -and
        [string]$Instance.ServiceStartMode -match '(?i)^(Manual|Disabled)$' -and $running.Count -gt 0) {
        Add-W 'Review' 'StoppedBesideAnother' ("This client's service is stopped and set to $($Instance.ServiceStartMode) while another ScreenConnect client runs. SCKit stops the customer's own client this way and puts its copy in its place.")
    }
    return @($w.ToArray())
}

function Invoke-ScCampaignCheck {
    <#
        Read-only check for what the campaign leaves behind, and for its
        traces in the event logs (these survive the kit's own cleanup stage).
        Returns Findings (Level High / Review / Info), Checked (what ran) and
        Errors (what could not be checked: never report those as clean).
    #>
    param($Indicators, $Processes, $ServiceInstallEvents, [int]$MaxEvents = 3000, [string]$ToolDir = $PSScriptRoot)
    if (@($Indicators).Count -gt 1) {
        $results = @(foreach ($list in $Indicators) {
            try {
                Invoke-ScCampaignCheck $list $Processes $ServiceInstallEvents $MaxEvents $ToolDir
            } catch {
                [PSCustomObject]@{ Name = $list.name; Errors = @("$($list.name): $($_.Exception.Message)") }
            }
        })
        $seen = @{}
        # Collect the matching campaign names before emitting each port rule once.
        $portHits = @{}
        foreach ($result in $results) {
            foreach ($finding in $result.Findings) {
                if ($finding.Kind -eq 'Port forwarding rule' -and $finding.Level -eq 'High') {
                    $key = "$($finding.Where)|$($finding.Detail)"
                    if (-not $portHits.ContainsKey($key)) { $portHits[$key] = @() }
                    $portHits[$key] += $result.Name
                }
            }
        }
        $combined = @(foreach ($result in $results) {
            foreach ($finding in $result.Findings) {
                # Generic observations are independent of the active campaign.
                if ($finding.Kind -eq 'Port forwarding rule') {
                    $key = "$($finding.Where)|$($finding.Detail)"
                    if ($seen[$key]) { continue }
                    $seen[$key] = $true
                    if ($portHits[$key]) {
                        $finding.Level = 'High'
                        $finding.Detail = "[$($portHits[$key] -join ', ')] $($finding.Detail)"
                    }
                } elseif ($finding.Level -eq 'Info' -or ($finding.Level -eq 'Review' -and $finding.Kind -eq 'sqlite3.exe in a temp folder')) {
                    $key = "$($finding.Kind)|$($finding.Where)|$($finding.TimeUtc)|$($finding.Detail)"
                    if ($seen[$key]) { continue }
                    $seen[$key] = $true
                } else {
                    $finding.Detail = "[$($result.Name)] $($finding.Detail)"
                }
                $finding
            }
        })
        return [PSCustomObject]@{
            Name = $Indicators.name -join ', '; AsOf = $Indicators.asOf -join ', '; Source = $Indicators.Source -join ', '
            Findings = $combined; Checked = @($results.Checked | Sort-Object -Unique); Errors = @($results.Errors | Sort-Object -Unique)
        }
    }
    $findings = New-Object System.Collections.ArrayList
    $errors   = New-Object System.Collections.ArrayList
    $checked  = New-Object System.Collections.ArrayList
    function Add-F {
        param($Level, $Kind, $Where, $Detail, $TimeUtc)
        [void]$findings.Add([PSCustomObject]@{ Level = $Level; Kind = $Kind; Where = [string]$Where; Detail = [string]$Detail; TimeUtc = $TimeUtc })
    }
    function Test-AnyText {
        param([string]$Text, $Needles)
        if (-not $Text) { return $null }
        foreach ($n in @($Needles)) { if ($n -and $Text.IndexOf([string]$n, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { return [string]$n } }
        return $null
    }
    $elevated = $false
    try { $elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { }
    $iocWords = @($Indicators.rogueClientIds) + @($Indicators.relayHosts) + @($Indicators.relayIps) + @($Indicators.taskNames) + @($Indicators.runValueNames)

    $sysDrive = if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }
    $winDir   = if ($env:windir) { $env:windir } else { "$sysDrive\Windows" }
    $profiles = @()
    try { $profiles = @(Get-ChildItem -LiteralPath "$sysDrive\Users" -Directory -Force -ErrorAction Stop | Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) }) } catch { [void]$errors.Add("user profiles: $($_.Exception.Message)") }
    $tempRoots = @(Join-Path $winDir 'Temp') + @($profiles | ForEach-Object { Join-Path $_.FullName 'AppData\Local\Temp' })

    # 1. Scheduled tasks
    try {
        foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) {
            $hit = Test-AnyText ([string]$t.TaskName) $Indicators.taskNames
            if (-not $hit) {
                $acts = (@($t.Actions) | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' | '
                $hit = Test-AnyText $acts (@($Indicators.runValueDataPatterns) + @($Indicators.relayHosts))
            }
            if ($hit) {
                $acts = (@($t.Actions) | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' | '
                Add-F 'High' 'Scheduled task' ("$($t.TaskPath)$($t.TaskName)") ("matches '$hit'; runs: $acts") $null
            }
        }
        [void]$checked.Add('scheduled tasks')
    } catch { [void]$errors.Add("scheduled tasks: $($_.Exception.Message)") }

    # 2. Run keys (machine + every loaded user hive)
    $runKeys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
                 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce')
    try {
        # GetSubKeyNames lists the loaded hives without opening them (Get-ChildItem
        # fails on a hive the caller cannot open, e.g. without admin).
        foreach ($h in @([Microsoft.Win32.Registry]::Users.GetSubKeyNames() | Where-Object { $_ -notlike '*_Classes' })) {
            $runKeys += "Registry::HKEY_USERS\$h\Software\Microsoft\Windows\CurrentVersion\Run"
            $runKeys += "Registry::HKEY_USERS\$h\Software\Microsoft\Windows\CurrentVersion\RunOnce"
        }
    } catch { [void]$errors.Add("user registry hives: $($_.Exception.Message)") }
    $unreadableRunKeys = 0
    foreach ($rk in $runKeys) {
        try { if (-not (Test-Path -LiteralPath $rk)) { continue } } catch { $unreadableRunKeys++; continue }
        try {
            $key = Get-Item -LiteralPath $rk -ErrorAction Stop
            foreach ($name in @($key.GetValueNames())) {
                $data = [string]$key.GetValue($name)
                $hit = $null
                if (@($Indicators.runValueNames) -contains $name) { $hit = $name } else { $hit = Test-AnyText $data $Indicators.runValueDataPatterns }
                if ($hit) { Add-F 'High' 'Run key' ("$rk\$name") ("matches '$hit'; data: $data") $null }
            }
        } catch { $unreadableRunKeys++ }
    }
    if ($unreadableRunKeys -gt 0) { [void]$errors.Add("Run keys: $unreadableRunKeys of $($runKeys.Count) could not be read" + $(if (-not $elevated) { ' (run as administrator to read them)' } else { '' })) }
    [void]$checked.Add('Run keys')

    # 3. Folders, temp leftovers, named files, sqlite3.exe in temp folders
    foreach ($f in @($Indicators.folders)) {
        $p = [Environment]::ExpandEnvironmentVariables([string]$f)
        if (Test-Path -LiteralPath $p) {
            $list = @(Get-ChildItem -LiteralPath $p -Recurse -Force -File -ErrorAction SilentlyContinue | Select-Object -First 25 | ForEach-Object { $_.FullName.Substring($p.Length).TrimStart('\') })
            Add-F 'High' 'Folder' $p ("exists" + $(if ($list.Count) { "; contains: " + ($list -join ', ') } else { '' })) $null
        }
    }
    foreach ($tr in $tempRoots) {
        if (-not (Test-Path -LiteralPath $tr)) { continue }
        foreach ($pat in @($Indicators.tempPatterns)) {
            foreach ($item in @(Get-ChildItem -LiteralPath $tr -Filter $pat -Force -ErrorAction SilentlyContinue)) {
                Add-F 'High' 'Temp leftover' $item.FullName ("modified " + $item.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm:ss') + " UTC") $null
            }
        }
    }
    $nameSet = @{}
    foreach ($n in @($Indicators.fileNames)) { $nameSet[([string]$n).ToLowerInvariant()] = $true }
    $fileRoots = @($tempRoots) + @(Join-Path $sysDrive 'Users\Public') + @($profiles | ForEach-Object { Join-Path $_.FullName 'Downloads' }) + @($env:ProgramData)
    $seenFiles = @{}
    foreach ($root in ($fileRoots | Where-Object { $_ } | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $isTemp = $tempRoots -contains $root
        foreach ($file in @(Get-ChildItem -LiteralPath $root -Recurse -Depth 3 -File -Force -ErrorAction SilentlyContinue)) {
            $leaf = $file.Name.ToLowerInvariant()
            if ($seenFiles.ContainsKey($file.FullName)) { continue }
            if ($nameSet.ContainsKey($leaf)) {
                $seenFiles[$file.FullName] = $true
                Add-F 'High' 'Payload file' $file.FullName ("named like a $($Indicators.name) file; modified " + $file.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm:ss') + " UTC") $null
            } elseif ($leaf -eq 'sqlite3.exe' -and ($isTemp -or $file.FullName -like '*\Users\Public\*')) {
                $seenFiles[$file.FullName] = $true
                Add-F 'Review' 'sqlite3.exe in a temp folder' $file.FullName "SCKit drops sqlite3.exe to read saved browser logins and cookies. Legitimate programs rarely run it from Temp." $null
            }
        }
    }
    [void]$checked.Add('folders and files')

    # 4. Running processes by name
    foreach ($p in @($Processes)) {
        if ($p -and (@($Indicators.processNames) -contains [string]$p.Name)) {
            Add-F 'High' 'Process' ("$($p.Name) (PID $($p.ProcessId))") ([string]$p.ExecutablePath) $null
        }
    }
    [void]$checked.Add('processes')

    # 5. Port forwarding (netsh interface portproxy). The on-prem wave added
    #    127.0.0.1:88 -> 185.241.211.197:80. Any rule is unusual on a workstation.
    $ppRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\PortProxy'
    try {
        if (Test-Path -LiteralPath $ppRoot) {
            foreach ($k in @(Get-ChildItem -LiteralPath $ppRoot -Recurse -ErrorAction Stop)) {
                foreach ($name in @($k.GetValueNames())) {
                    $to = [string]$k.GetValue($name)
                    $level = if (Test-AnyText $to (@($Indicators.relayIps) + @($Indicators.relayHosts))) { 'High' } else { 'Review' }
                    Add-F $level 'Port forwarding rule' ($k.PSChildName -replace '^.*PortProxy\\', '') ("listen $name -> connect $to (netsh interface portproxy)") $null
                }
            }
        }
        [void]$checked.Add('port forwarding')
    } catch { [void]$errors.Add("port forwarding: $($_.Exception.Message)") }

    # 6. Hosts file
    $hostsPath = Join-Path $winDir 'System32\drivers\etc\hosts'
    try {
        foreach ($line in @(Get-Content -LiteralPath $hostsPath -ErrorAction Stop)) {
            $t = ([string]$line).Trim()
            if (-not $t -or $t.StartsWith('#')) { continue }
            $hit = Test-AnyText $t (@($Indicators.relayHosts) + @($Indicators.relayIps))
            if ($hit) { Add-F 'High' 'Hosts file' $hostsPath $t $null }
        }
        [void]$checked.Add('hosts file')
    } catch { [void]$errors.Add("hosts file: $($_.Exception.Message)") }

    # 7. DNS cache and live connections
    try {
        foreach ($e in @(Get-DnsClientCache -ErrorAction Stop)) {
            if (Test-ScHostInList ([string]$e.Entry) $Indicators.relayHosts) { Add-F 'High' 'DNS cache' ([string]$e.Entry) ("resolved to " + [string]$e.Data) $null }
        }
        [void]$checked.Add('DNS cache')
    } catch { [void]$errors.Add("DNS cache: $($_.Exception.Message)") }
    try {
        foreach ($c in @(Get-NetTCPConnection -ErrorAction Stop)) {
            if (@($Indicators.relayIps) -contains [string]$c.RemoteAddress) {
                $owner = @($Processes | Where-Object { [int]$_.ProcessId -eq [int]$c.OwningProcess } | Select-Object -First 1)
                $who = if ($owner.Count) { "$($owner[0].Name) (PID $($c.OwningProcess)) $($owner[0].ExecutablePath)" } else { "PID $($c.OwningProcess)" }
                Add-F 'High' 'Live connection' ("$($c.RemoteAddress):$($c.RemotePort)") ("$($c.State) from $who") $null
            }
        }
        [void]$checked.Add('network connections')
    } catch { [void]$errors.Add("network connections: $($_.Exception.Message)") }

    # 8. Event logs. These survive the kit's cleanup stage (Blackpoint).
    foreach ($e in @($ServiceInstallEvents)) {
        $hit = Test-AnyText ([string]$e.Message) (@($iocWords) + @($Indicators.customPropertyPrefixes))
        if ($hit) { Add-F 'High' 'Service installed (System 7045)' 'System log' ("matches '$hit': " + $e.Message) $e.TimeUtc }
    }
    function Read-Events {
        param([hashtable]$Filter, [string]$Label)
        try {
            return @(Get-WinEvent -FilterHashtable $Filter -MaxEvents $MaxEvents -ErrorAction Stop)
        } catch {
            if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') { [void]$errors.Add("${Label}: $($_.Exception.Message)") }
            return @()
        }
    }
    function Get-EventText { param($Ev) try { return (([string]$Ev.Message) -replace '\s+', ' ').Trim() } catch { return '' } }
    foreach ($spec in @(
            @{ Filter = @{ LogName = 'Microsoft-Windows-TaskScheduler/Operational'; Id = 106 }; Label = 'task registered (TaskScheduler 106)' },
            @{ Filter = @{ LogName = 'Security'; Id = 4698 }; Label = 'task created (Security 4698)' })) {
        # Without admin, Windows answers "no events" for the Security log
        # instead of "access denied": that must not read as checked.
        if ($spec.Filter.LogName -eq 'Security' -and -not $elevated) { [void]$errors.Add("$($spec.Label): needs administrator"); continue }
        $errBefore = $errors.Count
        foreach ($ev in @(Read-Events $spec.Filter $spec.Label)) {
            $msg = Get-EventText $ev
            $hit = Test-AnyText $msg (@($Indicators.taskNames) + @($Indicators.runValueDataPatterns))
            if ($hit) { Add-F 'High' $spec.Label $spec.Filter.LogName ("matches '$hit': " + $(if ($msg.Length -gt 400) { $msg.Substring(0, 400) + '...' } else { $msg })) $ev.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') }
        }
        if ($errors.Count -eq $errBefore) { [void]$checked.Add($spec.Label) }
    }
    $errBefore = $errors.Count
    foreach ($ev in @(Read-Events @{ LogName = 'Application'; ProviderName = 'MsiInstaller'; Id = 1033, 11707 } 'installs (MsiInstaller 1033/11707)')) {
        $msg = Get-EventText $ev
        if (-not (Test-AnyText $msg (@($Indicators.installerNames) + @('ScreenConnect')))) { continue }
        $hit = Test-AnyText $msg $iocWords
        $level = if ($hit) { 'High' } else { 'Info' }
        Add-F $level 'ScreenConnect install (MsiInstaller)' 'Application log' ($(if ($hit) { "matches '$hit': " } else { '' }) + $(if ($msg.Length -gt 300) { $msg.Substring(0, 300) + '...' } else { $msg })) $ev.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
    }
    if ($errors.Count -eq $errBefore) { [void]$checked.Add('installs (MsiInstaller 1033/11707)') }
    $errBefore = $errors.Count
    # PowerShell script block logging (4104), when it is on. Blocks that hold
    # an indicator LIST are hunting scripts (this one included), not the kit.
    foreach ($ev in @(Read-Events @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104 } 'PowerShell script blocks (4104)')) {
        # This tool's own scripts get logged too (this run and earlier ones):
        # skip blocks from this process or from a script in this tool's folder.
        try { if ([int]$ev.ProcessId -eq $PID) { continue } } catch { }
        $blockPath = ''
        try { $blockPath = [string]$ev.Properties[4].Value } catch { }
        if ($ToolDir -and $blockPath -and $blockPath.StartsWith($ToolDir, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
        $msg = Get-EventText $ev
        $hit = Test-AnyText $msg $Indicators.scriptStrings
        if (-not $hit) { continue }
        if ($msg -match '(?i)DefaultIndicatorsJson|scriptStrings|RogueThumbprints|IocDomains|RogueClientIds|RogueIDs|Invoke-ScCampaignCheck|Get-ScInstanceWarnings') { continue }
        $level = if (Test-AnyText $msg (@('EadF.php') + @($Indicators.relayHosts) + @($Indicators.relayIps))) { 'High' } else { 'Review' }
        Add-F $level 'PowerShell script block (4104)' 'PowerShell log' ("contains '$hit': " + $(if ($msg.Length -gt 300) { $msg.Substring(0, 300) + '...' } else { $msg })) $ev.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
    }
    if ($errors.Count -eq $errBefore) { [void]$checked.Add('PowerShell script blocks (4104)') }

    return [PSCustomObject]@{
        Name     = [string]$Indicators.name
        AsOf     = [string]$Indicators.asOf
        Source   = [string]$Indicators.Source
        Findings = @($findings.ToArray())
        Checked  = @($checked.ToArray())
        Errors   = @($errors.ToArray())
    }
}

# ---------------------------------------------------------------------------
# ScreenConnect deep module
# ---------------------------------------------------------------------------
function Invoke-ScreenConnectModule {
    param($Services, $Processes, $UninstallEntries, $Events, $Target, [string]$RawDir)

    $instances    = [ordered]@{}   # key -> instance hashtable
    $parseIssues  = New-Object System.Collections.ArrayList
    $rawCopied    = New-Object System.Collections.ArrayList

    function Get-Slot {
        param([string]$Key)
        if (-not $instances.Contains($Key)) {
            $instances[$Key] = [ordered]@{
                Key = $Key; Identifier = $null; InstallDir = $null; EvidenceDir = $null
                AdditionalDirs = @()
                Renamed = $false
                Sources = New-Object System.Collections.ArrayList
                ServiceName = $null; ServiceDisplayName = $null; ServiceState = $null
                ServiceStartMode = $null; ServiceAccount = $null; ServiceImagePath = $null
                ParamBlob = $null; ParamBlobSource = $null
                RelayHost = $null; RelayPort = $null; SessionType = $null; Role = $null
                SessionId = $null; ServerPublicKey = $null; ServerKeyFingerprint = $null
                CustomProperties     = [ordered]@{}
                CustomPropertyValues = @()
                UnknownParams        = [ordered]@{}
                AllParams            = [ordered]@{}
                MainExe = $null; File = $null
                InstallDirCreatedUtc = $null
                ConfigFiles = New-Object System.Collections.ArrayList
                UninstallDisplayName = $null; UninstallString = $null
                QuietUninstallString = $null; UninstallRegistryKey = $null
                InstallDate = $null; Publisher = $null; DisplayVersion = $null
                Processes   = New-Object System.Collections.ArrayList
                Connections = @()
                ServiceInstallEvents = New-Object System.Collections.ArrayList
            }
        }
        return $instances[$Key]
    }

    function Test-ScSafeEvidenceDir {
        # Reject non-local/UNC paths and shared system/temp/user/profile roots
        # so Step 5 never sweeps unrelated .config files.
        param([string]$Dir)
        if ([string]::IsNullOrWhiteSpace($Dir)) { return $false }
        if ($Dir -notmatch '^[A-Za-z]:\\') { return $false }
        try { $norm = [System.IO.Path]::GetFullPath($Dir).TrimEnd('\', '/') } catch { return $false }
        if ($norm -match '^[A-Za-z]:$') { return $false }
        $winDir = if ($env:SystemRoot) { $env:SystemRoot.TrimEnd('\', '/') } else { 'C:\Windows' }
        $sysDrive = if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }
        $blocked = @(
            $winDir,
            (Join-Path $winDir 'System32'),
            (Join-Path $winDir 'SysWOW64'),
            (Join-Path $winDir 'Temp'),
            (Join-Path $winDir 'SystemTemp'),
            (Join-Path $sysDrive 'Users'),
            ([string]$env:ProgramData).TrimEnd('\', '/'),
            ([string]$env:ProgramFiles).TrimEnd('\', '/'),
            ([string]${env:ProgramFiles(x86)}).TrimEnd('\', '/'),
            ([string]$env:PUBLIC).TrimEnd('\', '/')
        ) | Where-Object { $_ }
        foreach ($b in $blocked) {
            if ($norm -ieq $b) { return $false }
        }
        if ($norm -match '(?i)\\AppData(\\(Local|Roaming)(\\Temp)?)?$') { return $false }
        if ($norm -match '(?i)^[A-Za-z]:\\Users\\[^\\]+(\\(Desktop|Downloads|Documents))?$') { return $false }
        return $true
    }

    function Set-SlotParamBlob {
        param($Slot, [string]$Candidate, [string]$Source)
        if (-not $Candidate) { return }
        $newRank = Get-ScParamBlobRank -Blob $Candidate
        $curRank = Get-ScParamBlobRank -Blob ([string]$Slot.ParamBlob)
        if ($newRank -gt $curRank -or (-not $Slot.ParamBlob)) {
            $Slot.ParamBlob = $Candidate
            $Slot.ParamBlobSource = $Source
        }
    }

    # --- 1. Services -------------------------------------------------------
    Write-Log "  Scanning services..."
    foreach ($svc in $Services) {
        $isSc = (Test-AnyLike $svc.Name $Target.servicePatterns) -or
                (Test-AnyLike $svc.DisplayName $Target.servicePatterns) -or
                ($svc.PathName -and $svc.PathName -match '(?i)ScreenConnect')
        if (-not $isSc) { continue }

        $ident = Get-ScIdentifier $svc.Name
        if (-not $ident) { $ident = Get-ScIdentifier $svc.DisplayName }
        if (-not $ident) { $ident = Get-ScIdentifier $svc.PathName }
        $key = if ($ident) { $ident } else { "svc:$($svc.Name)" }

        $slot = Get-Slot $key
        [void]$slot.Sources.Add("service")
        $slot.Identifier         = $ident
        $slot.ServiceName        = $svc.Name
        $slot.ServiceDisplayName = $svc.DisplayName
        $slot.ServiceState       = $svc.State
        $slot.ServiceStartMode   = $svc.StartMode
        $slot.ServiceAccount     = $svc.StartName
        $slot.ServiceImagePath   = $svc.PathName

        # The service ImagePath is believed to carry the full launch string on
        # many builds - try it first, it is the cheapest source.
        $blob = Find-ScParamBlob $svc.PathName
        if ($blob) { Set-SlotParamBlob -Slot $slot -Candidate $blob -Source "service ImagePath" }

        # Derive the install directory from the ImagePath.
        if ($svc.PathName -and -not $slot.InstallDir) {
            $m = [regex]::Match($svc.PathName, '(?i)"?([a-z]:\\[^"]*?ScreenConnect[^"\\]*)\\([^"\\]+\.exe)')
            if ($m.Success) {
                $slot.InstallDir = $m.Groups[1].Value
                $slot.MainExe    = Join-Path $m.Groups[1].Value $m.Groups[2].Value
            }
        }
    }

    # --- 2. Install directories -------------------------------------------
    Write-Log "  Scanning install directories..."
    foreach ($pattern in $Target.pathPatterns) {
        foreach ($dir in (Get-DirsMatching $pattern)) {
            $ident = Get-ScIdentifier $dir.Name
            $key   = if ($ident) { $ident } else { "dir:$($dir.FullName)" }
            $slot  = Get-Slot $key
            if ($slot.Sources -notcontains "directory") { [void]$slot.Sources.Add("directory") }
            if (-not $slot.Identifier) { $slot.Identifier = $ident }
            if (-not $slot.InstallDir) {
                $slot.InstallDir = $dir.FullName
                $slot.InstallDirCreatedUtc = $dir.CreationTimeUtc.ToString("yyyy-MM-dd HH:mm:ss")
            } elseif ($ident -and $dir.FullName -ine $slot.InstallDir -and $slot.AdditionalDirs -notcontains $dir.FullName) {
                $slot.AdditionalDirs += $dir.FullName
            }
        }
    }

    # --- 3. Uninstall registry entries ------------------------------------
    Write-Log "  Scanning uninstall registry entries..."
    foreach ($u in $UninstallEntries) {
        if (-not (Test-AnyLike $u.DisplayName $Target.uninstallPatterns)) { continue }
        $ident = Get-ScIdentifier $u.DisplayName
        if (-not $ident) { $ident = Get-ScIdentifier $u.InstallLocation }
        $key = if ($ident) { $ident } else { "reg:$($u.KeyName)" }
        $slot = Get-Slot $key
        if ($slot.Sources -notcontains "uninstall-registry") { [void]$slot.Sources.Add("uninstall-registry") }
        if (-not $slot.Identifier) { $slot.Identifier = $ident }
        if (-not $slot.InstallDir -and $u.InstallLocation) { $slot.InstallDir = $u.InstallLocation }
        $slot.UninstallDisplayName = $u.DisplayName
        if ($u.PSObject.Properties['SystemComponent'] -and $u.SystemComponent -eq 1) { $slot['SystemComponent'] = 1 }
        $slot.UninstallString      = $u.UninstallString
        $slot.QuietUninstallString = $u.QuietUninstallString
        $slot.UninstallRegistryKey = $u.RegistryKey
        $slot.InstallDate          = $u.InstallDate
        $slot.Publisher            = $u.Publisher
        $slot.DisplayVersion       = $u.DisplayVersion
    }

    # --- 4. Running processes ---------------------------------------------
    Write-Log "  Scanning running processes..."
    foreach ($p in $Processes) {
        $match = (Test-AnyLike $p.Name $Target.processPatterns) -or
                 ($p.ExecutablePath -and $p.ExecutablePath -match '(?i)ScreenConnect')
        if (-not $match) { continue }
        $ident = Get-ScIdentifier $p.ExecutablePath
        if (-not $ident) { $ident = Get-ScIdentifier $p.CommandLine }
        $key = if ($ident) { $ident } else { "proc:$($p.Name)" }
        $slot = Get-Slot $key
        if ($slot.Sources -notcontains "process") { [void]$slot.Sources.Add("process") }
        if (-not $slot.Identifier) { $slot.Identifier = $ident }
        [void]$slot.Processes.Add([PSCustomObject]@{
            ProcessId       = $p.ProcessId
            ParentProcessId = $p.ParentProcessId
            Name            = $p.Name
            ExecutablePath  = $p.ExecutablePath
            CommandLine     = $p.CommandLine
            StartedUtc      = if ($p.CreationDate) { $p.CreationDate.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss") } else { $null }
        })
        # A command line can also carry the launch string.
        $blob = Find-ScParamBlob $p.CommandLine
        if ($blob) { Set-SlotParamBlob -Slot $slot -Candidate $blob -Source "process CommandLine" }
    }

    # --- 4b. Renamed copies, found by their launch string -----------------
    # Steps 1-4 go by name (service, folder, process, uninstall entry). An
    # intruder can rename all of those. The client still has to be started
    # with its launch string, so every service and process not already
    # matched above is checked for one. Found this way = Renamed. Removal
    # does not take a renamed copy automatically (its name gates refuse it);
    # the report says to remove it by hand.
    Write-Log "  Checking every service and process for a ScreenConnect launch string..."
    $knownServiceNames = @{}
    $knownPids = @{}
    foreach ($known in @($instances.Values)) {
        if ($known.ServiceName) { $knownServiceNames[([string]$known.ServiceName).ToLowerInvariant()] = $true }
        foreach ($kp in @($known.Processes)) { $knownPids[[int]$kp.ProcessId] = $true }
    }
    $renamedByDir = @{}
    foreach ($svc in $Services) {
        if (-not $svc.Name -or $knownServiceNames.ContainsKey(([string]$svc.Name).ToLowerInvariant())) { continue }
        $blob = Test-ScLaunchString $svc.PathName
        if (-not $blob) { continue }
        $slot = Get-Slot ("renamed:svc:" + $svc.Name)
        $slot.Renamed = $true
        if ($slot.Sources -notcontains "launch-string (service)") { [void]$slot.Sources.Add("launch-string (service)") }
        $slot.ServiceName        = $svc.Name
        $slot.ServiceDisplayName = $svc.DisplayName
        $slot.ServiceState       = $svc.State
        $slot.ServiceStartMode   = $svc.StartMode
        $slot.ServiceAccount     = $svc.StartName
        $slot.ServiceImagePath   = $svc.PathName
        $slot.ParamBlob          = $blob
        $slot.ParamBlobSource    = "service ImagePath (renamed copy)"
        $exe = Get-LaunchExePath $svc.PathName
        if ($exe) {
            $slot.MainExe = $exe
            $dir = Split-Path -Parent $exe
            if ($dir) {
                if (Test-ScSafeEvidenceDir $dir) { $slot.EvidenceDir = $dir }
                if (-not $renamedByDir.ContainsKey($dir.ToLowerInvariant())) { $renamedByDir[$dir.ToLowerInvariant()] = $slot }
            }
        }
        Write-Log ("  ! Renamed ScreenConnect copy: service '{0}' carries a launch string" -f $svc.Name) "Yellow"
    }
    foreach ($p in $Processes) {
        if ($knownPids.ContainsKey([int]$p.ProcessId)) { continue }
        $blob = Test-ScLaunchString $p.CommandLine
        if (-not $blob) { continue }
        $exe = if ($p.ExecutablePath) { [string]$p.ExecutablePath } else { Get-LaunchExePath $p.CommandLine }
        $dir = if ($exe) { Split-Path -Parent $exe } else { $null }
        $slot = $null
        if ($dir -and $renamedByDir.ContainsKey($dir.ToLowerInvariant())) {
            $slot = $renamedByDir[$dir.ToLowerInvariant()]
        } else {
            $procKey = if ($dir) { $dir } else { [string]$p.Name }
            $slot = Get-Slot ("renamed:proc:" + $procKey)
            $slot.Renamed = $true
            if ($exe -and -not $slot.MainExe) { $slot.MainExe = $exe }
            if ($dir) {
                if ((Test-ScSafeEvidenceDir $dir) -and -not $slot.EvidenceDir) { $slot.EvidenceDir = $dir }
                $renamedByDir[$dir.ToLowerInvariant()] = $slot
            }
            Write-Log ("  ! Renamed ScreenConnect copy: process '{0}' (PID {1}) carries a launch string" -f $p.Name, $p.ProcessId) "Yellow"
        }
        if ($slot.Sources -notcontains "launch-string (process)") { [void]$slot.Sources.Add("launch-string (process)") }
        [void]$slot.Processes.Add([PSCustomObject]@{
            ProcessId       = $p.ProcessId
            ParentProcessId = $p.ParentProcessId
            Name            = $p.Name
            ExecutablePath  = $p.ExecutablePath
            CommandLine     = $p.CommandLine
            StartedUtc      = if ($p.CreationDate) { $p.CreationDate.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss") } else { $null }
        })
        if (-not $slot.ParamBlob) { $slot.ParamBlob = $blob; $slot.ParamBlobSource = "process CommandLine (renamed copy)" }
    }
    foreach ($renamedSlot in @($instances.Values | Where-Object { $_.Renamed })) {
        if ($renamedSlot.MainExe -and -not $renamedSlot.File) { $renamedSlot.File = Get-FileFacts $renamedSlot.MainExe }
    }

    # --- 5. Config files + raw evidence -----------------------------------
    Write-Log "  Reading client config files..."
    foreach ($key in @($instances.Keys)) {
        $slot = $instances[$key]
        $configDir = if ($slot.InstallDir) { $slot.InstallDir } elseif ($slot.EvidenceDir -and (Test-ScSafeEvidenceDir $slot.EvidenceDir)) { $slot.EvidenceDir } else { $null }
        $roots = @(@($configDir) + $slot.AdditionalDirs | Where-Object {
            if ($_) {
                $item = Get-Item -LiteralPath $_ -Force -ErrorAction SilentlyContinue
                $item -and $item.PSIsContainer -and -not ([int]$item.Attributes -band 0x441400)
            }
        })
        if (-not $roots.Count) { continue }

        if (-not $slot.MainExe -and $slot.InstallDir -and $roots -contains $slot.InstallDir) {
            $exe = Get-ChildItem -LiteralPath $slot.InstallDir -Filter "*.exe" -ErrorAction SilentlyContinue |
                   Where-Object { $_.Name -match '(?i)ClientService' } | Select-Object -First 1
            if (-not $exe) {
                $exe = Get-ChildItem -LiteralPath $slot.InstallDir -Filter "*.exe" -ErrorAction SilentlyContinue |
                       Select-Object -First 1
            }
            if ($exe) { $slot.MainExe = $exe.FullName }
        }

        $rootNumbers = @{}
        foreach ($root in $roots) { $rootNumbers[$root.TrimEnd('\')] = $rootNumbers.Count }
        $allConfigs = @(foreach ($root in $roots) {
            Get-ChildItem -LiteralPath $root -Filter "*.config" -File -ErrorAction SilentlyContinue | Sort-Object Name
        })
        $mainExeConfigLeaf = if ($slot.MainExe) { ([System.IO.Path]::GetFileName([string]$slot.MainExe) + '.config') } else { '' }
        # Keep executable and user settings ahead of unrelated files across both roots.
        $configs = @(
            $allConfigs | Where-Object { $_.Name -ieq $mainExeConfigLeaf }
            $allConfigs | Where-Object { $_.Name -ieq 'user.config' -and $_.Name -ine $mainExeConfigLeaf }
            $allConfigs | Where-Object { $_.Name -ine $mainExeConfigLeaf -and $_.Name -ine 'user.config' }
        ) | Select-Object -First 20
        $skippedConfigs = [Math]::Max(0, $allConfigs.Count - 20)
        $remainingBytes = 1MB
        foreach ($cfg in $configs) {
            if (([int]$cfg.Attributes -band [int][System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
            if (([int]$cfg.Attributes -band 0x441000) -ne 0) { continue }
            if ($cfg.Length -gt $remainingBytes) { $skippedConfigs++; continue }
            $remainingBytes -= $cfg.Length
            $text = $null
            try { $text = Get-Content -LiteralPath $cfg.FullName -Raw -ErrorAction Stop } catch { }
            # For renamed copies, only collect executable-specific config or
            # configs independently verified to reference ScreenConnect / launch blob.
            if ($slot.Renamed) {
                $isExeCfg = ($mainExeConfigLeaf -and $cfg.Name -ieq $mainExeConfigLeaf)
                $hasScRef = ($text -and ($text -match '(?i)ScreenConnect' -or (Test-ScLaunchString -Text $text)))
                if (-not $isExeCfg -and -not $hasScRef) { continue }
            }
            [void]$slot.ConfigFiles.Add([PSCustomObject]@{
                Name        = $cfg.Name
                Path        = $cfg.FullName
                SizeBytes   = $cfg.Length
                ModifiedUtc = $cfg.LastWriteTimeUtc.ToString("yyyy-MM-dd HH:mm:ss")
            })

            # ALWAYS keep a verbatim copy - this is what lets us fix the
            # parser from real output instead of guessing again.
            if ($RawDir) {
                $prefix = $slot.Key -replace '[^A-Za-z0-9_.-]', '_'
                $folder = $cfg.DirectoryName.TrimEnd('\')
                if ($folder -ine ([string]$configDir).TrimEnd('\')) {
                    $prefix += '__dir' + $rootNumbers[$folder]
                }
                $safe = "{0}__{1}" -f $prefix, $cfg.Name
                $dest = Join-Path $RawDir $safe
                try {
                    Copy-Item -LiteralPath $cfg.FullName -Destination $dest -Force -ErrorAction Stop
                    [void]$rawCopied.Add($dest)
                } catch { }
            }

            if ($text) {
                $blob = Find-ScParamBlob $text
                if ($blob) { Set-SlotParamBlob -Slot $slot -Candidate $blob -Source "config file: $($cfg.Name)" }
            }
        }
        if ($skippedConfigs) {
            [void]$parseIssues.Add([PSCustomObject]@{
                Key = $slot.Key; Identifier = $slot.Identifier; InstallDir = $slot.InstallDir
                Issue = "Shared config limit (20 files, 1 MB) skipped $skippedConfigs file(s)"
            })
        }

        # A readable secondary directory must not unlock a skipped primary.
        if ($roots -notcontains $configDir) { continue }
        if ($slot.MainExe -and -not $slot.File) { $slot.File = Get-FileFacts $slot.MainExe }

        if ($slot.InstallDir -and -not $slot.InstallDirCreatedUtc) {
            try {
                $slot.InstallDirCreatedUtc = (Get-Item -LiteralPath $slot.InstallDir).CreationTimeUtc.ToString("yyyy-MM-dd HH:mm:ss")
            } catch { }
        }
    }

    # Removal stringifies File as path evidence. Keep review metadata out of it.
    foreach ($slot in $instances.Values) {
        if (-not $slot.File) { continue }
        $slot.SignatureDetails = [ordered]@{}
        foreach ($field in 'SignatureStatusMessage','SignerThumbprint','SignerIssuer','SignerNotBeforeUtc','SignerNotAfterUtc') {
            $slot.SignatureDetails[$field] = $slot.File[$field]
            $slot.File.Remove($field)
        }
    }

    # --- 6. Parse the blob -------------------------------------------------
    foreach ($key in @($instances.Keys)) {
        $slot = $instances[$key]
        if (-not $slot.ParamBlob) {
            [void]$parseIssues.Add([PSCustomObject]@{
                Key              = $slot.Key
                Identifier       = $slot.Identifier
                InstallDir       = $slot.InstallDir
                Issue            = "No launch-parameter blob found in service ImagePath, command line, or any .config file"
                ServiceImagePath = $slot.ServiceImagePath
                ConfigFilesSeen  = @($slot.ConfigFiles | ForEach-Object { $_.Name })
            })
            continue
        }

        $params = ConvertFrom-ScParamBlob $slot.ParamBlob
        $slot.AllParams = $params
        $pairs = @(Get-ScParameterPair -Blob $slot.ParamBlob)
        $cValues = New-Object System.Collections.ArrayList
        $cPos = 0
        foreach ($pair in $pairs) {
            $lk = $pair.Key.ToLowerInvariant()
            if ($lk -eq 'c') {
                $cPos++
                if (-not [string]::IsNullOrEmpty([string]$pair.Value)) {
                    [void]$cValues.Add([string]$pair.Value)
                    $cname = "Custom$cPos"
                    if (-not $slot.CustomProperties.Contains($cname)) { $slot.CustomProperties[$cname] = $pair.Value }
                }
            }
        }
        foreach ($k in $params.Keys) {
            $lk = $k.ToLower()
            if ($lk -eq 'c') { continue }
            if ($ScKnownKeys.ContainsKey($lk)) {
                $friendly = $ScKnownKeys[$lk]
                if ($friendly -like 'Custom*') {
                    $slot.CustomProperties[$friendly] = $params[$k]
                    if (-not [string]::IsNullOrEmpty([string]$params[$k]) -and $cValues -notcontains [string]$params[$k]) {
                        [void]$cValues.Add([string]$params[$k])
                    }
                } else {
                    $slot[$friendly] = $params[$k]
                }
            } else {
                $slot.UnknownParams[$k] = $params[$k]
            }
        }
        $slot.CustomPropertyValues = @($cValues.ToArray())

        if ($slot.ServerPublicKey) {
            $fp = Get-Sha256Hex $slot.ServerPublicKey
            if ($fp) { $slot.ServerKeyFingerprint = $fp.Substring(0, 16) }
        }

        if (-not $slot.RelayHost) {
            [void]$parseIssues.Add([PSCustomObject]@{
                Key              = $slot.Key
                Identifier       = $slot.Identifier
                InstallDir       = $slot.InstallDir
                Issue            = "Blob found and parsed but no relay host - the key map is probably wrong for this build"
                ParamBlob        = $slot.ParamBlob
                KeysSeen         = @($params.Keys)
            })
        }
    }

    # --- 7. Connections + install events ----------------------------------
    # Query the system TCP table once per module invocation, not once per
    # instance. Keep this inventory local so a later scan gets fresh evidence.
    $allPids = @($instances.Values | ForEach-Object { $_.Processes } | ForEach-Object { [int]$_.ProcessId })
    $connectionsByPid = @{}
    foreach ($connection in @(Get-ConnectionsForPids $allPids)) {
        $processKey = [int]$connection.OwningProcess
        if (-not $connectionsByPid.ContainsKey($processKey)) {
            $connectionsByPid[$processKey] = New-Object System.Collections.ArrayList
        }
        [void]$connectionsByPid[$processKey].Add($connection)
    }
    $eventList = @($Events)
    $linkedEventIndices = @{}
    foreach ($key in @($instances.Keys)) {
        $slot = $instances[$key]
        $pids = @($slot.Processes | ForEach-Object { [int]$_.ProcessId } | Select-Object -Unique)
        $slot.Connections = @($pids | ForEach-Object {
            if ($connectionsByPid.ContainsKey($_)) { $connectionsByPid[$_] }
        })
        for ($ei = 0; $ei -lt $eventList.Count; $ei++) {
            $e = $eventList[$ei]
            $evSvcName = if ($e.PSObject.Properties['ServiceName']) { [string]$e.ServiceName } else { '' }
            $evImgPath = if ($e.PSObject.Properties['ImagePath']) { [string]$e.ImagePath } else { '' }
            $evMsg     = if ($e.PSObject.Properties['Message']) { [string]$e.Message } else { '' }
            $hit = $false
            if ($evSvcName -and (($slot.ServiceName -and $evSvcName -ieq [string]$slot.ServiceName) -or ($slot.ServiceDisplayName -and $evSvcName -ieq [string]$slot.ServiceDisplayName))) {
                $hit = $true
            } elseif ($evMsg -match '(?i)ScreenConnect' -or $evImgPath -match '(?i)ScreenConnect') {
                if ($slot.Identifier -and ($evMsg -match [regex]::Escape($slot.Identifier) -or $evSvcName -match [regex]::Escape($slot.Identifier) -or $evImgPath -match [regex]::Escape($slot.Identifier))) { $hit = $true }
                elseif (-not $slot.Identifier -and $slot.ServiceName -and $evMsg -match [regex]::Escape($slot.ServiceName)) { $hit = $true }
            } elseif ($slot.Renamed -and (($slot.ServiceName -and $evMsg -match ('(?i)Service Name:\s*' + [regex]::Escape([string]$slot.ServiceName) + '\s+Service File Name')) -or ($slot.ServiceDisplayName -and $evMsg -match ('(?i)Service Name:\s*' + [regex]::Escape([string]$slot.ServiceDisplayName) + '\s+Service File Name')))) {
                $hit = $true
            }
            if ($hit) {
                [void]$slot.ServiceInstallEvents.Add($e)
                $linkedEventIndices[$ei] = $true
            }
        }
    }

    # --- 8. Historical instances from 7045 not present on disk ------------
    $historical = New-Object System.Collections.ArrayList
    # A renamed copy's install event does not say ScreenConnect, but its
    # service file name carries the launch string (SCKit installed one as
    # "Windows Update Agent (<id>)"), so those events count too.
    $liveServiceNames = @($instances.Values | ForEach-Object { @($_.ServiceName, $_.ServiceDisplayName) } | Where-Object { $_ } | Select-Object -Unique)
    for ($ei = 0; $ei -lt $eventList.Count; $ei++) {
        if ($linkedEventIndices.ContainsKey($ei)) { continue }
        $e = $eventList[$ei]
        $evSvcName = if ($e.PSObject.Properties['ServiceName']) { [string]$e.ServiceName } else { '' }
        $evImgPath = if ($e.PSObject.Properties['ImagePath']) { [string]$e.ImagePath } else { '' }
        $evMsg     = if ($e.PSObject.Properties['Message']) { [string]$e.Message } else { '' }
        $evText    = if ($evImgPath) { "$evSvcName $evImgPath $evMsg" } else { $evMsg }
        $renamedEvent = $false
        if ($evText -notmatch '(?i)ScreenConnect') {
            if (-not (Test-ScLaunchString $evImgPath) -and -not (Test-ScLaunchString $evMsg)) { continue }
            $renamedEvent = $true
        }
        $ident = Get-ScIdentifier $evSvcName
        if (-not $ident) { $ident = Get-ScIdentifier $evImgPath }
        if (-not $ident) { $ident = Get-ScIdentifier $evMsg }
        if (-not $ident) { $ident = @(Get-ScHexIds @($evSvcName, $evImgPath, $evMsg)) | Select-Object -First 1 }
        if ($ident -and $instances.Contains($ident)) { continue }
        $liveMatch = $false
        foreach ($sn in $liveServiceNames) {
            if (($evSvcName -and $evSvcName -ieq [string]$sn) -or ($evMsg -match ('(?i)Service Name:\s*' + [regex]::Escape([string]$sn) + '\s+Service File Name'))) { $liveMatch = $true; break }
        }
        if ($liveMatch) { continue }
        [void]$historical.Add([PSCustomObject]@{
            TimeUtc     = $e.TimeUtc
            RecordId    = if ($e.PSObject.Properties['RecordId']) { $e.RecordId } else { $null }
            ServiceName = $evSvcName
            ImagePath   = $evImgPath
            Renamed     = $renamedEvent
            Identifier  = $ident
            Message     = $evMsg
            Note        = $(if ($renamedEvent) { "RENAMED copy: a service carrying a ScreenConnect launch string was installed under another name, and is not present now" } else { "Service install event with no matching live install - possible removed or reinstalled instance" })
        })
    }

    # --- 9. Installer files left in user folders --------------------------
    # A downloaded or e-mailed ScreenConnect installer in someone's Downloads,
    # Desktop, Documents or Temp folder can put the client straight back.
    # Removal quarantines these together with the installed instances.
    Write-Log "  Scanning user folders for ScreenConnect installer files..."
    $installerFiles = @()
    $installerReview = New-Object System.Collections.ArrayList
    try {
        $scanRoots = @(Get-ScInstallerScanRoots)
        Write-Log ("    folders checked: {0}" -f $scanRoots.Count)
        $installerFiles = @(Find-ScInstallerFiles -Roots $scanRoots -ReviewFindings $installerReview)
        if (Get-Command Get-ScZoneIdentifier -ErrorAction SilentlyContinue) {
            foreach ($inf in $installerFiles) {
                $zi = Get-ScZoneIdentifier -Path $inf.Path
                $inf | Add-Member -NotePropertyName ZoneId -NotePropertyValue $zi.ZoneId -Force
                $inf | Add-Member -NotePropertyName HostUrl -NotePropertyValue $zi.HostUrl -Force
                $inf | Add-Member -NotePropertyName ReferrerUrl -NotePropertyValue $zi.ReferrerUrl -Force
            }
        }
    } catch {
        Write-Log "  ! Installer-file scan failed: $($_.Exception.Message)" "Yellow"
    }

    return [PSCustomObject]@{
        Instances               = @($instances.Keys | ForEach-Object { $instances[$_] })
        InstallerFiles          = $installerFiles
        InstallerReviewFindings = @($installerReview.ToArray())
        ParseIssues             = $parseIssues.ToArray()
        Historical              = $historical.ToArray()
        RawFilesSaved           = $rawCopied.ToArray()
    }
}

# ---------------------------------------------------------------------------
# Generic presence-only module (every non-deep target)
# ---------------------------------------------------------------------------
function Invoke-GenericModule {
    param($Services, $Processes, $UninstallEntries, $Target)

    $hits = New-Object System.Collections.ArrayList

    foreach ($svc in $Services) {
        if ((Test-AnyLike $svc.Name $Target.servicePatterns) -or (Test-AnyLike $svc.DisplayName $Target.servicePatterns)) {
            [void]$hits.Add([PSCustomObject]@{
                Kind = "service"; Name = $svc.Name; Detail = $svc.DisplayName
                Path = $svc.PathName; State = $svc.State; StartMode = $svc.StartMode
            })
        }
    }
    foreach ($p in $Processes) {
        if (Test-AnyLike $p.Name $Target.processPatterns) {
            [void]$hits.Add([PSCustomObject]@{
                Kind = "process"; Name = $p.Name; Detail = "PID $($p.ProcessId)"
                Path = $p.ExecutablePath; State = $null; StartMode = $null
            })
        }
    }
    foreach ($pattern in $Target.pathPatterns) {
        foreach ($d in (Get-DirsMatching $pattern)) {
            [void]$hits.Add([PSCustomObject]@{
                Kind = "directory"; Name = $d.Name
                Detail = "created " + $d.CreationTimeUtc.ToString("yyyy-MM-dd HH:mm:ss") + "Z"
                Path = $d.FullName; State = $null; StartMode = $null
            })
        }
    }
    foreach ($u in $UninstallEntries) {
        if (Test-AnyLike $u.DisplayName $Target.uninstallPatterns) {
            [void]$hits.Add([PSCustomObject]@{
                Kind = "installed-program"; Name = $u.DisplayName; Detail = $u.Publisher
                Path = $u.InstallLocation; State = $null; StartMode = $null
            })
        }
    }

    return $hits.ToArray()
}

# ---------------------------------------------------------------------------
# Hidden or disguised remote-management agents (review-only, every run)
#
# Real case 2026-12-20: a ManageEngine Endpoint Central MSP agent, installed
# with a fake "PassFab Android Unlock" download, ran as a service named
# "EdgeWebView" from "Program Files (x86)\EdgeWebView\UEMS_Agent" and reported
# to endpoint.microcoft.co. Product-name patterns cannot see that, so these
# checks look at what a service runs, where it runs from and where it reports
# to. Nothing here is ever removed automatically.
# ---------------------------------------------------------------------------

# Brands a lookalike server name imitates. Exact = the brand's own name on a
# domain it does not own also counts (only for brands whose domains are listed).
$script:LookalikeBrands = @(
    @{ Brand = 'microsoft';    Exact = $true;  Owned = @('microsoft.com','microsoftonline.com','windows.com','windows.net','live.com','office.com','office365.com','azure.com','msn.com','bing.com','outlook.com','sharepoint.com','onedrive.com','skype.com','xbox.com','msft.net','microsoft.net','azureedge.net','msedge.net') }
    @{ Brand = 'office365';    Exact = $false; Owned = @('office365.com') }
    @{ Brand = 'onedrive';     Exact = $false; Owned = @('onedrive.com','live.com') }
    @{ Brand = 'outlook';      Exact = $false; Owned = @('outlook.com','office.com','live.com') }
    @{ Brand = 'windows';      Exact = $false; Owned = @('windows.com','windows.net','microsoft.com') }
    @{ Brand = 'google';       Exact = $false; Owned = @('google.com','googleapis.com','gstatic.com') }
    @{ Brand = 'paypal';       Exact = $false; Owned = @('paypal.com') }
    @{ Brand = 'manageengine'; Exact = $false; Owned = @('manageengine.com','manageengine.eu','manageengine.in','manageengine.com.au','manageengine.cn','manageengine.jp','manageengine.ca','manageengine.uk','manageengine.sa','zoho.com') }
)

# Signers of remote-management products. A Microsoft-looking service signed by
# one of these is an RMM agent hiding behind a Microsoft name.
$script:RmmSignerPattern = '(?i)Zoho Corporation|ManageEngine|ConnectWise|ScreenConnect|AnyDesk|TeamViewer|Splashtop|Atera|N-able|SolarWinds MSP|NinjaRMM|NinjaOne|Kaseya|LogMeIn|GoTo Technologies|Datto|Pulseway|MMSOFT|Action1|Level Software|Tactical|MeshCentral|RustDesk|Remote Utilities|NetSupport|DWSERVICE|Syncro|SimpleHelp'

# Words that make a service name or folder look like it is part of Windows.
$script:MicrosoftLookalikePattern = '(?i)(^|[^a-z])(microsoft|ms ?edge|edge ?web ?view|edge ?update|webview2|onedrive|windows ?defender|windows ?update|windows ?security|msmpeng|svchost)'

function Get-EditDistance {
    # Levenshtein distance between two short strings.
    param([string]$A, [string]$B)
    $a = [string]$A; $b = [string]$B
    if ($a.Length -eq 0) { return $b.Length }
    if ($b.Length -eq 0) { return $a.Length }
    $prev = New-Object int[] ($b.Length + 1)
    $cur  = New-Object int[] ($b.Length + 1)
    for ($j = 0; $j -le $b.Length; $j++) { $prev[$j] = $j }
    for ($i = 1; $i -le $a.Length; $i++) {
        $cur[0] = $i
        for ($j = 1; $j -le $b.Length; $j++) {
            $cost = if ($a[$i - 1] -eq $b[$j - 1]) { 0 } else { 1 }
            $cur[$j] = [Math]::Min([Math]::Min($prev[$j] + 1, $cur[$j - 1] + 1), $prev[$j - 1] + $cost)
        }
        $tmp = $prev; $prev = $cur; $cur = $tmp
    }
    return $prev[$b.Length]
}

function Get-LookalikeHostReason {
    # Returns why a host name imitates a well-known brand ("microcoft.co" for
    # Microsoft), or $null. IP addresses and single-label names are not judged.
    param([string]$HostName)
    if ([string]::IsNullOrWhiteSpace($HostName)) { return $null }
    $h = $HostName.Trim().TrimEnd('.').ToLowerInvariant()
    if ($h -match '^\d{1,3}(\.\d{1,3}){3}$' -or $h.Contains(':')) { return $null }
    $labels = @($h -split '\.' | Where-Object { $_ })
    if ($labels.Count -lt 2) { return $null }
    foreach ($b in $script:LookalikeBrands) {
        $owned = $false
        foreach ($d in @($b.Owned)) { if ($h -eq $d -or $h.EndsWith('.' + $d)) { $owned = $true; break } }
        if ($owned) { continue }
        $brand = [string]$b.Brand
        foreach ($label in $labels) {
            foreach ($part in @($label -split '-')) {
                if ($part.Length -lt 4) { continue }
                if ($part -eq $brand) {
                    if ($b.Exact) { return ("uses the name '" + $brand + "' on " + $h + ", which is not a " + $brand + " domain") }
                    continue
                }
                $norm = $part.Replace('rn', 'm').Replace('vv', 'w').Replace('0', 'o').Replace('1', 'l')
                if ($norm -eq $brand) { return ("'" + $part + "' imitates '" + $brand + "' (look-alike letters)") }
                $limit = if ($brand.Length -ge 8) { 2 } else { 1 }
                if ($brand.Length -ge 6 -and [Math]::Abs($part.Length - $brand.Length) -le $limit) {
                    $dist = Get-EditDistance $part $brand
                    if ($dist -ge 1 -and $dist -le $limit) { return ("'" + $part + "' is " + $dist + " letter(s) off '" + $brand + "'") }
                }
            }
        }
    }
    return $null
}

function Test-MicrosoftInstallLocation {
    # True when a path is in a place Windows or Microsoft products install to.
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $p = $Path.Trim().TrimEnd('\')
    $roots = New-Object System.Collections.ArrayList
    $win = if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }
    [void]$roots.Add($win)
    foreach ($pf in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432) | Where-Object { $_ } | Select-Object -Unique) {
        [void]$roots.Add((Join-Path $pf 'Microsoft*'))
        [void]$roots.Add((Join-Path $pf 'Windows *'))
        [void]$roots.Add((Join-Path $pf 'Common Files\Microsoft Shared'))
        [void]$roots.Add((Join-Path $pf 'WindowsApps\Microsoft.*'))
    }
    $pd = if ($env:ProgramData) { $env:ProgramData } else { 'C:\ProgramData' }
    [void]$roots.Add((Join-Path $pd 'Microsoft'))
    foreach ($r in $roots) {
        if ($p -like $r -or $p -like ($r + '\*')) { return $true }
    }
    return $false
}

function Get-MicrosoftLookalikeParts {
    # The parts of a service (name, display name, description, folders outside
    # Microsoft locations) that look like Windows/Microsoft. Empty when none.
    param($Service, [string]$ExePath)
    $parts = New-Object System.Collections.ArrayList
    foreach ($field in @(@('Name', 'name'), @('DisplayName', 'display name'), @('Description', 'description'))) {
        $v = [string]$Service.($field[0])
        if ($v -and $v -match $script:MicrosoftLookalikePattern) { [void]$parts.Add(("service " + $field[1] + " '" + $v + "'")) }
    }
    if ($ExePath -and -not (Test-MicrosoftInstallLocation $ExePath)) {
        $dir = Split-Path -Parent $ExePath
        foreach ($seg in @($dir -split '\\' | Where-Object { $_ })) {
            if ($seg -match $script:MicrosoftLookalikePattern) { [void]$parts.Add(("folder '" + $seg + "'")); break }
        }
    }
    return @($parts.ToArray())
}

function Test-MicrosoftSigned {
    param($Facts)
    if ($null -eq $Facts) { return $false }
    return ([string]$Facts.SignatureStatus -eq 'Valid' -and [string]$Facts.SignerSubject -match '(?i)O=Microsoft Corporation')
}

function ConvertFrom-UnixSecondsUtc {
    param($Value)
    $n = 0L
    if (-not [long]::TryParse(([string]$Value).Trim(), [ref]$n) -or $n -le 0) { return $null }
    if ($n -gt 100000000000) { $n = [long]($n / 1000) }   # milliseconds
    try { return ([DateTime]'1970-01-01').AddSeconds($n).ToString('yyyy-MM-dd HH:mm:ss') } catch { return $null }
}

function Get-ManageEngineAgentRecord {
    # The Endpoint Central / Desktop Central agent's own record of its server.
    # Keys, tokens and hashes stored beside it are secrets and never read out.
    param([string[]]$Roots = @(
        'HKLM:\SOFTWARE\WOW6432Node\AdventNet\DesktopCentral\DCAgent',
        'HKLM:\SOFTWARE\AdventNet\DesktopCentral\DCAgent'))
    foreach ($root in $Roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $v = @{}
        foreach ($k in @($root, ($root + '\ServerInfo'))) {
            try {
                $props = Get-ItemProperty -LiteralPath $k -ErrorAction Stop
                foreach ($pp in $props.PSObject.Properties) { if ($pp.Name -notlike 'PS*') { $v[$pp.Name] = $pp.Value } }
            } catch { }
        }
        $get = { param($n) if ($v.ContainsKey($n) -and -not [string]::IsNullOrWhiteSpace([string]$v[$n])) { [string]$v[$n] } else { $null } }
        $product = & $get 'DCProductCode'
        return [pscustomobject]@{
            RegistryKey        = $root
            ServerName         = & $get 'DCServerName'
            ServerAddress      = & $get 'DCServerIPAddress'
            ServerAddress2     = & $get 'DCServerSecIPAddress'
            LastServerUsed     = & $get 'DCLastAccessName'
            ServerComputerName = & $get 'DCServerFlatName'
            ServerPort         = $(if (& $get 'DCServerSecurePort') { & $get 'DCServerSecurePort' } else { & $get 'DCServerPort' })
            Protocol           = & $get 'DCServerProtocol'
            ProductCode        = $product
            Edition            = $(if ($product -eq 'DCMSP') { 'MSP edition (one server, many separate customers)' } elseif ($product) { $product } else { $null })
            CustomerName       = & $get 'CustomerName'
            CustomerId         = & $get 'CustomerId'
            AgentServiceName   = & $get 'AgentServiceName'
            InstallDir         = & $get 'DCAgentInstallDir'
            AgentVersion       = & $get 'DCAgentVersion'
            InstalledFrom      = & $get 'MSISourceFile'
            InstallSource      = & $get 'InstallSource'
            InstalledUtc       = ConvertFrom-UnixSecondsUtc (& $get 'DCAgentInstalledTime')
            LastContactUtc     = ConvertFrom-UnixSecondsUtc (& $get 'LastContactTime')
            ServerReachable    = & $get 'IsServerReachable'
        }
    }
    return $null
}

# ManageEngine's standard Endpoint Central / Desktop Central agent MSI product
# code. A renamed agent can keep it even when displayed as "EdgeWebView".
$script:ManageEngineKnownProductCodes = @('{6AD2231F-FF48-4D59-AC26-405AFAE23DB7}')

function Get-ManageEngineAgentRoot {
    # The agent folder (...\UEMS_Agent or ...\DesktopCentral_Agent) a path is in.
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $m = [regex]::Match($Path.Trim().Trim('"'), '(?i)^([A-Za-z]:\\.*?\\(UEMS_Agent|DesktopCentral_Agent))(\\|$)')
    if (-not $m.Success) { return $null }
    return $m.Groups[1].Value
}

function Get-UninstallEntryRows {
    # HKLM uninstall entries (64- and 32-bit views), including hidden ones.
    $rows = New-Object System.Collections.ArrayList
    foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($key in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            $props = $null
            try { $props = Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction Stop } catch { continue }
            $get = { param($n) $pp = $props.PSObject.Properties[$n]; if ($pp) { [string]$pp.Value } else { '' } }
            [void]$rows.Add([pscustomobject]@{
                KeyPath = ($root + '\' + $key.PSChildName); KeyName = [string]$key.PSChildName
                DisplayName = & $get 'DisplayName'; Publisher = & $get 'Publisher'; InstallSource = & $get 'InstallSource'
                UninstallString = & $get 'UninstallString'; ModifyPath = & $get 'ModifyPath'; WindowsInstaller = & $get 'WindowsInstaller'
            })
        }
    }
    return @($rows.ToArray())
}

function Get-ManageEngineProductCodes {
    # Match the same evidence the remover can recheck. Other products can
    # share a publisher or installer directory with the agent.
    param([string[]]$ServiceNames = @(), $Rows = $null)
    if ($null -eq $Rows) { $Rows = @(Get-UninstallEntryRows) }
    $codes = New-Object System.Collections.ArrayList
    $names = @($ServiceNames | Where-Object { $_ })
    foreach ($r in @($Rows)) {
        if ([string]$r.KeyName -notmatch '^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$') { continue }
        $code = ([string]$r.KeyName).ToUpperInvariant()
        $cmd = ([string]$r.UninstallString + ' ' + [string]$r.ModifyPath)
        if ($cmd -notmatch '(?i)msiexec' -or $cmd.ToUpperInvariant().IndexOf($code) -lt 0) { continue }
        $known = $script:ManageEngineKnownProductCodes -contains $code
        $byName = $names -contains [string]$r.DisplayName
        if (($known -or $byName) -and -not $codes.Contains($code)) { [void]$codes.Add($code) }
    }
    return @($codes.ToArray())
}

function Find-DisguisedAgentEvidence {
    # Review-only. Finds (1) a ManageEngine Endpoint Central agent under any
    # service name, with the server it reports to, and (2) any service that
    # looks like part of Windows but runs from somewhere else and is not signed
    # by Microsoft. High = looks like an attacker's (fake Microsoft name,
    # look-alike server, RMM software hiding behind a Microsoft name).
    param($Services, $AgentRecord = $null, [switch]$SkipRegistry, $UninstallRows = $null)
    $findings = New-Object System.Collections.ArrayList
    $errors = New-Object System.Collections.ArrayList
    $removals = New-Object System.Collections.ArrayList
    $record = $AgentRecord
    if (-not $record -and -not $SkipRegistry) {
        try { $record = Get-ManageEngineAgentRecord } catch { [void]$errors.Add('ManageEngine registry: ' + $_.Exception.Message) }
    }

    $meServiceNames = @{}
    $meServices = @(foreach ($s in @($Services)) {
        if ($null -eq $s) { continue }
        $exe = Get-LaunchExePath ([string]$s.PathName)
        $leaf = if ($exe) { Split-Path -Leaf $exe } else { '' }
        $isMe = ($leaf -ieq 'dcagentservice.exe') -or ($exe -and $exe -match '(?i)\\(UEMS_Agent|DesktopCentral_Agent)\\') -or
                ($record -and $record.AgentServiceName -and ([string]$s.Name -ieq [string]$record.AgentServiceName))
        if ($isMe) { $meServiceNames[[string]$s.Name] = $true; [pscustomobject]@{ Service = $s; Exe = $exe } }
    })

    $recordRoot = if ($record -and $record.InstallDir) { Get-ManageEngineAgentRoot ([string]$record.InstallDir) }
    $agentRecordForHost = $record
    if ($record -or $meServices.Count -gt 0) {
        $svcList = @($meServices)
        if ($svcList.Count -eq 0) { $svcList = @([pscustomobject]@{ Service = $null; Exe = $null }) }
        foreach ($ms in $svcList) {
            $reasons = New-Object System.Collections.ArrayList
            $s = $ms.Service; $exe = $ms.Exe
            $record = $agentRecordForHost
            if ($recordRoot -and $exe -and (Get-ManageEngineAgentRoot $exe) -ine $recordRoot) { $record = $null }
            $facts = $null
            if ($exe) { try { $facts = Get-FileFacts $exe } catch { } }
            if ($s) {
                $mimic = @(Get-MicrosoftLookalikeParts -Service $s -ExePath $exe)
                if ($mimic.Count -gt 0) { [void]$reasons.Add('hides behind a Microsoft name: ' + ($mimic -join ', ')) }
            }
            if ($record) {
                foreach ($hn in @($record.ServerName, $record.ServerAddress, $record.LastServerUsed) | Where-Object { $_ } | Select-Object -Unique) {
                    $why = Get-LookalikeHostReason $hn
                    if ($why) { [void]$reasons.Add('server ' + $hn + ': ' + $why); break }
                }
                if ($record.InstallDir -and -not $exe) {
                    $mimicDir = @(Get-MicrosoftLookalikeParts -Service ([pscustomobject]@{ Name = ''; DisplayName = ''; Description = '' }) -ExePath (Join-Path $record.InstallDir 'bin\x.exe'))
                    if ($mimicDir.Count -gt 0) { [void]$reasons.Add('installed in ' + ($mimicDir -join ', ')) }
                }
                if ($record.InstalledFrom -and $record.InstalledFrom -match '(?i)\\Users\\[^\\]+\\(AppData|Downloads|Desktop)\\') {
                    [void]$reasons.Add('installed from a file in a user folder: ' + $record.InstalledFrom)
                }
            }
            $level = if (@($reasons | Where-Object { $_ -notlike 'installed from*' }).Count -gt 0) { 'High' } else { 'Review' }
            [void]$findings.Add([pscustomobject]@{
                Level        = $level
                Kind         = 'ManageEngineAgent'
                Product      = 'ManageEngine Endpoint Central (UEMS / Desktop Central) agent'
                ServiceName  = $(if ($s) { [string]$s.Name } else { $null })
                DisplayName  = $(if ($s) { [string]$s.DisplayName } else { $null })
                Description  = $(if ($s) { [string]$s.Description } else { $null })
                State        = $(if ($s) { [string]$s.State } else { $null })
                StartMode    = $(if ($s) { [string]$s.StartMode } else { $null })
                RunsAs       = $(if ($s) { [string]$s.StartName } else { $null })
                Path         = $exe
                SignatureStatus = $(if ($facts) { $facts.SignatureStatus } else { $null })
                SignerSubject   = $(if ($facts) { $facts.SignerSubject } else { $null })
                Sha256       = $(if ($facts) { $facts.Sha256 } else { $null })
                Server       = $record
                Reasons      = @($reasons.ToArray())
                Advice       = $(if ($level -eq 'High') { 'Treat as an attacker''s remote control. Do not trust this PC: back up the documents, wipe and reinstall Windows, change passwords from a clean device.' } else { 'Remote-management agent with full control of this PC. Confirm with the customer that their own IT (school, employer, filter company) manages it; if nobody does, treat it as an attacker''s.' })
            })
        }
    }

    # A FOUND (High) ManageEngine agent is offered for removal at review: one
    # entry per agent folder. The remover checks everything again before it
    # changes anything. Review-level agents (possibly the customer's own IT)
    # are not offered.
    $highMe = @($findings | Where-Object { $_.Kind -eq 'ManageEngineAgent' -and $_.Level -eq 'High' })
    if ($highMe.Count -gt 0) {
        $roots = New-Object System.Collections.ArrayList
        foreach ($hf in $highMe) {
            $rd = if ($hf.Path) { Get-ManageEngineAgentRoot ([string]$hf.Path) } else { $recordRoot }
            if ($rd -and $roots -notcontains $rd) { [void]$roots.Add($rd) }
        }
        foreach ($rd in @($roots.ToArray())) {
            $record = if ($rd -ieq $recordRoot) { $agentRecordForHost }
            $inDir = @($meServices | Where-Object { $_.Exe -and $_.Exe.StartsWith($rd.TrimEnd([char]92) + '\', [System.StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { [string]$_.Service.Name })
            $codes = @()
            if ((-not $recordRoot -or $record) -and (-not $SkipRegistry -or $null -ne $UninstallRows)) {
                try { $codes = @(Get-ManageEngineProductCodes -ServiceNames $inDir -Rows $UninstallRows) } catch { [void]$errors.Add('ManageEngine uninstall entries: ' + $_.Exception.Message) }
            }
            $why = @($highMe | Where-Object { $_.ServiceName -in $inDir -or (-not $_.Path -and $record) } | ForEach-Object { $_.Reasons } | Where-Object { $_ } | Select-Object -Unique)
            [void]$removals.Add([pscustomobject]@{
                Kind         = 'ManageEngineAgent'
                Product      = 'ManageEngine Endpoint Central agent'
                InstallDir   = $rd
                ServiceNames = @($inDir)
                ProductCodes = @($codes)
                RegistryKey  = $(if ($record) { [string]$record.RegistryKey } else { $null })
                Server       = $(if ($record) { [string]$record.ServerName } else { $null })
                Reason       = ($why -join '; ')
            })
        }
    }

    # Any other service that looks like part of Windows but is not.
    foreach ($s in @($Services)) {
        if ($null -eq $s -or $meServiceNames.ContainsKey([string]$s.Name)) { continue }
        $exe = Get-LaunchExePath ([string]$s.PathName)
        if (-not $exe -or (Test-MicrosoftInstallLocation $exe)) { continue }
        $mimic = @(Get-MicrosoftLookalikeParts -Service $s -ExePath $exe)
        if ($mimic.Count -eq 0) { continue }
        $facts = $null
        try { $facts = Get-FileFacts $exe } catch { }
        if (Test-MicrosoftSigned $facts) { continue }
        $signer = if ($facts) { [string]$facts.SignerSubject } else { '' }
        $status = if ($facts) { [string]$facts.SignatureStatus } else { '' }
        $reasons = New-Object System.Collections.ArrayList
        [void]$reasons.Add('looks like part of Windows: ' + ($mimic -join ', '))
        [void]$reasons.Add('runs from ' + $exe + ', not a Windows or Microsoft folder')
        $isRmm = ($signer -and $signer -match $script:RmmSignerPattern)
        if ($isRmm) { [void]$reasons.Add('signed by a remote-management vendor: ' + $signer) }
        elseif ($status -ne 'Valid') { [void]$reasons.Add('not validly signed (' + $(if ($status) { $status } else { 'no signature read' }) + ')') }
        else { [void]$reasons.Add('signed by ' + $signer + ', not Microsoft') }
        $level = if ($isRmm -or $status -ne 'Valid') { 'High' } else { 'Review' }
        [void]$findings.Add([pscustomobject]@{
            Level        = $level
            Kind         = 'DisguisedService'
            Product      = $(if ($facts -and $facts.ProductName) { [string]$facts.ProductName } else { $null })
            ServiceName  = [string]$s.Name
            DisplayName  = [string]$s.DisplayName
            Description  = [string]$s.Description
            State        = [string]$s.State
            StartMode    = [string]$s.StartMode
            RunsAs       = [string]$s.StartName
            Path         = $exe
            SignatureStatus = $status
            SignerSubject   = $signer
            Sha256       = $(if ($facts) { $facts.Sha256 } else { $null })
            Server       = $null
            Reasons      = @($reasons.ToArray())
            Advice       = 'A service pretending to be part of Windows. Find out what it is before you trust this PC; real Windows services run from the Windows folder and are signed by Microsoft.'
        })
    }

    $coverage = [pscustomobject]@{
        Collector = 'DisguisedAgents'
        Status    = $(if ($errors.Count -gt 0) { 'Partial' } else { 'Complete' })
        ServicesChecked = @($Services).Count
        Error     = $(if ($errors.Count -gt 0) { $errors -join '; ' } else { $null })
    }
    return [pscustomobject]@{ Findings = @($findings.ToArray()); Removals = @($removals.ToArray()); Coverage = $coverage }
}

function Get-LeftoverItems {
    # Folders a remote-access tool left behind with nothing running from them,
    # offered for quarantine at review (the remover checks each one again):
    #   ClickOnceScreenConnect - a ScreenConnect client folder that a support
    #     link downloaded into a user profile (AppData\Local\Apps\2.0);
    #   ToolDataFolder - another tool's data folder directly inside a user
    #     profile's AppData\Roaming or AppData\Local, when that tool has no
    #     service, process or installed program on this PC.
    param($ReviewFindings, $OtherTargets, $Processes)
    $items = New-Object System.Collections.ArrayList
    $seen = @{}
    $running = @(@($Processes) | Where-Object { $_ -and $_.ExecutablePath } | ForEach-Object { [string]$_.ExecutablePath })
    $isRunningFrom = {
        param([string]$Dir)
        foreach ($exe in $running) { if ($exe.StartsWith($Dir.TrimEnd([char]92) + '\', [System.StringComparison]::OrdinalIgnoreCase)) { return $exe } }
        return $null
    }
    $describe = {
        param([string]$Dir)
        $count = 0; $bytes = 0L; $newest = $null
        try {
            foreach ($fi in @(Get-ChildItem -LiteralPath $Dir -Recurse -File -Force -ErrorAction SilentlyContinue | Select-Object -First 5000)) {
                $count++; $bytes += [long]$fi.Length
                if ($null -eq $newest -or $fi.LastWriteTimeUtc -gt $newest) { $newest = $fi.LastWriteTimeUtc }
            }
        } catch { }
        return @{ Files = $count; Bytes = $bytes; NewestUtc = $(if ($newest) { $newest.ToString('yyyy-MM-dd HH:mm:ss') } else { $null }) }
    }

    foreach ($f in @($ReviewFindings)) {
        if ($null -eq $f) { continue }
        if ([string]$f.Kind -ne 'SupportClient' -or [string]$f.Source -ne 'ClickOnce') { continue }
        $p = [string]$f.Path
        if (-not $p -or (Split-Path -Leaf $p) -ine 'ScreenConnect.WindowsClient.exe') { continue }
        $dir = Split-Path -Parent $p
        if ($dir -notmatch '(?i)^[A-Za-z]:\\.+\\AppData\\Local\\Apps\\2\.0\\[^\\]+\\[^\\]+\\scre[^\\]*$') { continue }
        if ($seen.ContainsKey($dir.ToLowerInvariant())) { continue }
        $seen[$dir.ToLowerInvariant()] = $true
        $runExe = & $isRunningFrom $dir
        if ($runExe) { continue }
        $d = & $describe $dir
        [void]$items.Add([pscustomobject]@{
            Kind = 'ClickOnceScreenConnect'; TargetId = 'screenconnect'; Product = 'ScreenConnect ClickOnce client'
            Path = $dir; Owner = [string]$f.Owner; Files = $d.Files; Bytes = $d.Bytes; NewestFileUtc = $d.NewestUtc
            Reason = 'ScreenConnect client downloaded by a support link; not running, nothing starts it with Windows'
        })
    }

    foreach ($t in @($OtherTargets)) {
        if ($null -eq $t) { continue }
        $hits = @($t.Hits)
        if (@($hits | Where-Object { [string]$_.Kind -in @('service', 'process', 'installed-program') }).Count -gt 0) { continue }
        foreach ($h in @($hits | Where-Object { [string]$_.Kind -eq 'directory' })) {
            $dir = ([string]$h.Path).TrimEnd([char]92)
            if ($dir -notmatch '(?i)^[A-Za-z]:\\.+\\AppData\\(Roaming|Local)\\[^\\]+$') { continue }
            if ($seen.ContainsKey($dir.ToLowerInvariant())) { continue }
            $seen[$dir.ToLowerInvariant()] = $true
            if (& $isRunningFrom $dir) { continue }
            $d = & $describe $dir
            [void]$items.Add([pscustomobject]@{
                Kind = 'ToolDataFolder'; TargetId = [string]$t.Id; Product = [string]$t.Name
                Path = $dir; Owner = $(if ($dir -match '(?i)\\Users\\([^\\]+)\\AppData\\') { $Matches[1] } else { $null }); Files = $d.Files; Bytes = $d.Bytes; NewestFileUtc = $d.NewestUtc
                Reason = ([string]$t.Name + ' settings folder; the program is not installed or running')
            })
        }
    }
    return @($items.ToArray())
}

# ---------------------------------------------------------------------------
# Phase 2 (P0) and Phase 3 (P1) additive review-only evidence collectors
#
# Run from the main flow (not inside Invoke-ScreenConnectModule) so existing
# module unit tests stay hermetic. Every finding emitted here is strictly
# review-only and never enters automatic removal or quarantine.
# ---------------------------------------------------------------------------

function Test-ScArtifactText {
    # Generic ScreenConnect / launch-string text check (independent of static
    # campaign IOCs). Returns the matched reason or $null.
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    if (Test-ScLaunchString -Text $Text) { return 'ScreenConnect launch string' }
    if ($Text -match '(?i)ScreenConnect|ConnectWise[ ._-]*Control|UpdateConnect[ ._-]*ClientSetup') { return 'ScreenConnect name reference' }
    return $null
}

function Find-ScBinaryMetadataEvidence {
    <#
        Sweeps unique local executable paths across all services (including
        stopped services and any registry-only services) and running processes
        not already matched as Instances[]. Reads PE FileVersionInfo and checks
        adjacent ScreenConnect.Core.dll / ScreenConnect.Windows.dll; invokes
        Get-AuthenticodeSignature only on hits.
    #>
    param(
        $Services,
        $Processes,
        $Instances,
        $ExtraServices = @(),
        [int]$MaxPaths = 5000,
        [int]$BudgetSeconds = 60,
        [int]$MaxFindings = 200
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $findings = New-Object System.Collections.ArrayList
    $errors = New-Object System.Collections.ArrayList
    $knownPaths = @{}
    foreach ($inst in @($Instances)) {
        if ($inst.MainExe) { $knownPaths[([string]$inst.MainExe).ToLowerInvariant()] = $true }
        if ($inst.File -and $inst.File.Path) { $knownPaths[([string]$inst.File.Path).ToLowerInvariant()] = $true }
        foreach ($p in @($inst.Processes)) {
            if ($p.ExecutablePath) { $knownPaths[([string]$p.ExecutablePath).ToLowerInvariant()] = $true }
        }
    }

    # path (lower) -> @{ Path; Sources; Identities }
    $targets = [ordered]@{}
    $targetState = @{ Truncated = $false }
    function Add-ExeTarget {
        param([string]$ExePath, [string]$Source, [string]$Identity)
        if ([string]::IsNullOrWhiteSpace($ExePath)) { return }
        if ($ExePath -notmatch '^[A-Za-z]:\\') { return }
        $k = $ExePath.ToLowerInvariant()
        if ($knownPaths.ContainsKey($k)) { return }
        if (-not $targets.Contains($k)) {
            if ($targets.Count -ge $MaxPaths) { $targetState.Truncated = $true; return }
            $targets[$k] = @{ Path = $ExePath; Sources = (New-Object System.Collections.ArrayList); Identities = (New-Object System.Collections.ArrayList) }
        }
        if ($targets[$k].Sources -notcontains $Source) { [void]$targets[$k].Sources.Add($Source) }
        if ($Identity -and $targets[$k].Identities -notcontains $Identity) { [void]$targets[$k].Identities.Add($Identity) }
    }

    foreach ($svc in @($Services)) {
        $exe = Get-LaunchExePath -Text ([string]$svc.PathName)
        if ($exe) { Add-ExeTarget -ExePath $exe -Source 'Service' -Identity ([string]$svc.Name) }
    }
    foreach ($svc in @($ExtraServices)) {
        $exe = if ($svc.ExePath) { [string]$svc.ExePath } else { Get-LaunchExePath -Text ([string]$svc.ImagePath) }
        if ($exe) { Add-ExeTarget -ExePath $exe -Source 'RegistryService' -Identity ([string]$svc.Name) }
    }
    foreach ($p in @($Processes)) {
        $exe = if ($p.ExecutablePath) { [string]$p.ExecutablePath } else { Get-LaunchExePath -Text ([string]$p.CommandLine) }
        if ($exe) { Add-ExeTarget -ExePath $exe -Source 'Process' -Identity ("$($p.Name) (PID $($p.ProcessId))") }
    }

    $examined = 0
    $truncated = $targetState.Truncated
    foreach ($k in @($targets.Keys)) {
        if ($sw.Elapsed.TotalSeconds -ge $BudgetSeconds -or $findings.Count -ge $MaxFindings) { $truncated = $true; break }
        $t = $targets[$k]
        $path = $t.Path
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
        $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        if (-not $item) { continue }
        if (-not (Test-ScLocalFileAvailable -Item $item)) { continue }
        $examined++
        $matchedBy = New-Object System.Collections.ArrayList
        $origName = ''; $intName = ''; $prodName = ''; $fileDesc = ''; $company = ''
        try {
            $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($path)
            $origName = [string]$vi.OriginalFilename
            $intName  = [string]$vi.InternalName
            $prodName = [string]$vi.ProductName
            $fileDesc = [string]$vi.FileDescription
            $company  = [string]$vi.CompanyName
        } catch { }
        $scMetaPat = '(?i)ScreenConnect|ConnectWise[ ._-]*Control|Elsinore'
        if ($origName -match $scMetaPat) { [void]$matchedBy.Add('OriginalFilename') }
        if ($intName  -match $scMetaPat) { [void]$matchedBy.Add('InternalName') }
        if ($prodName -match $scMetaPat) { [void]$matchedBy.Add('ProductName') }
        if ($fileDesc -match $scMetaPat) { [void]$matchedBy.Add('FileDescription') }

        $sidecars = New-Object System.Collections.ArrayList
        $dir = Split-Path -Parent $path
        if ($dir) {
            foreach ($dll in @('ScreenConnect.Core.dll', 'ScreenConnect.Windows.dll')) {
                $dllPath = Join-Path $dir $dll
                if (Test-Path -LiteralPath $dllPath -PathType Leaf) { [void]$sidecars.Add($dll) }
            }
        }
        if ($sidecars.Count -gt 0) { [void]$matchedBy.Add('SidecarDll') }
        if ($matchedBy.Count -eq 0) { continue }

        $sigStatus = ''; $signerSubj = ''
        try {
            $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
            $sigStatus = [string]$sig.Status
            if ($sig.SignerCertificate) { $signerSubj = [string]$sig.SignerCertificate.Subject }
        } catch { $sigStatus = 'Unreadable' }

        [void]$findings.Add([PSCustomObject]@{
            Kind            = 'BinaryMetadata'
            Source          = (@($t.Sources) -join ', ')
            Identity        = (@($t.Identities | Select-Object -First 4) -join ', ')
            Path            = $path
            MatchedBy       = @($matchedBy.ToArray())
            Reason          = 'Executable metadata or adjacent ScreenConnect DLL matched an unmatched service/process'
            SignatureStatus = $sigStatus
            SignerSubject   = $signerSubj
            ProductName     = ((@($prodName, $origName, $intName, $company) | Where-Object { $_ }) -join ' | ')
            Sidecars        = @($sidecars.ToArray())
            ModifiedUtc     = $item.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm:ss')
        })
    }
    $sw.Stop()
    $cov = [PSCustomObject]@{
        Collector          = 'BinaryMetadataSweep'
        Status             = if ($truncated) { 'Partial' } else { 'Complete' }
        Limit              = $MaxPaths
        EventsRead         = $examined
        OldestEventReadUtc = $null
        NewestEventReadUtc = $null
        Truncated          = $truncated
        Error              = if ($errors.Count -gt 0) { ($errors -join '; ') } else { $null }
    }
    return [PSCustomObject]@{ Findings = @($findings.ToArray()); Coverage = $cov }
}

function Find-ScSessionResidue {
    # Only pass verified, dedicated session directories. Never copy file contents.
    param([string[]]$Roots, [string[]]$ScriptStrings, [int]$BudgetSeconds = 8,
          [int]$MaxFindings = 200, [int]$MaxEntriesPerRoot = 1000)
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $findings = New-Object System.Collections.ArrayList
    $read = $available = $failed = 0
    $truncated = $false
    $seenRoots = @{}
    $buffer = New-Object byte[] 65536
    foreach ($root in $Roots) {
        # Reject relative, UNC and drive roots before any filesystem access.
        if ($root -notmatch '^[A-Za-z]:[\\/]') { $failed++; continue }
        try { $root = [IO.Path]::GetFullPath($root) } catch { $failed++; continue }
        if ($root -eq [IO.Path]::GetPathRoot($root)) { $failed++; continue }
        $key = $root.TrimEnd('\','/')
        if ($seenRoots.ContainsKey($key)) { continue }
        $seenRoots[$key] = $true
        if ($timer.Elapsed.TotalSeconds -ge $BudgetSeconds -or $findings.Count -ge $MaxFindings) {
            $truncated = $true
            break
        }
        try {
            $dir = Get-Item -LiteralPath $root -Force -ErrorAction Stop
            if (-not $dir.PSIsContainer -or -not (Test-ScLocalFileAvailable $dir)) { $failed++; continue }
            $files = @(Get-ChildItem -LiteralPath $root -File -Force -ErrorAction Stop |
                Select-Object -First ($MaxEntriesPerRoot + 1))
            $available++
        } catch { $failed++; continue }
        $count = 0
        foreach ($file in $files) {
            if (++$count -gt $MaxEntriesPerRoot -or $findings.Count -ge $MaxFindings -or
                $timer.Elapsed.TotalSeconds -ge $BudgetSeconds) { $truncated = $true; break }
            $read++
            if (-not (Test-ScLocalFileAvailable $file)) { $failed++; continue }
            $hit = $null
            try {
                $stream = [IO.File]::OpenRead($file.FullName)
                try {
                    # Check the remaining time between reads, including inside a large transfer.
                    $sha = [Security.Cryptography.SHA256]::Create()
                    try {
                        $hashTimedOut = $false
                        while (($size = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                            if ($timer.Elapsed.TotalSeconds -ge $BudgetSeconds) { $hashTimedOut = $true; break }
                            [void]$sha.TransformBlock($buffer, 0, $size, $null, 0)
                        }
                        if ($hashTimedOut) { $truncated = $true; break }
                        [void]$sha.TransformFinalBlock($buffer, 0, 0)
                        $hash = [BitConverter]::ToString($sha.Hash).Replace('-', '')
                    } finally { $sha.Dispose() }
                    if ($stream.Length -le 64KB -and $ScriptStrings) {
                        $stream.Position = 0
                        $reader = [IO.StreamReader]::new($stream)
                        try { $content = $reader.ReadToEnd() } finally { $reader.Dispose() }
                        $hit = $false
                        foreach ($pattern in $ScriptStrings) {
                            if ($pattern -and $content.IndexOf($pattern, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $hit = $true; break }
                        }
                    }
                } finally { $stream.Dispose() }
            } catch { $failed++; continue }
            [void]$findings.Add([pscustomobject]@{
                Path = $file.FullName; SizeBytes = $file.Length; Sha256 = $hash
                CreatedUtc = $file.CreationTimeUtc.ToString('yyyy-MM-dd HH:mm:ss')
                ModifiedUtc = $file.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm:ss')
                ScriptStringMatch = $hit
            })
        }
    }
    $coverage = [pscustomobject]@{
        Collector = 'SessionResidue'; ItemsRead = $read; Limit = $MaxFindings; Truncated = $truncated
        Status = if ($truncated) { 'Partial' } elseif (-not $available) { 'Unavailable' } elseif ($failed) { 'Partial' } else { 'Complete' }
        Error = if (-not $Roots) { 'No verified session directories' } elseif ($failed) { "$failed unavailable files or directories" }
    }
    return [pscustomobject]@{ Findings = $findings.ToArray(); Coverage = $coverage }
}

function Get-ScApplicationActivity {
    <#
        Discovers registered ScreenConnect providers in the Application event
        log and queries their events using FilterXPath (works even for removed
        or partially registered providers). Includes a bounded fallback on
        Application IDs 100/101/200/201 for removed providers (never ID 1
        without a provider name).
    #>
    param([int]$MaxEventsPerProvider = 1000, [int]$MaxTotalEvents = 500)
    $events = New-Object System.Collections.ArrayList
    $errors = New-Object System.Collections.ArrayList
    $providers = New-Object System.Collections.ArrayList
    $regRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application'
    try {
        if (Test-Path -LiteralPath $regRoot) {
            foreach ($k in @(Get-ChildItem -LiteralPath $regRoot -ErrorAction Stop)) {
                if ($k.PSChildName -match '(?i)^ScreenConnect') { [void]$providers.Add([string]$k.PSChildName) }
            }
        }
    } catch { [void]$errors.Add("provider discovery: $($_.Exception.Message)") }

    $seenRecords = @{}
    $examined = 0
    $state = @{ Oldest = $null; Newest = $null; Truncated = $false }

    function Update-AppWindow {
        param($Ev)
        if ($Ev.TimeCreated) {
            $dt = $Ev.TimeCreated.ToUniversalTime()
            if ($null -eq $state.Oldest -or $dt -lt $state.Oldest) { $state.Oldest = $dt }
            if ($null -eq $state.Newest -or $dt -gt $state.Newest) { $state.Newest = $dt }
            return $dt.ToString('yyyy-MM-dd HH:mm:ss')
        }
        return $null
    }

    function Add-AppEvent {
        param($Ev)
        $rid = $null; try { $rid = $Ev.RecordId } catch { }
        if ($null -ne $rid -and $seenRecords.ContainsKey([string]$rid)) { return }
        if ($events.Count -ge $MaxTotalEvents) { $state.Truncated = $true; return }
        if ($null -ne $rid) { $seenRecords[[string]$rid] = $true }
        $tUtc = Update-AppWindow -Ev $Ev
        $msg = ''
        try { $msg = ([string]$Ev.Message -replace '\s+', ' ').Trim() } catch { }
        if ($msg.Length -gt 400) { $msg = $msg.Substring(0, 400) + '...' }
        $act = 'Event'
        if ($msg -match '(?i)\bConnected\b') { $act = 'Connected' }
        elseif ($msg -match '(?i)\bDisconnected\b') { $act = 'Disconnected' }
        elseif ($msg -match '(?i)Executed command|Command\b') { $act = 'Command' }
        elseif ($msg -match '(?i)Transferred|File transfer') { $act = 'FileTransfer' }
        [void]$events.Add([PSCustomObject]@{
            LogName    = 'Application'
            Provider   = [string]$Ev.ProviderName
            EventId    = [int]$Ev.Id
            RecordId   = $rid
            TimeUtc    = $tUtc
            Activity   = $act
            # Activity is a keyword hint. Leave attribution unset until a
            # client message layout is verified against captured examples.
            SessionUser = $null
            SessionAction = $null
            TransferredFiles = $null
            ServiceName = $null
            Account    = $null
            Detail     = $msg
        })
    }

    foreach ($prov in @($providers)) {
        $escaped = $prov.Replace('&', '&amp;').Replace("'", "&apos;")
        $xpath = "*[System[Provider[@Name='$escaped']]]"
        try {
            $raw = @(Get-WinEvent -LogName 'Application' -FilterXPath $xpath -MaxEvents ($MaxEventsPerProvider + 1) -ErrorAction Stop)
            if ($raw.Count -gt $MaxEventsPerProvider) {
                $state.Truncated = $true
                $raw = @($raw | Select-Object -First $MaxEventsPerProvider)
            }
            $examined += $raw.Count
            foreach ($ev in $raw) {
                [void](Update-AppWindow -Ev $ev)
                Add-AppEvent -Ev $ev
            }
        } catch {
            if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') {
                [void]$errors.Add("provider ${prov}: $($_.Exception.Message)")
            }
        }
    }

    # Bounded fallback for removed ScreenConnect providers (IDs 100/101/200/201 only).
    try {
        $fbXpath = "*[System[(EventID=100 or EventID=101 or EventID=200 or EventID=201)]]"
        $fb = @(Get-WinEvent -LogName 'Application' -FilterXPath $fbXpath -MaxEvents ($MaxEventsPerProvider + 1) -ErrorAction Stop)
        if ($fb.Count -gt $MaxEventsPerProvider) {
            $state.Truncated = $true
            $fb = @($fb | Select-Object -First $MaxEventsPerProvider)
        }
        $examined += $fb.Count
        foreach ($ev in $fb) {
            [void](Update-AppWindow -Ev $ev)
            if ([string]$ev.ProviderName -match '(?i)ScreenConnect') { Add-AppEvent -Ev $ev }
        }
    } catch {
        if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') {
            [void]$errors.Add("removed-provider fallback: $($_.Exception.Message)")
        }
    }

    $truncated = [bool]$state.Truncated
    $status = if ($errors.Count -gt 0 -and $examined -eq 0) { 'Unavailable' } elseif ($truncated -or $errors.Count -gt 0) { 'Partial' } else { 'Complete' }
    $cov = [PSCustomObject]@{
        Collector          = 'EventLog:Application/ScreenConnect'
        UnparsedSessionEvents = @($events | Where-Object { $_.EventId -in 100,101,200,201 -and -not $_.SessionAction }).Count
        Status             = $status
        Limit              = $MaxEventsPerProvider
        EventsRead         = $examined
        OldestEventReadUtc = if ($state.Oldest) { $state.Oldest.ToString('yyyy-MM-dd HH:mm:ss') } else { $null }
        NewestEventReadUtc = if ($state.Newest) { $state.Newest.ToString('yyyy-MM-dd HH:mm:ss') } else { $null }
        Truncated          = $truncated
        Error              = if ($errors.Count -gt 0) { ($errors -join '; ') } else { $null }
    }
    return [PSCustomObject]@{ Events = @($events.ToArray()); Coverage = $cov }
}

function Find-ScSupportArtifacts {
    <#
        Scans ClickOnce (%LOCALAPPDATA%\Apps\2.0) and Temp locations across all
        user profiles plus Windows\Temp, Windows\SystemTemp, and systemprofile
        Temp for one-shot Support / ClickOnce ScreenConnect artifacts.
        Review-only: never enters the installer quarantine list.
    #>
    param(
        $Profiles = $null,
        [string[]]$ExcludePaths = @(),
        [string[]]$ExcludeDirs = @(),
        [int]$MaxEntriesPerRoot = 10000,
        [int]$BudgetSeconds = 60,
        [int]$MaxFindings = 200
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $findings = New-Object System.Collections.ArrayList
    $excludeSet = @{}
    foreach ($ep in @($ExcludePaths)) {
        if ($ep) { $excludeSet[([string]$ep).ToLowerInvariant()] = $true }
    }
    $excludeDirPrefixes = New-Object System.Collections.ArrayList
    foreach ($ed in @($ExcludeDirs)) {
        if (-not [string]::IsNullOrWhiteSpace($ed)) {
            $normDir = ([string]$ed).Trim().TrimEnd('\', '/').ToLowerInvariant() + '\'
            if ($excludeDirPrefixes -notcontains $normDir) { [void]$excludeDirPrefixes.Add($normDir) }
        }
    }
    if ($null -eq $Profiles) {
        if ($null -eq $script:UserProfileCache) { $script:UserProfileCache = @(Get-UserProfileRoots) }
        $Profiles = $script:UserProfileCache
    }

    $roots = New-Object System.Collections.ArrayList
    $seenRoots = @{}
    function Add-Root {
        param([string]$Path, [string]$Owner, [string]$Scope, [int]$Depth)
        if ([string]::IsNullOrWhiteSpace($Path)) { return }
        try { $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\', '/') } catch { return }
        if ($seenRoots.ContainsKey($full.ToLowerInvariant())) { return }
        $item = Get-Item -LiteralPath $full -Force -ErrorAction SilentlyContinue
        if (-not $item -or -not $item.PSIsContainer) { return }
        if (([int]$item.Attributes -band [int][System.IO.FileAttributes]::ReparsePoint) -ne 0) { return }
        $seenRoots[$full.ToLowerInvariant()] = $true
        [void]$roots.Add([PSCustomObject]@{ Path = $full; Owner = $Owner; Scope = $Scope; MaxDepth = $Depth })
    }

    # Scan system Temp roots first so a huge user Temp cannot starve SYSTEM one-shots.
    $winDir = if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }
    Add-Root -Path (Join-Path $winDir 'Temp') -Owner 'SYSTEM' -Scope 'WindowsTemp' -Depth 4
    Add-Root -Path (Join-Path $winDir 'SystemTemp') -Owner 'SYSTEM' -Scope 'SystemTemp' -Depth 4
    Add-Root -Path (Join-Path $winDir 'System32\config\systemprofile\AppData\Local\Temp') -Owner 'SYSTEM' -Scope 'SystemProfileTemp' -Depth 4
    Add-Root -Path (Join-Path $winDir 'SysWOW64\config\systemprofile\AppData\Local\Temp') -Owner 'SYSTEM' -Scope 'SystemProfileTemp' -Depth 4
    foreach ($p in @($Profiles)) {
        if ($p.LocalAppData) {
            Add-Root -Path (Join-Path $p.LocalAppData 'Apps\2.0') -Owner $p.Name -Scope 'ClickOnce' -Depth 8
            Add-Root -Path (Join-Path $p.LocalAppData 'Temp') -Owner $p.Name -Scope 'UserTemp' -Depth 4
        }
    }

    # Drop any exclusion dir that equals or is an ancestor of a scan root so a
    # binary dropped directly in Windows\Temp or user Temp cannot suppress the
    # entire scan root.
    $safeExcludeDirPrefixes = New-Object System.Collections.ArrayList
    foreach ($dp in @($excludeDirPrefixes)) {
        $hidesRoot = $false
        foreach ($r in @($roots)) {
            $rPrefix = $r.Path.ToLowerInvariant() + '\'
            if ($rPrefix.StartsWith($dp)) { $hidesRoot = $true; break }
        }
        if (-not $hidesRoot) { [void]$safeExcludeDirPrefixes.Add($dp) }
    }
    $excludeDirPrefixes = $safeExcludeDirPrefixes

    $examined = 0
    $truncated = $false
    foreach ($r in @($roots)) {
        if ($sw.Elapsed.TotalSeconds -ge $BudgetSeconds -or $findings.Count -ge $MaxFindings) { $truncated = $true; break }
        $rootCount = 0
        $queue = New-Object System.Collections.Queue
        $queue.Enqueue([PSCustomObject]@{ Dir = $r.Path; Depth = 0 })
        while ($queue.Count -gt 0) {
            if ($sw.Elapsed.TotalSeconds -ge $BudgetSeconds -or $rootCount -ge $MaxEntriesPerRoot -or $findings.Count -ge $MaxFindings) { $truncated = $true; break }
            $next = $queue.Dequeue()
            $children = @()
            try { $children = @(Get-ChildItem -LiteralPath $next.Dir -Force -ErrorAction Stop) } catch { continue }
            foreach ($child in $children) {
                $rootCount++; $examined++
                if ($rootCount -gt $MaxEntriesPerRoot -or $findings.Count -ge $MaxFindings) { $truncated = $true; break }
                $attrInt = [int]$child.Attributes
                if (($attrInt -band [int][System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                if (($attrInt -band 0x441000) -ne 0) { continue }
                if ($child.PSIsContainer) {
                    if ($next.Depth -lt $r.MaxDepth) { $queue.Enqueue([PSCustomObject]@{ Dir = $child.FullName; Depth = ($next.Depth + 1) }) }
                    continue
                }
                $childLower = $child.FullName.ToLowerInvariant()
                if ($excludeSet.ContainsKey($childLower)) { continue }
                $inExcludedDir = $false
                foreach ($dp in @($excludeDirPrefixes)) {
                    if ($childLower.StartsWith($dp)) { $inExcludedDir = $true; break }
                }
                if ($inExcludedDir) { continue }
                $leaf = $child.Name
                $matched = $false; $matchedBy = ''; $reason = ''; $relayHost = $null
                if ($leaf -ieq 'ScreenConnect.WindowsClient.exe' -or ($r.Scope -ne 'ClickOnce' -and $leaf -ieq 'ScreenConnect.ClientService.exe')) {
                    $matched = $true
                    $matchedBy = if ($leaf -ieq 'ScreenConnect.ClientService.exe') { 'ClientService executable in Temp' } else { 'WindowsClient executable' }
                    $reason = if ($r.Scope -eq 'ClickOnce') {
                        'ClickOnce ScreenConnect client (can be a one-shot Support session or a technician Host client)'
                    } else {
                        'ScreenConnect executable found in Temp folder'
                    }
                } elseif ($leaf -match '(?i)\.(application|appref-ms)$') {
                    $nameHit = ($leaf -match '(?i)ScreenConnect|ConnectWise')
                    $text = $null
                    if ($child.Length -gt 0 -and $child.Length -le 1MB) {
                        try { $text = Get-Content -LiteralPath $child.FullName -Raw -ErrorAction Stop } catch { }
                    }
                    $blob = if ($text) { Test-ScLaunchString -Text $text } else { $null }
                    if ($nameHit -or $blob -or ($text -and $text -match '(?i)ScreenConnect')) {
                        $matched = $true
                        $matchedBy = if ($blob) { 'ClickOnce manifest with launch string' } else { 'ClickOnce manifest' }
                        $reason = 'ClickOnce deployment file referencing ScreenConnect'
                        if ($blob) {
                            $pMap = ConvertFrom-ScParamBlob -Blob $blob
                            if ($pMap.Contains('h')) { $relayHost = [string]$pMap['h'] }
                        }
                    }
                } elseif ($leaf -ieq 'user.config' -and $child.Length -gt 0 -and $child.Length -le 1MB) {
                    $text = $null
                    try { $text = Get-Content -LiteralPath $child.FullName -Raw -ErrorAction Stop } catch { }
                    if ($text) {
                        $blob = Test-ScLaunchString -Text $text
                        if ($blob -or $text -match '(?i)ScreenConnect') {
                            $matched = $true
                            $matchedBy = if ($blob) { 'user.config with launch string' } else { 'user.config referencing ScreenConnect' }
                            $reason = 'ScreenConnect user.config found in ' + $r.Scope
                            if ($blob) {
                                $pMap = ConvertFrom-ScParamBlob -Blob $blob
                                if ($pMap.Contains('h')) { $relayHost = [string]$pMap['h'] }
                            }
                        }
                    }
                }
                if ($matched) {
                    [void]$findings.Add([PSCustomObject]@{
                        Kind        = 'SupportClient'
                        Source      = $r.Scope
                        Identity    = $leaf
                        Path        = $child.FullName
                        Owner       = $r.Owner
                        MatchedBy   = @($matchedBy)
                        Reason      = $reason
                        RelayHost   = $relayHost
                        ModifiedUtc = $child.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm:ss')
                    })
                }
            }
        }
    }
    $sw.Stop()
    $cov = [PSCustomObject]@{
        Collector          = 'SupportAndClickOnceScan'
        Status             = if ($truncated) { 'Partial' } else { 'Complete' }
        Limit              = $MaxEntriesPerRoot
        EventsRead         = $examined
        OldestEventReadUtc = $null
        NewestEventReadUtc = $null
        Truncated          = $truncated
        Error              = $null
    }
    return [PSCustomObject]@{ Findings = @($findings.ToArray()); Coverage = $cov }
}

function Get-ScRegistryServiceFallback {
    <#
        Enumerates HKLM\SYSTEM\CurrentControlSet\Services once and filters to
        Win32 services (Type 0x10/0x20/0x50/0x60) or keys explicitly matching
        ScreenConnect / launch string so kernel drivers are excluded. Returns
        registry-only or discrepant services matching ScreenConnect as review
        findings, plus Win32 registry-only service descriptors for the binary
        metadata sweep.
    #>
    param($CimServices, [int]$MaxFindings = 200)
    $findings = New-Object System.Collections.ArrayList
    $extraServices = New-Object System.Collections.ArrayList
    $cimSet = @{}
    foreach ($s in @($CimServices)) {
        if ($s.Name) { $cimSet[([string]$s.Name).ToLowerInvariant()] = $true }
    }
    $cimEmpty = ($cimSet.Count -eq 0)
    $svcRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services'
    $examined = 0
    $truncated = $false
    $errMsg = $null
    try {
        foreach ($k in @(Get-ChildItem -LiteralPath $svcRoot -ErrorAction Stop)) {
            $examined++
            $name = [string]$k.PSChildName
            $inCim = $cimSet.ContainsKey($name.ToLowerInvariant())
            if ($inCim -and -not $cimEmpty) { continue }
            $props = $null
            try { $props = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction Stop } catch { continue }
            $typeVal = 0
            try { if ($null -ne $props.Type) { $typeVal = [int]$props.Type } } catch { $typeVal = 0 }
            $isWin32 = (($typeVal -band 0x30) -ne 0)
            $img = if ($props.PSObject.Properties['ImagePath']) { [string]$props.ImagePath } else { '' }
            $disp = if ($props.PSObject.Properties['DisplayName']) { [string]$props.DisplayName } else { '' }
            $hitName = Test-ScArtifactText -Text "$name $disp $img"
            if (-not $isWin32 -and -not $hitName) { continue }
            $exe = Get-LaunchExePath -Text $img
            [void]$extraServices.Add([PSCustomObject]@{ Name = $name; DisplayName = $disp; ImagePath = $img; ExePath = $exe; Type = $typeVal })
            if ($hitName) {
                if ($findings.Count -ge $MaxFindings) { $truncated = $true; continue }
                [void]$findings.Add([PSCustomObject]@{
                    Kind      = 'RegistryService'
                    Source    = 'RegistryServices'
                    Identity  = $name
                    Path      = $exe
                    MatchedBy = @($hitName)
                    Reason    = if ($cimEmpty) { 'Found in registry while CIM service inventory was empty' } elseif ($isWin32) { 'Win32 service present in registry but absent from CIM Win32_Service' } else { 'Registry service key matches ScreenConnect but was absent from CIM Win32_Service' }
                    ImagePath = if ($img.Length -gt 400) { $img.Substring(0, 400) + '...' } else { $img }
                })
            }
        }
    } catch { $errMsg = $_.Exception.Message }

    $cov = [PSCustomObject]@{
        Collector          = 'RegistryServiceFallback'
        Status             = if ($errMsg) { 'Unavailable' } elseif ($truncated) { 'Partial' } else { 'Complete' }
        Limit              = $MaxFindings
        EventsRead         = $examined
        OldestEventReadUtc = $null
        NewestEventReadUtc = $null
        Truncated          = $truncated
        Error              = $errMsg
    }
    return [PSCustomObject]@{ Findings = @($findings.ToArray()); ExtraServices = @($extraServices.ToArray()); Coverage = $cov }
}

function Find-ScInstallerDatabase {
    # The two MSI branches use the same packed product code. Prefer InstallProperties
    # for source and date, and retain class-only registrations for review as well.
    param($Instances = @(), [int]$BudgetSeconds = 8, [int]$MaxEntriesPerRoot = 4000, [int]$MaxFindings = 200)
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $records = [ordered]@{}
    $matchedCodes = @{}
    $known = @{}
    foreach ($instance in $Instances) {
        if ($instance.Identifier) { $known[$instance.Identifier] = $true }
    }
    $read = $available = $failed = 0
    $truncated = $false
    foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Products',
                        'HKLM:\SOFTWARE\Classes\Installer\Products')) {
        if ($timer.Elapsed.TotalSeconds -ge $BudgetSeconds) { $truncated = $true; break }
        try {
            $items = @(Get-ChildItem -LiteralPath $root -ErrorAction Stop | Select-Object -First ($MaxEntriesPerRoot + 1))
            $available++
        } catch { $failed++; continue }
        $count = 0
        foreach ($item in $items) {
            if (++$count -gt $MaxEntriesPerRoot -or $timer.Elapsed.TotalSeconds -ge $BudgetSeconds) { $truncated = $true; break }
            $read++
            $path = $item.PSPath
            if ($root -like '*\UserData\*') { $path += '\InstallProperties' }
            try { $props = Get-ItemProperty -LiteralPath $path -ErrorAction Stop }
            catch [System.Management.Automation.ItemNotFoundException] { continue }
            catch { $failed++; continue }
            $name = if ($props.DisplayName) { $props.DisplayName } else { $props.ProductName }
            if ($name -notmatch 'ScreenConnect') { continue }
            $id = Get-ScIdentifier $name
            if (-not $id) { $id = Get-ScIdentifier $props.InstallLocation }
            $code = [string]$item.PSChildName
            if ($id -and $known.ContainsKey($id)) { $matchedCodes[$code] = $true; $records.Remove($code); continue }
            if ($matchedCodes.ContainsKey($code)) { continue }
            if ($records.Contains($code)) { continue }
            if ($records.Count -ge $MaxFindings) { $truncated = $true; break }
            $reason = 'Windows Installer registration without a matching instance ID'
            if ($props.InstallDate) { $reason += "; date: $($props.InstallDate)" }
            if ($props.InstallSource) { $reason += "; source: $($props.InstallSource)" }
            $records[$code] = [PSCustomObject]@{
                Kind = 'InstallerDatabase'; Source = 'WindowsInstaller'; Identity = $name
                Path = $path; MatchedBy = @($name); Reason = $reason
                InstallSource = $props.InstallSource; InstallDate = $props.InstallDate
            }
        }
    }
    $coverage = [PSCustomObject]@{
        Collector = 'InstallerDatabase'; Scope = 'Machine-wide products'; Limit = $MaxFindings; EventsRead = $read; Truncated = $truncated
        Status = if ($truncated) { 'Partial' } elseif (-not $available) { 'Unavailable' } elseif ($failed) { 'Partial' } else { 'Complete' }
        Error = if ($failed) { "$failed unreadable Windows Installer registry locations" }
    }
    return [PSCustomObject]@{ Findings = @($records.Values); Coverage = $coverage }
}

function Find-ScLeftoverRegistration {
    # Registry names only. Do not load hives or use service names as paths or wildcards.
    # https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bcd/bcdlibrary-safeboot
    # https://github.com/jpann/ClickOnceCacheClear (per-user ClickOnce key traversal)
    param($Instances, $Historical, $Profiles, [int]$BudgetSeconds = 6, [int]$MaxEntriesPerRoot = 2000, [int]$MaxFindings = 200)
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $names = @{}
    foreach ($record in $Historical) {
        if ($record.ServiceName) { $names[[string]$record.ServiceName] = 'historical' }
    }
    foreach ($record in $Instances) {
        if ($record.ServiceName) { $names[[string]$record.ServiceName] = 'current' }
    }
    $roots = [ordered]@{}
    foreach ($mode in 'Minimal','Network') { $roots["HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\$mode"] = 'SafeBootKey' }
    $unloaded = 0
    foreach ($profile in $Profiles) {
        if (-not $profile.Loaded) { $unloaded++; continue }
        $roots[$profile.HiveRoot + '\Software\Classes\Software\Microsoft\Windows\CurrentVersion\Deployment\SideBySide\2.0'] = 'ClickOnceRegistry'
    }
    $findings = New-Object System.Collections.ArrayList
    $read = $available = $failed = 0
    $truncated = $false
    foreach ($root in $roots.Keys) {
        if ($timer.Elapsed.TotalSeconds -ge $BudgetSeconds) { $truncated = $true; break }
        $kind = $roots[$root]
        $clickOnce = $kind -eq 'ClickOnceRegistry'
        $rootFull = $stopAll = $false
        $count = 0
        try {
            Get-ChildItem -LiteralPath $root -Recurse:$clickOnce -ErrorAction Stop |
                Select-Object -First ($MaxEntriesPerRoot + 1) | ForEach-Object {
                    if (++$count -gt $MaxEntriesPerRoot) { $rootFull = $true; throw 'Registry root limit reached' }
                    if ($timer.Elapsed.TotalSeconds -ge $BudgetSeconds) { $stopAll = $true; throw 'Registry time limit reached' }
                    $read++
                    $name = [string]$_.PSChildName
                    if ($clickOnce) {
                        if ($name -notmatch 'ScreenConnect') { return }
                        $reason = 'ClickOnce deployment key references ScreenConnect'
                    } else {
                        if (-not $names.ContainsKey($name)) { return }
                        $reason = "SafeBoot registration matches a $($names[$name]) ScreenConnect service name"
                    }
                    if ($findings.Count -ge $MaxFindings) { $stopAll = $true; throw 'Registry finding limit reached' }
                    [void]$findings.Add([PSCustomObject]@{
                        Kind = $kind; Source = 'Registry'; Identity = $name; Path = $_.PSPath
                        MatchedBy = @($name); Reason = $reason
                    })
                }
            $available++
        } catch [System.Management.Automation.ItemNotFoundException] {
            # A loaded hive need not have any ClickOnce deployments.
            if ($clickOnce) { $available++ } else { $failed++ }
        } catch {
            if ($stopAll) { $truncated = $true; break }
            if ($rootFull) { $truncated = $true; $available++; continue }
            $failed++
        }
    }
    $notes = @()
    if (@($Profiles | Where-Object { $_.Loaded }).Count) { $notes += 'ClickOnce checks only literal ScreenConnect key names' }
    if ($failed) { $notes += "$failed unreadable registry roots" }
    if ($unloaded) { $notes += "$unloaded unloaded user hives" }
    if (-not @($Profiles).Count) { $notes += 'No user profiles available for ClickOnce review' }
    $coverage = [PSCustomObject]@{
        Collector = 'LeftoverRegistration'; Limit = $MaxFindings; EventsRead = $read; Truncated = $truncated
        Status = if ($truncated) { 'Partial' } elseif (-not ($available -or $read)) { 'Unavailable' } elseif ($notes.Count) { 'Partial' } else { 'Complete' }
        Error = $notes -join '; '
    }
    return [PSCustomObject]@{ Findings = @($findings.ToArray()); Coverage = $coverage }
}

function Find-ScPersistenceAndUninstallReview {
    <#
        Extends generic ScreenConnect and launch-string matching across
        Scheduled Tasks, Run/RunOnce keys, and Uninstall metadata fields
        (InstallLocation, UninstallString, DisplayIcon, Publisher) not already
        captured by Step 3. Review-only.
    #>
    param($UninstallEntries, $Instances, [string]$ToolDir = $PSScriptRoot, [int]$MaxFindings = 200)
    $findings = New-Object System.Collections.ArrayList
    $errors = New-Object System.Collections.ArrayList
    $examined = 0
    $truncated = $false
    $knownUninstallKeys = @{}
    foreach ($inst in @($Instances)) {
        if ($inst.UninstallRegistryKey) { $knownUninstallKeys[([string]$inst.UninstallRegistryKey).ToLowerInvariant()] = $true }
    }

    # 1. Scheduled tasks (skip this tool's own SCCleanup-Resume-* tasks and ToolDir)
    try {
        foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) {
            $examined++
            if ([string]$t.TaskName -like 'SCCleanup-Resume-*') { continue }
            $actParts = New-Object System.Collections.ArrayList
            foreach ($a in @($t.Actions)) {
                if ($null -eq $a) { continue }
                $ex = if ($a.PSObject.Properties['Execute']) { [string]$a.Execute } else { '' }
                $ar = if ($a.PSObject.Properties['Arguments']) { [string]$a.Arguments } else { '' }
                $combined = ("$ex $ar").Trim()
                if ($combined) { [void]$actParts.Add($combined) }
            }
            $acts = ($actParts.ToArray()) -join ' | '
            if ($acts -match '(?i)remove-screenconnect\.ps1|sc-cleanup\.ps1|detect-remote-access\.ps1') { continue }
            $hit = Test-ScArtifactText -Text ("$($t.TaskName) $($t.TaskPath) $acts")
            if ($hit) {
                if ($findings.Count -ge $MaxFindings) { $truncated = $true; break }
                $detail = if ($acts.Length -gt 400) { $acts.Substring(0, 400) + '...' } else { $acts }
                [void]$findings.Add([PSCustomObject]@{
                    Kind      = 'Persistence'
                    Source    = 'ScheduledTask'
                    Identity  = "$($t.TaskPath)$($t.TaskName)"
                    Path      = $detail
                    MatchedBy = @($hit)
                    Reason    = 'Scheduled task references ScreenConnect or a ScreenConnect launch string'
                })
            }
        }
    } catch { [void]$errors.Add("scheduled tasks: $($_.Exception.Message)") }

    # 2. Run / RunOnce keys (machine + loaded user hives)
    $runKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    try {
        foreach ($h in @([Microsoft.Win32.Registry]::Users.GetSubKeyNames() | Where-Object { $_ -notlike '*_Classes' })) {
            $runKeys += "Registry::HKEY_USERS\$h\Software\Microsoft\Windows\CurrentVersion\Run"
            $runKeys += "Registry::HKEY_USERS\$h\Software\Microsoft\Windows\CurrentVersion\RunOnce"
        }
    } catch { [void]$errors.Add("user hives: $($_.Exception.Message)") }
    $unreadableRuns = 0
    foreach ($rk in $runKeys) {
        if ($truncated) { break }
        try { if (-not (Test-Path -LiteralPath $rk)) { continue } } catch { $unreadableRuns++; continue }
        $key = $null
        try {
            $key = Get-Item -LiteralPath $rk -ErrorAction Stop
            foreach ($vn in @($key.GetValueNames())) {
                $examined++
                $vd = [string]$key.GetValue($vn)
                if ($vd -match '(?i)remove-screenconnect\.ps1|sc-cleanup\.ps1|detect-remote-access\.ps1') { continue }
                $hit = Test-ScArtifactText -Text "$vn $vd"
                if ($hit) {
                    if ($findings.Count -ge $MaxFindings) { $truncated = $true; break }
                    $detail = if ($vd.Length -gt 400) { $vd.Substring(0, 400) + '...' } else { $vd }
                    [void]$findings.Add([PSCustomObject]@{
                        Kind      = 'Persistence'
                        Source    = 'RunKey'
                        Identity  = "$rk\$vn"
                        Path      = $detail
                        MatchedBy = @($hit)
                        Reason    = 'Run/RunOnce entry references ScreenConnect or a ScreenConnect launch string'
                    })
                }
            }
        } catch { $unreadableRuns++ } finally { if ($null -ne $key) { try { $key.Close() } catch { } } }
    }
    if ($unreadableRuns -gt 0) { [void]$errors.Add("Run keys: $unreadableRuns of $($runKeys.Count) unreadable") }

    # 3. Uninstall entries missed by DisplayName-only matching
    foreach ($u in @($UninstallEntries)) {
        if ($truncated) { break }
        $examined++
        if ($u.RegistryKey -and $knownUninstallKeys.ContainsKey(([string]$u.RegistryKey).ToLowerInvariant())) { continue }
        $pub = if ($u.PSObject.Properties['Publisher']) { [string]$u.Publisher } else { '' }
        $loc = if ($u.PSObject.Properties['InstallLocation']) { [string]$u.InstallLocation } else { '' }
        $ico = if ($u.PSObject.Properties['DisplayIcon']) { [string]$u.DisplayIcon } else { '' }
        $uni = if ($u.PSObject.Properties['UninstallString']) { [string]$u.UninstallString } else { '' }
        $quni = if ($u.PSObject.Properties['QuietUninstallString']) { [string]$u.QuietUninstallString } else { '' }
        $hit = Test-ScArtifactText -Text "$loc $ico $uni $quni"
        if (-not $hit -and $pub -match '(?i)ScreenConnect Software') { $hit = 'Publisher: ScreenConnect Software' }
        if ($hit) {
            if ($findings.Count -ge $MaxFindings) { $truncated = $true; break }
            [void]$findings.Add([PSCustomObject]@{
                Kind      = 'UninstallMetadata'
                Source    = 'UninstallRegistry'
                Identity  = if ($u.DisplayName) { [string]$u.DisplayName } else { [string]$u.KeyName }
                Path      = [string]$u.RegistryKey
                MatchedBy = @($hit)
                Reason    = 'Uninstall entry metadata references ScreenConnect under a non-standard DisplayName'
            })
        }
    }

    $cov = [PSCustomObject]@{
        Collector          = 'PersistenceAndUninstallReview'
        Status             = if ($errors.Count -gt 0 -or $truncated) { 'Partial' } else { 'Complete' }
        Limit              = $MaxFindings
        EventsRead         = $examined
        OldestEventReadUtc = $null
        NewestEventReadUtc = $null
        Truncated          = $truncated
        Error              = if ($errors.Count -gt 0) { ($errors -join '; ') } else { $null }
    }
    return [PSCustomObject]@{ Findings = @($findings.ToArray()); Coverage = $cov }
}

function Get-ScAdditionalActivityEvents {
    <#
        Queries System 7040 (filtered to ScreenConnect/matched services),
        Security 4697 (gated on elevation), MsiInstaller 1034/11724
        (uninstalls), and Windows PowerShell 400 (capped at 1000, excluding
        own PID and tool folder). Appends to ActivityEvents and ScanCoverage.
    #>
    param(
        $Instances,
        [bool]$IsAdmin = $false,
        [string]$ToolDir = $PSScriptRoot,
        [int]$MaxEvents = 3000,
        [int]$MaxEmittedPerQuery = 100
    )
    $events = New-Object System.Collections.ArrayList
    $coverage = New-Object System.Collections.ArrayList
    $matchedSvcNames = @{}
    foreach ($inst in @($Instances)) {
        if ($inst.ServiceName) { $matchedSvcNames[([string]$inst.ServiceName).ToLowerInvariant()] = $true }
        if ($inst.ServiceDisplayName) { $matchedSvcNames[([string]$inst.ServiceDisplayName).ToLowerInvariant()] = $true }
    }

    function Format-EvTimeUtc {
        param($Ev)
        if ($Ev -and $Ev.TimeCreated) { return $Ev.TimeCreated.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') }
        return $null
    }

    function Run-Query {
        param([string]$Collector, [hashtable]$Filter, [int]$Limit, [scriptblock]$OnEvent)
        $cov = [PSCustomObject]@{
            Collector          = $Collector
            Status             = 'Complete'
            Limit              = $Limit
            EventsRead         = 0
            OldestEventReadUtc = $null
            NewestEventReadUtc = $null
            Truncated          = $false
            Error              = $null
        }
        $qState = @{ Emitted = 0; Dropped = $false }
        try {
            $raw = @(Get-WinEvent -FilterHashtable $Filter -MaxEvents ($Limit + 1) -ErrorAction Stop)
            if ($raw.Count -gt $Limit) {
                $cov.Truncated = $true
                $cov.Status = 'Partial'
                $raw = @($raw | Select-Object -First $Limit)
            }
            $cov.EventsRead = $raw.Count
            $oldest = $null; $newest = $null
            foreach ($ev in $raw) {
                if ($ev.TimeCreated) {
                    $dt = $ev.TimeCreated.ToUniversalTime()
                    if ($null -eq $oldest -or $dt -lt $oldest) { $oldest = $dt }
                    if ($null -eq $newest -or $dt -gt $newest) { $newest = $dt }
                }
                $emittedObj = & $OnEvent $ev
                if ($null -ne $emittedObj) {
                    if ($qState.Emitted -lt $MaxEmittedPerQuery) {
                        [void]$events.Add($emittedObj)
                        $qState.Emitted++
                    } else {
                        $qState.Dropped = $true
                    }
                }
            }
            if ($qState.Dropped) { $cov.Truncated = $true; $cov.Status = 'Partial' }
            if ($oldest) { $cov.OldestEventReadUtc = $oldest.ToString('yyyy-MM-dd HH:mm:ss') }
            if ($newest) { $cov.NewestEventReadUtc = $newest.ToString('yyyy-MM-dd HH:mm:ss') }
        } catch {
            if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') {
                $cov.Status = 'Unavailable'
                $cov.Error = $_.Exception.Message
            }
        }
        [void]$coverage.Add($cov)
    }

    # 1. System 7040 (start-type change; Properties[0] is DisplayName, Properties[3] is SCM key name)
    Run-Query -Collector 'EventLog:System/7040' -Filter @{ LogName = 'System'; Id = 7040 } -Limit $MaxEvents -OnEvent {
        param($ev)
        $disp = ''; $keyName = ''
        try {
            $pr = @($ev.Properties)
            if ($pr.Count -ge 1) { $disp = [string]$pr[0].Value }
            if ($pr.Count -ge 4) { $keyName = [string]$pr[3].Value }
        } catch { }
        $isHit = ($disp -and ($matchedSvcNames.ContainsKey($disp.ToLowerInvariant()) -or $disp -match '(?i)ScreenConnect')) -or
                 ($keyName -and ($matchedSvcNames.ContainsKey($keyName.ToLowerInvariant()) -or $keyName -match '(?i)ScreenConnect'))
        $msg = ''
        if (-not $isHit) {
            try { $msg = ([string]$ev.Message -replace '\s+', ' ').Trim() } catch { }
            $isHit = ($msg -match '(?i)ScreenConnect')
        }
        if ($isHit) {
            if (-not $msg) { try { $msg = ([string]$ev.Message -replace '\s+', ' ').Trim() } catch { } }
            if ($msg.Length -gt 400) { $msg = $msg.Substring(0, 400) + '...' }
            return [PSCustomObject]@{
                LogName = 'System'; Provider = [string]$ev.ProviderName; EventId = 7040; RecordId = $ev.RecordId
                TimeUtc = (Format-EvTimeUtc -Ev $ev)
                Activity = 'ServiceStartTypeChanged'; ServiceName = $(if ($keyName) { $keyName } else { $disp }); Account = $null; Detail = $msg
            }
        }
        return $null
    }

    # 2. Security 4697 (service install with account/SID; gated on admin)
    if (-not $IsAdmin) {
        [void]$coverage.Add([PSCustomObject]@{
            Collector = 'EventLog:Security/4697'; Status = 'Skipped'; Limit = $MaxEvents; EventsRead = 0
            OldestEventReadUtc = $null; NewestEventReadUtc = $null; Truncated = $false; Error = 'needs administrator'
        })
    } else {
        Run-Query -Collector 'EventLog:Security/4697' -Filter @{ LogName = 'Security'; Id = 4697 } -Limit $MaxEvents -OnEvent {
            param($ev)
            $svc = ''; $img = ''; $acct = ''
            try {
                $pr = @($ev.Properties)
                if ($pr.Count -ge 6) {
                    $acct = [string]$pr[1].Value
                    $svc  = [string]$pr[4].Value
                    $img  = [string]$pr[5].Value
                }
            } catch { }
            $msg = ''; try { $msg = ([string]$ev.Message -replace '\s+', ' ').Trim() } catch { }
            $hit = ($svc -and $matchedSvcNames.ContainsKey($svc.ToLowerInvariant())) -or (Test-ScArtifactText -Text "$svc $img $msg")
            if ($hit) {
                if ($msg.Length -gt 400) { $msg = $msg.Substring(0, 400) + '...' }
                return [PSCustomObject]@{
                    LogName = 'Security'; Provider = [string]$ev.ProviderName; EventId = 4697; RecordId = $ev.RecordId
                    TimeUtc = (Format-EvTimeUtc -Ev $ev)
                    Activity = 'ServiceInstalledSecurity'; ServiceName = $svc; Account = $acct; Detail = $msg
                }
            }
            return $null
        }
    }

    # 3. Application MsiInstaller 1034/11724 (uninstalls)
    Run-Query -Collector 'EventLog:Application/MsiUninstall' -Filter @{ LogName = 'Application'; ProviderName = 'MsiInstaller'; Id = 1034, 11724 } -Limit $MaxEvents -OnEvent {
        param($ev)
        $msg = ''; try { $msg = ([string]$ev.Message -replace '\s+', ' ').Trim() } catch { }
        if ($msg -match '(?i)ScreenConnect|ConnectWise[ ._-]*Control|UpdateConnect[ ._-]*ClientSetup') {
            if ($msg.Length -gt 400) { $msg = $msg.Substring(0, 400) + '...' }
            return [PSCustomObject]@{
                LogName = 'Application'; Provider = 'MsiInstaller'; EventId = [int]$ev.Id; RecordId = $ev.RecordId
                TimeUtc = (Format-EvTimeUtc -Ev $ev)
                Activity = 'MsiUninstall'; ServiceName = $null; Account = $null; Detail = $msg
            }
        }
        return $null
    }

    # 4. Windows PowerShell 400 (capped at 1000, skipping own PID and tool folder)
    Run-Query -Collector 'EventLog:WindowsPowerShell/400' -Filter @{ LogName = 'Windows PowerShell'; Id = 400 } -Limit 1000 -OnEvent {
        param($ev)
        try { if ([int]$ev.ProcessId -eq $PID) { return $null } } catch { }
        $msg = ''; try { $msg = ([string]$ev.Message -replace '\s+', ' ').Trim() } catch { }
        if ($ToolDir -and $msg.IndexOf($ToolDir, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { return $null }
        if ($msg -match '(?i)screenconnect-cleanup|detect-remote-access\.ps1|sc-cleanup\.ps1|remove-screenconnect\.ps1') { return $null }
        if (Test-ScArtifactText -Text $msg) {
            if ($msg.Length -gt 400) { $msg = $msg.Substring(0, 400) + '...' }
            return [PSCustomObject]@{
                LogName = 'Windows PowerShell'; Provider = [string]$ev.ProviderName; EventId = 400; RecordId = $ev.RecordId
                TimeUtc = (Format-EvTimeUtc -Ev $ev)
                Activity = 'PowerShellHostStart'; ServiceName = $null; Account = $null; Detail = $msg
            }
        }
        return $null
    }

    return [PSCustomObject]@{ Events = @($events.ToArray()); Coverage = @($coverage.ToArray()) }
}

function Get-ScProcessLineage {
    <#
        Review-only collector: walks running child processes up to MaxDepth
        (default 3) levels deep from every matched ScreenConnect instance PID.
        Guards against PID reuse by requiring each child's CreationDate to be
        strictly later than its parent's. Includes dfsvc.exe as a root ONLY when
        a ClickOnce ScreenConnect artifact was found, so unrelated ClickOnce
        apps do not appear. Flags shells and script hosts without hiding any
        other child process. Output is a point-in-time snapshot and stays local.
    #>
    param(
        $Processes,
        $Instances = @(),
        $ReviewFindings = @(),
        [int]$MaxDepth = 3,
        [int]$MaxFindings = 200,
        [int]$BudgetSeconds = 30
    )

    function Get-PlProp {
        param($Obj, [string]$Name)
        if ($null -eq $Obj) { return $null }
        if ($Obj -is [System.Collections.IDictionary]) {
            if ($Obj.Contains($Name)) { return $Obj[$Name] }
            return $null
        }
        $prop = $Obj.PSObject.Properties[$Name]
        if ($null -ne $prop) { return $prop.Value }
        return $null
    }

    function ConvertTo-PlUtc {
        param($Value)
        if ($null -eq $Value) { return $null }
        if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
        $text = [string]$Value
        if ([string]::IsNullOrWhiteSpace($text)) { return $null }
        $dto = [System.DateTimeOffset]::MinValue
        if ([System.DateTimeOffset]::TryParse($text, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$dto)) {
            return $dto.UtcDateTime
        }
        $dt = [datetime]::MinValue
        if ([datetime]::TryParse($text, [System.Globalization.CultureInfo]::InvariantCulture, ([System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal), [ref]$dt)) {
            return $dt.ToUniversalTime()
        }
        return $null
    }

    function Test-PlShellOrScriptHost {
        param([string]$Name, [string]$ExecutablePath)
        $shellSet = @(
            'cmd.exe', 'powershell.exe', 'pwsh.exe', 'powershell_ise.exe',
            'wscript.exe', 'cscript.exe', 'mshta.exe', 'bash.exe', 'wsl.exe', 'sh.exe'
        )
        $candidates = New-Object System.Collections.ArrayList
        if (-not [string]::IsNullOrWhiteSpace($Name)) { [void]$candidates.Add($Name.Trim()) }
        if (-not [string]::IsNullOrWhiteSpace($ExecutablePath)) {
            try {
                $leaf = [System.IO.Path]::GetFileName($ExecutablePath.Trim())
                if ($leaf) { [void]$candidates.Add($leaf) }
            } catch { }
        }
        foreach ($cand in $candidates) {
            $lower = $cand.ToLowerInvariant()
            if ($shellSet -contains $lower) { return $true }
            if (-not $lower.EndsWith('.exe') -and ($shellSet -contains ($lower + '.exe'))) { return $true }
        }
        return $false
    }

    $procList = @($Processes | Where-Object { $null -ne $_ })
    if ($procList.Count -eq 0) {
        $unavailCov = [PSCustomObject]@{
            Collector          = 'ProcessLineage'
            Status             = 'Unavailable'
            Limit              = $MaxFindings
            EventsRead         = 0
            OldestEventReadUtc = $null
            NewestEventReadUtc = $null
            Truncated          = $false
            Error              = 'Process list unavailable (no running processes provided)'
        }
        return [PSCustomObject]@{ Findings = @(); Coverage = $unavailCov }
    }

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $findings = New-Object System.Collections.ArrayList
    $truncated = $false

    $procByPid = @{}
    $procStartByPid = @{}
    $childrenByParent = @{}

    foreach ($p in $procList) {
        $rawPid = Get-PlProp $p 'ProcessId'
        if ($null -eq $rawPid) { continue }
        $pidInt = 0
        try { $pidInt = [int]$rawPid } catch { continue }
        if ($pidInt -le 0) { continue }
        $procByPid[$pidInt] = $p
        $procStartByPid[$pidInt] = ConvertTo-PlUtc (Get-PlProp $p 'CreationDate')

        $rawPpid = Get-PlProp $p 'ParentProcessId'
        if ($null -eq $rawPpid) { continue }
        $ppidInt = 0
        try { $ppidInt = [int]$rawPpid } catch { continue }
        if ($ppidInt -le 0 -or $ppidInt -eq $pidInt) { continue }
        if (-not $childrenByParent.ContainsKey($ppidInt)) {
            $childrenByParent[$ppidInt] = New-Object System.Collections.ArrayList
        }
        [void]$childrenByParent[$ppidInt].Add($p)
    }

    # Gate dfsvc.exe strictly on confirmed ClickOnce ScreenConnect evidence.
    $hasClickOnce = $false
    foreach ($rf in $ReviewFindings) {
        $kind = Get-PlProp $rf 'Kind'
        if ($kind -eq 'ClickOnceRegistry' -or ($kind -eq 'SupportClient' -and (Get-PlProp $rf 'Source') -eq 'ClickOnce')) {
            $hasClickOnce = $true
            break
        }
    }
    if (-not $hasClickOnce) {
        foreach ($inst in @($Instances)) {
            if ($null -eq $inst) { continue }
            $paths = New-Object System.Collections.ArrayList
            $d = [string](Get-PlProp $inst 'InstallDir'); if ($d) { [void]$paths.Add($d) }
            $e = [string](Get-PlProp $inst 'MainExe'); if ($e) { [void]$paths.Add($e) }
            foreach ($ip in @(Get-PlProp $inst 'Processes')) {
                $pe = [string](Get-PlProp $ip 'ExecutablePath')
                if ($pe) { [void]$paths.Add($pe) }
            }
            foreach ($pt in $paths) {
                if ($pt -match '(?i)\\Apps\\2\.0\\') { $hasClickOnce = $true; break }
            }
            if ($hasClickOnce) { break }
        }
    }

    $roots = New-Object System.Collections.ArrayList
    $rootPidSet = @{}

    foreach ($inst in @($Instances)) {
        if ($null -eq $inst) { continue }
        $instId  = Get-PlProp $inst 'Identifier'
        $instKey = if ($instId) { [string]$instId } else { [string](Get-PlProp $inst 'Key') }
        foreach ($ip in @(Get-PlProp $inst 'Processes')) {
            if ($null -eq $ip) { continue }
            $rawPid = Get-PlProp $ip 'ProcessId'
            if ($null -eq $rawPid) { continue }
            $pidInt = 0
            try { $pidInt = [int]$rawPid } catch { continue }
            if ($pidInt -le 0 -or $rootPidSet.ContainsKey($pidInt)) { continue }
            $liveProc = if ($procByPid.ContainsKey($pidInt)) { $procByPid[$pidInt] } else { $null }
            $rootStart = if ($procStartByPid.ContainsKey($pidInt) -and $null -ne $procStartByPid[$pidInt]) {
                $procStartByPid[$pidInt]
            } else {
                ConvertTo-PlUtc (Get-PlProp $ip 'StartedUtc')
            }
            $rootName = if ($liveProc -and (Get-PlProp $liveProc 'Name')) {
                [string](Get-PlProp $liveProc 'Name')
            } else {
                [string](Get-PlProp $ip 'Name')
            }
            $rootPidSet[$pidInt] = $true
            [void]$roots.Add([PSCustomObject]@{
                InstanceKey        = $instKey
                InstanceIdentifier = if ($instId) { [string]$instId } else { $null }
                Source             = 'Instance'
                ProcessId          = $pidInt
                Name               = $rootName
                StartUtc           = $rootStart
            })
        }
    }

    if ($hasClickOnce) {
        foreach ($p in $procList) {
            $pName = [string](Get-PlProp $p 'Name')
            $pExe  = [string](Get-PlProp $p 'ExecutablePath')
            $leaf  = ''
            if ($pExe) { try { $leaf = [System.IO.Path]::GetFileName($pExe) } catch { $leaf = '' } }
            if ($pName -ine 'dfsvc.exe' -and $leaf -ine 'dfsvc.exe') { continue }
            $rawPid = Get-PlProp $p 'ProcessId'
            if ($null -eq $rawPid) { continue }
            $pidInt = 0
            try { $pidInt = [int]$rawPid } catch { continue }
            if ($pidInt -le 0 -or $rootPidSet.ContainsKey($pidInt)) { continue }
            $rootPidSet[$pidInt] = $true
            [void]$roots.Add([PSCustomObject]@{
                InstanceKey        = 'clickonce:dfsvc'
                InstanceIdentifier = $null
                Source             = 'ClickOnceHost'
                ProcessId          = $pidInt
                Name               = if ($pName) { $pName } else { 'dfsvc.exe' }
                StartUtc           = if ($procStartByPid.ContainsKey($pidInt)) { $procStartByPid[$pidInt] } else { $null }
            })
        }
    }

    $missingTimes = 0
    $emittedPids = @{}
    foreach ($root in $roots) {
        if ($BudgetSeconds -le 0 -or $sw.Elapsed.TotalSeconds -ge $BudgetSeconds) { $truncated = $true; break }
        if ($null -eq $root.StartUtc) { $missingTimes++; continue }

        $queue = New-Object System.Collections.Queue
        $queue.Enqueue([PSCustomObject]@{
            ProcessId = $root.ProcessId
            Name      = $root.Name
            StartUtc  = $root.StartUtc
            Depth     = 0
        })

        while ($queue.Count -gt 0) {
            if ($sw.Elapsed.TotalSeconds -ge $BudgetSeconds) { $truncated = $true; break }
            $cur = $queue.Dequeue()
            if ($cur.Depth -ge $MaxDepth) { continue }
            if (-not $childrenByParent.ContainsKey($cur.ProcessId)) { continue }

            $orderedChildren = @($childrenByParent[$cur.ProcessId] | Sort-Object -Property @(
                @{ Expression = { $u = $procStartByPid[[int](Get-PlProp $_ 'ProcessId')]; if ($null -ne $u) { $u.Ticks } else { [int64]::MaxValue } } },
                @{ Expression = { [int](Get-PlProp $_ 'ProcessId') } }
            ))

            foreach ($child in $orderedChildren) {
                if ($sw.Elapsed.TotalSeconds -ge $BudgetSeconds) { $truncated = $true; break }
                $childPid = [int](Get-PlProp $child 'ProcessId')
                if ($rootPidSet.ContainsKey($childPid) -or $emittedPids.ContainsKey($childPid)) { continue }
                $childStart = if ($procStartByPid.ContainsKey($childPid)) { $procStartByPid[$childPid] } else { $null }
                # PID reuse guard: child must have a known start time strictly later than its parent.
                if ($null -eq $childStart) { $missingTimes++; continue }
                if ($childStart -le $cur.StartUtc) { continue }

                if ($findings.Count -ge $MaxFindings) { $truncated = $true; break }

                $emittedPids[$childPid] = $true
                $nextDepth = $cur.Depth + 1
                $childName = [string](Get-PlProp $child 'Name')
                $childExe  = Get-PlProp $child 'ExecutablePath'
                $childCmd  = Get-PlProp $child 'CommandLine'
                $isShell   = Test-PlShellOrScriptHost -Name $childName -ExecutablePath ([string]$childExe)

                [void]$findings.Add([PSCustomObject]@{
                    InstanceKey         = $root.InstanceKey
                    InstanceIdentifier  = $root.InstanceIdentifier
                    RootProcessId       = [int]$root.ProcessId
                    RootProcessName     = [string]$root.Name
                    RootSource          = [string]$root.Source
                    ProcessId           = $childPid
                    ParentProcessId     = [int]$cur.ProcessId
                    ParentName          = [string]$cur.Name
                    Depth               = [int]$nextDepth
                    Name                = $childName
                    ExecutablePath      = if ($null -ne $childExe -and [string]$childExe -ne '') { [string]$childExe } else { $null }
                    CommandLine         = if ($null -ne $childCmd) { [string]$childCmd } else { $null }
                    StartedUtc          = $childStart.ToString('yyyy-MM-dd HH:mm:ss')
                    IsShellOrScriptHost = [bool]$isShell
                })

                if ($nextDepth -lt $MaxDepth) {
                    $queue.Enqueue([PSCustomObject]@{
                        ProcessId = $childPid
                        Name      = $childName
                        StartUtc  = $childStart
                        Depth     = $nextDepth
                    })
                }
            }
            if ($truncated) { break }
        }
        if ($truncated) { break }
    }

    $sw.Stop()
    $cov = [PSCustomObject]@{
        Collector          = 'ProcessLineage'
        Status             = if ($truncated -or $missingTimes) { 'Partial' } else { 'Complete' }
        Limit              = $MaxFindings
        EventsRead         = $procList.Count
        OldestEventReadUtc = $null
        NewestEventReadUtc = $null
        Truncated          = $truncated
        Error              = if ($missingTimes) { "Skipped $missingTimes processes without start times" }
    }
    return [PSCustomObject]@{ Findings = @($findings.ToArray()); Coverage = $cov }
}

# ===========================================================================
# MAIN
# ===========================================================================
$desktopDir = [Environment]::GetFolderPath('Desktop')
if ([string]::IsNullOrWhiteSpace($desktopDir)) { $desktopDir = $env:TEMP }
$transcriptPath = Join-Path $desktopDir ("detect-remote-access_" + (Get-Date -Format 'yyyy-MM-dd_HHmmss') + ".log")
try { Start-Transcript -Path $transcriptPath -Force | Out-Null } catch { }

$script:RunExitCode = 0
try {
    # Clear-Host touches $Host.UI.RawUI.CursorPosition, which throws
    # "The handle is invalid" when stdout is not a real console (CI runners,
    # redirected output). Guard it so non-interactive runs still work.
    try { Clear-Host } catch { }
    Write-Host "===============================================================" -ForegroundColor Cyan
    Write-Host "   Remote Access Agent Detector  (PROOF OF CONCEPT $ScriptVersion)" -ForegroundColor Cyan
    Write-Host "   READ-ONLY - nothing is stopped, changed or removed" -ForegroundColor Cyan
    Write-Host "===============================================================" -ForegroundColor Cyan
    Write-Host ""

    # --- Self test ---------------------------------------------------------
    # SYNTHETIC samples in the format we BELIEVE ScreenConnect uses. These are
    # made up, not captured from a real install - they prove the parser does
    # what we intend, NOT that the intent matches reality. Only a live test
    # can do that.
    if ($SelfTest) {
        $samples = @(
            @{ Name = 'service ImagePath (Access / unattended)'
               Text = '"C:\Program Files (x86)\ScreenConnect Client (a1b2c3d4e5f6a7b8)\ScreenConnect.ClientService.exe" "?e=Access&y=Guest&h=support.example.com&p=8041&s=11111111-2222-3333-4444-555555555555&k=BgIAAACkAABSU0ExAAIAAAEAAQ%3d%3d&c1=Acme%20IT&c2=Site-3&c3=&c4=&c5=&c6=&c7=&c8="' }
            @{ Name = 'config file fragment (Support / one-shot)'
               Text = '<appSettings><add key="a" value="?e=Support&y=Guest&h=relay.badguy.example&p=443&s=99999999-8888-7777-6666-555555555555&k=ZZZZ" /></appSettings>' }
            @{ Name = 'unknown-key blob (map is wrong on purpose)'
               Text = '?zz=1&qq=hello&h=host.example.net&ww=3' }
            @{ Name = 'no blob present at all'
               Text = '"C:\Program Files (x86)\Something	hing.exe" -service' }
        )

        Write-Host "Parser self-test (SYNTHETIC samples - not real captures)" -ForegroundColor Cyan
        $fail = 0
        foreach ($smp in $samples) {
            Write-Host ""
            Write-Host ("  " + $smp.Name) -ForegroundColor White
            $blob = Find-ScParamBlob $smp.Text
            if (-not $blob) {
                Write-Host "    blob        : (none found)" -ForegroundColor DarkYellow
                continue
            }
            Write-Host ("    blob        : {0}" -f $blob) -ForegroundColor DarkGray
            $prm = ConvertFrom-ScParamBlob $blob
            $known = @(); $unknown = @()
            foreach ($k in $prm.Keys) {
                if ($ScKnownKeys.ContainsKey($k.ToLower())) {
                    $known += ("{0}({1})={2}" -f $ScKnownKeys[$k.ToLower()], $k, $prm[$k])
                } else { $unknown += ("{0}={1}" -f $k, $prm[$k]) }
            }
            foreach ($kv in $known)   { Write-Host ("    mapped      : {0}" -f $kv) -ForegroundColor Gray }
            if ($unknown.Count -gt 0) { Write-Host ("    UNMAPPED    : {0}" -f ($unknown -join ', ')) -ForegroundColor DarkYellow }
            $ident = Get-ScIdentifier $smp.Text
            if ($ident) { Write-Host ("    identifier  : {0}" -f $ident) -ForegroundColor Gray }
        }
        Write-Host ""
        Write-Host "  Reminder: passing this proves the CODE is consistent with our" -ForegroundColor Yellow
        Write-Host "  ASSUMPTIONS. It does not prove the assumptions are right." -ForegroundColor Yellow
        return
    }

    # --- Load targets ---
    $targetsRaw = $null
    $targetsSrc = "embedded defaults"
    if (-not $TargetsFile) { $TargetsFile = Join-Path $PSScriptRoot "targets.json" }
    if ($TargetsFile -and (Test-Path -LiteralPath $TargetsFile)) {
        try {
            $targetsRaw = (Get-Content -LiteralPath $TargetsFile -Raw) | ConvertFrom-Json
            $targetsSrc = $TargetsFile
        } catch {
            Write-Host "  ! targets.json is unreadable ($($_.Exception.Message)) - using embedded defaults" -ForegroundColor Yellow
        }
    }
    if (-not $targetsRaw) { $targetsRaw = $DefaultTargetsJson | ConvertFrom-Json }
    $allTargets = @($targetsRaw.targets)

    if ($ListTargets) {
        Write-Host "Targets (source: $targetsSrc)" -ForegroundColor Cyan
        Write-Host ""
        foreach ($t in $allTargets) {
            $mark = if ($t.enabled) { "[on ]" } else { "[off]" }
            $deep = if ($t.deep) { " (deep module)" } else { "" }
            Write-Host ("  {0}  {1,-18} {2}{3}" -f $mark, $t.id, $t.name, $deep)
        }
        Write-Host ""
        Write-Host "Enable/disable by editing targets.json, or use -Target id1,id2 / -All" -ForegroundColor DarkGray
        return
    }

    # --- Which targets are we running? ---
    # powershell.exe -File passes "a,b" as a single token rather than an array,
    # so the .bat launcher would otherwise break. Split defensively.
    if ($Target) {
        $Target = @($Target |
                    ForEach-Object { $_ -split ',' } |
                    ForEach-Object { $_.Trim() } |
                    Where-Object { $_ })
    }

    if ($Target -and $Target.Count -gt 0) {
        $selected = @($allTargets | Where-Object { $Target -contains $_.id })
        $unknown  = @($Target | Where-Object { $id = $_; -not ($allTargets | Where-Object { $_.id -eq $id }) })
        foreach ($u in $unknown) { Write-Host "  ! Unknown target id: $u" -ForegroundColor Yellow }
    } elseif ($All) {
        $selected = $allTargets
    } else {
        $selected = @($allTargets | Where-Object { $_.enabled })
    }
    if ($selected.Count -eq 0) {
        Write-Host "  ! No targets selected. Try -ListTargets." -ForegroundColor Yellow
        return
    }

    $isAdmin = Test-IsAdmin
    if (-not $isAdmin) {
        Write-Host "  NOTE: not running as administrator. Service and registry data are" -ForegroundColor Yellow
        Write-Host "        usually still readable, but the System event log (service" -ForegroundColor Yellow
        Write-Host "        install history) probably is not. Re-run elevated for the" -ForegroundColor Yellow
        Write-Host "        full picture." -ForegroundColor Yellow
        Write-Host ""
    }

    # --- Output folder ---
    $stamp   = Get-Date -Format "yyyy-MM-dd_HHmmss"
    $outDir  = Join-Path $OutRoot "$env:COMPUTERNAME`_$stamp"
    $rawDir  = Join-Path $outDir "raw"
    New-Item -ItemType Directory -Path $rawDir -Force | Out-Null

    Write-Log "Output folder: $outDir" "Gray"
    Write-Log "Targets source: $targetsSrc" "Gray"
    Write-Log ("Targets selected: " + (($selected | ForEach-Object { $_.id }) -join ", ")) "Gray"

    # --- Inventory ---
    Write-Section "Collecting system inventory"
    $script:EventLogError = $null
    $services  = Get-AllServices;        Write-Log ("  services:           {0}" -f $services.Count)
    $processes = Get-AllProcesses;       Write-Log ("  processes:          {0}" -f $processes.Count)
    $uninstall = Get-AllUninstallEntries;Write-Log ("  installed programs: {0}" -f $uninstall.Count)
    $events    = @(Get-ServiceInstallEvents)
    if ($script:EventLogError) {
        Write-Log ("  service-install events: UNAVAILABLE ({0})" -f $script:EventLogError) "Yellow"
    } else {
        Write-Log ("  service-install events (7045): {0}" -f $events.Count)
    }

    # Raw inventory dumps - cheap, and useful when something is missed.
    try {
        $services  | Export-Csv (Join-Path $rawDir "services.csv") -NoTypeInformation -Encoding UTF8
        $processes | Export-Csv (Join-Path $rawDir "processes.csv") -NoTypeInformation -Encoding UTF8
        $uninstall | Export-Csv (Join-Path $rawDir "installed-programs.csv") -NoTypeInformation -Encoding UTF8
        if ($events.Count -gt 0) { $events | Export-Csv (Join-Path $rawDir "service-install-events-7045.csv") -NoTypeInformation -Encoding UTF8 }
    } catch { Write-Log "  ! Could not write a raw dump: $($_.Exception.Message)" "Yellow" }

    # --- Run modules ---
    $scResult      = $null
    $genericResult = New-Object System.Collections.ArrayList

    foreach ($t in $selected) {
        Write-Section ("Target: {0}  [{1}]" -f $t.name, $t.id)
        if ($t.deep -and $t.id -eq "screenconnect") {
            $scResult = Invoke-ScreenConnectModule -Services $services -Processes $processes `
                        -UninstallEntries $uninstall -Events $events -Target $t -RawDir $rawDir
            Write-Log ("  instances found: {0}" -f @($scResult.Instances).Count) "White"
        } else {
            $hits = @(Invoke-GenericModule -Services $services -Processes $processes `
                      -UninstallEntries $uninstall -Target $t)
            Write-Log ("  artifacts found: {0}" -f $hits.Count) "White"
            [void]$genericResult.Add([PSCustomObject]@{ Id = $t.id; Name = $t.name; Hits = $hits; Count = $hits.Count })
        }
    }

    # --- Hidden or disguised remote-management agents (every run) ----------
    Write-Section "Hidden or disguised remote-management agents"
    $disguised = $null
    try {
        $disguised = Find-DisguisedAgentEvidence -Services $services
    } catch {
        Write-Log "  ! Disguised agent check failed: $($_.Exception.Message)" "Yellow"
        $disguised = [PSCustomObject]@{ Findings = @(); Removals = @(); Coverage = [PSCustomObject]@{ Collector = 'DisguisedAgents'; Status = 'Failed'; ServicesChecked = @($services).Count; Error = $_.Exception.Message } }
    }
    Write-Log ("  findings: {0}" -f @($disguised.Findings).Count) "White"

    # --- Phase 2 (P0) & Phase 3 (P1) review-only collectors ------------------
    # Kept outside Invoke-ScreenConnectModule so unit tests stay hermetic.
    if ($scResult) {
        Write-Section "Additional ScreenConnect evidence (review-only)"
        $reviewFindings = New-Object System.Collections.ArrayList
        $activityEvents = New-Object System.Collections.ArrayList
        $scanCoverage   = New-Object System.Collections.ArrayList

        if ($script:ServiceInstallEventCoverage) { [void]$scanCoverage.Add($script:ServiceInstallEventCoverage) }
        foreach ($irf in @($scResult.InstallerReviewFindings)) { [void]$reviewFindings.Add($irf) }

        try {
            [void]$scanCoverage.Add((Get-ScInstallerIdentity -InstallerFiles $scResult.InstallerFiles))
        } catch {
            [void]$scanCoverage.Add([pscustomobject]@{ Collector = 'InstallerIdentity'; Status = 'Failed'; Error = $_.Exception.Message })
            Write-Log "  ! Installer identity failed: $($_.Exception.Message)" "Yellow"
        }

        # Registry service fallback (P1) runs before binary sweep so registry-only
        # Win32 services also get binary metadata inspection.
        $regExtraSvcs = @()
        try {
            $regFb = Get-ScRegistryServiceFallback -CimServices $services
            $regExtraSvcs = @($regFb.ExtraServices)
            foreach ($rf in @($regFb.Findings)) { [void]$reviewFindings.Add($rf) }
            if ($regFb.Coverage) { [void]$scanCoverage.Add($regFb.Coverage) }
        } catch {
            Write-Log "  ! Registry service fallback failed: $($_.Exception.Message)" "Yellow"
        }

        try {
            $binRes = Find-ScBinaryMetadataEvidence -Services $services -Processes $processes -Instances $scResult.Instances -ExtraServices $regExtraSvcs
            foreach ($bf in @($binRes.Findings)) { [void]$reviewFindings.Add($bf) }
            if ($binRes.Coverage) { [void]$scanCoverage.Add($binRes.Coverage) }
            Write-Log ("  binary metadata hits:         {0}" -f @($binRes.Findings).Count) "Gray"
        } catch {
            Write-Log "  ! Binary metadata sweep failed: $($_.Exception.Message)" "Yellow"
        }

        try {
            $appRes = Get-ScApplicationActivity
            foreach ($ae in @($appRes.Events)) { [void]$activityEvents.Add($ae) }
            if ($appRes.Coverage) { [void]$scanCoverage.Add($appRes.Coverage) }
            Write-Log ("  ScreenConnect App-log events: {0}" -f @($appRes.Events).Count) "Gray"
        } catch {
            Write-Log "  ! ScreenConnect Application log scan failed: $($_.Exception.Message)" "Yellow"
        }

        try {
            $knownInstPaths = New-Object System.Collections.ArrayList
            foreach ($inf in @($scResult.InstallerFiles)) { if ($inf.Path) { [void]$knownInstPaths.Add([string]$inf.Path) } }
            $knownInstDirs = New-Object System.Collections.ArrayList
            foreach ($ci in @($scResult.Instances)) {
                if ($ci.InstallDir) { [void]$knownInstDirs.Add([string]$ci.InstallDir) }
                if ($ci.EvidenceDir) { [void]$knownInstDirs.Add([string]$ci.EvidenceDir) }
                if ($ci.MainExe) {
                    [void]$knownInstPaths.Add([string]$ci.MainExe)
                    $md = Split-Path -Parent ([string]$ci.MainExe)
                    if ($md) { [void]$knownInstDirs.Add($md) }
                }
                foreach ($cp in @($ci.Processes)) {
                    if ($cp.ExecutablePath) { [void]$knownInstPaths.Add([string]$cp.ExecutablePath) }
                }
            }
            $supRes = Find-ScSupportArtifacts -ExcludePaths @($knownInstPaths.ToArray()) -ExcludeDirs @($knownInstDirs.ToArray())
            foreach ($sf in @($supRes.Findings)) { [void]$reviewFindings.Add($sf) }
            if ($supRes.Coverage) { [void]$scanCoverage.Add($supRes.Coverage) }
            Write-Log ("  ClickOnce / Support hits:     {0}" -f @($supRes.Findings).Count) "Gray"
        } catch {
            Write-Log "  ! ClickOnce / Support scan failed: $($_.Exception.Message)" "Yellow"
        }

        try {
            $registryResult = Find-ScInstallerDatabase -Instances $scResult.Instances
            foreach ($finding in $registryResult.Findings) { [void]$reviewFindings.Add($finding) }
            [void]$scanCoverage.Add($registryResult.Coverage)
        } catch {
            [void]$scanCoverage.Add([PSCustomObject]@{ Collector = 'InstallerDatabase'; Status = 'Failed'; Error = $_.Exception.Message })
        }

        try {
            $registryResult = Find-ScLeftoverRegistration -Instances $scResult.Instances -Historical $scResult.Historical -Profiles $script:UserProfileCache
            foreach ($finding in $registryResult.Findings) { [void]$reviewFindings.Add($finding) }
            [void]$scanCoverage.Add($registryResult.Coverage)
        } catch {
            [void]$scanCoverage.Add([PSCustomObject]@{ Collector = 'LeftoverRegistration'; Status = 'Failed'; Error = $_.Exception.Message })
        }

        try {
            $persRes = Find-ScPersistenceAndUninstallReview -UninstallEntries $uninstall -Instances $scResult.Instances -ToolDir $PSScriptRoot
            foreach ($pf in @($persRes.Findings)) { [void]$reviewFindings.Add($pf) }
            if ($persRes.Coverage) { [void]$scanCoverage.Add($persRes.Coverage) }
            Write-Log ("  persistence/uninstall hits:   {0}" -f @($persRes.Findings).Count) "Gray"
        } catch {
            Write-Log "  ! Persistence/uninstall review scan failed: $($_.Exception.Message)" "Yellow"
        }

        try {
            $addEv = Get-ScAdditionalActivityEvents -Instances $scResult.Instances -IsAdmin $isAdmin -ToolDir $PSScriptRoot
            foreach ($ae in @($addEv.Events)) { [void]$activityEvents.Add($ae) }
            foreach ($ac in @($addEv.Coverage)) { [void]$scanCoverage.Add($ac) }
            Write-Log ("  additional activity events:   {0}" -f @($addEv.Events).Count) "Gray"
        } catch {
            Write-Log "  ! Additional event log scan failed: $($_.Exception.Message)" "Yellow"
        }

        $processLineage = New-Object System.Collections.ArrayList
        try {
            $linRes = Get-ScProcessLineage -Processes $processes -Instances $scResult.Instances -ReviewFindings @($reviewFindings.ToArray())
            foreach ($pl in @($linRes.Findings)) { [void]$processLineage.Add($pl) }
            if ($linRes.Coverage) { [void]$scanCoverage.Add($linRes.Coverage) }
            Write-Log ("  running child processes:      {0}" -f @($linRes.Findings).Count) "Gray"
        } catch {
            Write-Log "  ! Process lineage scan failed: $($_.Exception.Message)" "Yellow"
            [void]$scanCoverage.Add([PSCustomObject]@{
                Collector          = 'ProcessLineage'
                Status             = 'Failed'
                Limit              = 200
                EventsRead         = 0
                OldestEventReadUtc = $null
                NewestEventReadUtc = $null
                Truncated          = $false
                Error              = $_.Exception.Message
            })
        }

        $sortedActivity = @($activityEvents.ToArray() | Sort-Object -Property TimeUtc -Descending)
        $scResult | Add-Member -NotePropertyName ReviewFindings -NotePropertyValue @($reviewFindings.ToArray()) -Force
        $scResult | Add-Member -NotePropertyName ActivityEvents -NotePropertyValue $sortedActivity -Force
        $scResult | Add-Member -NotePropertyName ProcessLineage -NotePropertyValue @($processLineage.ToArray()) -Force
        $scResult | Add-Member -NotePropertyName ScanCoverage   -NotePropertyValue @($scanCoverage.ToArray())   -Force
    }

    # --- Leftover remote-tool folders (offered for quarantine at review) -------
    $leftoverItems = @()
    try {
        $leftoverItems = @(Get-LeftoverItems -ReviewFindings $(if ($scResult) { @($scResult.ReviewFindings) } else { @() }) -OtherTargets @($genericResult.ToArray()) -Processes $processes)
    } catch {
        Write-Log "  ! Leftover folder check failed: $($_.Exception.Message)" "Yellow"
    }

    # --- Campaign indicators -------------------------------------------------
    # Per-instance warnings, then the leftover / event-history check. Both are
    # read-only and never change what removal does; they tell the technician
    # what the PC has been through. Only run with the ScreenConnect target.
    $campaign = $null
    if ($scResult) {
        Write-Section "Known ScreenConnect campaign check"
        $indicators = Get-ScIndicators -OverridePath (Join-Path $PSScriptRoot 'indicators.json')
        foreach ($list in $indicators) {
            Write-Log ("  Indicators: {0} (as of {1}, {2})" -f $list.name, $list.asOf, $list.Source) "Gray"
        }
        $allInst = @($scResult.Instances)
        foreach ($inst in $allInst) {
            $inst['Warnings'] = @(Get-ScInstanceWarnings -Instance $inst -Indicators $indicators -AllInstances $allInst)
        }
        try {
            $campaign = Invoke-ScCampaignCheck -Indicators $indicators -Processes $processes -ServiceInstallEvents $events
            if ($script:EventLogError) { $campaign.Errors = @($campaign.Errors) + @("service installs (System 7045): $($script:EventLogError)") }
        } catch {
            Write-Log "  ! Campaign check failed: $($_.Exception.Message)" "Yellow"
            $campaign = [PSCustomObject]@{ Name = $indicators.name -join ', '; AsOf = $indicators.asOf -join ', '; Source = $indicators.Source -join ', '; Findings = @(); Checked = @(); Errors = @("campaign check: $($_.Exception.Message)") }
        }
        $campaign | Add-Member -NotePropertyName InstanceCount -NotePropertyValue $allInst.Count -Force
        $campaign | Add-Member -NotePropertyName MultipleClients -NotePropertyValue ($allInst.Count -gt 1) -Force
    }

    # --- Console report: ScreenConnect ---
    if ($scResult) {
        Write-Section "ScreenConnect instances"
        if (@($scResult.Instances).Count -eq 0) {
            Write-Host "  None found." -ForegroundColor Green
            [void]$script:LogLines.Add("  None found.")
        }
        foreach ($i in $scResult.Instances) {
            Write-Host ""
            Write-Host ("  Instance: {0}" -f $(if ($i.Identifier) { $i.Identifier } else { $i.Key })) -ForegroundColor White
            foreach ($wn in @($i.Warnings)) {
                $label = if ($wn.Code -eq 'TamperedBinary') { 'SIGNATURE HASH MISMATCH' } elseif ($wn.Level -eq 'High') { 'KNOWN CAMPAIGN INDICATOR' } else { 'CHECK' }
                $line = "    {0}: {1}" -f $label, $wn.Text
                Write-Host $line -ForegroundColor $(if ($wn.Level -eq 'High') { 'Red' } else { 'Yellow' })
                [void]$script:LogLines.Add($line)
            }
            if ($i.Renamed) {
                $line = "    RENAMED COPY: found only by its ScreenConnect launch string (the service/files do not carry the ScreenConnect name). Automatic removal skips it - remove it by hand."
                Write-Host $line -ForegroundColor Red
                [void]$script:LogLines.Add($line)
            }
            $rows = @(
                @("Install dir",     $i.InstallDir),
                @("Found via",       ($i.Sources -join ", ")),
                @("Service",         $i.ServiceName),
                @("Service state",   "$($i.ServiceState) / $($i.ServiceStartMode) / $($i.ServiceAccount)"),
                @("RELAY HOST",      $i.RelayHost),
                @("Relay port",      $i.RelayPort),
                @("Session type",    $i.SessionType),
                @("Role",            $i.Role),
                @("Session id",      $i.SessionId),
                @("Server key f/p",  $i.ServerKeyFingerprint),
                @("Blob source",     $i.ParamBlobSource),
                @("Dir created",     $i.InstallDirCreatedUtc),
                @("Uninstall entry", $i.UninstallDisplayName),
                @("Version",         $i.DisplayVersion),
                @("Publisher",       $i.Publisher)
            )
            foreach ($r in $rows) {
                if ($null -eq $r[1] -or "$($r[1])".Trim() -eq "" -or "$($r[1])" -eq " /  / ") { continue }
                $color = if ($r[0] -eq "RELAY HOST") { "Yellow" } else { "Gray" }
                $line = "    {0,-16} {1}" -f ($r[0] + ":"), $r[1]
                Write-Host $line -ForegroundColor $color
                [void]$script:LogLines.Add($line)
            }
            if ($i.File -and $i.File.SignatureStatus) {
                $line = "    {0,-16} {1} ({2})" -f "Signature:", $i.File.SignatureStatus, $i.File.SignerSubject
                Write-Host $line -ForegroundColor Gray
                [void]$script:LogLines.Add($line)
            }
            foreach ($cp in $i.CustomProperties.Keys) {
                if (-not $i.CustomProperties[$cp]) { continue }
                $line = "    {0,-16} {1}" -f ("$cp" + ":"), $i.CustomProperties[$cp]
                Write-Host $line -ForegroundColor Gray
                [void]$script:LogLines.Add($line)
            }
            if ($i.UnknownParams.Count -gt 0) {
                $line = "    {0,-16} {1}" -f "Unmapped keys:", (($i.UnknownParams.Keys) -join ", ")
                Write-Host $line -ForegroundColor DarkYellow
                [void]$script:LogLines.Add($line)
            }
            if (@($i.Connections).Count -gt 0) {
                foreach ($c in $i.Connections) {
                    $line = "    {0,-16} {1}:{2} -> {3}:{4} [{5}]" -f "Connection:", $c.LocalAddress, $c.LocalPort, $c.RemoteAddress, $c.RemotePort, $c.State
                    Write-Host $line -ForegroundColor Gray
                    [void]$script:LogLines.Add($line)
                }
            }
        }

        Write-Section "ScreenConnect installer files in user folders"
        if (@($scResult.InstallerFiles).Count -eq 0) {
            Write-Host "  None found." -ForegroundColor Green
            [void]$script:LogLines.Add("  None found.")
        }
        foreach ($f in @($scResult.InstallerFiles)) {
            $line = "  {0}" -f $f.Path
            Write-Host $line -ForegroundColor Yellow
            [void]$script:LogLines.Add($line)
            $line = "    {0,-16} {1} ({2}); {3} bytes; modified {4} UTC" -f "Found by:", $f.MatchedBy, $f.Owner, $f.SizeBytes, $f.ModifiedUtc
            Write-Host $line -ForegroundColor Gray
            [void]$script:LogLines.Add($line)
            $line = "    {0,-16} {1}{2}" -f "Signature:", $f.SignatureStatus, $(if ($f.SignerSubject) { " (" + $f.SignerSubject + ")" } else { "" })
            Write-Host $line -ForegroundColor Gray
            [void]$script:LogLines.Add($line)
            if ($f.PSObject.Properties['HostUrl'] -and $f.HostUrl) {
                $line = "    {0,-16} {1}" -f "Download URL:", $f.HostUrl
                Write-Host $line -ForegroundColor Gray
                [void]$script:LogLines.Add($line)
            }
        }

        if (@($scResult.ReviewFindings).Count -gt 0) {
            Write-Section ("Review-only ScreenConnect findings ({0}) - not auto-removed" -f @($scResult.ReviewFindings).Count)
            foreach ($rf in @($scResult.ReviewFindings | Select-Object -First 30)) {
                $line = "  [{0}/{1}] {2}  {3}" -f $rf.Kind, $rf.Source, $rf.Identity, $rf.Path
                Write-Host $line -ForegroundColor Yellow
                [void]$script:LogLines.Add($line)
                if ($rf.Reason) {
                    $line = "      " + $rf.Reason
                    Write-Host $line -ForegroundColor Gray
                    [void]$script:LogLines.Add($line)
                }
            }
        }

        if (@($scResult.ActivityEvents).Count -gt 0) {
            Write-Section ("ScreenConnect activity events ({0})" -f @($scResult.ActivityEvents).Count)
            foreach ($ae in @($scResult.ActivityEvents | Select-Object -First 20)) {
                $line = "  {0}  [{1}/{2}] {3}: {4}" -f $ae.TimeUtc, $ae.LogName, $ae.EventId, $ae.Activity, $ae.Detail
                Write-Host $line -ForegroundColor Gray
                [void]$script:LogLines.Add($line)
            }
        }

        if ($scResult.PSObject.Properties['ProcessLineage'] -and @($scResult.ProcessLineage).Count -gt 0) {
            Write-Section ("Child processes (point-in-time snapshot, {0})" -f @($scResult.ProcessLineage).Count)
            foreach ($pl in @($scResult.ProcessLineage | Select-Object -First 30)) {
                $flag = if ($pl.IsShellOrScriptHost) { ' [SHELL/SCRIPT]' } else { '' }
                if ($pl.RootSource -eq 'ClickOnceHost') { $flag += ' [UNCONFIRMED ClickOnce host]' }
                else { $flag += ' [ScreenConnect]' }
                $line = "  [L{0}] PID {1} (parent {2} {3}) {4}{5}  started {6} UTC" -f $pl.Depth, $pl.ProcessId, $pl.ParentProcessId, $pl.ParentName, $pl.Name, $flag, $pl.StartedUtc
                Write-Host $line -ForegroundColor $(if ($pl.IsShellOrScriptHost) { 'Yellow' } else { 'Gray' })
                [void]$script:LogLines.Add($line)
                if ($pl.CommandLine) {
                    $cl = [string]$pl.CommandLine
                    if ($cl.Length -gt 300) { $cl = $cl.Substring(0, 300) + '...' }
                    $line = "      " + $cl
                    Write-Host $line -ForegroundColor Gray
                    [void]$script:LogLines.Add($line)
                }
            }
        }

        if (@($scResult.ParseIssues).Count -gt 0) {
            Write-Section "PARSE PROBLEMS - send these back so the parser can be fixed"
            foreach ($p in $scResult.ParseIssues) {
                Write-Host ("  [{0}] {1}" -f $(if ($p.Identifier) { $p.Identifier } else { $p.Key }), $p.Issue) -ForegroundColor Red
                [void]$script:LogLines.Add("  PARSE ISSUE [$($p.Key)]: $($p.Issue)")
            }
            Write-Host ""
            Write-Host "  The raw\ folder has the verbatim config files - that is what we need." -ForegroundColor Yellow
        }

        if (@($scResult.Historical).Count -gt 0) {
            Write-Section "Historical service installs (7045) with no live install"
            foreach ($h in $scResult.Historical) {
                $line = "  {0}  {1}" -f $h.TimeUtc, $(if ($h.Identifier) { $h.Identifier } else { "(no identifier parsed)" })
                Write-Host $line -ForegroundColor Yellow
                [void]$script:LogLines.Add($line)
            }
        }
    }

    # --- Console report: campaign check ---
    if ($campaign) {
        Write-Section ("Known campaign: " + $campaign.Name + " (indicators as of " + $campaign.AsOf + ")")
        if ($campaign.MultipleClients) {
            $line = "  MORE THAN ONE ScreenConnect client is installed ($($campaign.InstanceCount)). SCKit adds a second client beside the customer's own one; confirm every relay host above."
            Write-Host $line -ForegroundColor Yellow
            [void]$script:LogLines.Add($line)
        }
        $shown = @($campaign.Findings | Where-Object { $_.Level -ne 'Info' })
        if ($shown.Count -eq 0) {
            $line = "  No leftovers or log traces of it were found in what was checked."
            Write-Host $line -ForegroundColor Green
            [void]$script:LogLines.Add($line)
        }
        foreach ($f in $shown) {
            $line = "  [{0}] {1}: {2}{3}" -f $(if ($f.Level -eq 'High') { 'FOUND' } else { 'CHECK' }), $f.Kind, $f.Where, $(if ($f.TimeUtc) { " (" + $f.TimeUtc + " UTC)" } else { "" })
            Write-Host $line -ForegroundColor $(if ($f.Level -eq 'High') { 'Red' } else { 'Yellow' })
            [void]$script:LogLines.Add($line)
            $line = "      " + $f.Detail
            Write-Host $line -ForegroundColor Gray
            [void]$script:LogLines.Add($line)
        }
        $infoCount = @($campaign.Findings | Where-Object { $_.Level -eq 'Info' }).Count
        if ($infoCount -gt 0) {
            $line = "  ScreenConnect install history (MsiInstaller): $infoCount event(s), listed in the report."
            Write-Host $line -ForegroundColor Gray
            [void]$script:LogLines.Add($line)
        }
        foreach ($er in @($campaign.Errors)) {
            $line = "  NOT CHECKED - " + $er
            Write-Host $line -ForegroundColor Yellow
            [void]$script:LogLines.Add($line)
        }
        $line = "  A clean result here is not proof: the kit can delete its own traces. Never connect to a suspect PC through ScreenConnect."
        Write-Host $line -ForegroundColor Gray
        [void]$script:LogLines.Add($line)
    }

    # --- Console report: other targets ---
    foreach ($g in $genericResult) {
        if (@($g.Hits).Count -eq 0) { continue }
        Write-Section ("Other target: {0}" -f $g.Name)
        foreach ($h in $g.Hits) {
            $line = "    {0,-18} {1}  {2}" -f $h.Kind, $h.Name, $h.Path
            Write-Host $line -ForegroundColor Gray
            [void]$script:LogLines.Add($line)
        }
    }

    # --- Console report: leftover folders ---
    if (@($leftoverItems).Count -gt 0) {
        Write-Section ("Leftover remote-tool folders (" + @($leftoverItems).Count + ") - offered for quarantine at review")
        foreach ($li in @($leftoverItems)) {
            $line = "  {0}  {1}" -f $li.Product, $li.Path
            Write-Host $line -ForegroundColor Yellow
            [void]$script:LogLines.Add($line)
            $line = "      " + $li.Reason + " (" + $li.Files + " file(s)" + $(if ($li.NewestFileUtc) { ", newest " + $li.NewestFileUtc + " UTC" } else { '' }) + ")"
            Write-Host $line -ForegroundColor Gray
            [void]$script:LogLines.Add($line)
        }
    }

    # --- Console report: hidden or disguised agents ---
    $disguisedFindings = @()
    if ($disguised) { $disguisedFindings = @($disguised.Findings) }
    if ($disguisedFindings.Count -gt 0) {
        Write-Section "Hidden or disguised remote-management agents"
        foreach ($f in $disguisedFindings) {
            $isHigh = ($f.Level -eq 'High')
            $what = if ($f.Kind -eq 'ManageEngineAgent') { 'ManageEngine Endpoint Central agent' } else { 'Service pretending to be part of Windows' }
            $line = "  [{0}] {1}{2}" -f $(if ($isHigh) { 'FOUND' } else { 'CHECK' }), $what, $(if ($f.ServiceName) { ": service '" + $f.ServiceName + "'" } else { '' })
            Write-Host $line -ForegroundColor $(if ($isHigh) { 'Red' } else { 'Yellow' })
            [void]$script:LogLines.Add($line)
            $detailLines = New-Object System.Collections.ArrayList
            if ($f.Path) { [void]$detailLines.Add("Program:   " + $f.Path) }
            if ($f.SignerSubject -or $f.SignatureStatus) { [void]$detailLines.Add("Signature: " + $f.SignatureStatus + $(if ($f.SignerSubject) { " - " + $f.SignerSubject } else { '' })) }
            if ($f.Server) {
                $srv = $f.Server
                $addr = @($srv.ServerName, $srv.ServerAddress, $srv.ServerAddress2) | Where-Object { $_ } | Select-Object -Unique
                if (@($addr).Count -gt 0) { [void]$detailLines.Add("Server:    " + (@($addr) -join ', ') + $(if ($srv.ServerPort) { " port " + $srv.ServerPort } else { '' }) + $(if ($srv.ServerComputerName) { " (server PC " + $srv.ServerComputerName + ")" } else { '' })) }
                if ($srv.Edition) { [void]$detailLines.Add("Edition:   " + $srv.Edition + $(if ($srv.CustomerName -or $srv.CustomerId) { "; this PC is customer '" + $srv.CustomerName + "' #" + $srv.CustomerId } else { '' })) }
                if ($srv.InstalledUtc) { [void]$detailLines.Add("Installed: " + $srv.InstalledUtc + " UTC" + $(if ($srv.LastContactUtc) { "; last reached its server " + $srv.LastContactUtc + " UTC" } else { '' })) }
                if ($srv.InstalledFrom) { [void]$detailLines.Add("From file: " + $srv.InstalledFrom) }
            }
            foreach ($r in @($f.Reasons)) { [void]$detailLines.Add("Why:       " + $r) }
            [void]$detailLines.Add("What to do: " + $f.Advice)
            foreach ($dl in $detailLines) {
                $line = "      " + $dl
                Write-Host $line -ForegroundColor Gray
                [void]$script:LogLines.Add($line)
            }
        }
        $line = "  Not removed automatically: a remote-management agent can be the customer's own IT. Read the report before you act."
        Write-Host $line -ForegroundColor Gray
        [void]$script:LogLines.Add($line)
    }
    if ($disguised -and $disguised.Coverage -and $disguised.Coverage.Error) {
        $line = "  NOT CHECKED - disguised agents: " + $disguised.Coverage.Error
        Write-Host $line -ForegroundColor Yellow
        [void]$script:LogLines.Add($line)
    }

    # --- Write results ---
    $result = [PSCustomObject]@{
        Tool                   = "detect-remote-access.ps1"
        Version                = $ScriptVersion
        DetectionSchemaVersion = 2
        RunId                  = (Split-Path -Leaf $outDir)
        GeneratedUtc    = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss")
        ComputerName    = $env:COMPUTERNAME
        RunAsUser       = "$env:USERDOMAIN\$env:USERNAME"
        IsAdmin         = $isAdmin
        OSCaption       = (Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).Caption
        PSVersion       = $PSVersionTable.PSVersion.ToString()
        TargetsSource   = $targetsSrc
        TargetsSelected = @($selected | ForEach-Object { $_.id })
        EventLogError   = $script:EventLogError
        ScreenConnect   = $scResult
        CampaignCheck   = $campaign
        OtherTargets    = $genericResult.ToArray()
        DisguisedAgents = $disguised
        LeftoverItems   = @($leftoverItems)
    }

    $jsonPath = Join-Path $outDir "findings.json"
    $result | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $jsonPath -Encoding UTF8

    $sumPath = Join-Path $outDir "SUMMARY.txt"
    Set-Content -LiteralPath $sumPath -Value ($script:LogLines -join "`r`n") -Encoding UTF8

    Write-Section "Done"
    $scCount = 0
    $scInstallerCount = 0
    if ($scResult) { $scCount = @($scResult.Instances).Count; $scInstallerCount = @($scResult.InstallerFiles).Count }
    $otherCount = 0
    foreach ($g in $genericResult) { $otherCount += @($g.Hits).Count }

    Write-Host ("  ScreenConnect instances : {0}" -f $scCount) -ForegroundColor $(if ($scCount -gt 0) { "Yellow" } else { "Green" })
    Write-Host ("  Installer files         : {0}" -f $scInstallerCount) -ForegroundColor $(if ($scInstallerCount -gt 0) { "Yellow" } else { "Green" })
    Write-Host ("  Other target artifacts  : {0}" -f $otherCount) -ForegroundColor $(if ($otherCount -gt 0) { "Yellow" } else { "Green" })
    $disguisedHigh = @($disguisedFindings | Where-Object { $_.Level -eq 'High' }).Count
    $disguisedReview = $disguisedFindings.Count - $disguisedHigh
    Write-Host ("  Leftover folders        : {0}" -f @($leftoverItems).Count) -ForegroundColor $(if (@($leftoverItems).Count -gt 0) { "Yellow" } else { "Green" })
    Write-Host ("  Disguised agents        : {0}" -f $disguisedFindings.Count) -ForegroundColor $(if ($disguisedHigh -gt 0) { "Red" } elseif ($disguisedReview -gt 0) { "Yellow" } else { "Green" })
    if ($campaign -or $disguisedHigh -gt 0) {
        $hi = $disguisedHigh
        if ($campaign) { $hi += @($campaign.Findings | Where-Object { $_.Level -eq 'High' }).Count + @($scResult.Instances | ForEach-Object { @($_.Warnings) } | Where-Object { $_.Level -eq 'High' }).Count }
        Write-Host ("  High priority findings  : {0}" -f $hi) -ForegroundColor $(if ($hi -gt 0) { "Red" } else { "Green" })
    }
    if ($scResult -and @($scResult.ParseIssues).Count -gt 0) {
        Write-Host ("  PARSE PROBLEMS          : {0}  <-- needs attention" -f @($scResult.ParseIssues).Count) -ForegroundColor Red
    }
    Write-Host ""
    Write-Host "  Results: $outDir" -ForegroundColor Cyan

    # --- Zip to Desktop (same convention as the log pullers) ---
    if (-not $NoZip) {
        $zipPath = Join-Path $desktopDir ("RemoteAccessScan_" + $env:COMPUTERNAME + "_" + $stamp + ".zip")
        try {
            Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
            [System.IO.Compression.ZipFile]::CreateFromDirectory($outDir, $zipPath)
            Write-Host "  Zip:     $zipPath" -ForegroundColor Cyan
        } catch {
            Write-Host "  ! Could not create the zip: $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }

    if (Test-ReportShareRequested -ShareReport:$ShareReport -NoReportShare:$NoReportShare) {
        $uploadRc = Invoke-ReportUploader -FindingsPath $jsonPath -OutputDirectory $outDir
        if ($uploadRc -ne 0) {
            Write-Log ("  ! Report share exited with code " + $uploadRc + "; local findings remain available.") "Yellow"
            $script:RunExitCode = 1
        }
    } elseif ($NoReportShare) {
        Write-Log "  Report share disabled by caller; the final report step will share once." "Gray"
    } else {
        Write-Log "  Report not shared (nothing uploaded). Re-run with -ShareReport to share it." "Gray"
    }
    Write-Host ""

} catch {
    Write-Host ""
    Write-Host "FAILED: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host $_.ScriptStackTrace -ForegroundColor DarkGray
    $script:RunExitCode = 1
} finally {
    try { Stop-Transcript | Out-Null } catch { }

    # --- Preserve a copy of the console transcript in the run folder --------
    # The transcript's home is the Desktop (detect-remote-access_<stamp>.log);
    # a copy is also left in -TranscriptCopyDir when the caller provided one
    # (START-HERE.bat / sc-cleanup.ps1 pass the C:\RIT-SCC run root) and
    # otherwise in this run's results folder, so the run's evidence stays
    # complete no matter where the technician looks. The Desktop original is
    # never moved or deleted. A failed copy is reported loudly (never silent)
    # but does not fail the run: the transcript still exists on the Desktop.
    $transcriptDestDir = $null
    if ($TranscriptCopyDir) { $transcriptDestDir = $TranscriptCopyDir }
    elseif ($outDir) { $transcriptDestDir = $outDir }
    if ($transcriptDestDir) {
        $transcriptCopyPath = Join-Path $transcriptDestDir 'detect-remote-access.log'
        $sameFile = $false
        try {
            $sameFile = [System.IO.Path]::GetFullPath($transcriptPath) -ieq [System.IO.Path]::GetFullPath($transcriptCopyPath)
        } catch {
            $sameFile = $false
        }
        if ($sameFile) {
            Write-Host "  Transcript log is already in $transcriptDestDir - no copy needed." -ForegroundColor Gray
        } elseif (Test-Path -LiteralPath $transcriptPath -ErrorAction SilentlyContinue) {
            try {
                Copy-Item -LiteralPath $transcriptPath -Destination $transcriptCopyPath -Force -ErrorAction Stop
                Write-Host "  Transcript copy: $transcriptCopyPath" -ForegroundColor Cyan
            } catch {
                Write-Host "  ! Could not copy the transcript log into $transcriptDestDir : $($_.Exception.Message)" -ForegroundColor Yellow
            }
        } else {
            Write-Host "  ! Transcript log was not created ($transcriptPath) - no run-folder copy was made." -ForegroundColor Yellow
        }
    }

    if (-not $NoPause) {
        Write-Host ""
        Read-Host "Press Enter to close"
    }
}

# Surface failure to the caller (sc-cleanup.ps1 checks the exit code). Without
# this the catch above swallowed the error and the script always returned 0.
exit $script:RunExitCode
