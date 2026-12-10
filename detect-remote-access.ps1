<#
  detect-remote-access.ps1  -  SC-VirusCleaner detector (v1.7.37)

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
    [string]$OutRoot = "$env:USERPROFILE\Desktop\RemoteAccessScan",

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
$ScriptVersion = "1.7.55"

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
    "uninstallPatterns":["*VNC*"] }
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
# Indicators change. A file named "indicators.json" next to this script (same
# shape) replaces this list, so a technician can update it without a new
# release. A match is a hard fact; NO match is not a clean bill of health:
# the kit has a cleanup stage that deletes its own task, folder and Run key,
# which is why the event-log checks below exist.
# ---------------------------------------------------------------------------
$DefaultIndicatorsJson = @'
{
  "name": "SCKit / RelayTrap ScreenConnect campaign",
  "asOf": "2026-12-10",
  "rogueClientIds": ["2588ef5c15954b10", "ed630cc2c873b091", "de362a425905bcc4",
                     "d905b2b1b165d0a9", "4b8f4089ddaac6a9", "df1f7ef0cfacd0d8"],
  "customPropertyPrefixes": ["Exploited"],
  "relayHosts": ["newnewnew.gotdns.org", "soxnewwork.homedns.org", "payproofkit.com",
                 "cdn007-digitaldownloads.com", "mo7sen.dev", "007.from-ak.com"],
  "relayIps": ["185.99.255.28", "155.94.150.39", "185.241.211.197"],
  "dynamicDnsSuffixes": ["gotdns.org", "homedns.org", "dyndns.org", "ddns.net", "duckdns.org",
                         "no-ip.org", "no-ip.biz", "hopto.org", "zapto.org", "servebeer.com",
                         "serveftp.com", "sytes.net", "myftp.org", "freedns.afraid.org"],
  "taskNames": ["TrapWatch"],
  "runValueNames": ["RelayTrapLiteAlert"],
  "runValueDataPatterns": ["RelayTrap", "sckit-"],
  "folders": ["%ProgramData%\\RelayTrap"],
  "tempPatterns": ["sckit-*"],
  "fileNames": ["Panel-Lateral.ps1", "Panel-Lateral-free.ps1", "runnew.cmd", "Run-Lateral-Full.bat",
                "ToolboxRelayUploader.exe", "Stage0Loader.ps1", "TrapWatch.ps1", "Lite-Alert.ps1",
                "LabConfig.ps1", "Lab-context.json", "RelayTrap.cs", "RelayTrap.exe",
                "Release-Machine.cmd", "Recover-ExecutionPolicy.cmd", "TRAP-PROOF.bat",
                "Stop-LabTrap.bat", "sckit-run.bat", "sckit-decoder.ps1", "RELAY-TRAP-PROOF.txt"],
  "processNames": ["RelayTrap.exe", "ToolboxRelayUploader.exe"],
  "installerNames": ["ScreenConnect.ClientSetup", "UpdateConnect.ClientSetup"],
  "scriptStrings": ["EadF.php", "payproofkit", "mo7sen", "cdn007-digitaldownloads", "RelayTrapLiteAlert", "TrapWatch",
                    "ProgramData\\RelayTrap", "sckit-run", "sckit-decoder", "c=Exploited"]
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

function Find-ScParamBlob {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $null }
    $hits = $script:BlobRegex.Matches($Text)
    if ($hits.Count -eq 0) { return $null }

    # Prefer a blob that carries a relay host or a recognisable session type.
    $best = $null
    foreach ($m in $hits) {
        if ($m.Value -match '(?i)(^|&)h=' -or $m.Value -match '(?i)(^|&)e=(Access|Support|Meeting)') {
            if ($null -eq $best -or $m.Value.Length -gt $best.Length) { $best = $m.Value }
        }
    }
    if ($null -ne $best) { return $best }

    # Nothing recognisable - hand back the longest candidate so a human can
    # look at it. This is how we learn what we got wrong.
    foreach ($m in $hits) {
        if ($null -eq $best -or $m.Value.Length -gt $best.Length) { $best = $m.Value }
    }
    return $best
}

function ConvertFrom-ScParamBlob {
    param([string]$Blob)
    $out = [ordered]@{}
    if ([string]::IsNullOrEmpty($Blob)) { return $out }
    $b = $Blob.Trim()
    $b = $b.TrimStart('?')
    $b = $b.TrimStart('&')
    foreach ($pair in ($b -split '&')) {
        if ([string]::IsNullOrEmpty($pair)) { continue }
        $idx = $pair.IndexOf('=')
        if ($idx -lt 1) { continue }
        $k = $pair.Substring(0, $idx)
        $v = $pair.Substring($idx + 1)
        try { $v = [System.Uri]::UnescapeDataString($v) } catch { }
        $out[$k] = $v
    }
    return $out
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
        if ($sig.SignerCertificate) { $f.SignerSubject = $sig.SignerCertificate.Subject }
    } catch { }
    return $f
}

# --- BEGIN SHARED BLOCK: ScreenConnect installer files ------------------------
# Kept byte-identical in detect-remote-access.ps1 and remove-screenconnect.ps1
# (tests\test_installer_file_quarantine.ps1 checks it). Detection lists the
# installer files, the plan carries them, and removal re-checks each one with
# this same code before it is moved to quarantine.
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
    #>
    param([Parameter(Mandatory = $true)][string]$Path)
    $result = [ordered]@{ IsInstaller = $false; MatchedBy = ''; SignatureStatus = ''; SignerSubject = ''; ProductName = '' }
    $leaf = [System.IO.Path]::GetFileName($Path)
    if ($leaf -notmatch '(?i)\.(exe|msi)$') { return [PSCustomObject]$result }
    $nameSaysSc = ($leaf -match '(?i)screen\s*connect|connectwise[ ._-]*control')
    $result.ProductName = [string](Get-ScInstallerProductName -Path $Path)
    # Reading a signature hashes the whole file and is slow (a Downloads
    # folder full of installers took minutes), so it is read only for a file
    # whose name or product data already says ScreenConnect.
    if (-not $nameSaysSc -and $result.ProductName -notmatch '(?i)ScreenConnect') { return [PSCustomObject]$result }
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
    } elseif (($result.SignerSubject -match '(?i)ConnectWise|ScreenConnect') -and ($result.ProductName -match '(?i)ScreenConnect')) {
        $result.IsInstaller = $true
        $result.MatchedBy = 'ConnectWise signature and ScreenConnect product name (renamed file)'
    }
    return [PSCustomObject]$result
}

function Find-ScInstallerFiles {
    <#
        Walks each scan root (the folder itself and two levels of subfolders,
        never through a junction or symbolic link) for .exe and .msi files up
        to 200 MB and returns the ones Test-ScInstallerFile identifies, with
        the SHA256 the removal re-checks before it moves anything.
    #>
    param([object[]]$Roots, [int]$MaxDepth = 2, [long]$MaxBytes = 200MB)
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
                if (($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                if ($child.PSIsContainer) {
                    if ($next.Depth -lt $MaxDepth) { $queue.Enqueue([PSCustomObject]@{ Dir = $child.FullName; Depth = ($next.Depth + 1) }) }
                    continue
                }
                if ($child.Name -notmatch '(?i)\.(exe|msi)$') { continue }
                if ($child.Length -le 0 -or $child.Length -gt $MaxBytes) { continue }
                $key = $child.FullName.ToLowerInvariant()
                if ($seen.ContainsKey($key)) { continue }
                $seen[$key] = $true
                $match = Test-ScInstallerFile -Path $child.FullName
                if (-not $match.IsInstaller) { continue }
                $sha = $null
                try { $sha = (Get-FileHash -LiteralPath $child.FullName -Algorithm SHA256 -ErrorAction Stop).Hash } catch { }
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
                    if (-not $p.DisplayName) { continue }
                    [void]$out.Add([PSCustomObject]@{
                        RegistryKey          = ($k.PSPath -replace '^Microsoft\.PowerShell\.Core\\Registry::', '')
                        UserSid              = $rootSpec.Sid
                        UserName             = $rootSpec.User
                        KeyName              = $k.PSChildName
                        DisplayName          = $p.DisplayName
                        DisplayVersion       = $p.DisplayVersion
                        Publisher            = $p.Publisher
                        InstallDate          = $p.InstallDate
                        InstallLocation      = $p.InstallLocation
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
    # arrived. Needs admin on most builds.
    param([int]$MaxEvents = 400)
    try {
        $evts = Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045 } -MaxEvents $MaxEvents -ErrorAction Stop
        return @($evts | ForEach-Object {
            [PSCustomObject]@{
                TimeUtc = $_.TimeCreated.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss")
                Message = ($_.Message -replace '\s+', ' ').Trim()
            }
        })
    } catch {
        if ($_.FullyQualifiedErrorId -notmatch '(^|,)NoMatchingEventsFound(,|$)') {
            $script:EventLogError = $_.Exception.Message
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
    # indicators.json next to the script wins; otherwise the embedded list.
    param([string]$OverridePath)
    if ($OverridePath -and (Test-Path -LiteralPath $OverridePath)) {
        try {
            $o = (Get-Content -LiteralPath $OverridePath -Raw) | ConvertFrom-Json
            if ($o -and $o.rogueClientIds) {
                $o | Add-Member -NotePropertyName Source -NotePropertyValue $OverridePath -Force
                return $o
            }
        } catch { }
        Write-Log "  ! indicators.json is unreadable or incomplete - using the built-in list" "Yellow"
    }
    $d = $DefaultIndicatorsJson | ConvertFrom-Json
    $d | Add-Member -NotePropertyName Source -NotePropertyValue 'built-in list' -Force
    return $d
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
        published campaign indicator matched; Level Review = a sign worth a
        look, not proof (the customer's own IT can use an IP address relay).
        Never changes the instance or the removal decision.
    #>
    param($Instance, $Indicators, $AllInstances)
    $w = New-Object System.Collections.ArrayList
    function Add-W { param($Level, $Code, $Text) [void]$w.Add([PSCustomObject]@{ Level = $Level; Code = $Code; Text = $Text }) }

    $exe = $null
    if ($Instance.File) { $exe = $Instance.File.Path }
    $ids = @(Get-ScHexIds @([string]$Instance.Identifier, [string]$Instance.ServiceName, [string]$Instance.ServiceDisplayName,
                            [string]$Instance.ServiceImagePath, [string]$Instance.InstallDir, [string]$Instance.MainExe, [string]$exe))
    if ($Instance.Identifier -and $ids -notcontains ([string]$Instance.Identifier).ToLowerInvariant()) { $ids += ([string]$Instance.Identifier).ToLowerInvariant() }
    foreach ($id in $ids) {
        if (@($Indicators.rogueClientIds) -contains $id) {
            Add-W 'High' 'RogueClientId' ("Client id $id is a published rogue id of the $($Indicators.name).")
        }
    }

    $values = @()
    if ($Instance.AllParams) { foreach ($k in @($Instance.AllParams.Keys)) { $values += [string]$Instance.AllParams[$k] } }
    if ($Instance.CustomProperties) { foreach ($k in @($Instance.CustomProperties.Keys)) { $values += [string]$Instance.CustomProperties[$k] } }
    foreach ($v in $values) {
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
                Key = $Key; Identifier = $null; InstallDir = $null
                Renamed = $false
                Sources = New-Object System.Collections.ArrayList
                ServiceName = $null; ServiceDisplayName = $null; ServiceState = $null
                ServiceStartMode = $null; ServiceAccount = $null; ServiceImagePath = $null
                ParamBlob = $null; ParamBlobSource = $null
                RelayHost = $null; RelayPort = $null; SessionType = $null; Role = $null
                SessionId = $null; ServerPublicKey = $null; ServerKeyFingerprint = $null
                CustomProperties = [ordered]@{}
                UnknownParams    = [ordered]@{}
                AllParams        = [ordered]@{}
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

    function Test-ScLaunchString {
        # Returns the launch string when $Text carries a real ScreenConnect
        # client launch string, else $null. Strict on purpose, because it is
        # used on EVERY service and process, whatever they are called: it
        # needs a session type (e=Access|Support|Meeting), a relay host (h=)
        # and a session GUID (s=). The client cannot connect without them,
        # so renaming the files or the service, or using an old build with
        # an expired or missing signature, does not remove them.
        param([string]$Text)
        if ([string]::IsNullOrEmpty($Text)) { return $null }
        $blob = Find-ScParamBlob $Text
        if (-not $blob) { return $null }
        $pairs = @{}
        foreach ($pair in ($blob.Trim().TrimStart('?').TrimStart('&') -split '&')) {
            $idx = $pair.IndexOf('=')
            if ($idx -lt 1) { continue }
            $k = $pair.Substring(0, $idx).ToLowerInvariant()
            $v = $pair.Substring($idx + 1)
            try { $v = [System.Uri]::UnescapeDataString($v) } catch { }
            if (-not $pairs.ContainsKey($k)) { $pairs[$k] = $v }
        }
        if (-not $pairs.ContainsKey('e') -or $pairs['e'] -notmatch '^(?i)(Access|Support|Meeting)$') { return $null }
        if (-not $pairs.ContainsKey('h') -or [string]::IsNullOrWhiteSpace($pairs['h'])) { return $null }
        if (-not $pairs.ContainsKey('s') -or $pairs['s'] -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { return $null }
        return $blob
    }

    function Get-LaunchExePath {
        # The executable part of a service ImagePath or command line.
        param([string]$Text)
        if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
        $t = $Text.Trim()
        if ($t.StartsWith('"')) {
            $end = $t.IndexOf('"', 1)
            if ($end -gt 1) { return $t.Substring(1, $end - 1) }
            return $null
        }
        $m = [regex]::Match($t, '(?i)^(.+?\.(exe|com))(\s|$)')
        if ($m.Success) { return $m.Groups[1].Value }
        return $null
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
        if ($blob) { $slot.ParamBlob = $blob; $slot.ParamBlobSource = "service ImagePath" }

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
        if (-not $slot.ParamBlob) {
            $blob = Find-ScParamBlob $p.CommandLine
            if ($blob) { $slot.ParamBlob = $blob; $slot.ParamBlobSource = "process CommandLine" }
        }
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
            if ($dir -and -not $renamedByDir.ContainsKey($dir.ToLowerInvariant())) { $renamedByDir[$dir.ToLowerInvariant()] = $slot }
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
            if ($dir) { $renamedByDir[$dir.ToLowerInvariant()] = $slot }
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
        if (-not $slot.InstallDir -or -not (Test-Path -LiteralPath $slot.InstallDir)) { continue }

        if (-not $slot.MainExe) {
            $exe = Get-ChildItem -LiteralPath $slot.InstallDir -Filter "*.exe" -ErrorAction SilentlyContinue |
                   Where-Object { $_.Name -match '(?i)ClientService' } | Select-Object -First 1
            if (-not $exe) {
                $exe = Get-ChildItem -LiteralPath $slot.InstallDir -Filter "*.exe" -ErrorAction SilentlyContinue |
                       Select-Object -First 1
            }
            if ($exe) { $slot.MainExe = $exe.FullName }
        }

        $configs = @(Get-ChildItem -LiteralPath $slot.InstallDir -Filter "*.config" -ErrorAction SilentlyContinue)
        foreach ($cfg in $configs) {
            $text = $null
            try { $text = Get-Content -LiteralPath $cfg.FullName -Raw -ErrorAction Stop } catch { }
            [void]$slot.ConfigFiles.Add([PSCustomObject]@{
                Name        = $cfg.Name
                Path        = $cfg.FullName
                SizeBytes   = $cfg.Length
                ModifiedUtc = $cfg.LastWriteTimeUtc.ToString("yyyy-MM-dd HH:mm:ss")
            })

            # ALWAYS keep a verbatim copy - this is what lets us fix the
            # parser from real output instead of guessing again.
            if ($text -and $RawDir) {
                $safe = ("{0}__{1}" -f ($slot.Key -replace '[^A-Za-z0-9_.-]', '_'), $cfg.Name)
                $dest = Join-Path $RawDir $safe
                try {
                    Set-Content -LiteralPath $dest -Value $text -Encoding UTF8
                    [void]$rawCopied.Add($dest)
                } catch { }
            }

            if (-not $slot.ParamBlob -and $text) {
                $blob = Find-ScParamBlob $text
                if ($blob) { $slot.ParamBlob = $blob; $slot.ParamBlobSource = "config file: $($cfg.Name)" }
            }
        }

        if ($slot.MainExe) { $slot.File = Get-FileFacts $slot.MainExe }

        if (-not $slot.InstallDirCreatedUtc) {
            try {
                $slot.InstallDirCreatedUtc = (Get-Item -LiteralPath $slot.InstallDir).CreationTimeUtc.ToString("yyyy-MM-dd HH:mm:ss")
            } catch { }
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
        foreach ($k in $params.Keys) {
            $lk = $k.ToLower()
            if ($ScKnownKeys.ContainsKey($lk)) {
                $friendly = $ScKnownKeys[$lk]
                if ($friendly -like 'Custom*') { $slot.CustomProperties[$friendly] = $params[$k] }
                else { $slot[$friendly] = $params[$k] }
            } else {
                $slot.UnknownParams[$k] = $params[$k]
            }
        }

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
    foreach ($key in @($instances.Keys)) {
        $slot = $instances[$key]
        $pids = @($slot.Processes | ForEach-Object { [int]$_.ProcessId } | Select-Object -Unique)
        $slot.Connections = @($pids | ForEach-Object {
            if ($connectionsByPid.ContainsKey($_)) { $connectionsByPid[$_] }
        })
        foreach ($e in $Events) {
            if ($e.Message -match '(?i)ScreenConnect') {
                $hit = $false
                if ($slot.Identifier -and $e.Message -match [regex]::Escape($slot.Identifier)) { $hit = $true }
                elseif (-not $slot.Identifier -and $slot.ServiceName -and $e.Message -match [regex]::Escape($slot.ServiceName)) { $hit = $true }
                if ($hit) { [void]$slot.ServiceInstallEvents.Add($e) }
            }
        }
    }

    # --- 8. Historical instances from 7045 not present on disk ------------
    $historical = New-Object System.Collections.ArrayList
    # A renamed copy's install event does not say ScreenConnect, but its
    # service file name carries the launch string (SCKit installed one as
    # "Windows Update Agent (<id>)"), so those events count too.
    $liveServiceNames = @($instances.Values | ForEach-Object { $_.ServiceName } | Where-Object { $_ })
    foreach ($e in $Events) {
        $renamedEvent = $false
        if ($e.Message -notmatch '(?i)ScreenConnect') {
            if (-not (Test-ScLaunchString $e.Message)) { continue }
            $renamedEvent = $true
        }
        $ident = Get-ScIdentifier $e.Message
        if (-not $ident) { $ident = @(Get-ScHexIds @([string]$e.Message)) | Select-Object -First 1 }
        if ($ident -and $instances.Contains($ident)) { continue }
        $liveMatch = $false
        foreach ($sn in $liveServiceNames) {
            if ($e.Message -match ('(?i)Service Name:\s*' + [regex]::Escape([string]$sn) + '\s+Service File Name')) { $liveMatch = $true; break }
        }
        if ($liveMatch) { continue }
        [void]$historical.Add([PSCustomObject]@{
            TimeUtc    = $e.TimeUtc
            Identifier = $ident
            Message    = $e.Message
            Note       = $(if ($renamedEvent) { "RENAMED copy: a service carrying a ScreenConnect launch string was installed under another name, and is not present now" } else { "Service install event with no matching live install - possible removed or reinstalled instance" })
        })
    }

    # --- 9. Installer files left in user folders --------------------------
    # A downloaded or e-mailed ScreenConnect installer in someone's Downloads,
    # Desktop, Documents or Temp folder can put the client straight back.
    # Removal quarantines these together with the installed instances.
    Write-Log "  Scanning user folders for ScreenConnect installer files..."
    $installerFiles = @()
    try {
        $scanRoots = @(Get-ScInstallerScanRoots)
        Write-Log ("    folders checked: {0}" -f $scanRoots.Count)
        $installerFiles = @(Find-ScInstallerFiles -Roots $scanRoots)
    } catch {
        Write-Log "  ! Installer-file scan failed: $($_.Exception.Message)" "Yellow"
    }

    return [PSCustomObject]@{
        Instances      = @($instances.Keys | ForEach-Object { $instances[$_] })
        InstallerFiles = $installerFiles
        ParseIssues    = $parseIssues.ToArray()
        Historical     = $historical.ToArray()
        RawFilesSaved  = $rawCopied.ToArray()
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

# ===========================================================================
# MAIN
# ===========================================================================
$transcriptPath = "$env:USERPROFILE\Desktop\detect-remote-access_$(Get-Date -Format 'yyyy-MM-dd_HHmmss').log"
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

    # --- Campaign indicators -------------------------------------------------
    # Per-instance warnings, then the leftover / event-history check. Both are
    # read-only and never change what removal does; they tell the technician
    # what the PC has been through. Only run with the ScreenConnect target.
    $campaign = $null
    if ($scResult) {
        Write-Section "Known ScreenConnect campaign check"
        $indicators = Get-ScIndicators -OverridePath (Join-Path $PSScriptRoot 'indicators.json')
        Write-Log ("  Indicators: {0} (as of {1}, {2})" -f $indicators.name, $indicators.asOf, $indicators.Source) "Gray"
        $allInst = @($scResult.Instances)
        foreach ($inst in $allInst) {
            $inst['Warnings'] = @(Get-ScInstanceWarnings -Instance $inst -Indicators $indicators -AllInstances $allInst)
        }
        try {
            $campaign = Invoke-ScCampaignCheck -Indicators $indicators -Processes $processes -ServiceInstallEvents $events
            if ($script:EventLogError) { $campaign.Errors = @($campaign.Errors) + @("service installs (System 7045): $($script:EventLogError)") }
        } catch {
            Write-Log "  ! Campaign check failed: $($_.Exception.Message)" "Yellow"
            $campaign = [PSCustomObject]@{ Name = $indicators.name; AsOf = $indicators.asOf; Source = $indicators.Source; Findings = @(); Checked = @(); Errors = @("campaign check: $($_.Exception.Message)") }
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
                $line = "    {0}: {1}" -f $(if ($wn.Level -eq 'High') { 'KNOWN CAMPAIGN INDICATOR' } else { 'CHECK' }), $wn.Text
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

    # --- Write results ---
    $result = [PSCustomObject]@{
        Tool            = "detect-remote-access.ps1"
        Version         = $ScriptVersion
        RunId           = (Split-Path -Leaf $outDir)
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
    if ($campaign) {
        $hi = @($campaign.Findings | Where-Object { $_.Level -eq 'High' }).Count + @($scResult.Instances | ForEach-Object { @($_.Warnings) } | Where-Object { $_.Level -eq 'High' }).Count
        Write-Host ("  Known campaign matches  : {0}" -f $hi) -ForegroundColor $(if ($hi -gt 0) { "Red" } else { "Green" })
    }
    if ($scResult -and @($scResult.ParseIssues).Count -gt 0) {
        Write-Host ("  PARSE PROBLEMS          : {0}  <-- needs attention" -f @($scResult.ParseIssues).Count) -ForegroundColor Red
    }
    Write-Host ""
    Write-Host "  Results: $outDir" -ForegroundColor Cyan

    # --- Zip to Desktop (same convention as the log pullers) ---
    if (-not $NoZip) {
        $zipPath = "$env:USERPROFILE\Desktop\RemoteAccessScan_$env:COMPUTERNAME`_$stamp.zip"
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
