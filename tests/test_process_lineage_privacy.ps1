# test_process_lineage_privacy.ps1 - privacy / exclusion regression test for
# ScreenConnect.ProcessLineage across all shared report copies (ConnectWise
# sanitized package and MicroBin paste upload).
# Runs locally with a disposable loopback HTTP receiver; no network, no live
# uploads. PowerShell 5.1 compatible. Pure ASCII, no BOM.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$repoRoot = Split-Path -Parent $PSScriptRoot
$uploaderPath = Join-Path $repoRoot 'Submit-ConnectWiseReport.ps1'
$reportScript = Join-Path $repoRoot 'New-InvestigationReport.ps1'

$failures = New-Object System.Collections.ArrayList
function Check {
    param([string]$Name, [bool]$Condition, [string]$Details = '')
    if ($Condition) {
        Write-Host ("PASS  " + $Name)
    } else {
        $msg = "FAIL  " + $Name
        if ($Details) { $msg += " - " + $Details }
        Write-Host $msg -ForegroundColor Red
        [void]$failures.Add($msg)
    }
}

$psHost = if ($PSVersionTable.PSEdition -eq 'Desktop') {
    Join-Path $PSHOME 'powershell.exe'
} else {
    (Get-Command pwsh -ErrorAction Stop).Source
}

$pythonCommand = Get-Command python3, python -CommandType Application -All -ErrorAction SilentlyContinue |
    Where-Object { $_.Source -notmatch '\\Microsoft\\WindowsApps\\' } | Select-Object -First 1
if (-not $pythonCommand) { throw 'python is required for the disposable MicroBin receiver privacy test' }
$pythonPath = if ($pythonCommand.Source) { $pythonCommand.Source } else { $pythonCommand.Path }

$probeRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('scc-lineage-privacy-' + [guid]::NewGuid().ToString('N'))
$workDir = Join-Path $probeRoot 'run'
$null = New-Item -ItemType Directory -Path $workDir -Force
$scenarioProcesses = @()

$canaryUser = 'jdoe_private_acct'
$canarySecret = 'LINEAGE_SECRET_TOKEN_987654'
$canaryChildName = 'lineage_canary_helper.exe'
$canaryChildPath = "C:\Users\$canaryUser\AppData\Local\Temp\$canaryChildName"
$canaryCmd = "powershell.exe -NoP -c `$pw='$canarySecret'; Get-Content C:\Users\$canaryUser\Desktop\passwords.txt"

try {
    $findingsPath = Join-Path $workDir 'findings.json'
    $localReportPath = Join-Path $workDir 'report.html'

    $fixture = [ordered]@{
        Tool                   = 'detect-remote-access.ps1'
        Version                = '1.8.13-beta.11'
        DetectionSchemaVersion = 2
        RunId                  = 'VICTIM-PC-20261214'
        GeneratedUtc           = '2026-12-14 12:00:00'
        ComputerName           = 'VICTIM-PC'
        RunAsUser              = "VICTIM-PC\$canaryUser"
        IsAdmin                = $true
        OSCaption              = 'Windows 11 Pro'
        TargetsSelected        = @('screenconnect')
        ScreenConnect          = [ordered]@{
            Instances = @(
                [ordered]@{
                    Key                  = '1122334455667788'
                    Identifier           = '1122334455667788'
                    RelayHost            = 'relay-check.example'
                    RelayPort            = '443'
                    SessionType          = 'Access'
                    ServiceName          = 'ScreenConnect Client (1122334455667788)'
                    InstallDir           = 'C:\Program Files (x86)\ScreenConnect Client (1122334455667788)'
                    Processes            = @(
                        [ordered]@{
                            ProcessId       = 5100
                            ParentProcessId = 600
                            Name            = 'ScreenConnect.ClientService.exe'
                            ExecutablePath  = 'C:\Program Files (x86)\ScreenConnect Client (1122334455667788)\ScreenConnect.ClientService.exe'
                            CommandLine     = 'sc-client'
                            StartedUtc      = '2026-12-14 11:55:00'
                        }
                    )
                    Connections          = @(
                        [ordered]@{ LocalAddress = '10.0.0.55'; LocalPort = 54321; RemoteAddress = '198.51.100.7'; RemotePort = 443; State = 'Established' }
                    )
                    ServiceInstallEvents = @()
                }
            )
            ProcessLineage = @(
                [ordered]@{
                    InstanceKey         = '1122334455667788'
                    InstanceIdentifier  = '1122334455667788'
                    RootProcessId       = 5100
                    RootProcessName     = 'ScreenConnect.ClientService.exe'
                    RootSource          = 'Instance'
                    ProcessId           = 5101
                    ParentProcessId     = 5100
                    ParentName          = 'ScreenConnect.ClientService.exe'
                    Depth               = 1
                    Name                = 'powershell.exe'
                    ExecutablePath      = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
                    CommandLine         = $canaryCmd
                    StartedUtc          = '2026-12-14 11:56:00'
                    IsShellOrScriptHost = $true
                },
                [ordered]@{
                    InstanceKey         = '1122334455667788'
                    InstanceIdentifier  = '1122334455667788'
                    RootProcessId       = 5100
                    RootProcessName     = 'ScreenConnect.ClientService.exe'
                    RootSource          = 'Instance'
                    ProcessId           = 5102
                    ParentProcessId     = 5101
                    ParentName          = 'powershell.exe'
                    Depth               = 2
                    Name                = $canaryChildName
                    ExecutablePath      = $canaryChildPath
                    CommandLine         = "`"$canaryChildPath`" --token $canarySecret"
                    StartedUtc          = '2026-12-14 11:56:05'
                    IsShellOrScriptHost = $false
                }
            )
            ReviewFindings = @()
            ActivityEvents = @()
            ScanCoverage   = @(
                [ordered]@{
                    Collector  = 'ProcessLineage'
                    Status     = 'Complete'
                    Limit      = 200
                    EventsRead = 50
                    Truncated  = $false
                    Error      = $null
                }
            )
            ParseIssues    = @()
            Historical     = @()
        }
        OtherTargets = @()
    }
    $fixture | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $findingsPath -Encoding UTF8

    # 1. Local report MUST include ProcessLineage for the local technician
    & $psHost -NoLogo -NoProfile -ExecutionPolicy Bypass -File $reportScript `
        -FindingsJson $findingsPath -OutputPath $localReportPath *> $null
    Check 'local HTML report builds cleanly' ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $localReportPath))
    $localHtml = [System.IO.File]::ReadAllText($localReportPath)
    Check 'local HTML report shows ProcessLineage section and child details' (
        $localHtml.Contains('What was done through it') -and
        $localHtml.Contains($canaryChildName) -and
        $localHtml.Contains($canarySecret)
    )

    # 2. Disposable MicroBin loopback receiver
    $receiverScript = Join-Path $probeRoot 'receiver.py'
    @'
import json
import re
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

port_path = Path(sys.argv[1])
log_path = Path(sys.argv[2])

class Receiver(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get('Content-Length', '-1'))
        body = self.rfile.read(length) if length > 0 else b''
        content_type = self.headers.get('Content-Type', '')
        fields = {}
        match = re.search(r'boundary=([^;]+)', content_type)
        if match:
            boundary = match.group(1).encode('utf-8')
            for part in body.split(b'--' + boundary):
                part = part.strip(b'\r\n')
                if not part or part == b'--' or b'\r\n\r\n' not in part:
                    continue
                head, value = part.split(b'\r\n\r\n', 1)
                if value.endswith(b'\r\n'):
                    value = value[:-2]
                name_match = re.search(r'name="([^"]+)"', head.decode('latin-1'))
                if name_match:
                    fields[name_match.group(1)] = value.decode('utf-8', 'replace')
        with log_path.open('a', encoding='utf-8') as log:
            log.write(json.dumps({'path': self.path, 'fields': fields}) + '\n')
        self.send_response(302)
        self.send_header('Location', '/upload/privacy-test-paste')
        self.send_header('Content-Length', '0')
        self.end_headers()

    def log_message(self, format, *args):
        pass

server = HTTPServer(('127.0.0.1', 0), Receiver)
port_path.write_text(str(server.server_port), encoding='ascii')
server.serve_forever()
'@ | Set-Content -LiteralPath $receiverScript -Encoding ASCII

    $portFile = Join-Path $probeRoot 'receiver.port'
    $logFile = Join-Path $probeRoot 'receiver.log'
    $stdOut = Join-Path $probeRoot 'receiver.stdout'
    $stdErr = Join-Path $probeRoot 'receiver.stderr'
    $proc = Start-Process -WindowStyle Hidden -FilePath $pythonPath -ArgumentList @($receiverScript, $portFile, $logFile) -PassThru `
        -RedirectStandardOutput $stdOut -RedirectStandardError $stdErr
    $scenarioProcesses += $proc

    $port = $null
    $deadline = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path -LiteralPath $portFile) {
            try {
                $candidate = [int](Get-Content -LiteralPath $portFile -Raw)
                if ($candidate -gt 0) { $port = $candidate; break }
            } catch { }
        }
        if ($proc.HasExited) { break }
        Start-Sleep -Milliseconds 100
    }
    if ($null -eq $port) { throw 'Disposable MicroBin receiver did not start' }

    $microBinUrl = 'http://127.0.0.1:' + $port
    $runOut = (& $psHost -NoLogo -NoProfile -ExecutionPolicy Bypass -File $uploaderPath `
        -FindingsJson $findingsPath -WorkDir $workDir -ReportHtml $localReportPath `
        -MicroBinUrl $microBinUrl -AllowInsecureRelay 2>&1) -join "`n"
    $runRc = $LASTEXITCODE
    Check 'Submit-ConnectWiseReport.ps1 succeeds against disposable MicroBin receiver' ($runRc -eq 0 -and $runOut -match 'MICROBIN UPLOAD:') $runOut

    $canaries = @('ProcessLineage', $canaryUser, $canarySecret, $canaryChildName, 'passwords.txt')

    # 3. Check ConnectWise holding package (every file inside connectwise-report.zip)
    $zipPath = Join-Path $workDir 'connectwise-report.zip'
    Check 'ConnectWise holding package zip created' (Test-Path -LiteralPath $zipPath)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
    try {
        foreach ($entry in $archive.Entries) {
            $reader = New-Object System.IO.StreamReader($entry.Open())
            try { $entryText = $reader.ReadToEnd() } finally { $reader.Dispose() }
            foreach ($c in $canaries) {
                Check ("ConnectWise zip entry '$($entry.FullName)' excludes '$c'") ($entryText.IndexOf($c, [System.StringComparison]::OrdinalIgnoreCase) -lt 0)
            }
            if ($entry.FullName -eq 'connectwise-report.json') {
                $cwJson = $entryText | ConvertFrom-Json
                Check 'ConnectWise JSON retains sanitized ScreenConnect instance identifier and relay' (
                    $cwJson.ScreenConnect.Instances[0].Identifier -eq '1122334455667788' -and
                    $cwJson.ScreenConnect.Instances[0].RelayHost -eq 'relay-check.example'
                )
                Check 'ConnectWise JSON ScreenConnect object has no ProcessLineage property' (
                    $null -eq $cwJson.ScreenConnect.PSObject.Properties['ProcessLineage']
                )
            }
        }
    } finally {
        $archive.Dispose()
    }

    # 4. Check MicroBin shared paste payload
    $logLines = @(Get-Content -LiteralPath $logFile | Where-Object { $_ -match '"fields"' })
    Check 'MicroBin receiver captured exactly one paste upload' ($logLines.Count -eq 1)
    $pasteContent = [string](($logLines[0] | ConvertFrom-Json).fields.content)
    $pasteJson = $pasteContent | ConvertFrom-Json
    Check 'MicroBin paste JSON retains sanitized relay host' ($pasteJson.ScreenConnect.Instances[0].RelayHost -eq 'relay-check.example')
    Check 'MicroBin paste JSON ScreenConnect object has no ProcessLineage property' (
        $null -eq $pasteJson.ScreenConnect.PSObject.Properties['ProcessLineage']
    )
    foreach ($c in $canaries) {
        Check ("MicroBin shared paste excludes '$c'") ($pasteContent.IndexOf($c, [System.StringComparison]::OrdinalIgnoreCase) -lt 0)
    }

    # 5. Check console output does not leak any ProcessLineage secrets
    foreach ($c in $canaries) {
        Check ("Uploader console output excludes '$c'") ($runOut.IndexOf($c, [System.StringComparison]::OrdinalIgnoreCase) -lt 0)
    }
} finally {
    foreach ($p in $scenarioProcesses) {
        if ($p -and -not $p.HasExited) {
            try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch { }
        }
    }
    if (Test-Path -LiteralPath $probeRoot) {
        Remove-Item -LiteralPath $probeRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($failures.Count -gt 0) {
    throw "$($failures.Count) process lineage privacy test(s) failed"
}
Write-Host 'ALL PROCESS LINEAGE PRIVACY TESTS PASSED'
exit 0
