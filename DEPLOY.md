# DEPLOY — how to package, copy and run this tool on a client machine

Audience: the technician carrying this folder to a Windows PC.
Everything in this repo was built and verified off-box (Linux + PowerShell 7);
**live Windows validation is still outstanding** — see "Before you trust it" below.

---

## 1. What to copy (and what not to)

**The release zip (from 1.8.12-gui-alpha.3 on) is laid out like this - copy the whole extracted folder:**

```
SC-VirusCleaner\
  START-HERE-GUI.bat      <- the only file at the top: double-click it to open the window
  files\                  <- everything else, exactly the list below (scripts, the console
                             launchers START-HERE*.bat, gui\, tools\, docs\, VERSION, manifests)
```

The top `START-HERE-GUI.bat` (source: `packaging\START-HERE-GUI.bat`) only starts
`files\START-HERE-GUI.bat`, which asks for administrator rights once. The console launchers still
work from inside `files\` (`files\START-HERE-OFFLINE.bat`, `files\START-HERE-ONLINE.bat`). Extract the
whole zip: the top launcher stops with a message when `files\` is missing.

The files in `files\` are these, and only these:

``` 
sc-cleanup.ps1                  <- top-level runner; you only ever launch this
preflight.ps1
collect-snapshot.ps1
diff-snapshots.ps1
detect-remote-access.ps1
Run-DetectRemoteAccess.bat
targets.json
New-InvestigationReport.ps1
Submit-ConnectWiseReport.ps1    <- sanitized package + automatic MicroBin paste share
microbin-url.txt                <- MicroBin server base URL used by the uploader (first nonblank line)
Invoke-GUIScanner.ps1          <- launches KVRT/ESET GUI scanners; Malwarebytes tries winget and falls back to the official consumer offline installer (Stage 5)
Get-MalwarebytesDownloadDiagnostics.ps1 <- read-only Malwarebytes filter/proxy failure diagnostics (Stage 5)
Invoke-PersistenceScan.ps1     <- mandatory post-AV inventory and explicit cleanup review
Persistence.Inventory.psm1     <- local persistence evidence collection
Persistence.Removal.psm1       <- selected-target backup, cleanup and verification
QuarantineZip.psm1             <- packs quarantine\ into quarantine.zip; loose copies removed only after every entry matches its SHA-256
Invoke-AVUninstaller.ps1        <- opens installed-AV uninstallers, attended (Stage 6)
tools\Get-ToolPack.ps1          <- downloader ONLY; do NOT copy tools\* exes
tools\Get-AVTools.ps1           <- KVRT/ESET stager (Malwarebytes via winget since v1.7.3)
tools\Keep-Awake.ps1            <- START-HERE-only system/display wake request, no installation
tools\Confirm-OnBattery.ps1     <- confirms before an AC-unplugged guided run
START-HERE-OFFLINE.bat          <- START HERE, half 1: cleanup, no internet (steps 1-7)
START-HERE-ONLINE.bat           <- then half 2: scanners + persistence re-check + AV uninstall + share, needs internet (steps 1-5)
START-HERE.bat                  <- the engine both launchers call (no flag = original full run)
START-HERE-GUI.bat              <- opens the window (ALPHA): Offline / Online / Detect / Stage; needs the gui\ folder
gui\                            <- Start-CleanupGui.ps1, Gui.Core.psm1, MainWindow.xaml, steps.json (docs\14-gui-architecture.md)
tests\Test-KeepSelection.ps1     <- tests the keep/remove choice (real review script)
tools\Write-PhaseMarker.ps1     <- offline half records that it finished (phase-offline.json)
tools\Find-OfflineRun.ps1       <- online half finds that run (only if its folder is still locked)
tools\RunRootSecurity.psm1      <- creates the locked offline run folder and checks it
tools\ReportCopies.psm1         <- names the Desktop copy of a report and keeps a backup of every report in C:\RIT-SCC\Reports
OFFLINE-ONLINE-SPLIT.md         <- how the two halves work and what is unverified
docs\                           <- optional but recommended (work log + roadmap)
DEPLOY.md                       <- this file
```

Do **not** copy:

- `tools\ProcessMonitor\`, `tools\Autoruns\`, `tools\TCPView\`, `tools\Sigcheck\`, `tools\AV\`
  — ~24 MB of Sysinternals binaries. `Get-ToolPack.ps1` rebuilds them from the
  official Microsoft download site on the target machine. Never use mirrors.
- any `*.output`, test artifacts, or old scan output folders.

A prebuilt zip with exactly the layout above is produced by
`make-deploy-bundle.sh` (Linux side) as `../SC-VirusCleaner-deploy.zip`.

> **Note (2026-08-25, updated 2026-08-27):** `tools/Get-ToolPack.ps1` (Sysinternals
> pack: download + hash-verify from the official Microsoft
> `download.sysinternals.com` endpoint, against `tools/manifest.json`) and
> `tools/Get-AVTools.ps1` (AV scanner staging) are both present.
> `Get-AVTools.ps1` downloads **KVRT.exe**, **esetonlinescanner.exe**, and
> **MBSetup.exe** from official vendor URLs. AdwCleaner and Defender remain
> removed from scope. Never hand-copy the Sysinternals binaries into `tools\` -
> `Get-ToolPack.ps1` is the only thing that fetches and hash-verifies them.

**Running the scanners (attended GUI):**

```
powershell -ExecutionPolicy Bypass -File .\Invoke-GUIScanner.ps1 -Scanner KVRT
powershell -ExecutionPolicy Bypass -File .\Invoke-GUIScanner.ps1 -Scanner ESET
powershell -ExecutionPolicy Bypass -File .\Invoke-GUIScanner.ps1 -Scanner Malwarebytes   # winget install -e --id Malwarebytes.Malwarebytes
```

Each launch is visible and waits until you close it (4-hour safety cap; on
timeout the process is left running). Run them during Stage 5 so the later
after-snapshot captures whatever the GUI scans cleaned.

If the Malwarebytes winget install fails, `Invoke-GUIScanner.ps1` does not
pretend a scan happened. It probes the official Malwarebytes download endpoint,
checks DNS/proxy/hosts evidence, and looks for Techloq and other common
web-filter indicators. A possible block is printed as an operator alert and
returns exit code 6. The Stage 5 pipeline writes the detailed result to
`logs\scanner-Malwarebytes-result.json` and carries the warning into the HTML
report. Product/proxy presence is evidence only, not proof that it caused the
failure; review the listed endpoints with the network/filter administrator.

## 2. First run on a Windows machine

Requirements: Windows 10/11 or Server 2016+, PowerShell 5.1 (built in),
local administrator, internet access for the tool pack and scanners.

`START-HERE.bat` first shows a confirmation warning if Windows reports that AC
power is disconnected. Canceling exits before cleanup setup; confirming lets the
runner continue. The runner then keeps Windows awake, including through attended
scanner windows. Its bundled hidden helper resets the execution-state request
when the dedicated runner process ends. This is process-scoped only: no install,
registry/power-plan change, or runtime file is created. Direct `sc-cleanup.ps1`
runs do not start either helper.

```
1. Copy SC-VirusCleaner-deploy.zip to the machine (USB / secure share).
2. Right-click -> Properties -> Unblock (if downloaded), then extract,
   e.g. to C:\RIT-SCC\tool.
3. Open an elevated PowerShell in that folder.
4. Build the Sysinternals pack once:
      powershell -ExecutionPolicy Bypass -File .\tools\Get-ToolPack.ps1
   Verify it:  powershell -File .\tools\Get-ToolPack.ps1 -Verify
5. Dry-run the whole pipeline first (executes nothing):
      powershell -ExecutionPolicy Bypass -File .\sc-cleanup.ps1 -WhatIf
6. Real read-only investigation run:
      powershell -ExecutionPolicy Bypass -File .\sc-cleanup.ps1 -sr -sa `
        -TechName "Your Name" -ClientName "ClientID" [-IncidentDate yyyy-MM-dd]
   -sr skips removal (Stage 4 is a stub anyway) and -sa skips AV scanners,
   so this run touches nothing: snapshot, detect, after-snapshot, report.
7. Output lands under C:\RIT-SCC\<HOST>_<timestamp>\ — findings.json,
   HTML/tech report, raw\ evidence, before/after diff. A copy of the
   detection console transcript (detect-remote-access.log) is placed in the
   run folder as well, and a copy of report.html is placed on the current
   user's Desktop and in C:\RIT-SCC\Reports, named
   "SC-VirusCleaner report - <PC> - <date> <time>.html" (when the run
   started), so a later run never overwrites it. These are copies; the
   originals are preserved. Failed copies are reported visibly, never silently.
```

Standalone detection (no admin needed for partial results):

```
Run-DetectRemoteAccess.bat        (double-click)
powershell -File .\detect-remote-access.ps1 [-Target screenconnect,anydesk] [-All] [-SelfTest]
```

## 3. Automatic report sharing (MicroBin only)

After the final report exists, the report step builds a **sanitized local
package** and shares the sanitized report JSON to the configured MicroBin
server when at least one ScreenConnect instance is found. MicroBin is the only
share path - there is no authenticated relay upload and no ZIP is sent
anywhere. When no ScreenConnect instance is found, the local package is kept on
disk and nothing is uploaded.

The local run folder keeps:

- `connectwise-report.zip` - a deterministic local archive (report JSON +
  technician TXT + package manifest) that stays on disk as evidence.
- `report.html` - the generated HTML report, opened and copied to the Desktop
  and to `C:\RIT-SCC\Reports` under a readable name (see README, "What you get").

The package contains `connectwise-report.json` with the incident type,
tool/run metadata, the operator-recorded incident context (authorization +
delivery), ScreenConnect installation/instance identifiers, relay host and
port, session type/role/version, connection indicators, suspicious file
names/hashes and signature results, parse issues, historical
service-install identifiers, and each instance's best observed installation
date and basis (service-install event 7045 timestamp, install-directory
creation time, or registry InstallDate; "Not available" when there is no
evidence), plus `connectwise-report.txt` and `package-manifest.json` with the
source findings hash.

The automatic package does **not** include the raw evidence folder, raw config
contents, the HTML report, `RunAsUser`, parameter blobs, credentials, tokens,
passwords, private keys, or connection strings. User-profile paths are reduced
to `<USERPROFILE>`. Review the local raw evidence separately before attaching
anything more to an official incident report.

Guided runs (`START-HERE.bat`) do not ask incident authorization or delivery
questions. Existing findings context is retained; missing context is reported
as `Not available`, never guessed. The uploader still accepts explicit context
parameters for direct invocations. The interactive context helper is no longer
included in the deploy bundle.

The report is opened and copied to the Desktop only after the MicroBin upload
and link annotation finish. Upload failures still leave the local report
available and return a nonzero run status.

### MicroBin share details

MicroBin is a paste server of your choosing; the share posts the sanitized
report JSON as a private, read-only paste that expires after one week and
prints the created paste URL. It is a **separate server - never a ConnectWise
submission** - and no request is ever made unless a URL is configured:

```powershell
powershell -ExecutionPolicy Bypass -File .\Submit-ConnectWiseReport.ps1 `
  -RunPath "C:\RIT-SCC\CLIENT-20260906-1a2b3c4d" `
  -MicroBinUrl "https://paste.example.org" `
  -MicroBinUploaderPasswordFile "C:\RIT-SCC\secrets\microbin-uploader-password.txt"
```

- Without `-MicroBinUrl` the uploader reads the first nonblank line of
  `microbin-url.txt` beside the script (the deploy bundle ships it configured
  to `https://reports.aygross.xyz`). With no URL configured anywhere, the
  local package stays and no network request is made.
- `-RunPath` locates `findings.json` under the run root (run root itself, or
  one level under its `detect\` folder) and defaults the package output to that
  root, so the operator never has to find `findings.json` by hand. The existing
  `-FindingsJson` + `-WorkDir` pair remains fully supported.
- The script posts multipart form data to the MicroBin create endpoint
  (`POST /upload`): `content` (the sanitized `connectwise-report.json` text),
  `privacy=readonly`, a bounded `expiration=1week`, and `uploader_password`
  only when one is configured. MicroBin has no separate readonly flag:
  `readonly` is a privacy level that is not publicly listed and cannot be
  edited, and it degrades to an unlisted paste on servers that do not enable
  readonly. HTTPS is enforced unless `-AllowInsecureRelay` (local tests only).
- The uploader password is read from `-MicroBinUploaderPasswordFile` or the
  `SCREENCONNECT_MICROBIN_UPLOADER_PASSWORD` environment variable and never
  appears in command lines, logs, or error text. Uploads are never
  automatically retried (a retry would create a duplicate paste).
- Redirects are not followed. The client validates the `Location` header of the
  create response (same origin, paste-shaped path) and prints the paste URL as
  `MICROBIN UPLOAD: <url>`. A server in read-only uploader-password mode that
  rejects the password answers with a redirect to `/incorrect`, which is
  reported as a credential failure.
- After a successful upload the returned paste URL appears in a highlighted
  "Sanitized paste (MicroBin)" banner at the top of the HTML report. The
  runner passes `-ReportHtml`; direct uploads without that flag also annotate
  an existing `report.html` in the selected `-WorkDir` / `-RunPath`. The
  uploader never guesses another run's report or a Desktop file. Repeated
  uploads replace the previous annotation. Links are HTML-escaped, never raw
  server text. A failed upload leaves the report untouched, and an explicitly
  supplied report path that is missing or malformed fails loudly. With no
  explicit path and no report.html in the run root, sharing still succeeds
  without an HTML annotation.
- Guided runs (`START-HERE.bat`) share automatically at the report step: there
  is no per-run opt-in question and no URL prompt. Edit `microbin-url.txt`
  (first line) to point at a different server. The default server is
  passwordless, so START-HERE never prompts for or stores an uploader
  password. If your server requires one, pre-configure it before the run:
  point `SCC_MICROBIN_UPLOADER_PASSWORD_FILE` at a file containing it (passed
  through unchanged, never deleted by the runner), or export
  `SCREENCONNECT_MICROBIN_UPLOADER_PASSWORD` in the session (the uploader
  reads it from the environment itself).

The share is a holding area, not an automatic ConnectWise submission service.
The official reporting route remains the ConnectWise Trust Center and its
published vulnerability-disclosure process:

`https://www.connectwise.com/company/trust/security/vulnerability-disclosure-policy`

No supported ConnectWise upload API was established, so the exported package
must be reviewed and attached through the official workflow later. Do not add
credentials for the ConnectWise site to this tool.

## 4. Common flags (sc-cleanup.ps1)

| Flag | Effect |
|---|---|
| `-sr` | skip removal stage (recommended until M0/M5 are validated) |
| `-sa` | skip antivirus scanner stage |
| `-np` | do not create a restore point |
| `-offline` | use pre-staged tool pack, no downloads |
| `-procmon` | opt in to Procmon respawn-tracing stage |
| `-IncidentDate yyyy-MM-dd` | anchor the incident window weighting |
| `-WhatIf` | show what would run; execute nothing |
| `-MinFreeGB <n>` | recommended free-space threshold for `sc-cleanup.ps1` and `Invoke-ReviewAndRemove.ps1` (default 10); below it, prompt for explicit `Y`/`Yes` continuation |
| `-MicroBinUrl <url>` | MicroBin paste-server base URL; overrides `microbin-url.txt` (never ConnectWise); posts a private read-only one-week paste of the sanitized report JSON |
| `-MicroBinUploaderPasswordFile <path>` | MicroBin uploader password file, for servers that require one (environment fallback: `SCREENCONNECT_MICROBIN_UPLOADER_PASSWORD`) |
| `-NoShare` | create the local sanitized package but do not share it (`Submit-ConnectWiseReport.ps1`: `-NoUpload`) |

### Optional repair and restart

The guided runner asks before repairing missing power options. The equivalent
CLI opt-in is `-RepairPowerOptions`. The standalone helper can be previewed
without changes:

```powershell
powershell -NoProfile -File .\Repair-PowerOptions.ps1 -Apply -WhatIf
```

For an owner-authorized live repair, run the helper elevated with `-Apply`, or
opt in through the runner. Keep both `PowerOptionsRepair.*.psm1` modules beside
it. Do not add `-ResetLocalGpo` unless the broader local-policy reset is wanted;
do not override managed-device refusal without the policy administrator's
permission. Save work before Explorer refresh. Custom power plans are backed up
before replacement; button/lid defaults are Sleep, and hibernation uses disk.

The local report shows action outcomes, backup paths and incomplete evidence.
Repair evidence is local-only and not added to MicroBin's sanitized payload.
After repair evidence exists and the report opens successfully, the runner may
ask separately about rebooting. Default is No. Accepting invokes
`shutdown /r /t 0 /f` through CMD and **can lose unsaved work**. The helper never
reboots automatically. Domain/MDM/task persistence can restore restrictions;
this repair does not certify malware removal. See [safety model](docs/06-safety-model.md).

Windows owner acceptance remains required for actual registry, powercfg, LSA,
policy reset, Explorer refresh, UAC and reboot behavior. Synthetic CI contracts
are not live-system acceptance.

## 5. Before you trust it — outstanding live validation

These were never run against real Windows content (agents had no Windows box;
owner tests live). In priority order:

1. **M0 key-map validation (top priority).** On any machine with a real
   ScreenConnect install run detect-remote-access.ps1, then check:
   does RELAY HOST / session type look right vs reality? Send back the
   `raw\` folder and any PARSE PROBLEMS section — that corrects the parser.
2. Run collect-snapshot.ps1 twice ~30s apart; diff must show only volatile
   sections (processes/connections), no ordering churn.
3. One smoke run of each scanner adapter (-WhatIf at minimum, then a real
   KVRT scan). Defender was removed from the line-up (owner, 2026-08-26).
4. Confirm Get-ToolPack downloads complete on the target's network.

Removal (Stage 4 / `remove-screenconnect.ps1`) is dry-run by default and gated
behind the technician review: `START-HERE.bat` step 5 and `sc-cleanup.ps1`
stage 3 ask ONE typed confirmation that removes all detected ScreenConnect
instances. Removal has not been validated on live Windows against a real
install; do not rely on it until M0 confirms the key map.

## 6. House rules for anyone editing here

- PowerShell 5.1 compatible syntax, pure ASCII, no BOM (PS 5.1 reads BOM-less
  non-ASCII as Windows-1252).
- Verify by running, not claiming: parse check + ASCII check + execution.
- Do not invent CLI flags, URLs or APIs; cite vendor docs in comments.
