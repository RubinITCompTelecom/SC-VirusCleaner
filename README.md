# SC-VirusCleaner

SC-VirusCleaner removes the remote-control program a tech-support scammer left on your computer, so they can't get back in.

![The finished SC-VirusCleaner window, with one card for each copy of ScreenConnect it found](docs/images/gui-results.png)

## Use it when

- Someone who said they were tech support took control of your computer from far away.
- You clicked a link in an email (a fake invoice, meeting or shared document) and a program installed itself.
- You see a teal icon of two overlapping windows next to the clock. That is ScreenConnect, the program scammers use.

![The teal ScreenConnect icon next to the clock](docs/images/screenconnect-tray-icon.png)

Antivirus won't remove it. ScreenConnect is a real program that IT companies use every day, so antivirus does not
see it as a virus.

## What you need

- The computer that was taken over, with Windows 10 or Windows 11.
- The administrator password for that computer, if Windows asks for one.
- A second computer the scammer never used, with internet.
- A USB stick.
- If the computer is a laptop, its charger.

## Download

On the second, clean computer (never the computer that was taken over), get the zip file from the
[Releases page](../../releases/latest).

## Steps

### 1. Take the computer off the internet

On the computer that was taken over, unplug the network cable and turn Wi-Fi off. This cuts the scammer off
right away.

![A drawing of the Windows quick settings with the Wi-Fi button marked, next to an unplugged network cable](docs/images/step-1.png)

### 2. Build the USB stick and download the offline tools

Do all of this on the second, clean computer while it is online:

1. Click the downloaded zip file once, then click **Extract all** and **Extract**.
2. Open the extracted **SC-VirusCleaner** folder and double-click **START-HERE-GUI**. When Windows asks for
   permission, click **Yes**.
3. Pick **Part 1 - Stage tools: download for later (needs internet)** and click **Start**.
4. Wait until the green bar at the top says **Staging finished.** That downloads the offline tools and virus
   scanners into the **SC-VirusCleaner** folder without changing or cleaning anything on this second computer.
5. Close the window, copy the whole **SC-VirusCleaner** folder onto your USB stick, and plug the USB stick
   and charger into the computer that was taken over.

This puts the Kaspersky virus scanner (KVRT) onto the USB stick so **Part 2 - Offline** can scan for other malware on
the taken-over computer while the internet is still off. It also downloads ESET Online Scanner into the same
folder for later (ESET and Malwarebytes need internet, so those wait for **Part 3 - Online**). If you skip
staging, **Part 2 - Offline** still removes ScreenConnect and just skips the offline virus scan.

![File Explorer with the downloaded zip selected and the Extract all button marked](docs/images/step-2.png)

### 3. Open START-HERE-GUI

Open the **SC-VirusCleaner** folder on the USB stick and double-click **START-HERE-GUI**. When Windows asks for
permission, click **Yes**.

![The SC-VirusCleaner folder with the START-HERE-GUI file marked](docs/images/step-3.png)

### 4. Choose Part 2 - Offline and start

In the window, click **Part 2 - Offline: cleanup, no internet needed**, then click **Start**. Wait while it checks the
computer.

![The start screen with the Offline choice picked](docs/images/gui-start.png)

### 5. Check what it found

Each copy of ScreenConnect shows as a card, set to **Remove (quarantine, never delete)**. If your IT person also
uses ScreenConnect, ask them which card is theirs and pick **Keep (this one is legitimate)** on it. Then click
**Review removal** (the picture shows its old name, Continue to removal).

![An Offline run with one ScreenConnect card, the Remove choice and the button that continues to the removal marked](docs/images/step-5.png)

### 6. Confirm the removal

Click the red **Remove** button. If you downloaded the offline tools in Step 2, the window will offer to run
the Kaspersky virus scan next; run it if you have time, or skip it and scan later when the computer is back
online. If any other question is unclear, click **Skip**, **Skip all scans** or **Skip removal**. Your IT
person can do those parts later.

![The Confirm removal box with the red Remove button](docs/images/gui-confirm-remove.png)

## You are done when

A green message starting with **Finished.** shows at the top, and the report opens. A copy of the report is left on
your desktop.

## After the cleanup

- Change your passwords, starting with email and banking. The scammer may have seen them. The report ends with a
  list of what to reset.
- Click **Continue rest of the scan**, then **Continue rest of the scan** again. The window then asks you to put
  the computer back on the internet; do that and click **It is online - continue**. This runs antivirus scans for
  anything else the scammer left.
- To get the newest version of the tool, click **Get latest version** at the top of the window (needs the internet).
  The tools that **Part 1 - Stage tools** already downloaded come along: the new version copies them from the old one (only files that still match what was downloaded and carry a valid Microsoft, Kaspersky or ESET signature), so they are not downloaded again and Part 2 (Offline) still has them.
- Ask your IT person about Remote Access Tool Blocker, so the scammer can't talk you into installing another program
  like this. The **Get the blocker** button in the window links to it.

## If something goes wrong

- If Windows Security says this tool is a threat, don't turn Windows Security off. This is a known false alarm.
  Ask your IT person to check the download and allow it.
- If you clicked **No** when Windows asked for permission, double-click **START-HERE-GUI** again and click **Yes**.
- If a warning says **THIS COMPUTER IS NOT CONNECTED TO POWER**, plug in the charger.
- If the message at the end starts with **Finished, but**, or nothing opens, ask your IT person. Give them the
  report from your desktop.

## How to undo it

Nothing is deleted. Everything the tool removes is moved to a safe folder, with a note of where it came from.
Before it changes anything, it also tries to make a Windows restore point. Putting things back is a job for your IT
person.

## For technicians

*Formerly ScreenConnect Cleanup. Releases up to 1.8.13-beta.5 carry the old name. The screenshots on this page were
taken under the old name and still show it.*

A Windows technician tool for PCs where a scammer got remote access through ScreenConnect. It usually
gets there from an **invite email the user clicked** (a fake invoice, meeting or "document shared with
you"), which installs ScreenConnect connected to the scammer's server.

**Antivirus will not catch it.** ScreenConnect is a legitimate, signed program that IT companies use
every day, so no AV treats it as a virus. This tool finds every ScreenConnect instance, shows **which
relay server each one calls home to** (the only reliable way to tell the scammer's copy from the
customer's own IT), removes the ones you choose, moves any ScreenConnect installer left in a user's
Downloads, Desktop, Documents or Temp folder to quarantine, checks what else was left behind to start up with
Windows, runs the AV scanners for any other malware, and writes a report.

**After the cleanup, keep it from coming back.** Use this tool together with
[Remote Access Tool Blocker](https://github.com/pupontech/remote-access-tool-blocker). It blocks
ScreenConnect, AnyDesk, TeamViewer, RustDesk and about 50 other remote-access tools with Windows App
Control rules, so the scammer cannot talk the user into installing another one. Check first that
the customer does not rely on one of those tools for their own IT support. The window's header links to it.

### Microsoft Defender false positive

**Microsoft Defender may flag this tool. It is a false positive.** The tool does what malware
removers do: it finds and removes a remote-access program, moves files to quarantine, runs
PowerShell scripts, and downloads antivirus scanners. Defender's behaviour checks can mistake that
for an attack. The previous release zip (1.8.13-beta.2) scans clean on
[VirusTotal: 0 of 65 engines, Microsoft included](https://www.virustotal.com/gui/file/55143747409e65d201d2a09e90b2a19a6b66ba729a0f79532ae86b6a73395355)
(scanned November 25, 2026). SHA-256 of `screenconnect-cleanup-v1.8.13-beta.2.zip`:
`55143747409e65d201d2a09e90b2a19a6b66ba729a0f79532ae86b6a73395355`.

If Defender blocks it, first check that the zip's hash matches the published one
(`Get-FileHash` on the zip; each release's hash is in its `.sha256` file on the Releases page). If it matches, open
**Windows Security > Virus & threat protection > Protection history**, pick the item and choose
**Allow on device** (or **Restore**). Do not turn Defender off. Please also report the false positive to
Microsoft at <https://www.microsoft.com/wdsi/filesubmission> so it stops being flagged.

If the block happens when the launcher asks for elevation, `START-HERE-GUI.bat` says so in the console
(`[FALSE POSITIVE]`) and prints the VirusTotal link.

### One-line install

Run this on a separate, clean PC first (not the infected one), choose **Part 1 - Stage tools** (or run
`files\START-HERE.bat --stage`), and copy the extracted folder to a USB stick.

```powershell
irm https://raw.githubusercontent.com/pupontech/SC-VirusCleaner/main/install-latest.ps1 | iex
```

Read [`install-latest.ps1`](install-latest.ps1) first if you prefer; it only downloads, verifies,
extracts and launches. Running it again with the same version opens the existing copy.

You need Windows 10 or 11, an administrator account (the launcher asks once through UAC), and PowerShell
5.1 (built in). Internet is only needed on the clean PC for staging and later for Part 3 (Online).

### Using the window

Double-click `START-HERE-GUI.bat`, approve the administrator prompt, pick what to run and press **Start**.

![Start screen: choose Part 1 (Stage tools), Part 2 (Offline), Part 3 (Online) or Detect only](docs/images/gui-start.png)

| Choice | Internet | What it does |
|---|---|---|
| **Part 1 - Stage tools** | needed | Run this first on a separate, clean PC. Downloads the Sysinternals pack, KVRT and ESET into `files\tools\` so you can copy the folder to a USB stick. Changes nothing on that PC. |
| **Part 2 - Offline** | not needed | Preflight, before snapshot, detection, removal of the ScreenConnect you choose, optional staged KVRT scan, persistence review, optional power-options repair, after snapshot + diff, local report. Missing KVRT is skipped. ESET and Malwarebytes run in Part 3 (Online). Downloads and uploads nothing. |
| **Part 3 - Online** | needed | Downloads and runs KVRT, ESET Online Scanner and Malwarebytes, checks startup items again after the scans, optional AV uninstall, shares the report if the box is ticked. Continues this PC's last Part 2 (Offline) run (the default next step after the first Offline scan); otherwise offers cleanup first or scanners only. |
| **Detect only** | not needed | Preflight, snapshot, detection and the report. Changes nothing. Use it to look before you decide. |

The left column shows every step and its state (done, skipped and why, failed). The console at the
bottom shows the scripts' own output live. **Open log** opens the full log; **Open RIT-SCC folder**
(top right) opens `C:\RIT-SCC`, where every run is kept.

During this tool's snapshots, remote-access detection and persistence inventory, **Stop scan** cancels
the tool scan and ends the run before later steps. Evidence is kept and the interrupted scan is marked
cancelled. **Pause after scan** lets the current scan finish, then waits for **Resume** before the next
step. These controls are unavailable once cleanup is approved. The external antivirus programs keep
their own controls.

When it finishes you see each ScreenConnect instance as a card. The relay host is the line that
matters: a host you do not recognise is the scammer's.

![Finished run: one card per ScreenConnect instance, relay host first](docs/images/gui-results.png)

### Is ScreenConnect in the tray?

Before you plug the USB stick into the infected PC, look at the notification area next to the clock (click **^** to
see the hidden icons). The ScreenConnect client shows a teal icon of two overlapping windows; hover it
and the tooltip reads *ScreenConnect Client*. While someone is connected you may also see a
"Connected" notification and a banner at the top of the screen saying *Your computer is being
controlled by ...*.

![ScreenConnect client icon in the Windows tray (teal, two overlapping windows)](docs/images/screenconnect-tray-icon.png)

![ScreenConnect Client "Connected" notification above the tray icon](docs/images/screenconnect-connected-notification.png)

![Banner shown on the PC during a session: "Your computer is being controlled by ..."](docs/images/screenconnect-banner.png)

<sub>Screenshots: ScreenConnect's own blog, [ScreenConnect Customizations: What's Different and Why](https://www.screenconnect.com/blog/customization-update) (August 2025). Older versions and custom-branded copies can look different; scammers have also been seen renaming the icon to look like Defender or another app, so no icon does not prove it is clean.</sub>

Assume the scammer can still get in, especially if you see the icon:

1. **Take the infected PC off the network** (unplug the cable, turn Wi-Fi off) first so the scammer is cut
   off right away.
2. **Stage tools on a separate, clean computer**, not on the infected PC: run **Part 1 - Stage tools** (or
   `files\START-HERE.bat --stage`) on your own PC, copy the whole folder to a USB stick, and plug the stick
   in. Do not go online on the infected PC to download anything.
3. **Run Part 2 - Offline first.** Only reconnect and run **Part 3 - Online** once the Offline run has removed
   ScreenConnect.

**Never connect to a suspect PC through ScreenConnect** (yours or anyone's): no remote session, no
Run Command, no file transfer. The SCKit / RelayTrap campaign (November 2026) waits for a technician to
connect and tries to ride that session back onto the technician's own computer. Work at the keyboard,
or through your EDR or another remote tool. Keep technician ScreenConnect clients on 26.6.5 or later.

### Known campaigns

Each run also checks for the published indicators of known ScreenConnect campaigns (today: SCKit /
RelayTrap, November 2026) and lists what it finds in the console, `report.html` and `findings.json`
(`CampaignCheck`):

- on each instance: a published rogue client id, a `c=Exploited<N>` tag, a published relay host or IP,
  a bare IP or free dynamic-DNS relay (marked *check this*, not proof), a Windows-like service name,
  and the customer's own client stopped and set to Manual while another one runs;
- more than one ScreenConnect client on the PC;
- leftovers: the `TrapWatch` task, the `RelayTrapLiteAlert` Run value, `C:\ProgramData\RelayTrap`,
  `sckit-*` in Temp, the kit's file names, `RelayTrap.exe` running, `netsh portproxy` rules, hosts-file
  entries, DNS cache and live connections to the published addresses;
- the event logs, which survive the kit's own cleanup stage: service installs (System 7045), task
  registrations (TaskScheduler 106, Security 4698), ScreenConnect MSI installs (MsiInstaller
  1033/11707) and PowerShell script blocks (4104, when that logging is on).

Nothing found is not proof the PC is clean: what could not be checked (for example the Security log
without administrator rights) is listed as *not checked*. The check only reads; removal is unchanged.
The detector includes a built-in list. An optional `indicators.json` beside the script adds campaigns
or replaces an entire campaign with the same name. Other built-in campaigns stay active. Older
single-campaign files still work. Schema 2 uses a `campaigns` array, with a name and source URL for
each campaign. Optional `shared` settings cover `dynamicDnsSuffixes` and `usualRelayPorts`.
An invalid override produces a warning and the detector uses its built-in list.

The detector reads configuration files from matching installation and data directories under one
instance ID. Only the primary installation directory is eligible for removal. Signer warnings,
installer relay details, hidden uninstall entries, and leftover Windows Installer, ClickOnce and
SafeBoot registrations are for manual review. A valid certificate from a different signer can
belong to a legitimate on-premises server.

The local report shows running child processes up to three levels below a matched client.
It flags shells and script hosts. The snapshot misses processes that already exited, and a
parent-child relationship alone does not establish who started a command. Command lines may
contain sensitive data. The ConnectWise package and MicroBin paste exclude this process tree.

### The usual job

1. **Take the infected PC off the network** (unplug the cable, turn Wi-Fi off) first so the scammer is cut
   off immediately.
2. **Build the USB stick on a separate, clean computer.** Download the release there, run **Part 1 -
   Stage tools** (or `files\START-HERE.bat --stage`) to pull the Sysinternals pack, KVRT and ESET into `files\tools\`,
   copy the whole `SC-VirusCleaner` folder onto a USB stick, and plug it into the infected PC. Do not go online
   on the infected PC to download anything.
3. Run **Part 2 - Offline**. For each ScreenConnect instance choose **Remove** (the default) or **Keep** (for
   example the customer's own support agent). The confirmation lists them, with any ScreenConnect
   installer files from user folders as tick boxes (all ticked; untick a file to leave it in place).
   Click the red **Remove** button to confirm. If you keep every instance, choose **Skip removal** or, when
   installer files remain, **Review installer files** (you can quarantine selected files or skip
   quarantine and keep them all). If KVRT was staged in step 2, Offline offers to run it next
   (missing KVRT is skipped; ESET and Malwarebytes wait for Part 3 - Online).

   ![Removal confirmation: REMOVE and KEEP per instance, installer files as tick boxes, one-click Remove](docs/images/gui-confirm-remove.png)

4. When asked to open the review windows, choose **Open the review windows** and go through them (see below).
5. Read the report. It opens by itself and a copy is left on the Desktop, named after the PC and the
   date and time of the run.
6. Press **Continue rest of the scan** (next to **Start over**), or run **Part 3 - Online** from the start screen. Click **Continue rest of the scan** (the default next step after the first Offline scan). The window then asks you to **put the machine online now**: reconnect it and click **It is online - continue**, then run the scanners you want.
   If *Share the sanitized report* is ticked (it is by default), the report is shared at the end and the
   link appears in the window and in the report. Untick it and nothing is uploaded.

A PC that must stay offline: run only **Part 2 - Offline**. Everything stays in `C:\RIT-SCC\<PC>-<id>\` and
nothing is shared.

### The review windows: go through them

Removing ScreenConnect is not always the end of it. Once a scammer is on a PC they often leave a way
back in: a scheduled task, a service, a Run key or a file in a startup folder that reinstalls the
remote tool or runs something else at every boot. The tool scans for these, but its matches are
guesses, and the most dangerous kinds (**services, WMI subscriptions, hidden tasks, Winlogon
settings**) are only reported, never removed automatically, because removing the wrong one can break
Windows. That part needs a person.

So near the end of the Offline run the tool offers to open, side by side:

- **Services** and **Task Scheduler**
- the scheduled-task folder on disk and every **startup folder** it looked at
- the run's evidence folder (with the exported task definitions) and the quarantine folder

It also prints a list of everything it flagged: what it is, the command it runs, why it was flagged,
where to find it, and whether it is review-only. Opening the windows changes nothing.

Ordinary per-user apps are not flagged: a startup entry whose program sits in `AppData` or `ProgramData`
and has a valid digital signature (OneDrive, Teams, Zoom, Slack, PowerToys and the like; a Microsoft Store
app is checked through its package) is listed under "Startup entries left alone" instead, and so is an entry
whose program no longer exists. Scripts, script hosts and interpreters, unsigned or tampered programs,
programs signed by a remote-access vendor, anything in `Temp`, `Users\Public`, `Downloads` or `Desktop`, and
paths written with `%VARIABLES%` are still flagged.

Look for anything installed or created around the time of the incident, anything that
runs from a user's `AppData` or `Temp` folder, another remote-access tool (AnyDesk, TeamViewer,
RustDesk...), or a name you do not recognise. Compare with the flagged list. Startup items the tool can
remove are removed only when you select them and click **Remove** in the GUI or type `REMOVE` in the console.
Handle services and other items manually.

### What you get

Every run has its own folder, `C:\RIT-SCC\<PC>-<id>\` (locked to administrators, so nothing running as
the user can tamper with it between the two halves):

| File / folder | What it is |
|---|---|
| `report.html` | The investigation report (copies on the Desktop and in `C:\RIT-SCC\Reports`, see below). Instances, relay hosts, install dates, startup items found, before/after diff, scanner results, a credential-reset checklist. |
| `report-after-scans.html` | Part 3 (Online): the report rebuilt after the scanners. This is the one that is shared. |
| `connectwise-report.zip` | Sanitized package (report JSON, technician summary, manifest) for the ConnectWise Trust Center. **Never sent automatically.** |
| `quarantine\quarantine.zip`, `removal-manifest.json` | Everything removed, **moved here, never deleted**, with original path and hash. ScreenConnect installer files found in users' Downloads, Desktop, Documents and Temp folders go to `quarantine\installer-files\`. At the end of the removal the quarantine is packed into `quarantine\quarantine.zip`: the zip is opened again and every entry checked against the SHA-256 of its file before the loose copy is removed, so nothing runnable is left loose. If the zip cannot be made, the files stay loose. When a move waits for a reboot, the reboot-resume run makes the zip. Startup files removed by the persistence review are zipped the same way in `persistence\quarantine\quarantine.zip`. |
| `detect\`, snapshots, `logs\` | Raw evidence, before/after snapshots and every step's log. |

**Finding a report after several runs.** Each finished report is also copied, under a name you can
read, to the Desktop and to `C:\RIT-SCC\Reports`:

`SC-VirusCleaner report - FRONTDESK-PC - 2026-12-14 15.30.07.html`

The date and time are when that run started; a report from Part 3 (Online) ends in ` - after scans`.
A later run gets its own file and never replaces an earlier one. `C:\RIT-SCC\Reports` keeps every
report of every run on this PC and is never cleaned, so it is the place to look when the Desktop copy
is gone.

Preflight also tries to create a System Restore point and export key registry hives before anything is
changed (see `preflight.ps1` and `SystemRestore.psm1`). Windows can decline a new restore point if one was made
recently; the log says so.

**Sharing (your choice).** **Part 3 - Online** has a tick box, *Share the sanitized report*, ticked by
default. Ticked: the report is posted to the MicroBin server in `files\microbin-url.txt` (read-only,
deleted after one week) and the link goes at the top of the report. Unticked: nothing is uploaded and
everything stays on this PC. **Part 2 - Offline** and **Detect only** never upload anything.

Only ScreenConnect relay hosts, instance IDs and thumbprints, file names and hashes, install dates and an
anonymous PC ID (a short hash, not the computer name) are shared. Nothing personal leaves the PC: no computer
name, user or account names, network address, raw config, evidence, credentials or keys, and user folder names
are replaced by `<USERPROFILE>`. The local copy (`connectwise-report.zip` and `report.html`) keeps the full
details.

**Sharing is not a report to ConnectWise.** It gives your team one link with what ConnectWise needs (the
relay host and instance ID) to shut down the scammer's server; you file that report yourself.

### Why relay host, and what it does not do

Signature, publisher and file hash are the same whether ScreenConnect belongs to the customer's IT or
to the scammer. What differs is the
**relay server** each instance is configured to call, so the tool reads that from every instance and
puts it first.

A copy that was renamed (service, folder and file names changed, any signature, expired or none) is
found by the same launch string, which the client cannot run without. It is marked RENAMED COPY and
is not removed automatically: remove it by hand.

- **The scanners are for the other malware** that came along. They do not replace the ScreenConnect step.
- **Removing the agent does not undo the access.** Passwords, browser sessions, mail rules and new
  accounts may be compromised; the report ends with a credential-reset checklist for that reason.
- **Other remote tools** (AnyDesk, TeamViewer, RustDesk and 12 more) are detected and listed, not
  removed. Turn them on in `files\targets.json`. A tool's leftover data folder in a user profile
  (for example `AppData\Roaming\AnyDesk`) with nothing installed or running behind it is offered for
  quarantine with the installer files, and so are leftover ScreenConnect ClickOnce client folders.
- **Hidden remote-management agents** are checked on every run: a ManageEngine Endpoint Central agent
  under any service name (with the server it reports to), and any service that pretends to be part of
  Windows. A ManageEngine agent marked **FOUND** is offered for removal in the same list as the leftover
  folders (tick box in the window, `y skip N` to keep it): the removal checks it again, runs the agent's own
  uninstaller (`msiexec /x`, silent, 10 minutes at most), stops and deletes every service and driver whose
  program is in the agent folder, removes tasks and Run entries pointing into it, moves the folder to
  quarantine and backs up the agent's registry key into quarantine before removing it. An agent marked
  **CHECK** (it may be the customer's own IT) and other disguised services are reported only. Either way a
  FOUND agent means someone had full control of the PC: wipe and reinstall it when you can.

### Console launchers

Everything in the window is also available without it, in `files\`:

| Launcher | Same as |
|---|---|
| `START-HERE-OFFLINE.bat` | Offline (steps 1-7). Asks `Keep any ScreenConnect? [y/N]`, then one typed `y`. |
| `START-HERE-ONLINE.bat` | Online (steps 1-5). |
| `START-HERE.bat` | The original full run in one go (1-9); `--stage` = Stage tools. |
| `Run-DetectRemoteAccess.bat` | Detection only, results to `Desktop\RemoteAccessScan\`. |

Use them if the window will not open on a PC. How the two halves hand over and how they differ from
the full run: [OFFLINE-ONLINE-SPLIT.md](OFFLINE-ONLINE-SPLIT.md).

## Credits

Designed by [pupontech](https://github.com/pupontech) in collaboration with Rubin IT. A
read-only mirror of this repository is kept at
[RubinITCompTelecom/SC-VirusCleaner](https://github.com/RubinITCompTelecom/SC-VirusCleaner). Make changes in
[pupontech/SC-VirusCleaner](https://github.com/pupontech/SC-VirusCleaner).
