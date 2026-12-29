# Changelog

Semantic versions. The deploy zip is named `SC-VirusCleaner-v<VER>.zip` (up to 1.8.13-beta.5:
`screenconnect-cleanup-v<VER>.zip`) and carries a `VERSION` file so each build is self-identifying.
## [1.8.14-alpha.11] - 2026-12-29 - Instructions use the design system

- The instructions card on the start screen and the pinned FIRST banner in the instructions window now use the shared design tokens and styles (`Banner.Danger`, `Banner.DangerFullBleed`, `Text.BannerCard`, `Text.BannerTitle`, `Text.BannerBody`, `Button.Banner`, `Space.CardTight`, `Space.Banner`) instead of inline font sizes, weights and padding.
- The instructions page, headings, paragraphs and list items use the shared `Instruction.*` styles and `Space.Document` page padding, so they follow the same typography, spacing and light/dark theme as the rest of the window.

## [1.8.14-alpha.10] - 2026-12-28 - The console stays behind the window

- The black console the launcher opens no longer covers the tool: it goes behind the main window when the tool starts and when the instructions are closed. It stays open, as before.

## [1.8.14-alpha.9] - 2026-12-28 - Red instructions card on the start screen

- The "Read the step-by-step instructions FIRST" card on the start screen is solid red with large bold text.

## [1.8.14-alpha.8] - 2026-12-28 - Instructions say to disconnect the other computer first

- A red box at the top of the instructions window says to take the computer that was taken over off the internet first (cable and Wi-Fi) and to do the staging on a different, clean computer. It stays in view while the steps scroll.

## [1.8.14-alpha.7] - 2026-12-28 - Whole version in the title, Part 2 in sight, new pictures

- The title shows the whole version number: the two header buttons sit one above the other, and in windows narrower than 1100 the Remote Access Tool Blocker panel shrinks to its button.
- The start screen shows Part 2 - Offline (the choice already picked) without scrolling at the normal window size: the instructions card is one line, and the "runs the same steps as START-HERE.bat" note moved below the choices.
- New pictures for steps 4, 5 and 6 and for the finished run, with the current name and buttons.

## [1.8.14-alpha.6] - 2026-12-28 - Instructions open at startup; README names match the buttons

- The step-by-step instructions open by themselves when the tool starts. Untick "Show these instructions every time the tool starts" to stop that; the choice is kept in the tool folder (`gui\instructions-at-startup.txt`), so it travels with a USB stick, and a new version shows them again.
- The start screen has a "Read the step-by-step instructions first" card with a **Show instructions** button above the choices.
- README (also shown by the in-app instructions): the choices and buttons are named as they are in the window (Part 1 - Stage tools, Part 2 - Offline, Part 3 - Online, Review removal, Skip removal).

## [1.8.14-alpha.5] - 2026-12-28 - Step-by-step instructions inside the window

- The window has a **Step-by-step instructions** link under the title. It shows the README steps, from staging (step 2) to "How to undo it", with their pictures, in a window inside the app. It needs no internet or browser and stays open while a run is going.

## [1.8.14-alpha.4] - 2026-12-21 - Remove a hidden ManageEngine agent; persistence review stops flagging ordinary apps

### Hidden ManageEngine agent: now removed, not only reported

On the affected laptop the agent was a normal Windows Installer package, product code `{6AD2231F-FF48-4D59-AC26-405AFAE23DB7}` (ManageEngine's standard agent code), renamed "EdgeWebView", publisher faked as "Microsoft Corporation" and hidden from Apps (`SystemComponent = 1`). It ran the service `EdgeWebView` and the kernel driver `acp_driver` ("UEMS Process Notification Driver"), both from `C:\Program Files (x86)\EdgeWebView\UEMS_Agent`.

- **Detector 1.7.57:** a ManageEngine agent marked FOUND gets a removal entry (`DisguisedAgents.Removals`): the agent folder, the services in it, the MSI product codes that belong to it (the known agent code or an exact match to a service name in the agent folder) and its `DCAgent` registry key. An agent marked CHECK is not offered.
- **Review:** the agent is a numbered item after the leftover folders (`y` removes it, `y skip N` keeps it, `n keep` records it as left); the window shows it as a ticked box "REMOVE hidden remote-control agent". Plan fields `AgentRemovals` / `LeftAgentRemovals`.
- **Remover:** checks again before anything changes (folder named `UEMS_Agent` / `DesktopCentral_Agent`, not in Windows or a user profile, no link or junction on its path, `bin\dcagentservice.exe` present, each product code a Windows Installer entry that belongs to the agent, the registry key exactly the agent's own `DCAgent` key). Then: `msiexec /x {code} /qn /norestart` (10 minutes at most; an agent that blocks its own uninstall is removed by hand anyway), stop and `sc delete` every service and driver whose program is in the folder (read from the registry, so drivers are included), stop programs running from it, remove tasks and Run entries pointing into it, move the folder to quarantine (an emptied parent folder such as the fake `EdgeWebView` goes too), export the registry key into quarantine and remove it only when the export is readable. A service or driver marked for deletion until the restart counts as removed. Anything left is named; a folder held by the driver says "Restart the PC and run the removal again".
- **Report:** says whether the agent was removed, what failed, or how to remove it; the verdict changes to "was on this PC. It was removed, but do not trust this PC" (still wipe and reinstall).
- **Fixed:** the review step showed a FOUND hidden agent as a grey "NOTE" without its service name (a list was wrapped in `@()` twice).
- Tests: `tests\test_agent_removal.ps1` (detector, remover with stand-ins for msiexec/sc/reg, review, window, report). The real removal on a PC with the agent has NOT been run; it needs an administrator shell and an infected PC or a test install of the agent.

### Persistence review stops flagging ordinary apps

The persistence review flagged every startup entry whose program sits in `AppData`, which is where OneDrive, Teams, Zoom, Slack and most per-user apps install, and offered them for removal. On the affected laptop its only three candidates were OneDrive (Run key and Startup task) and Zoom's update task; on a dev PC 13 entries were flagged, 7 of them ordinary apps.

- A startup entry (scheduled task, Run key or Startup-folder file) is no longer a removal candidate when every program it runs is an existing `.exe` in `AppData` (not `Temp`) or `ProgramData` with a valid Authenticode signature from a publisher that is not a remote-access vendor. A Microsoft Store alias (`AppData\Local\Microsoft\WindowsApps\<package>\x.exe`) is followed to the program inside its package. An entry whose program no longer exists (left over from an uninstall) is not a candidate either: it does nothing.
- Still flagged as before: script hosts and interpreters (PowerShell, wscript, mshta, rundll32, node, python...), arguments naming a script, DLL, URL or network path, unsigned or tampered programs, programs signed by ConnectWise, AnyDesk, TeamViewer, ManageEngine and other remote-access vendors, `Temp`, `Users\Public`, `Downloads` and `Desktop`, Winlogon/Environment entries, and any path written with `%VARIABLES%` (they would expand for the account running the scan, not for the profile the entry belongs to).
- What was left alone is kept as evidence: new inventory section `StartupEntriesNotFlagged` (program, signer, reason), a "Startup entries left alone" list on the review screen and a table in the report.
- An empty answer to "Enter comma-separated candidate indices" now means "keep everything", without an "Invalid selection" error.
- Tests: `tests\test_persistence_signed_programs.ps1` (45 checks; each guard was broken on purpose once and the test failed), two more checks in `tests\test_persistence_removal.ps1`. On the dev PC the same collectors now flag 6 entries instead of 13; the 6 left are scripts and one unsigned program. Not yet run on a customer PC.

## [1.8.14-alpha.3] - 2026-12-20 - Hidden remote-management agents and leftover folders

From a real case: a ManageEngine Endpoint Central MSP agent, installed on 2026-02-17 with a fake "PassFab Android Unlock" download, ran as a service named `EdgeWebView` from `Program Files (x86)\EdgeWebView\UEMS_Agent` and reported to `endpoint.microcoft.co`. The run reported the PC as nearly clean.

- **Detection (every run, review-only):** new section "Hidden or disguised remote-management agents". It finds a ManageEngine Endpoint Central / Desktop Central agent under any service name (by `dcagentservice.exe`, the `UEMS_Agent` folder or the agent's own registry record) and reads the server it reports to, the edition (MSP), the customer name/ID on that server, when it was installed, when it last reached its server and the file it was installed from. Keys and tokens stored beside them are never read out. It also flags any service whose name, description or folder looks like part of Windows (Microsoft, Edge WebView, OneDrive, Defender, Windows Update...) but runs from outside the Windows and Microsoft folders and is not signed by Microsoft. **High** = fake Microsoft name, a server name one or two letters off a brand (`microcoft`), or remote-management software behind a Microsoft name; otherwise **Check** (the customer's own IT may use the same product). Nothing is removed automatically. `ManageEngine` is also a new (off by default) entry in `targets.json`. Detector 1.7.56.
- **Report:** the new section, a red Quick summary verdict and a first to-do line (wipe and reinstall, reset passwords from a clean device) when a High finding exists. The window and the review step show the same warning.
- **Leftover folders can be quarantined:** ScreenConnect ClickOnce client folders (`AppData\Local\Apps\2.0\...\scre*`) and other tools' data folders directly in a profile's `AppData\Roaming` / `AppData\Local` (for example `AnyDesk`) when that tool has no service, process or installed program, and nothing runs from the folder. They are listed after the installer files with the same numbers, so `y skip N` and the window's tick boxes cover them; quarantined, never deleted. The remover checks each one again before the move (inside a user profile from ProfileList, the right place and name, no junction or link on the path, nothing running from it). Plan field `LeftoverItems`; left ones in `LeftLeftoverItems` (plan and `kept-instances.json`).
- **Report:** a scanner result that could not be read (KVRT `.enc1` or missing reports) is no longer shown as "clean"; the to-do list says to open the scanner's own report.
- Tests: `tests\test_detector_disguised_agents.ps1` (42 checks) and `tests\test_leftover_quarantine.ps1` (46 checks). The real move of a leftover folder (`-Execute`, needs an administrator shell) has not been run yet; the dry run has.

## [1.8.14-alpha.2] - 2026-12-15 - Updates keep the staged tools

- **Get latest version** keeps what **Stage tools** already downloaded. The update copies the old copy's Sysinternals pack, KVRT and ESET into the new version, and when the new copy finds a tool missing (Stage tools, or the start of an Offline run) it first takes it from an older version installed next to it (`Desktop\SC-VirusCleaner\v<version>`). So nothing is downloaded again and an Offline run after an update still has its tools.
- Only safe copies are carried: a plain local file (no link or junction), the size and SHA-256 recorded when it was downloaded, and a valid signature from Microsoft (Sysinternals), Kaspersky (KVRT) or ESET. A copy is checked again after it lands, and a tool already valid in the new copy is never replaced. Anything else is downloaded as before. New module `tools\StagedTools.psm1`; tests `tests\test_staged_tools_carry.ps1` (25 checks).
- Updating from 1.8.14-alpha.1 or older: their update button cannot copy, so the new copy takes the tools from the old one when it sits next to it under `Desktop\SC-VirusCleaner`. A copy unpacked elsewhere stages again.

## [1.8.14-alpha.1] - 2026-12-15 - Detection gaps review (alpha)

- First alpha of 1.8.14. Published for a few hours as 1.8.13-beta.14; same detection code, renamed and rebuilt.
- Reject download URLs with a key that has no value (such as `&h`). Shared reports carry only relay identities read from the installer bytes; download-URL identities stay in the local report.
- Filter installer download parameters before sharing and omit unverified legacy installer identities. Avoid fingerprinting clipped keys.
- Preserve user settings under shared config limits and continue scanning later registry and evidence roots after a per-root limit.
- Restore unnamed legacy indicator overrides and preserve built-in campaigns when a name matches a dictionary property.
- Distinguish signature mismatches from campaign matches and separate unconfirmed ClickOnce processes in local reports.
- Suppress older GUI update offers. Removal gates are unchanged. Live client validation remains pending.

## [1.8.13-beta.13] - 2026-12-14 - ScreenConnect detection review

- Read configuration files from matching installation and data folders under shared limits. Preserve both raw copies when filenames match.
- Review hidden and surviving installer records, certificate and relay warnings, installer identity, ClickOnce and SafeBoot registrations. Removal eligibility stays unchanged.
- Show a local snapshot of running child processes. Exclude process lineage and session evidence from ConnectWise and MicroBin.
- Merge indicator campaigns by name. Older single-campaign files still work.
- Live Windows client acceptance remains pending. Automatic session directory scanning and structured event parsing await verified client evidence. The authorized-instance list is deferred.

## [1.8.13-beta.12] - 2026-12-14 - Continue rest of the scan, put-the-machine-online popup, Get latest version button

- GUI: the continue button after an Offline run (and the button in its confirmation) now reads **Continue rest of the scan**. After you click it, a popup asks you to **put the machine online now** (**It is online - continue** / Cancel; closing it starts nothing).
- GUI: new **Get latest version** button in the header. It asks GitHub for the newest release; if this copy is older it runs the bundled `install-latest.ps1` in its own console (download, SHA-256 digest check, unpack to `Desktop\SC-VirusCleaner\<version>`, open it). It refuses while a step is running and says so when the PC is offline or already up to date.

## [1.8.13-beta.11] - 2026-12-14 - Part 1/2/3 naming, quarantine zip, Quick summary report, report copies, and Skip actions

- Online continuation after an Offline run now presents **Continue scan** as the clear default next step (and Cancel), instead of splitting into separate standalone scans.
- Reports from several runs no longer overwrite each other. The Desktop copy used to be `report.html` every time, so a second run replaced the first. It is now named `SC-VirusCleaner report - <PC> - <date> <time>.html` (when the run started; an Online report adds ` - after scans`), and the same file is also kept in the new backup folder `C:\RIT-SCC\Reports`, which holds every report of every run and is never cleaned. Sharing a report again replaces only that report's own two copies. One new module, `tools\ReportCopies.psm1`, does this for the batch launcher, `sc-cleanup.ps1` and the window. `report.html` inside the run folder is unchanged. An old `Desktop\report.html` from an earlier version is left alone.
- GUI users can review selected persistence entries and click **Remove** without typing. Closing the dialog still declines removal.
- Optional steps now offer **Skip**. When all instances are kept, the review button says **Skip removal** or **Review installer files**. **Skip quarantine** records the files left in place.
- GUI start panel: the parts are numbered and listed in the order they are run. **Part 1 - Stage tools**, **Part 2 - Offline**, **Part 3 - Online**, then Detect only. Part 2 is still the default. The mode names, the result messages and the START-HERE.bat banners use the same numbers.
- Report: `report.html` opens with a **Quick summary** for the technician: one verdict line, "What was found" (ScreenConnect copies with their relay hosts, installer files, files to check, other remote-access tools), "What was done" (removal, quarantine zip, persistence check, virus scans, before/after check) and "What you still need to do". Below it, under "Technician details (all data)", is the full report, unchanged. The summary only restates data the report already holds.
- Quarantine is zipped. At the end of the removal, `quarantine\` is packed into `quarantine\quarantine.zip` by the new `QuarantineZip.psm1`. The zip is written as `.partial`, then opened again, and every entry is checked against the length and SHA-256 of the file it came from. Only after that check is each loose copy removed, so no runnable file is left loose. If the zip fails, the files stay loose and the manifest records `QuarantineZip` `Skipped` with the reason. When a move is waiting for a reboot, the reboot-resume run makes the zip. An existing zip is never changed: a later pass writes `quarantine-2.zip`. Startup files removed by the persistence review are zipped the same way, in `persistence\quarantine\`.

## [1.8.13-beta.10] - 2026-12-14 - End-to-end hardening across runtime, localization, UI, and timeouts
- Runtime and reporting: fixed StrictMode 2.0 property access and `RESURRECTION` / `OtherTargets` handling in `sc-cleanup.ps1`; removed invalid `--accept-package-agreements` from `winget uninstall` with vendor-uninstaller fallback in `Invoke-AVUninstaller.ps1`; bounded `Stop-Service` with 30s timeout and PID fallback, handled `sc.exe delete` 1072/1060, fixed WMI subscription cleanup, and used SID `S-1-5-18` for resume tasks in `remove-screenconnect.ps1`; prevented `RESURRECTION` downgrade in `New-InvestigationReport.ps1`; attached parsed scanner findings in `Write-ScannerSummary.ps1` and flagged unparseable ESET infection counts in `Get-ScannerFindings.ps1`; failed closed on empty `{}` snapshots in `diff-snapshots.ps1`; accepted verified `<24h` throttled restore points in `Invoke-PersistenceScan.ps1`.
- Localization, Unicode, and UI: resolved local administrators by SID `S-1-5-32-544` with ADSI fallback in `Persistence.Inventory.psm1`; switched WinHTTP proxy detection to binary `WinHttpSettings` registry parsing in `Get-MalwarebytesDownloadDiagnostics.ps1`; used `Win32_OperatingSystem.ProductType -ne 1` for live server-OS detection in `preflight.ps1` and `sc-cleanup.ps1`; used `InvariantCulture` for UTC timestamps and `-IncidentDate` parsing; added `-SkipRestore` in Detect mode, bounded per-tick output drain, `OnMissing: "Stop"` on prerequisite steps, Dark mode URL box contrast, guarded Retry launch errors, and UTF-8 / BiDi isolation in HTML reports.
- Throttling and timeouts: skipped OneDrive cloud-only placeholders before hashing and wired `-TotalTimeoutSeconds` into the persistence worker; added explicit download timeouts for Malwarebytes fallback (`900s`) and tool pack (`300s`); used `[Environment]::GetFolderPath('Desktop')` with `$env:TEMP` fallback in `detect-remote-access.ps1`.

## [1.8.13-beta.9] - 2026-12-13 - 3-phase ScreenConnect detection upgrades (binary metadata, App-log activity, ClickOnce/Support, 7045 structured coverage, hardened installer & wrapper review boundary)
- Detection (Phase 1 bug fixes): fixed launch-string parsing for XML-escaped `&amp;`, repeated `c=` values (mapped into `Custom1..Custom8` + `CustomPropertyValues`, never clobbered by trailing empty `&c=`), quoted spaces/parentheses, base64 `+` in `k=`, and strict-candidate ranking; captured `.config` evidence for renamed services via `EvidenceDir` while keeping `InstallDir` empty; raised Event ID `7045` cap from 400 to 10,000 with `Limit + 1` truncation tracking, structured `Properties` parsing, and renamed-service linkage; hardened the shared installer block (synced in `remove-screenconnect.ps1`) with cloud-only placeholder checks (`0x441000`), `UpdateConnect.ClientSetup` alias and unsigned-renamed review routing (preserving the revoked-cert quarantine policy), and `Zone.Identifier` download URL capture.
- Detection (Phase 2 P0 review-only collectors): added unique executable `FileVersionInfo` + `ScreenConnect.Core.dll` / `ScreenConnect.Windows.dll` sidecar sweep across services and processes; added ScreenConnect Application Event Log provider discovery and `-FilterXPath` activity extraction; added ClickOnce (`%LOCALAPPDATA%\Apps\2.0`) and Temp one-shot Support client artifact scanning.
- Detection (Phase 3 P1 review-only collectors): added Win32-filtered `HKLM\SYSTEM\CurrentControlSet\Services` registry fallback, generic ScreenConnect/launch-string matching on Scheduled Tasks, Run keys, and Uninstall metadata, plus System `7040`, elevation-gated Security `4697`, `MsiInstaller` `1034`/`11724`, and self-filtered Windows PowerShell `400` activity events.
- Wrappers, GUI, reports, and tests: excluded `Renamed` instances from automatic removal plans and `kept-instances.json` in `Invoke-ReviewAndRemove.ps1` and `sc-cleanup.ps1`; separated `ManualReviewInstances` and `ReviewFindingsCount` in `gui/Gui.Core.psm1` and `gui/Start-CleanupGui.ps1` so manual-review findings never display as "nothing found"; added Review-only findings, Activity events, Scan coverage, and installer download URL sections to `New-InvestigationReport.ps1`; added `tests/test_detector_upgrades.ps1` and registered it in Windows CI.

## [1.8.13-beta.8] - 2026-12-13 - Renamed ScreenConnect copies and the SCKit / RelayTrap campaign are detected; faster GUI start, readable on small and dark screens (script-gui kit 2026-12-10.1)
## [1.8.13-beta.8] - 2026-12-10 - Faster GUI start, readable on small and dark screens (script-gui kit 2026-12-10.1)
- GUI: the window no longer starts the C# compiler on every start (the screen-scaling and power-status calls are declared with Reflection.Emit instead of `Add-Type`), and the console output pump does less work per chunk of script output. In the kit this cut median start from 2.4 s to 1.6 s.
- GUI: the finish banner scrolls with the findings and results, so the status card, the review bar with its Continue button and the buttons below keep their room on a small screen or under the power warning. When the banner appears, the list scrolls back to the top so it is in view.
- GUI: when a run ends the progress bar is hidden. A full blue bar under "Finished" read as success even after warnings.
- GUI: the warning banner reads "Finished, but 1 step reported a problem (exit code 2). Check the marked steps in the list and the console output." instead of "Finished with warnings (1 step(s) marked; first non-zero code 2)".
- GUI: tick boxes (share the report, installer files in the removal confirmation) follow the light and dark theme; they were white squares in dark mode. Faint text (STEPS, footer) has at least 4.5:1 contrast.
- GUI: the persistence-cleanup confirmation labels its box "Type REMOVE here to confirm:". The typed word, the gate and what is sent are unchanged.
- Detection: a **renamed** ScreenConnect copy is found too. Until now an installed copy was found by name only (service `ScreenConnect*`, folder `ScreenConnect Client*`, process `ScreenConnect.*`, uninstall entry), so renaming the service and installing to another folder hid it; the signature never decided anything, so an old build with an expired or missing signature was already found when it kept its name. Now every service ImagePath and process command line not already matched is checked for the ScreenConnect launch string, which the client cannot run without: session type `e=Access|Support|Meeting`, a relay host `h=` and a session GUID `s=` (all three required, so ordinary query strings do not match). It is marked **RENAMED COPY** on the console and in `report.html`, with its relay host, service, processes and executable (`Renamed: true` in `findings.json`).
- Removal does not take a renamed copy automatically (the directory, binary and service name gates still apply, and no install folder is set for it, so a whole folder such as `C:\ProgramData` can never be quarantined by mistake). The run reports it as not removed with the reason "renamed copy ... remove it by hand" and exits nonzero, as for any instance the plan asked to remove and could not.
- Tests: `tests/test_detector_launch_string.ps1` (16 checks, in Windows CI for PowerShell 5.1 and 7). On a real PC (315 services, 375 processes) the check found nothing and added well under a second.
- Detection: **known campaign check** for SCKit / RelayTrap (November 2026: stolen panel access pushes a second, rogue ScreenConnect client with Run Command; TrapWatch task, RelayTrap folder; it tries to ride a technician's session back to the technician's PC). Indicators from Huntress, Blackpoint and Sophos (r/msp thread 2026-11-11, Huntress blog updated 2026-11-13), built into the detector as data (`$DefaultIndicatorsJson`); an `indicators.json` next to the script replaces it. Read-only; removal is unchanged.
- Per instance (`Warnings` in `findings.json`, red/yellow boxes on the report card, lines on the console): published rogue client id (also found in a renamed service name such as `Windows Update Agent (de362a425905bcc4)`), a `c=Exploited<N>` launch property, a published relay host or IP, a live connection to a published IP (High); a bare IP relay, a free dynamic-DNS relay, a Windows-like service name, and the customer's own client stopped and set to Manual while another runs (Review: worth a look, not proof).
- Whole PC (`CampaignCheck` in `findings.json`, new "Known ScreenConnect campaign" section in `report.html`): more than one ScreenConnect client; TrapWatch task (by name or action); RelayTrapLiteAlert / RelayTrap Run values (HKLM and every loaded user hive); `%ProgramData%\RelayTrap`; `sckit-*` in Windows and user Temp; the kit's file names in Temp, Public, Downloads and ProgramData (3 levels); `sqlite3.exe` in a Temp folder (Review); `RelayTrap.exe` / `ToolboxRelayUploader.exe` running; `netsh portproxy` rules (any rule is Review, one to a published address High); hosts-file entries; DNS cache and live TCP connections to published addresses.
- Event history, which survives the kit's cleanup stage (Blackpoint): System 7045 service installs naming a published id, host or tag; TrapWatch in TaskScheduler 106 and Security 4698; ScreenConnect MSI installs (MsiInstaller 1033/11707, listed as install history, High when they name a published id); PowerShell 4104 script blocks with the stager strings (this tool's own blocks and hunting scripts that hold indicator lists are skipped). What could not be read is listed as "not checked", never as clean: without administrator rights Windows answers "no events" for the Security log, so that check is reported as needing administrator.
- History: a removed renamed copy now shows under "Historical service installs" (its 7045 event carries a launch string but not the word ScreenConnect), marked RENAMED.
- GUI: one line under the instance cards when there are known-campaign matches ("Known ScreenConnect campaign (SCKit / RelayTrap): N match(es). See the report. Do not connect to this PC through ScreenConnect."). The cards themselves stay neutral (D4).
- README: never connect to a suspect PC through ScreenConnect; technician clients on 26.6.5 or later; what the campaign check covers.
- Tests: `tests/test_detector_campaign_indicators.ps1` (54 checks: warnings, leftovers on a fake file tree, mocked tasks/DNS/connections/event logs, event logs that cannot be read, the renamed 7045 history, report rendering and escaping; in Windows CI for PowerShell 5.1 and 7), 3 more in `tests/gui/Test-GuiArtifactReaders.ps1`. On a real PC (not elevated) a full detector run took 16 s with the check; it found nothing.

## [1.8.13-beta.7] - 2026-12-08 - Choose which installer files to quarantine; Remote Access Tool Blocker in the header
- GUI: the removal confirmation shows the ScreenConnect installer files found in user folders as tick boxes, all ticked. Ticked files are moved to quarantine; an unticked file is left where it is. The instance list (REMOVE / KEEP) is unchanged. When only installer files were found, the box no longer talks about instances.
- GUI: the removal confirmation no longer asks you to type REMOVE (owner, 2026-12-08). One click on the red **Remove** button confirms; **Do not remove** or closing the box still removes nothing. The persistence-cleanup confirmation still asks for the typed word. The engine is unchanged: the window still sends its own `y` (or `y skip ...`).
- Review (`Invoke-ReviewAndRemove.ps1`): installer files are numbered in the list, and the one removal confirmation also accepts `y skip 2,3` (or `yes skip ...`) to leave those files in place. `y`/`yes` still quarantines every listed file and `n`/Enter still removes nothing. With installer files on the list, an answer that is not one of those (a number not on the list, `yeah`) is asked again, never taken as yes; without installer files the answer is read exactly as before. The question is printed again after an answer that is not understood.
- Left-in-place files are taken out of the plan before the removal engine sees it, and recorded as `LeftInstallerFiles` in `plan.json` (decision `PARTIAL_REMOVE`) and in `kept-instances.json`. If nothing is left to remove (no instance, every file left in place), no plan is written and the run ends with "Nothing left to remove". The report marks those files "LEFT IN PLACE by the technician" and counts them in the section heading.
- GUI: the header has a "Keep remote-access tools off this PC" panel with a **Get the blocker** button for the companion project [Remote Access Tool Blocker](https://github.com/pupontech/remote-access-tool-blocker) (opened in the normal browser through Explorer, so it does not get the window's administrator rights). The sentence under it is hidden on small screens; the title and button stay. The footer link added in beta.6 moved there.
- README: the "BETA: ..." paragraph at the top (version, download link and a list of recent changes) is removed; what changed is in this file and in each release's notes.
- Tests: `tests/gui/Test-GuiInstallerFileChecks.ps1` (16 checks, in Windows CI), 17 more cases in `tests/Test-KeepSelection.ps1`, header checks in `tests/gui/Test-GuiWindow.ps1`.

## [1.8.13-beta.6] - 2026-12-08 - Renamed to SC-VirusCleaner; ScreenConnect installer files in user folders are quarantined
- Name: the tool is now **SC-VirusCleaner** (was ScreenConnect Cleanup). Window title, console banners, launcher titles, restore point descriptions, BITS job names, README and current docs use the new name. Older changelog entries and work-log docs keep the old name.
- Package: the release zip and its top folder are now `SC-VirusCleaner-v<VER>.zip` / `SC-VirusCleaner\`. `install-latest.ps1` installs to `Desktop\SC-VirusCleaner\<version>\` and still accepts a release with the old `screenconnect-cleanup-v*.zip` name and folder, so it keeps working until the next release is cut.
- GitHub: the repo is now `pupontech/SC-VirusCleaner` and its mirror `RubinITCompTelecom/SC-VirusCleaner`. Both mirror workflows run under the old and new repo names.
- Internal names: the MicroBin upload boundary and the power-repair work folder (`ProgramData\SC-VirusCleaner`) use the new name. The hidden report marker is now `SC-VirusCleaner`; a report annotated with the old marker still has its link replaced, not doubled.
- Unchanged on purpose: script file names, the `C:\RIT-SCC` work folder and `Invoke-Scc*` function names (SCC still reads as SC Cleaner), so an Online run still finds an Offline run made by an older version.
- Detection: every user profile's Downloads, Desktop, Documents and Temp folder (plus Public's, and a Desktop/Documents/Downloads redirected on a local drive, for example to OneDrive) is checked, two subfolder levels deep and never through a junction or link, for ScreenConnect installer and client files (.exe/.msi up to 200 MB). A file counts when its name says ScreenConnect (or ConnectWise Control), whatever its signature, or when it is ConnectWise-signed AND its own product data says ScreenConnect (a renamed copy such as `invoice.exe`; other ConnectWise products such as Automate are left alone). They are listed in `findings.json` (`ScreenConnect.InstallerFiles`, with SHA-256), on the console, in `SUMMARY.txt` and in `report.html`.
- Review: the batch review gate, `Invoke-ReviewAndRemove.ps1` and the window list the installer files with the instances and put them in `plan.json` (`ScreenConnectInstallerFiles`). The one typed confirmation covers them. They are never "kept": keeping an instance does not keep a leftover installer. A PC with only an installer file (no installed instance) now gets a removal step instead of "nothing to remove". The confirmation prompts are unchanged.
- Removal: each planned installer file is checked again with the same code before it is moved: it must still be inside one of those user folders (found again on the PC, never taken from the plan), have no junction or link on its path, have the SHA-256 the review saw and still be identified as ScreenConnect. It is moved to `quarantine\installer-files\` (never deleted) and recorded in the manifest. A file that cannot be moved now is reported as failed (the run exits nonzero), never queued for reboot. Not repeated on a reboot resume.
- Removal: a plan with an empty `ScreenConnectInstances` list no longer fails with "The property 'Instances' cannot be found" (reachable now that a plan can hold only installer files).
- The scan reads a file's signature only when its name or product data already says ScreenConnect; on a test PC with 6.6 GB of installers in Downloads this took the scan from about 5 minutes to 6 seconds.
- GUI: the footer has a link to the related project [Remote Access Tool Blocker](https://github.com/pupontech/remote-access-tool-blocker), opened in the normal browser like the other footer links (handed to Explorer, so the browser does not get the window's administrator rights).
- Tests: `tests/test_installer_file_quarantine.ps1` (46 checks, added to Windows CI for PowerShell 5.1 and 7) and installer cases in `tests/Test-KeepSelection.ps1`.

## [1.8.13-beta.5] - 2026-12-07 - MicroBin upload only when ScreenConnect is found
- Report sharing: `Submit-ConnectWiseReport.ps1` now uploads to MicroBin only when at least one ScreenConnect instance is found (`ScreenConnect.Instances` non-empty). When no ScreenConnect instance is found, the local `connectwise-report.zip` is still created, MicroBin is not contacted (`MICROBIN UPLOAD: skipped; no ScreenConnect instance was found`), and `report.html` is left unannotated. Also handles PowerShell 5.1 empty-object `{}` JSON serialization for empty arrays.
- GUI: skipping MicroBin upload because no ScreenConnect instance was found displays as an informational muted status rather than warning that `microbin-url.txt` is empty.

## [1.8.13-beta.4] - 2026-12-06 - Earlier beta release: GUI power warning, pinned Start, dialogs fit the screen
- GUI: from the script-gui kit revision 2026-12-06.1. A big red "THIS COMPUTER IS NOT CONNECTED TO POWER" banner shows while the PC runs on battery (display only; the launcher's battery consent and keep-awake are unchanged). The Start button stays pinned below the list of modes. Dialogs never grow taller than the screen: the text scrolls and the buttons stay in sight.

## [1.8.13-beta.3] - 2026-11-25 - Earlier beta release: revoked-certificate removal fix, Continue online
Hosted Windows CI passed. Confirmed on a real PC on 2026-11-25: the intruder's ScreenConnect that 1.8.13-beta.2 refused (signature status `UnknownError`) was removed.
- Removal: the executable's digital signature no longer blocks removal. An intruder's ScreenConnect signed with a certificate Windows does not confirm (status `UnknownError`, for example the revoked ConnectWise certificate) was refused with "PRODUCT VERIFICATION FAILED ... signature status is not Valid" and left installed (field case 2026-11-25). Unsigned, altered, re-signed and look-alike copies are now removed too. What identifies the product is unchanged: it must sit in a ScreenConnect directory, have a ScreenConnect binary name and (when it has a service) a ScreenConnect service name, and the technician still approves by typing. Anything other than a valid ConnectWise signature is written as a SIGNATURE WARNING to the log and the removal manifest. Files are quarantined, never deleted.
- GUI: a finished Offline run shows **Continue online** next to **Start over**. It starts the Online half, which still asks how to use the Offline results.
- README: Defender false-positive note with the VirusTotal result; what the ScreenConnect tray icon looks like, and to stage on a separate PC and run Offline first when it is there.

## [1.8.13-beta.2] - 2026-11-22 - Earlier beta release: end-to-end review fixes
Hosted Windows CI and the offline test set passed. Detection, snapshot and diff were also run read-only on a real Windows 11 PC. Live elevated Windows acceptance (removal, scanners, resume) remains outstanding.
- Removal: the uninstall-entry lookup no longer loses its results, a resume run keeps the first run's manifest entries, a finished resume removes its scheduled task, and a failed entry without an exit code no longer shows 0.
- Snapshots, diff and detector: the local-administrator flag is correct, the diff exits 2 on unusable input, Temp is walked once, and service-install events and the install folder date are handled correctly.
- Scanners and report: a missing or unreadable scanner log is reported as "Results not available", never as clean. KVRT paths with spaces stay distinct. Reports older than the scanner session are refused. TLS 1.2 is enabled before downloads.
- Persistence and power repair: both local policy folders are reset, Entra ID profiles are scanned, and the inventory has a 270 second overall budget.
- Launcher and GUI: an INCOMPLETE diff fails the run and is no longer announced as resurrection (RESURRECTION remains a finding). After-snapshot and diff failures reach the exit code. The report receives the diff and AV-uninstall sections. Stage tools names missing tools.
- Relay: the export honours `--since-unix`.
- Seven regression test files added; they are not yet wired into the hosted Windows CI workflow.

## [1.8.13-beta.1] - 2026-11-17 - Earlier beta release
- Promotes the GUI Alpha 10 code, whose hosted Windows CI passed, to the Latest beta download. Runtime code is unchanged by this version promotion.
- Includes persistence candidate checkboxes, staged Offline KVRT (ESET and Malwarebytes installation remain Online-only), explicit Online continuation/cancellation choices, fresh Online attempt folders and current-report sharing guards.
- Earlier releases remain available. Live elevated Windows acceptance remains outstanding.

## [1.8.12-gui-alpha.10] - 2026-11-17 - Preserve repeated Online attempts and current report evidence (ALPHA)
- Each Online run reserves a fresh locked attempt folder: `after-scans`, then `after-scans-2`, and so on. Scanner results/summaries, persistence evidence and GUI logs/session state are kept per attempt, preserving Offline results and interrupted Online evidence.
- Online reports have matching unique names. Report generation includes current missing/incomplete persistence evidence instead of silently sharing the Offline report. A failed report build prevents sharing, even if a partial file exists.
- The GUI persistence summary, Open report button and Desktop refresh refer to the current Online attempt. Skipping every antivirus scan is explicitly logged.
- Batch and GUI launchers use the same directory reservation and sharing rules. Persistence overwrite protection remains enabled.

## [1.8.12-gui-alpha.9] - 2026-11-17 - Explain Online continuation choices (ALPHA)
- The Online continuation dialog explains using the completed Offline evidence versus starting separate scans, including report/sharing behavior and optional KVRT reruns. Neither choice repeats ScreenConnect detection or removal.
- Cancel and closing the continuation dialog start nothing; closing previously continued the Offline run automatically.
- Earlier run folders are correctly described as view-only in that list, with completed Offline runs available to continue through Online.

## [1.8.12-gui-alpha.8] - 2026-11-17 - Keep internet-dependent scanners in Online mode (ALPHA)
- Offline offers staged KVRT only. ESET is skipped even when its executable is staged, because it needs internet. Malwarebytes installation remains Online-only.
- GUI and batch launchers agree on the Offline scanner selection; Online still offers all three scanners.

## [1.8.12-gui-alpha.7] - 2026-11-17 - Offline staged scanners and persistence selection (ALPHA)
- Persistence cleanup uses unchecked candidate checkboxes with complete target, command and reason details; the final typed confirmation shows all selected entries.
- Offline mode offers already-staged KVRT and ESET after ScreenConnect removal in both the GUI and batch launcher. Missing scanners are skipped; staging, Malwarebytes installation and upload remain outside Offline mode.
- Other remote-access products use a shorter heading in the findings panel.

## [1.8.12-gui-alpha.6] - 2026-11-16 - Reviewed cleanup and GUI integration (ALPHA)
**ALPHA prerelease.** Combines the reviewed cleanup repairs with the GUI Online cleanup-first fix.
Existing releases, their assets/tags and the Latest selection are preserved. Live elevated VM acceptance
remains outstanding. The window title and header identify this build as ALPHA.
- Online cleanup-first preserves the share checkbox when creating its full-run session; unticked sharing
  stays local. Covered alongside Stage then Online, no-prior cancellation, and scanner-only selection.
- Tool scans now offer Stop scan and Pause after scan / Resume. Stop cancels only the owned tool-scan
  process tree and prevents later steps; pause waits at the scan boundary without disturbing watchdogs.
  Approved cleanup and external antivirus processes are excluded. Cancelled output is never a successful scan.
- The preceding repaired build passed 164 automated matrix commands with two elevation-only skips;
  see `docs/regression-repairs-2026-11-16.md`. Integration-specific results are recorded separately.

### Included code-review fixes (2026-11-12)
Fixes for the findings in the 2026-11-12 code review. Not yet run end to end on a VM.
- **Follow-up regression repairs (2026-11-16):** removal manifests retain the actual user's SID for
  Run values, and the diff preserves registry hive/user identity. A legacy HKCU target without a SID
  yields INCOMPLETE rather than an unverifiable CLEAN. Loaded-user uninstall keys emitted by the
  detector now pass the remover's constrained uninstall-root validation and fallback search.
  Profile collection honors redirected AppData in loaded users' raw User Shell Folders values and
  the current account's environment. Integer/decimal comparisons preserve exact numeric precision.
- **Guided scanner reports:** both batch and GUI pass all three scanner outcomes through
  `Write-ScannerSummary.ps1`; skipped, unstaged and failed launches remain distinct. Reports retain
  raw scanner identity and process exit-code fields. An unfamiliar quiet prompt again offers the
  generic answer dialog, while recognized snapshot progress does not.
- **Regression coverage:** the twelve previously omitted review tests and the new repair tests run
  in both CI PowerShell editions. Protected directory creation uses the corresponding atomic ACL
  API on each edition. Console-visibility fixtures establish a visible starting window, and the
  watchdog's successful-worker fixture allows startup time without extending stall/failure budgets.
- **Power-options repair can start again (#1).** START-HERE.bat, sc-cleanup.ps1 and steps.json passed
  `-Confirm:$false` through `powershell -File`, which arrives as a string and failed binding (exit 1). Removed;
  a test now launches the repair with the exact argument lists from the bat and steps.json.
- **Removal (remove-screenconnect.ps1):** `MsiExec /X{GUID}` is recognised and the GUID keeps its braces; an
  uninstall string that is refused is Skipped, not Failed (#2). A product-verification failure now fails the run
  and the wrapper says NOT REMOVED instead of "Removal completed" (#3). Scheduled tasks pointing at the removed exe
  are found by path text, so they are removed after the install folder is gone (#7). Run values are deleted
  literally, so a value named `*` cannot empty the Run key (#13). Reboot-resume: the resume task is registered
  before the delayed move is queued, a failed registration queues nothing, and the fake "cancel" (which actually
  scheduled a delete) is gone (#10). `C:\RIT-SCC` itself is now locked to Administrators/SYSTEM (Users read), so
  the resume materials pass the trust check.
  Quarantine source identity and hash CSV now share one tree walk and one read per file; the independent
  destination identity check still detects changes after the move.
- **Report:** sections with exactly one item (one process, connection, event, property) are no longer dropped (#4).
  The guided-run report passes scanner status and leaves the power-repair section out when the repair was declined (#24).
- **AV uninstall:** works with 0 or 1 installed products under strict mode (#5); ignores HKCU uninstall entries,
  accepts ProgramData uninstallers only under `Package Cache`, and sweeps leftovers only when the uninstall key is
  really gone, by exact folder name (#12).
- **Scanners (#11):** KVRT/ESET/Malwarebytes must carry a valid vendor Authenticode signature before launch; no more
  fallbacks to Downloads or %TEMP%; the Malwarebytes installer is downloaded fresh into a locked run-root folder.
  A BITS download with no progress for 60 s is removed and the web fallback runs.
- **Detection:** hosts-file lines no longer blow up the persistence inventory JSON (#6). Standalone detect shares the
  report only with `-ShareReport` (#8). Per-user Run keys, Startup, AppData installs, programs and UserAssist are read
  for every user profile, not only the elevating admin (#19); rows gain `UserSid`/`UserName` and their keys carry the
  SID. Only `UserInitMprLogonScript` counts as an Environment autorun (#20). Logon types are filtered in the event
  query before the 500-event cap (#21). WMI consumers keep their class and command/script (#22). The Administrators
  group is found by SID (#23). One PID map replaces per-connection/per-process lookups; the script sweep reads
  C:\Users before Program Files.
- **Diff verdict (#9):** with the removal manifest (`-ManifestPath`, now passed by all three front ends), RESURRECTION
  means a removal target is still present; unrelated new items go to `NewSinceBefore`; only stable-section errors make
  the verdict INCOMPLETE. Precedence RESURRECTION > INCOMPLETE > CLEAN. Faster property comparison.
- **Window:** unticked share still refreshes the Desktop report (#16); the paste link is cleared on each run (#17);
  a ticked share with no MicroBin URL says NOT shared (#18); a progress line without a newline no longer raises the
  answer box; the step timer pauses while the close box is open; the console pane appends instead of rebuilding.
- **Sanitizer (#14):** user names are hidden in any `\Users\`, `\Documents and Settings\` or `/Users/` path
  (Windows.old, UNC, forward slashes); `LocalAddress` is never uploaded.
- **Docs (#15):** safety-model rule 13 describes the MicroBin paste as it is (HTTPS, plain text, read-only, 1-week
  expiry, readable by anyone with the link); the relay docs are marked unused.

### Included README, installer and share-checkbox changes
- **Window: "Share the sanitized report" tick box** on the Online choice, ticked by default. Unticked, the
  share step runs with `-NoUpload`: the package is built locally, nothing is uploaded, the run is not marked
  shared and the summary says so. The Offline half still never uploads. Console launchers are unchanged.
- **The MicroBin copy is anonymous**: `ComputerName` and `RunId` (which starts with the computer name) become a
  short hash `PC-xxxxxxxxxx`, and the PC's own `LocalAddress`/`LocalPort` are left out of the connection records.
  The remote (scammer-side) address stays. `connectwise-report.zip` and `report.html` on the PC keep the full details.
- Tests: `Test-GuiAsk.ps1` (default, ticked, unticked, Offline), `test_microbin_report_upload.ps1` (anonymous id,
  no local address, remote address kept).

## [1.8.12-gui-beta.2] - 2026-11-15 - Online half runs the cleanup; README rewrite, one-liner installer fix
**Testing zip** (branch fix/gui-skips-removal). Same as gui-beta.1 plus the changes below.
- **Fix: the window's Online half skipped the cleanup and went straight to the scanners** on a PC
  with no finished Offline run (including right after Stage tools, which makes no run). The Online
  half has no removal step and silently became a scanner-only run. It now asks: **Clean up first,
  then scan** (the full START-HERE.bat sequence: detection, removal with the typed REMOVE, then the
  scanners, then the report is shared) or **Scanners only**; closing the question starts nothing.
  Continuing a finished offline run is unchanged. Tests: three new Online scenarios in
  `tests/gui/Test-GuiWindow.ps1`.
- **Fix: the `irm ... | iex` one-liner failed on the GUI releases** ("Bundle missing VERSION"):
  `install-latest.ps1` expected VERSION and START-HERE.bat at the top of the zip, which since
  1.8.12-gui-alpha.3 holds only START-HERE-GUI.bat plus `files\`. It now recognises both layouts and
  launches START-HERE-GUI.bat for the new one (START-HERE.bat for older releases). Tested against the
  live v1.8.12-gui-beta.1 release (download, SHA-256 check, extract, same-version re-run).
  The one-liner reads the script from `main`, so the fix reaches users once it is on `main`.
- README rewritten around the window: getting it, the four choices, the usual job, the questions and
  their defaults, what a run leaves behind, sharing, console launchers, what is not verified yet.
  Three screenshots in `docs/images/` (rendered from the window itself, sample data).
- `Start-CleanupGui.ps1`: the `-RenderPng` test hook can also render the start screen (non-elevated
  only, like every hook). DEPLOY.md and OFFLINE-ONLINE-SPLIT.md no longer call the window a preview.

## [1.8.12-gui-beta.1] - 2026-11-10 - GUI beta (Latest release)
**BETA. Same code as 1.8.12-gui-alpha.5, promoted to beta and published as the Latest release on GitHub
(replacing 1.8.12-beta.1 as the default download). Owner live Windows acceptance is still open
(docs/14 section 12.4).**
- Release zip layout: `START-HERE-GUI.bat` at the top, everything else (including the console launchers
  `START-HERE-OFFLINE.bat` / `START-HERE-ONLINE.bat`) in `files\`.

## [1.8.12-gui-alpha.5] - 2026-11-10 - GUI alpha: header button (ALPHA)
**ALPHA. Same engine and safety behaviour as 1.8.12-gui-alpha.4; one header button removed, hover text added.
Owner live Windows acceptance still required (docs/14 section 12.4).**
- The header keeps only "Open RIT-SCC folder" (top right); its duplicate "Open run folder" button is
  gone (the one with the results, next to Open report, stays). Hovering "Open RIT-SCC folder" now
  explains what the folder is: one folder per run, holding the logs, snapshots, findings, the report
  and anything removed (moved, never deleted); the offline and online halves share one run folder.

## [1.8.12-gui-alpha.4] - 2026-11-10 - GUI alpha: screen scaling and footer (ALPHA)
**ALPHA. Same engine and safety behaviour as 1.8.12-gui-alpha.3; window display changes only. Owner live
Windows acceptance still required (docs/14 section 12.4).**
- The window is now per-monitor DPI aware (sharp text at 125% / 150% and on mixed-scale monitors; it
  was bitmap-stretched before), opens no larger than the screen's work area, and switches to a compact
  layout on small screens (narrower step list below 1000 wide; shorter console and tighter header below
  660 high), so a 1366x768 laptop at 150% shows the cards, the action buttons and the console.
  Text formatting is chosen for the monitor's scale. Details: docs/14 section 12.8.
- Footer: "Brought to you by Rubinit.net in conjunction with pupontech.com" with links to
  https://rubinit.net and https://pupontech.com (open only when clicked).
- `Test-GuiWindow.ps1`: 13 new checks (small and full-size windows, DPI mode, text mode, footer links).

## [1.8.12-gui-alpha.3] - 2026-11-10 - GUI alpha: package layout, only START-HERE-GUI.bat at the top (ALPHA)
**ALPHA. Same code as 1.8.12-gui-alpha.2; only the zip layout changed. Owner live Windows acceptance
still required (docs/14 section 12.4).**
- The release zip now holds ONE file at the top, `START-HERE-GUI.bat`; everything else (scripts, the
  console launchers, `gui\`, `tools\`, docs, VERSION, BUILD-INFO.txt, SHA256SUMS.txt) is in `files\`
  in the repository's own relative layout. The top launcher (source `packaging\START-HERE-GUI.bat`)
  only starts `files\START-HERE-GUI.bat`; it uses the START-HERE-OFFLINE.bat hand-over pattern (no
  `( )` block), so a folder such as "screenconnect-cleanup (1)" works, and it stops with a clear
  message when `files\` was not extracted. The repository layout is unchanged.
- `make-deploy-bundle.sh` and `tests\verify_deploy_zip.py` follow the new layout (the verifier also
  requires that nothing but the launcher sits at the top and compares it byte for byte with
  `packaging\START-HERE-GUI.bat`); `tests\test_power_options_repair_package.py` updated; new
  `tests\gui\Test-GuiPackageLayout.ps1` (runs the top launcher in folders with spaces and parentheses).

## [1.8.12-gui-alpha.2] - 2026-11-10 - GUI alpha: REMOVE-gate safety fix, restyle (ALPHA)
**ALPHA. Replaces 1.8.12-gui-alpha.1, which must not be used (the typed REMOVE was not enforced).
Owner live Windows acceptance still required (docs/14 section 12.4).**
- New header button "Open RIT-SCC folder" (opens C:\RIT-SCC, where every run folder lives; disabled
  until that folder exists, never created by the window).
- **Safety fix: the typed-REMOVE confirmation did not gate the Remove button in 1.8.12-gui-alpha.1.**
  The dialog read `NeedsWord` from a hashtable's `PSObject.Properties`, which never lists hashtable
  keys, so in a real run the Remove button was enabled before `REMOVE` was typed (both the ScreenConnect
  removal and the persistence cleanup confirmation). The script's own y/N still followed, but the
  typed-word safeguard was not in force. Fixed, and now covered by `Start-CleanupGui.ps1 -SelfTest`,
  which builds the real dialogs (not shown) and checks the button stays disabled for "remove",
  "REMOVE " etc. and enables only on exactly `REMOVE`. The earlier tests skipped real dialogs.
- Restyle: design tokens in `gui\MainWindow.xaml` (one light and one dark palette of semantic colours,
  radius and spacing; nothing else in the window names a colour), shared button / card / mode-card /
  scrollbar styles, a status dot per step, cards for each instance, themed dialogs. Dark follows the
  Windows app-mode setting, or `-Theme Light|Dark`. No behaviour change.

## [1.8.12-gui-alpha.1] - 2026-11-10 - GUI window (ALPHA, on top of 1.8.12-offline-alpha.1)
**ALPHA. Not an upstream release. Owner live Windows acceptance required (docs/14 section 12.4). The
removal path has been exercised only against stubs and the real review script with a stubbed remover -
never a real removal. The console launchers are unchanged and remain the fallback.**
- Also in this build, from the code review: test hooks only work in a window that is NOT elevated
  (no unattended removal is possible); closing during a scan leaves the scanner open; removal, AV
  uninstall and power repair lock the window while they run; the unknown-prompt box sends the
  script's default when closed; a Results section (persistence findings, diff outcome, share link);
  a failed scanner or share can be run again; steps outside the chosen mode say why.
- New `START-HERE-GUI.bat` + `gui\`: a window over the same scripts `START-HERE.bat` runs
  (same arguments, same order, each in its own child `powershell.exe`). The start panel toggles
  Offline half / Online half / Detect only / Stage tools (no full run in the window: it would only
  repeat Offline followed by Online; `START-HERE.bat` still does it). It asks the questions the
  batch files ask: one card per ScreenConnect instance with a Remove (default) / Keep choice and
  the relay host and port largest (no safe/suspicious labels); removal needs the typed word
  `REMOVE` and then the script's own y/N; scanner choice, review windows, AV uninstall, power
  repair and the Online half's "continue that run?" are dialogs. Closing any dialog sends the
  refusing answer. Call-for-call identical to `START-HERE*.bat` (`tests\gui\Test-GuiCallParity.ps1`);
  design and spike results: `docs/14-gui-architecture.md`.
- `Invoke-GUIScanner.ps1` (2 prompts) and `Persistence.Removal.psm1` (2 prompts): when stdin is
  redirected they now also print the `Read-Host` prompt text, which Windows PowerShell 5.1 omits
  (`if ([Console]::IsInputRedirected) { Write-Host '<text>' -NoNewline }`). Interactive output and
  the engine tests' `Read-Host` mocks are unchanged.
- `Invoke-ReviewAndRemove.ps1`: `-KeepIdentifier a,b` now works through `powershell -File`
  (it arrived as the single string `a,b` and matched nothing, so the run stopped with exit 2
  and removed nothing). A value that matches no identifier as a whole is split on commas;
  every part must still match. `Test-KeepSelection.ps1` +5 cases.
- Zip: `START-HERE-GUI.bat` and the four `gui\` files are bundled and verified;
  `tests\ci\Test-HouseRules.ps1` also checks `.xaml`; five GUI tests added to `windows-ci.yml`.

## [1.8.12-offline-alpha.1] - 2026-11-10 - alpha testing build
**ALPHA. Same code as 1.8.12-beta.1-offline.3, renamed for field testing. Not an upstream release.**
Not yet run end to end on a real PC (real UAC, detection/removal, scanners, share,
offline-then-online on one machine). Persistence inventory still times out at the final
write on some PCs (upstream issue).

## [1.8.12-beta.1-offline.3] - 2026-11-10 - split hardening (review findings)
**Not an upstream release. Owner live Windows acceptance required.**
- Security: the offline half creates its run folder already LOCKED (owner and
  write = Administrators/SYSTEM, Users read only, no inheritance from C:\RIT-SCC,
  which gives Authenticated Users Modify). The online half continues a run only
  while its folder is still locked, not a junction, and findings.json sits on a
  real path inside it; anything else is skipped with a visible reason. Before this,
  anything running as the user could plant or edit the "finished offline run" the
  elevated online half then shared. New `tools/RunRootSecurity.psm1`. Runs made by
  older builds are never locked, so they can no longer be continued.
- The online half runs the persistence check again AFTER the scanners (as the full
  run does), into `after-scans\persistence` (the offline results are never
  overwritten), with the 240 s / 600 s limits, opens its review windows, rebuilds the
  report as `report-after-scans.html` and shares that. The offline `report.html`
  is kept unchanged. The online half is now steps 1-5.
- The keep question moved into `Invoke-ReviewAndRemove.ps1 -AskKeep`: asked only
  when ScreenConnect instances were actually found (offline.2 asked on every
  offline run, because findings.json always exists), after the numbered list with
  relay host:port. Enter = remove all, as before.
- The full run is unchanged: plain run folder, persistence once, no keep question.

## [1.8.12-beta.1-offline.2] - 2026-11-10 - two launchers, own step numbers
**Not an upstream release. Owner live Windows acceptance required.**
- The deploy zip has only two launchers: `START-HERE-OFFLINE.bat` and
  `START-HERE-ONLINE.bat`. `START-HERE-SELECT.bat`, `START-HERE-OFFLINE-SELECT.bat`
  and `STAGE-TOOLS-ONLINE.bat` are removed; `START-HERE.bat` still takes `--select`
  and `--stage`. `verify_deploy_zip.py` checks the launcher list.
- The offline half shows only its own steps, numbered 1-7 (preflight, before
  snapshot, detect, remove, persistence, after snapshot + diff, report); the
  online half shows 1-4 (download scanners, virus scans, AV uninstall, share).
  No "skipped in the offline half" lines. The full run's 1-9 text is unchanged.
- The offline half asks `Keep any ScreenConnect? [y/N]` before removal when
  something was detected; `y` = select mode, Enter = remove all (as before).

## [1.8.12-beta.1-offline.1] - 2026-11-10 - offline / online split (testing build on top of 1.8.12-beta.1)
**Not an upstream release. Owner live Windows acceptance required.**
- Deploy ZIP now packages the split launchers, `OFFLINE-ONLINE-SPLIT.md`,
  `tools/Find-OfflineRun.ps1` and `tools/Write-PhaseMarker.ps1` (bundler, ZIP
  verifier and package fixture updated).
- Launcher guards for the split are written so an unset flag means the full run:
  `if "!SCC_DO_X!"=="0"` instead of `if not ... =="1"`, and the argument loop
  has no `if defined SCC_ARGS` wrapper. No change in a real run; it keeps the
  upstream fixtures (Test-LauncherElevationBound, test_persistence_workflow) that
  replay only part of the launcher working unmodified.
- `START-HERE.bat` takes `--offline`, `--online` and `--stage` (no argument = the
  full run, call-for-call identical to 1.8.12-beta.1 in the stub test). New
  launchers `START-HERE-OFFLINE.bat`, `START-HERE-ONLINE.bat` and
  `STAGE-TOOLS-ONLINE.bat` pass them.
- Offline half: preflight, snapshots, detection, removal, persistence review,
  diff, local report with `Submit-ConnectWiseReport.ps1 -NoUpload`. It never runs
  tool/scanner staging, the scanners, AV uninstall or the share, and writes
  `phase-offline.json` when it finishes.
- Online half: stages scanners, runs them, optional AV uninstall, then shares the
  offline run's report (`Find-OfflineRun.ps1` picks the run; with none it does a
  scanner-only run and shares nothing). Writes `phase-online.json`.
- The phase flag travels as a command-line argument through the UAC relaunch
  (`-ArgumentList ('--elevation-attempted ' + $env:SCC_PHASE_ARG)`); the loop
  guard now reads a parsed flag instead of only the first argument.
- Fix: the run-folder creation line piped `New-Item` to `Out-Null` with a
  caret-escaped pipe inside double quotes (the caret reaches PowerShell
  literally, so `New-Item` failed and the folder only appeared as a side effect
  of preflight). Now a `:new_run_root` routine without a pipe.
- New: select mode. `START-HERE-SELECT.bat` / `START-HERE-OFFLINE-SELECT.bat` (flag
  `--select`, which also survives the UAC relaunch) make Step 5 ask which detected
  ScreenConnect instances to KEEP as legitimate before the single remove prompt.
  `Invoke-ReviewAndRemove.ps1` gains `-SelectKeep` and `-KeepIdentifier`; kept instances
  are left out of `plan.json` (decision `PARTIAL_REMOVE`, the engine already supported
  it), recorded in `kept-instances.json`, and labelled KEPT in the report
  (`New-InvestigationReport.ps1 -KeptInstances`). The default remove-all behavior of
  the other launchers is unchanged. `tests/Test-KeepSelection.ps1` (35 checks) runs the
  real review script and report; a dry run of the real `remove-screenconnect.ps1`
  confirmed it processes only the non-kept instances.
- Fix (first real-PC test): `preflight.ps1` hard-failed on the missing Sysinternals
  tool pack, which the offline half never downloads. New `-SkipToolPack` switch,
  passed by the offline half only; the full run still requires the pack.
- Fix (second real-PC test): the persistence inventory's final write timed out at the
  default 60 s section limit (result Incomplete, exit 1). The offline half now passes
  `-InventorySectionTimeoutSeconds 240 -InventoryTotalTimeoutSeconds 600`; the full run
  keeps the defaults. Cause of the slowness not confirmed (the write is one large
  ConvertTo-Json); if it still times out, the serializer needs fixing, not the limit.
- New: `tools/Write-PhaseMarker.ps1`, `tools/Find-OfflineRun.ps1`,
  `tests/Test-PhaseSplit.ps1` (79 checks, stubbed, no admin, no network),
  `OFFLINE-ONLINE-SPLIT.md`.
- Not covered: the real UAC relaunch with the phase flag, a run with the network
  actually disabled, the upstream `tests/ci/*` contract tests and
  `make-deploy-bundle.sh` (neither was in this folder).

## [1.8.12-beta.1] - 2026-10-23
**BETA - optional power-options repair; owner live Windows acceptance required.**
- Based on v1.8.11; retains recent-restore-point handling, attended Malwarebytes
  fallback, post-AV persistence workflow and launcher path fixes. No WPF/GUI
  implementation or unrelated detection/report-sharing WIP is included.
- Default-No guided repair and CLI `-RepairPowerOptions` restore named power/menu
  restrictions, existing Start visibility flags, default power schemes,
  hibernation, AC/DC button/lid Sleep defaults and additive shutdown rights.
- Back up affected settings before changes. Reset local Group Policy only with
  separate consent and verified backup. Refuse server editions and refuse managed
  or unknown-management devices unless separately authorized.
- Local HTML report records repair evidence and incomplete outcomes with escaped
  content. This is command-result evidence, not independent restoration proof;
  enforcing policy or persistence may reapply restrictions.
- Require a current-run repair result and successful report launch before a
  separate default-No reboot offer. Explicit yes invokes CMD `shutdown /r /t 0 /f`;
  forced app closure can lose unsaved work. No automatic reboot.
- Limit Explorer refresh to the current session. Reject existing junctions and
  symlinks in backup/result path chains; concurrent hostile path swaps and
  hard-link attacks are not certified by these checks.
- Synthetic core, consent, report/XSS, path, runner and packaging regressions;
  Windows CI covers PowerShell 5.1 and 7 on Windows 2022/2025. Actual repair,
  registry/powercfg/LSA/GPO effects, Explorer UX and restart remain owner-only.

## [1.8.11] - 2026-10-21
- The official Malwarebytes download fallback now requires typing `DONE` after
  installation, then again after the attended scan is finished and its window
  is closed. A short-lived installer/bootstrapper or GUI handoff can no longer
  advance the pipeline automatically. Missing input or cancellation is never
  reported as a completed scan. Winget behavior is unchanged.
- Continue cleanup when Windows throttles a new restore point and the readable
  restore-point list confirms an existing point less than 24 hours old. Both
  guided preflight and the direct runner log `SKIPPED (throttled)` with the
  existing sequence/time; neither claims a new point was created.
- Missing, stale, unknown-time, invalid-sequence and future-dated points still
  block cleanup, as do actual enable/create/read failures. Registry export and
  removal approval gates are unchanged. No checkpoint-frequency policy changes.

## [1.8.10] - 2026-10-19
**TESTING CANDIDATE - the pre-cleanup restore point now enables System Restore
first, and is verified before it is trusted.**
- New shared helper `SystemRestore.psm1` (packaged, used by BOTH `preflight.ps1`
  Stage 0 and `sc-cleanup.ps1` Stage 0): resolves the OS system drive dynamically
  (never assumes `C:`), runs `Enable-ComputerRestore -Drive <system>
  -ErrorAction Stop` before `Checkpoint-Computer`, then reads the restore-point
  list back and reports `Created` only when a NEW sequence number appeared.
  Enablement is ensured idempotently because an empty restore-point list is not
  proof that System Restore is off, and no Group Policy, quota/retention or
  service settings are touched.
- Windows throttles checkpoints inside the restore-point frequency window
  (default 24 h) and `Checkpoint-Computer` then returns WITHOUT throwing - only a
  warning. That case is now recorded as `Restore point: SKIPPED (throttled)` with
  the newest existing point named, never as `Restore point: Created`, and it fails
  the `RestorePointFailed` gate closed for destructive Stage 4 unless `-np`.
  Enable failures, missing cmdlets (`EnableUnavailable` /
  `CheckpointUnavailable`), creation errors and an unresolvable system drive are
  reported with their own status instead of a generic message.
- Host guards are explicit and run BEFORE any restore API call: Windows Server
  SKU (`UnsupportedServer`), an unelevated session (`NotElevated`), and a System
  Restore policy that disables it (`PolicyBlocked` - read only, never written or
  overridden). An unreadable restore-point list is not treated as empty, and a
  point that appears but does not carry this run's description is not adopted as
  the rollback point.
- Unchanged by design: `-np` / `-SkipRestore` semantics, the registry-export gate,
  and "a failed restore point blocks destructive removal".
- New regression `tests/test_auto_enable_restore_point.ps1` drives the real
  module and the real Stage 0 code of both entry points with in-process cmdlet
  fakes (`reg.exe` stubbed); wired into both CI editions and the extracted-package
  test loop. `Test-SafetyRegressionContracts.ps1` gains source contracts (no
  direct `Checkpoint-Computer` in either caller, enable-before-checkpoint,
  fresh-point verification, no policy/quota/service edits, no hardcoded `C:`).
  `verify_deploy_zip.py` now requires `SystemRestore.psm1` in the bundle.

## [1.8.9] - 2026-10-11
**TESTING CANDIDATE - launcher fix for paths containing parentheses.**
- `START-HERE.bat` now survives a folder name containing `(` or `)` - e.g.
  `screenconnect-cleanup-v1.8.8 (1)`, which is what Windows Explorer creates
  when the same ZIP is extracted twice. cmd expands `%~dp0`/`%~f0` at PARSE
  time, so the `( )` inside a `( ... )` block ended the block early and the
  batch aborted with no message and no UAC prompt: the window opened and closed
  instantly. Every path/argument expansion now happens once, before delayed
  expansion is enabled, and is referenced afterwards as `!SCC_DP0!` / `!SCC_F0!`
  / `!SCC_ARG1!` / `!SCC_ARGS!`, which cmd substitutes at run time (after
  parsing) and therefore cannot be broken by brackets in the path.
- New regression `tests/ci/Test-LauncherPathWithParens.ps1`: runs the real
  launcher from a paren-named directory and requires it to create its run root,
  with a negative control proving the old construct does abort from such a path.
  Wired into both CI editions.

## [1.8.8] - 2026-10-11
**TESTING CANDIDATE - review follow-up on v1.8.7.**
- `relay/app.py`: bound the early-rejection body drain with a total monotonic
  deadline instead of a per-read socket timeout. The per-read form let a client
  that trickled one byte per interval keep an unauthenticated handler thread
  (`ThreadingHTTPServer` spawns one per connection) alive indefinitely - a
  slowloris on the 401/404/415/411/413/400 paths. A handler now retires at the
  drain deadline regardless of how slowly the body arrives.
- Add `tests/test_resume_materials_trust.ps1`: the v1.8.7 resume-location ACL
  change had no automated coverage. It asserts a user-writable location is
  refused and a protected `System32\\drivers` location is accepted (the
  pre-merge check rejected that path), and it is wired into both CI editions.
- Relay regression `test_reject_drain_is_bounded_against_a_trickling_client`
  reproduces the slowloris (handler thread alive 13.5 s) and passes at ~5.5 s
  with the deadline in place.

## [1.8.7] - 2026-10-11
**TESTING CANDIDATE - audit fixes folded into v1.8.6.**
- Move the `-Debug` unhandled-error `trap` to script level in `sc-cleanup.ps1`
  and `preflight.ps1`. A trap only covers the statement block it is written in,
  so the previous in-`if` trap caught nothing from the pipeline stages. Non-debug
  runs keep their original behavior (the trap rethrows; `break`).
- Quote `Invoke-ChildScript` arguments with Windows argv rules
  (`ConvertTo-ProcessArgument`): a value ending in a backslash is no longer read
  as an escaped closing quote, and empty-string arguments survive. The
  attended `-Interactive` child mode is unchanged.
- `install-latest.ps1`: keep the caller's PowerShell session intact under
  `irm | iex` (body wrapped in a scriptblock, no top-level `exit`), OR TLS 1.2
  into the existing protocols instead of replacing them (preserving TLS 1.3),
  and verify the GitHub release asset `digest` (sha256) when present.
- `relay/app.py`: answer early POST rejections through a draining `_reject()`
  (half-close + bounded body drain) so clients and the reverse proxy see the
  real 401/413 instead of a connection reset or 502; ignore
  `ConnectionResetError` on response writes.
- `remove-screenconnect.ps1` `Test-ResumeMaterialsTrusted`: skip inherit-only
  ACEs, trust TrustedInstaller, and hold ancestors to a rename/replace mask so a
  genuinely protected resume location can be recognised. Fail-closed default
  behavior and the reboot-resume design (protected staging paths) are unchanged;
  that remains an owner decision.
- New regressions `tests/test_audit_fixes.ps1` and
  `tests/test_bootstrap_session.ps1`, wired into both Windows PowerShell 5.1 and
  pwsh CI including the extracted-ZIP package run.

## [1.8.6] - 2026-10-11
**TESTING CANDIDATE - reviewed performance and evidence-safety fixes.**
- Drain buffered persistence-worker progress immediately instead of sleeping
  50 ms after every line. Idle waits, heartbeats and both deadlines remain.
  A 600-line fixture previously falsely timed out after its provider completed;
  it now drains successfully without discarding the last line or done marker.
- Avoid repeated directory enumeration and file hashing when script-inventory
  roots overlap. The fixture's directory reads drop from 5 to 2 and hashes from
  8 to 3; inventory contains one record per file, not duplicates.
- Refuse redirected or pre-existing technician-review audit output before opening
  windows. Create audit records exclusively; never truncate a hard-linked file.
  Audit-write failures return nonzero instead of being reported as success.
- Preserve report generation when the direct runner's after-snapshot/diff fails:
  record an INCOMPLETE comparison with the failure reason, then continue to the
  HTML report and retain a nonzero final pipeline outcome.
- HTML-escape AV-uninstall exception text in the warning paragraph as well as the
  error table. Normalize single-section snapshot JSON to arrays for zero, one or
  many rows while preserving object-valued SRUM evidence.
- Regression fixtures run with synthetic providers/files only. No removal-policy
  expansion, live scanners/installers/removal, or GUI changes. See
  `docs/13-legacy-code-review.md` for scope, evidence and deferred findings.

## [1.8.5] - 2026-10-08
**TESTING ONLY - attended review windows for the technician.**
- Guided Step 6e (after the persistence scan, before AV uninstall) offers to open
  the review surface: Explorer at the evidence folder, exported task XML,
  quarantine, the on-disk scheduled-task folder and every observed startup
  folder, plus `services.msc` and `taskschd.msc`.
- The step prints what the scan flagged, marking each entry REVIEW-ONLY (never
  auto-removed) or a candidate requiring explicit selection, states where to look
  for it, and lists the remote-access services seen so far for the Services
  console.
- Strictly read-only: it changes, stops and removes nothing, never approves
  cleanup, and refuses to run without an inventory. It writes an audit record to
  `persistence/review-opened.json`. Opt-in for the direct runner via
  `-OpenReview`; skipped under `-WhatIf`.
- Fixture proves the exact folder/console set, the read-only guarantee, the
  WhatIf plan, and the refusal without an inventory, using an injected launcher so
  no window, service console or task scheduler is started during tests.

## [1.8.4] - 2026-10-08
**TESTING ONLY - single UAC prompt per launch, and a property-safe inventory collector.**
- Fixed the live persistence-collection failure in the inventory checker. The
  collector filtered registry Uninstall entries with the simplified pipeline form
  `Where-Object DisplayName -match ...`; any key without that value (orphaned
  uninstall entries are common) raised `PSArgumentException` ("The input name
  cannot be resolved to a property"), which under the worker's
  `$ErrorActionPreference='Stop'` aborted collection. The same form was used for
  the process list, and an unguarded `Where-Object SID | ExpandProperty SID`
  pipeline sat outside any section try/catch. All are replaced with a
  property-safe accessor that tolerates absent values.
- Incomplete collection now prints the recorded errors and the non-Complete
  section names on the console, so a partial inventory says why instead of only
  reporting "incomplete".
- Regression added with a negative control: the old form must throw on a missing
  property and the production form must still match the real row, plus a static
  contract that forbids the property-unresolved form returning to the collector.
- Fixed repeated administrator prompts when opening the tool. The launcher
  decided elevation with `fltmc.exe` and had no guard against asking again, so
  a console that still reported "not elevated" after the UAC request relaunched
  itself and prompted again, indefinitely, leaving several elevated windows
  parked at the same step.
- Elevation is now decided from the real administrator token, the relaunch
  carries a one-shot `--elevation-attempted` marker, and a still-unelevated
  window stops with clear "run as administrator" guidance instead of prompting
  again. The dedicated-child wrapper forwards that marker.
- `Run-DetectRemoteAccess.bat` uses the same bounded pattern and strips the
  internal marker before forwarding its own arguments.
- Added a fixture that replays the launcher's elevation region with a stub
  `powershell.exe` and asserts: no request when already elevated, exactly one
  request on the first unelevated run, and zero further requests once the
  marker is present. Run under PowerShell 5.1 and 7, and against the extracted
  ZIP. No real UAC prompt is shown by the fixture.
- Third-party scanners (KVRT, ESET, Malwarebytes) still show their own Windows
  elevation prompt when launched; that prompt belongs to the vendor binary and
  cannot be suppressed by this tool.

## [1.8.2] - 2026-10-08
**TESTING ONLY - persistence collection progress and hard deadlines.**
- Fixed the silent unbounded wait at guided Step 6d: read-only inventory now
  runs in an isolated worker with a 60-second per-section deadline and a
  300-second overall deadline. The exact provider that stalled the owner's
  prior run is not established; new section/heartbeat output identifies it.
- Added live section progress, periodic still-collecting messages and a local
  `persistence/collection-progress.log`. A stalled worker is terminated;
  persistence collection stops as Incomplete, removal is disabled, and the
  normal report path can continue with a nonzero outcome and the last section.
- Approval/removal remains in the visible attended parent, never the worker.
  Deadlines do not approve cleanup, suppress gaps or create a clean verdict.
- Added harmless blocked-provider, total-budget, success and worker-failure
  fixtures; no live Windows collection, scanner or removal was run by agents.
- Includes the v1.8.1 battery-check console visibility fix unchanged.

## [1.8.1] - 2026-10-08
**TESTING ONLY - attended console visibility fix. Owner live acceptance remains required.**
- Removed `-WindowStyle Hidden` from the foreground battery-check invocation:
  it shares the elevated runner console and could hide that whole window while
  the run continued at an unseen approval prompt. The separately started
  keep-awake helper remains hidden. Battery confirmation and cancel behavior
  are otherwise unchanged.
- Added a harmless native Windows console-visibility regression with the old
  Hidden flag as a negative control, plus continue/cancel stub paths. CI runs
  it under PowerShell 5.1 and 7 and repeats it against the extracted ZIP.
- Do not resume old hidden cleanup sessions blindly. Before retrying, close
  only the identified old ScreenConnect cleanup/stub runs, or reboot after
  saving work. Do not terminate unrelated cmd.exe processes.
- Post-AV persistence and its separate typed approval are unchanged. The
  agents do not run the real cleanup; actual UAC consent and battery dialog
  acceptance remain owner-live tests.

## [1.8.0] - 2026-10-08
**TESTING ONLY - post-AV persistence prototype. Owner live Windows acceptance is required.**
- Added a mandatory persistence investigation after AV scans in both runners,
  including when scanners are declined, unavailable or skipped with `-sa`.
  The no-execution `-WhatIf` preview remains an explicit exception.
- Added local evidence collection for tasks/task XML/hidden-task discrepancies,
  registry autoruns, loaded user hives, startup folders, services, WMI, script
  file hashes, process/network context, Defender, accounts and logon/RDP context.
  Collection gaps and bounded/truncated evidence remain explicit and incomplete.
- Added separate selection and typed `REMOVE` approval for suspicious scheduled
  tasks, Run/RunOnce values and startup files, with rollback prerequisites,
  per-item backup, fresh target revalidation and post-action verification.
  `-sr` suppresses cleanup only; `-ExecuteRemoval` cannot approve this new scope.
- Added persistence status, findings, coverage errors and removal outcomes to
  the HTML report, plus aggregate-only sanitized share metadata. Raw evidence,
  commands, paths, task XML, scripts and histories are not added to sharing.
- Services/WMI/hidden-task artifacts/Winlogon remain review-only. Original
  offline user hives, raw script samples and PowerShell history are not collected.
- Added fixture/refusal/report/privacy/workflow tests to the Windows 2022/2025
  PowerShell 5.1 and pwsh matrix; package parsing now includes PowerShell modules.
- This is the existing guided cleanup tool, not a full-cleanup WPF GUI release.
  No live detector, scanner, installation or destructive Windows cleanup was
  performed by the agents; live selection, UAC and rollback acceptance are pending.

## [1.7.55] - 2026-10-07
**TESTING ONLY - not production-validated. Owner live Windows testing is required before production use.**
- After UAC and before the keep-awake helper or any cleanup setup, START-HERE
  checks Windows AC-line status. When AC is disconnected, a modal warning
  requires an explicit "Confirm and continue" click; Cancel is the default and
  exits before the run starts.
- Added a PS 5.1-compatible native power-status helper, a non-interactive
  classifier self-test, and Windows CI coverage under PowerShell 5.1 and pwsh.
  The visible dialog still requires an owner live check on a battery-powered PC.

## [1.7.54] - 2026-10-07
**TESTING ONLY - not production-validated. Owner live Windows testing is required before production use.**
- `START-HERE.bat` now runs in a dedicated `cmd.exe` process and launches a
  hidden PowerShell helper after UAC elevation. The helper calls
  `SetThreadExecutionState` with `ES_CONTINUOUS`, `ES_SYSTEM_REQUIRED`, and
  `ES_DISPLAY_REQUIRED` while the guided runner is active, including attended
  scanner sessions.
- The helper watches the runner `cmd.exe`, clears its execution-state request
  in `finally`, and exits when the runner completes or its window is closed.
  It creates no files, installs nothing, and changes no registry or power-plan
  settings; direct `sc-cleanup.ps1` runs are unchanged.
- Added source contracts plus Windows runtime coverage for the native request,
  normal exit, forced runner termination, and deploy-bundle inclusion.

## [1.7.53] - 2026-09-16
**TESTING ONLY - not production-validated. Owner live Windows testing is required before production use.**
- Malwarebytes Stage 5 now falls back when the winget path is unavailable,
  returns a failure, or installs without a usable GUI.
- The fallback downloads the official Malwarebytes consumer offline installer,
  validates it as a Windows PE, stages it atomically through a `.part` file,
  launches it visibly, then launches and waits on `mbam.exe` for the attended
  scan.
- `START-HERE.bat` delegates the whole Malwarebytes path to
  `Invoke-GUIScanner.ps1`, avoiding a second divergent winget implementation.
- Added deterministic fallback success/failure regression coverage and result
  fields showing fallback use/status.

## [1.7.52] - 2026-09-09
- The HTML report now shows what each Stage 5 scanner actually FOUND, not
  just launch status. New `Get-ScannerFindings.ps1` parses each scanner's
  own output after the technician closes it; `sc-cleanup.ps1` persists
  `scanner-<name>-findings.json` per completed scanner and embeds the
  findings into `scanner_results.json`; `New-InvestigationReport.ps1`
  renders a fifth "Scan findings" column (Clean / N threat(s) detected /
  Not parseable) plus per-scanner detail tables (threat, type, object,
  action). All values stay HTML-escaped.
- KVRT is now launched with `-accepteula -dontencrypt -details` so reports
  land as plain text under `C:\KVRT_Data\Reports` (or
  `C:\KVRT2020_Data\Reports`, `*.txt`/`*.klr`) and detections are
  parseable (vendor doc: support.kaspersky.com/kvrt2024/269475). The GUI
  stays attended; `-silent` and `-processlevel` are never passed because
  `-processlevel` would auto-neutralize (disinfect/delete) detected objects.
  When reports are still encrypted (.enc1) or missing, the report shows a
  Not-parseable note that tells the technician to re-run KVRT with
  `-dontencrypt`.
- `Invoke-GUIScanner.ps1` gates the 60s launch-grace probe and the UAC
  warning on `-not $wingetViaCmd` (previously `$toolArgs.Count -eq 0`, which
  the KVRT flags would have silently bypassed) and records `LaunchArgs` in
  its result artifact.
- New `tests/test_scanner_findings_parser.ps1` exercises the parser against
  synthetic ESET (UTF-16 log), Malwarebytes (XML), and KVRT (plain report +
  encrypted/missing fallback) fixtures; `test_report_scanner_section.ps1`
  and `tests/ci/Test-ScannerProcessContracts.ps1` (new Section 5) extended.

## [1.7.51] - 2026-09-09
- Successful MicroBin uploads now place the returned paste URL in a highlighted
  banner at the top of report.html, rather than a small footer line.
- Direct uploads discover an existing report.html in the selected run root when
  -ReportHtml is omitted. Explicit paths still win; other runs and Desktop
  files are never guessed. Guided runners still copy/open only after upload.
- Repeated uploads replace the previous annotation, including old footer links.
  Failed or disabled uploads leave the report unchanged.
- Added loopback regressions for automatic report discovery, exact escaped URLs,
  top-of-report placement, repeat uploads, and Windows Desktop copy contents.

## [1.7.50] - 2026-09-08
- Fixed automatic MicroBin sharing: the uploader now locates microbin-url.txt
  using its script directory. The previous function-scoped invocation lookup
  failed before uploading when no explicit -MicroBinUrl was supplied.
- Both runners now finish uploading and adding the paste link before opening
  report.html or copying it to the Desktop. Local reports remain available
  when sharing fails, and share failures retain their nonzero status.
- Removed the entire interactive incident-context step from START-HERE.bat,
  including authorization and delivery questions. The prompt helper is no
  longer bundled. Missing context stays Not available; nothing is guessed.
- Added saved-URL fallback regressions and report-presentation ordering checks,
  plus a Windows cmd.exe replay of the real report stage with a loopback
  receiver and disposable report/Desktop paths. No live removal is exercised.

## [1.7.49] - 2026-09-07
- Scanner staging now fails closed if downloaded-file metadata or mandatory PE
  validation fails. Optional version text is kept separate from validation; an
  unvalidated replacement cannot overwrite the existing staged scanner.
- Fixed false INCOMPLETE snapshot diffs for older snapshots whose error lists
  are empty arrays, empty objects, or null and lack CollectionComplete.
- Detection reads the TCP inventory once per ScreenConnect module invocation,
  instead of once per running instance, and indexes connections by process ID.
  Each scan still gets fresh evidence; unrelated processes stay excluded and
  zero/singleton/multiple connections serialize consistently as arrays.
- Escaped scanner JSON-parser errors in the HTML warning as well as the table.
  Malformed input containing HTML in a property name cannot inject report markup.
- Added non-destructive behavior regressions, including MicroBin loopback
  uploads, incident context/dates, and download-diagnostic classification.
  Windows CI passed on Server 2022 and 2025 under PowerShell 5.1 and 7.
  Destructive removal and live technician acceptance remain unverified.
- Fixed prompt visibility under redirected stdin in Windows PowerShell 5.1.
  Low-space probes now account for the Windows Server OS guard, and report
  assertions tolerate PowerShell 5.1 JSON angle-bracket escaping.
- Aligned script version banners and report metadata with VERSION (1.7.49).
- Report sharing is now MicroBin only: removed the authenticated relay upload
  of the sanitized report ZIP (relay URL/token parameters, token file lookup,
  upload retry, and the relay invocation in Submit-ConnectWiseReport.ps1 are
  gone). The local connectwise-report.zip stays as a run archive; the sanitized
  report JSON is shared to the configured MicroBin server (microbin-url.txt),
  and a failed share never hides the local evidence.
- START-HERE.bat no longer asks a per-run MicroBin opt-in question: the report
  step shares automatically to the saved microbin-url.txt server. The guided
  MicroBin URL prompt (Resolve-MicroBinRunUrl.ps1) was removed with the
  opt-in flow; the uploader reads the URL file itself.
- START-HERE.bat tool staging (step 1) and preflight (step 2) now run
  automatically with no [Y/n] prompt, matching the other automatic steps.
- ScreenConnect removal review is one prompt: a single typed confirmation
  removes ALL detected ScreenConnect instances. The per-instance KEEP-default
  questions and the second "Proceed with removal?" confirmation were removed
  from both Invoke-ReviewAndRemove.ps1 and sc-cleanup.ps1 Stage 3 (owner
  directive). Removal stays quarantine-never-delete and -ExecuteRemoval is
  still the only automatic path.
)

## [1.7.48] - 2026-09-06
- Every run now keeps copies of its two key artifacts in both places, with
  the originals always preserved (owner directive): the detection console
  transcript is copied into the C:\RIT-SCC run folder, and report.html is
  copied to the current user's Desktop.
- The transcript's original home is unchanged (`Desktop\detect-remote-access_<stamp>.log`).
  detect-remote-access.ps1 now also copies it into the run root passed by
  START-HERE.bat Step 4 and sc-cleanup.ps1 Stage 2 (`-TranscriptCopyDir
  C:\RIT-SCC\<run>`), saved there as `detect-remote-access.log`; a standalone
  Run-DetectRemoteAccess.bat run keeps the copy in its own results folder
  instead. The copy is made after the transcript is stopped, so content is
  complete; a transcript that cannot be copied is reported loudly and never
  fails the run - the Desktop original remains.
- START-HERE.bat Step 9 and sc-cleanup.ps1 Stage 9 additionally place a copy
  of report.html on the current user's Desktop, resolved via
  `[Environment]::GetFolderPath('Desktop')` so OneDrive-redirected Desktops
  work. The run-root report.html original is preserved; a failed copy is
  reported visibly (a `[WARN]` that marks the guided run's exit code, a stage
  warning in sc-cleanup.ps1) instead of passing silently.
- README.md and DEPLOY.md document the copy behaviour. The pipeline-launcher
  contract test now asserts both callers wire `-TranscriptCopyDir` and the
  Desktop report copy (C11/C12), and a new
  `tests/test_run_artifact_copies.ps1` regression exercises the real
  detector's transcript copy through `-SelfTest` against a fake Desktop:
  original preserved, run-folder copy content-identical, copy failure loud
  but non-fatal. Verified under PowerShell 7 (Linux) and wired into the
  Windows CI matrix under both PowerShell 5.1 and 7.

## [1.7.47] - 2026-09-06
- A successful optional MicroBin share now annotates the generated HTML
  report: START-HERE.bat (guided runner) and sc-cleanup.ps1 (Stage 9) pass
  the current run's report path (`-ReportHtml`) to
  Submit-ConnectWiseReport.ps1, which appends a small "Sanitized paste
  (MicroBin)" line with the paste URL to the report after the upload
  succeeds. The URL is HTML-escaped (`&`, `<`, `>`, `"`, `'`) before it is
  written, so a crafted server `Location` header can never close an
  attribute or inject markup.
- The report is only touched after a successful upload: a failed upload
  never annotates it, a run without MicroBin configured produces no paste
  link, and a report path that is missing or malformed fails loudly
  (`MICROBIN PASTE LINK FAILED`) instead of silently passing as an upload
  success. Existing callers that pass no `-ReportHtml` are unaffected.
- README.md and DEPLOY.md document the annotation; the launcher contract
  test now asserts both callers pass `-ReportHtml` to the uploader, and a
  new `tests/test_microbin_report_html_link.ps1` regression (Windows
  PowerShell 5.1 + PowerShell 7 in CI) covers the success path, HTML
  escaping of a query-bearing URL, failure paths leaving the report
  untouched, hostile Location headers never reaching the HTML, and the
  missing-report wiring error.

## [1.7.46] - 2026-09-06
- Removed the guided-run MicroBin uploader-password prompt: the default
  MicroBin server (`https://reports.aygross.xyz`) is passwordless, so
  START-HERE.bat no longer asks for a password with hidden input and no
  longer creates or deletes a run-scoped secret file
  (`microbin-uploader-password.txt`). Resolve-MicroBinUploaderPassword.ps1,
  its dedicated regression test, and its Windows CI steps were removed, and
  the deploy bundle no longer carries the helper. A run therefore needs no
  credential configuration for the default server, and no uploader password
  is ever stored next to a run or in the tool folder.
- Explicit password-file support is kept for other servers that require an
  uploader password: a pre-configured `SCC_MICROBIN_UPLOADER_PASSWORD_FILE`
  is still honored by START-HERE.bat (echoed as in use, passed through
  unchanged to Submit-ConnectWiseReport.ps1 at the report step, and never
  deleted by the runner), and the uploader still reads
  `-MicroBinUploaderPasswordFile` or the
  `SCREENCONNECT_MICROBIN_UPLOADER_PASSWORD` environment variable.
- README.md and DEPLOY.md updated to the passwordless flow; the launcher
  regression test now also asserts START-HERE never prompts for or stores an
  uploader password.

## [1.7.45] - 2026-09-06
- START-HERE.bat now asks for the optional MicroBin uploader password with a
  hidden (masked) prompt whenever report sharing is enabled and no password
  is pre-configured; blank/Enter means no password. The value is written to a
  run-scoped secret file under that run's folder
  (`microbin-uploader-password.txt`, ACL-restricted to the current user,
  SYSTEM and Administrators on Windows), forwarded to
  Submit-ConnectWiseReport.ps1 only as that file's path, and deleted when the
  run ends - on the normal path and on every failure exit. A password file or
  environment value pre-configured by the operator
  (`SCC_MICROBIN_UPLOADER_PASSWORD_FILE` /
  `SCREENCONNECT_MICROBIN_UPLOADER_PASSWORD`) is still honored and skips the
  prompt, and is never deleted by the runner.
- Added Resolve-MicroBinUploaderPassword.ps1 (the hidden prompt, exit codes
  0/1/3/4, ASCII/length validation, exact no-trailing-newline write) and
  shipped it in the deploy bundle. The password is never echoed, never
  written to microbin-url.txt or any log, never stored beside the tool, and
  never appears in error text or captured output.
- Added focused regression tests (launcher wiring, run-scoped path, cleanup
  on all exits, pre-configured skip, env short-circuit, blank = none, exact
  file content, bounded refusal of unusable values, space/apostrophe paths,
  and no-secret logging on every path) and wired them into the Windows CI
  matrix under both PowerShell 5.1 and 7.

## [1.7.44] - 2026-09-06
- Configured the deploy bundle to use `https://reports.aygross.xyz` as its
  saved MicroBin base URL for testing.
- Kept the MicroBin uploader password separate from the ZIP and repository.

## [1.7.43] - 2026-09-06
- Added per-run incident context with safe defaults of `Not authorized` and
  `Email invite scam`, with bounded operator correction.
- Added the best observed ScreenConnect installation date and evidence basis,
  preferring matching Windows service-install event 7045, then directory
  creation time, then registry `InstallDate`.
- Kept screenshots, VirusTotal fields, raw event messages, and credentials out
  of the sanitized report and MicroBin paste.

## [1.7.42] - 2026-09-06
- The report now carries operator-recorded incident context. START-HERE.bat
  prompts once per run at the report stage for Authorization (Authorized / Not
  authorized, default Not authorized) and Delivery (Email invite scam, default,
  or Other with a mandatory short ASCII description). Blank answers resolve to
  the safe defaults; invalid or ambiguous answers are refused and re-prompted.
  The validated pair is stored in the run root (incident-context.txt) and
  forwarded to Submit-ConnectWiseReport.ps1, which embeds it as
  IncidentContext.Authorization / IncidentContext.Delivery in the sanitized
  JSON, the human-readable TXT, and the MicroBin paste. Unguided uploads fall
  back to context already in the findings and otherwise report Not available -
  nothing is ever guessed.
- Each ScreenConnect instance in the sanitized report now includes
  InstallDateObserved and InstallDateBasis: the best observed installation date
  from the detector's existing evidence, preferring the earliest matching
  Windows service-install event 7045 timestamp, then the install-directory
  creation time, then the registry InstallDate (YYYYMMDD). Absence reports
  "Not available"; raw event messages/config content are never included.
- Added Resolve-IncidentContext.ps1 (the guided-run prompt) and focused
  regression tests covering defaults, correction/validation, date
  precedence/absence, absence of screenshot/VirusTotal fields, and no-secret
  logging. The sanitized report schema moved to SchemaVersion 2 (the flat
  DeliveryContext key is replaced by IncidentContext.Delivery).

- START-HERE.bat now offers an explicit start-of-run MicroBin opt-in
  ("Upload the sanitized report to MicroBin? [y/N]", default no); a blank or
  no answer never uploads to MicroBin and the guided run stays relay-only.
- The guided runner persists the chosen server base URL in microbin-url.txt
  beside the tool (first nonblank trimmed line is the value), prompting once
  for an https:// URL without embedded credentials when the file is missing
  or empty. Ambient SCC_MICROBIN_URL is no longer an enablement path.
- Added Resolve-MicroBinRunUrl.ps1 (config read / interactive validate and
  save) and shipped an intentionally empty microbin-url.txt placeholder in
  the deploy bundle; the uploader password file/environment mechanism is
  unchanged.
- Added focused MicroBin guided-configuration tests: default-no wiring,
  saved-URL reuse, missing/empty-file prompt and save, invalid input,
  space/apostrophe paths, and no-secret logging.

## [1.7.41] - 2026-09-06
- Added optional MicroBin paste sharing for the sanitized report JSON, with
  HTTPS-only transport, bounded expiration, private read-only settings, and
  optional uploader-password-file authentication.
- Added `-RunPath` convenience input so an operator can upload an existing run
  without locating `findings.json` manually.
- Added MicroBin multipart, redirect, response-limit, and sanitization tests.

## [1.7.40] - 2026-09-04
- Added a root-only VPS IOC exporter that reads only sanitized report JSON from
  encrypted relay receipts and produces deduplicated relay/server addresses,
  thumbprint associations, timestamps, counts, and receipt IDs.
- Kept observed indicators separate from optional external IOC lists and refused
  unsafe output locations or overwrites.

## [1.7.39] - 2026-09-03
- Fixed the guided runner's per-run root to use `C:\RIT-SCC\<computer>-<guid>`
  instead of a `runs\` directory relative to the extracted script.
- Updated embedded script version banners to 1.7.39.

## [1.7.38] - 2026-09-03
- Added sanitized diagnostic report packaging and optional authenticated relay upload.
- Hardened retry idempotency with deterministic package bytes and bounded same-package retries.
- Hardened relay ZIP validation with an entry-count limit and body-verified deduplication.
- Fixed guided-runner report/upload exit-code propagation and explicit token-file errors.
- Added PowerShell 5.1/pwsh and relay regression coverage.

## [1.7.37] - 2026-09-01
- Fixed the HTML report count for the common single ScreenConnect-instance
  case under PowerShell 5.1. The summary card and ScreenConnect section heading
  now both show the exact number of instances instead of a blank count.
- Preserved array context for JSON-derived collections before reading `.Count`;
  added a one-instance report regression test.

## [1.7.36] - 2026-09-01
- Temporarily removed the optional Tikun / General Fix component from the
  guided runner and deployment bundle.
- Removed its destructive launcher step, tracked batch file, bundle-copy logic,
  and obsolete whitelist/contract references. The guided runner now has 9
  steps; the core ScreenConnect, scanner, and quarantine workflow is unchanged.

## [1.7.35] - 2026-09-01
- Fixed the BITS download display: `Get-AVTools.ps1` now renders a real
  PowerShell `Write-Progress` bar for asynchronous BITS transfers, starting at
  0% and updating through 100%, then clears it on completion or fallback.
- BITS progress temporarily enables the renderer only inside the BITS path;
  the slower `Invoke-WebRequest` renderer remains suppressed, including after
  a BITS failure. The `.part` staging, 20-minute watchdog, error handling,
  fallback, and atomic final-file swap are unchanged.
- Added a deterministic fake-BITS regression harness covering visible progress,
  completion cleanup, and restoration of the IWR progress preference.

## [1.7.34] - 2026-09-01
- Fixed a normal preflight startup failure under `Set-StrictMode`: the
  built-in `-Debug` common parameter is now read from `$PSBoundParameters`
  instead of an unbound `$Debug` variable. Added a safe runtime regression
  probe covering preflight without `-Debug`.

## [1.7.33] - 2026-09-01
- Shortened the guided runner's command-prompt banners and repeated policy text
  while preserving decision prompts, destructive warnings, filter-block alerts,
  and the current-run artifact path. Added PowerShell 5.1/pwsh output contracts.
- Compacted the `sc-cleanup.ps1` pipeline console output: stage sections are one
  line (`== STAGE n: Name ==`), the redundant "Starting Stage" line is
  debug-only, stage-0/final environment and path pairs print once, per-scanner
  session chatter and the duplicate completion banner are gone. Child snapshot
  runs use `-Quiet` while collection-error warnings stay visible. Shortened
  UAC/removal/diff/procmon wording, Malwarebytes diagnostics tails, tool-pack
  and AV-staging summaries, and the early-exit alarm. `RUN-REMOVAL-TEST.bat`
  now reports the pipeline's real exit code instead of an unconditional Done.
- Fixed the Windows integration fixture to use an approved synthetic uninstall
  root and supplied the isolated uninstaller test's path-containment shim.

## [1.7.32] - 2026-08-31
Safety and correctness hardening from the read-only audit:
- Bound the guided runner to a fresh per-run artifact directory; failed detection,
  preflight, and removal now stop the destructive path instead of using stale
  findings. Automatic `-Yes` approval is rejected.
- Added plan schema/provenance checks: explicit confirmation, detector tool/run
  identity, source hash, and current-computer binding are required for execute mode.
- Registry export failures and non-elevated destructive execution now fail closed.
- Quarantine paths are canonicalized and contained; the quarantine root receives
  restrictive Windows ACLs. Deferred moves remain `RebootPending` until a later
  run verifies source disappearance and destination existence; resume uses a
  highest-privilege scheduled task.
- Removed global process-kill fallback and made persistence enumeration failures
  visible failures. Added Authenticode identity checks for execute-mode binaries.
- AV uninstall strings are parsed and launched directly without `cmd.exe /c`,
  registry-derived AV cleanup paths are constrained to product roots, Malwarebytes
  launch failures are no longer reported as completed scans, and stale tool
  manifests are revalidated.
- Forensic-history snapshot additions are informational, missing sections count as
  zero, and duplicate keys are reported instead of overwritten.
- Diff field comparison preserves nested/array values under PowerShell 5.1;
  BAM/DAM timestamps use native full registry paths; parallel snapshot groups have
  a bounded timeout; and the report receives the removal manifest plus normalized
  singleton/empty summary counts.
- The guided runner aborts when the baseline snapshot is missing and waits through
  the Malwarebytes GUI using the common validated scanner wrapper.
- Malwarebytes install failures now run read-only diagnostics against the official
  download endpoint and collect DNS, proxy, hosts-file, installed-filter, and
  block-page evidence. Techloq and common web filters are named when indicated;
  possible blocking is shown to the technician, persisted in the per-scanner JSON,
  surfaced in the HTML report, and returns distinct exit code 6. No scan is claimed
  when winget fails.
- Added focused safety regression contracts and updated version identifiers.
- Fixed child-process initialization and native `reg.exe` stderr handling under
  Windows PowerShell `Stop`; execute-mode identity checks now consume the
  detector's `MainExe` and quoted service command lines.
- Reboot resume now requires prior manifest identity proof and uses the same
  guard for its post-reboot branch; scheduled-task names and plan uninstall
  registry paths are collision-safe/root-constrained. Resume-marker write
  failures now abort the initial execute path or force an incomplete result.
- Stage 0 now runs tool-pack and AV staging helpers in isolated Windows
  PowerShell child processes so helper `exit` codes cannot terminate the main
  orchestrator; nonzero staging remains a visible nonfatal warning.
- ShimCache is conservatively recorded as raw metadata (length/hash/header)
  with an explicit decoder limitation until Windows 8.1/10/11 fixtures validate
  a format-specific parser.
- Amcache's temporary hive mount now reuses a pre-existing mount, unloads only mounts
  owned by this collector, checks unload status, and records modern field-name
  fallbacks; application inventory is not described as execution proof.
- `-np` waives only a failed restore point; registry-export failure always blocks
  destructive removal. Manual service/uninstall-key surgery is skipped when
  quarantine fails, and process matching uses literal canonical containment.
- BAM/DAM uses the registry value name as `ProgramPath`, decodes the REG_BINARY
  FILETIME into `LastExecutionUtc`, and retains raw value bytes/length.
- Collection errors now mark snapshots incomplete while intentional limitations are
  warnings; timed-out sections cannot produce a false-clean diff. Srum comparison
  ignores timestamped offline-copy paths, targeted Srum/Amcache collection is
  supported, and the diff status is rendered in the HTML report and final pipeline
  outcome.
- The guided review wrapper runs the removal engine in a child PowerShell host so
  the remover's exit code cannot terminate the wrapper before its status report.

## [1.7.31] - 2026-08-30
Fixed a preflight startup failure introduced by the debug logger:
- `preflight.ps1` uses `[CmdletBinding()]`, which already supplies PowerShell's
  common `-Debug` parameter. Its explicit duplicate `[switch]$Debug` declaration
  caused `ParameterNameAlreadyExistsForCommand` before any preflight or UAC
  logic could run.
- Removed the duplicate declaration while retaining the built-in `-Debug`
  switch and transcript logger behavior.
- Added a runtime preflight self-test contract so duplicate parameter metadata
  failures are caught in CI.
- Verified with PowerShell 7 locally; Windows PowerShell 5.1 remains covered by
  the Windows CI matrix.

## [1.7.30] - 2026-08-28
KVRT "skipped totally when UAC is disabled" (owner report) - root cause was
NOT UAC: the guided runner's scanner prompts defaulted to NO.
- START-HERE.bat Steps 6a/6b/6c (KVRT, ESET, Malwarebytes) were
  `Launch ...? [y/N]` - pressing Enter SKIPPED the scanner entirely. On a
  no-UAC machine the chain was: UAC prompt -> F (force-continue) -> Step 6a
  default-NO -> KVRT never launched. All three now default to YES
  (`[Y/n]`, run unless you type `n`), matching the run-scanners-by-default
  intent. Step 1 was already `[Y/n]`.
- Steps 8/9 (Tikun + installed-AV uninstall) remain explicit opt-in - they
  are removal actions and stay decision-gated.
- Verified: CRLF + ASCII house rules pass; bat contracts pass; diff shows
  only the prompt lines changed.

## [1.7.29] - 2026-08-28
BITS downloads now show a live progress line (owner report: "bits is not
showing a download progress bar"):
- `Get-AVTools.ps1` runs the BITS transfer ASYNCHRONOUSLY and polls
  `Get-BitsTransfer` every second, rendering an in-place progress line:
  `KVRT.exe: 47% (53.7 / 114.1 MB)` (updates only when the percent changes;
  no console spam). Completion via `Complete-BitsTransfer`; BITS Error state
  reports `ErrorDescription`; a 20-minute watchdog bounds a stalled job
  (then the existing IWR fallback takes over). The IWR fallback path is
  unchanged.
- Verified: parse/ASCII clean; contract suites green; the async poll loop
  exercised against the REAL extracted function with mocked BITS cmdlets
  (Transferring 50MB/100MB -> Transferred): progress line "50% (50 / 100 MB)"
  rendered, Complete-BitsTransfer called.

## [1.7.27] - 2026-08-28
KVRT on UAC-disabled machines (owner report: "kvrt still seems bugged on no
uac on .24"):
- **Pre-launch UAC warning.** `Invoke-GUIScanner.ps1` now checks EnableLUA
  before launching KVRT/ESET; when UAC is disabled it warns prominently that
  these scanners typically exit immediately without UAC elevation semantics,
  prints the reg add EnableLUA command, and records `UacDisabled: true` in
  the result JSON. The ExitedEarly message (exit 5) now names UAC-disabled as
  a likely cause when applicable.
- **Reparenting-race fix in the hand-off check.** The KVRT self-extractor
  parent exits ~7-8s after launch; its extracted child can already have been
  reparented by the time Win32_Process is queried, so the old
  ParentProcessId-only lookup could miss it and report a FALSE ExitedEarly
  ("bugged") on a machine where KVRT actually launched. The check now falls
  back to scanner-family name + start-time evidence (kvrt|kaspersky|kav,
  eos|eset) before declaring an early exit.
- Both UAC prompt banners (sc-cleanup.ps1, preflight.ps1) now state that KVRT
  and ESET will likely fail to launch until UAC is enabled.
- CI: scanner contracts assert the UAC warning and the reparent fallback.
- Verified: parse/ASCII clean; contract suites green; the reparenting
  fallback logic exercised against the real extracted code with a mocked
  CIM query (parent lookup empty -> family/start-time fallback finds the
  child -> waits on it instead of ExitedEarly).

## [1.7.26] - 2026-08-28
Debug logger added (owner request: "add in a logger to help with debugging"):
- **`-Debug` on `sc-cleanup.ps1` and `preflight.ps1`** starts a full console
  transcript to `<WorkDir>\logs\debug.log` - EVERYTHING the console shows is
  captured, including child-script output, so a field issue can be debugged
  from one file (send that file back instead of pasting console text).
- Debug-level detail is emitted at the natural choke points: per-stage
  entry/result with timing, child-script exit codes, and the invocation
  flags at startup (`Write-Dbg`; console + transcript always, master.log
  only with -VerboseLog).
- Unhandled errors are named: a `trap` logs `UNHANDLED ERROR: <message> |
  <source location>` (position info), closes the transcript, prints the
  debug-log path and exits 1 - no more silent deaths in the field.
- CI: pipeline-launcher contracts gain C7 (debug switch, transcript, trap
  markers present in both scripts).
- Verified: parse/ASCII clean; full suite green; -Debug functional run on
  Linux (WhatIf path) produced the transcript with stage/child debug lines
  and the final "Debug log:" line.

## [1.7.25] - 2026-08-28
Scanner downloads sped up (KVRT is ~114 MB):
- **BITS first.** `Get-AVTools.ps1` now downloads through `Start-BitsTransfer`
  (the OS transfer engine - markedly faster than Invoke-WebRequest for
  100MB+ files) whenever BITS is available on Windows, with an automatic
  fallback to Invoke-WebRequest if BITS fails (403/UA rejection, BITS
  disabled by policy, service stopped).
- **Progress bar suppressed.** `$ProgressPreference = 'SilentlyContinue'` -
  IWR's rendered progress bar is a notorious large-download slowdown in
  PS 5.1 (can halve or worse the throughput of a 100MB+ file).
- Both CDNs verified to support HTTP ranges (206) - parallel chunking is a
  documented future option if BITS is ever unavailable on a field network.
- Verified: full live download of KVRT + ESET through the new path on Linux
  (BITS absent -> IWR fallback): 122 MB total, PE-validated, staged; parse/
  ASCII clean; contract suites green.

## [1.7.24] - 2026-08-28
Owner directives: winget agreements accepted by default; preflight always
runs; UAC-disabled becomes prompt-and-wait instead of a hard abort.
- **Malwarebytes winget install/uninstall now passes
  `--accept-package-agreements --accept-source-agreements`** (accept msstore/
  source agreements by default - the install can no longer stall on an
  interactive agreement prompt). Applied everywhere winget runs:
  `Invoke-GUIScanner.ps1` (install), `Invoke-AVUninstaller.ps1` (uninstall),
  `START-HERE.bat` Step 6c. Docs + CI contract assertions updated.
- **Preflight always runs.** `START-HERE.bat` Step 2 no longer asks - it runs
  `preflight.ps1` unconditionally.
- **UAC-disabled machines are no longer hard-aborted.** Both `sc-cleanup.ps1`
  and `preflight.ps1` now, when UAC is disabled (and no -force/-Force): print
  a prominent banner with the exact `reg add ... EnableLUA /d 1` command,
  prompt the user to enable UAC, WAIT for confirmation, re-check, and continue
  the preflight/pipeline. `F` at the prompt force-continues with UAC disabled
  (equivalent to -force) and logs the finding. The re-check honors a pending
  reboot ("reported enabled but EnableLUA still reads disabled").
- Verified: parse/ASCII clean; scanner contract suite green (new agreement-flag
  assertions); UAC prompt flow exercised against the real extracted code with
  a mocked UAC state (Y path re-checks and continues, F path force-continues
  with the finding logged).

## [1.7.23] - 2026-08-28
Two staging fixes found by the Windows VM scanner-launch probe:
- **Download failures are now loud.** `Get-AVTools.ps1` used to `exit 0`
  even when a download failed (`$null = Ensure-Tool ...`) - a 403 or network
  error silently produced "nothing staged" with a green exit. It now tracks
  per-tool failures and exits 1 with "FAILED to stage: <tools>" so callers
  and CI see the truth. sc-cleanup Stage 0 already treats a nonzero exit as
  "some tools unavailable".
- **Browser-like User-Agent on downloads.** The default PowerShell client UA
  gets `403 Forbidden` from Kaspersky's CDN on some egress IPs (observed
  live on GitHub Windows runners). Downloads now send a standard Chrome UA
  header. ESET unaffected but gets the same header for consistency.
- The scanner-launch probe workflow (windows-2022/2025) found these: KVRT
  launched correctly on Windows (parent exits ~7s, hands off to a child
  process - the v1.7.19 hand-off check waits on it; child still alive at the
  1-min cap), ESET staged OK. Verified: parse/ASCII clean, contract suites
  green.

## [1.7.22] - 2026-08-28
NAS/internal-share fallback removed from scanner staging (owner directive:
"remove all logic for nas just do fresh downloads ... keep it clean"):
- `tools/Get-AVTools.ps1` no longer has the `-InternalShare` parameter or the
  copy-from-`\\10.0.0.5\Public\Tools` fallback block. Staging is exclusively
  from the official vendor URLs (Kaspersky for KVRT, ESET for the Online
  Scanner); a failed download is a loud FAILED and the next run fetches fresh.
  The fallback could copy stale/corrupt copies from the share and masked the
  real download state - that whole class of field issue is gone.
- The skip-existing logic (valid copy already staged -> skip the ~150 MB
  re-fetch; -Force to refresh) is UNCHANGED - it is the v1.7.14 anti-re-
  download-loop behavior, not NAS logic.
- CI: Test-ScannerProcessContracts now asserts the script contains no
  internal-share path and no InternalShare parameter, so the fallback cannot
  silently return.
- Verified: parse/ASCII clean; scanner contract suite passes; no NAS
  references remain in the script.

## [1.7.21] - 2026-08-28
Two remaining builds landed (roadmap items M6 + Q4b#2):
- **M6 - Procmon stage is now real.** `sc-cleanup.ps1 -procmon` runs a bounded
  live capture: resolves Procmon64.exe from the tool pack (missing -> skipped
  non-fatally), captures for `-ProcmonRuntime` seconds (default 180) with
  `/AcceptEula /Quiet /Minimized /BackingFile <pml> /Runtime <sec>`, saves the
  .pml under `<WorkDir>\logs\Procmon\`, and logs what the technician should do
  (reproduce the resurrection during the window). The Stage 8 diff, when it
  detects a resurrection and a capture exists, points the technician at the
  .pml and the resurrected paths. Boot-logging and pre-built PMF path filters
  still need a GUI-set config (docs/07 Q6) - capture is intentionally
  full-scope for the bounded window.
- **Q4b#2 - Amcache collector implemented.** `collect-snapshot.ps1` now
  collects `C:\Windows\AppCompat\Programs\Amcache.hve` (reg.exe mount under
  HKLM\Amcache, InventoryApplicationFile + InventoryApplication, then
  unmount; admin-only, loud CollectionError on failure, never aborts). Keys
  are `AF:<FileId>` / `AP:<AppId>` so the before/after diff matches them
  stably. `diff-snapshots.ps1` treats Amcache as a stable section. Snapshot
  progress now runs to 18/18. Windows content path still needs the real-box
  cross-check called out in docs/07 Q4b#4 and docs/10.
- **NEW docs/10-field-test-pack.md** - owner-run checklists for the
  remaining field items: M0 relay-key capture (with belt-and-braces manual
  dump), 3010 reboot-resume, ESET/Malwarebytes confirmation, and the
  v1.7.21-specific live checks (Procmon .pml, Amcache section in snapshots).
- Status lines updated (README, docs/02, docs/07) for both builds.
- Verified: parse/ASCII clean; snapshot e2e on Linux (Amcache section
  present, empty + CollectionError as expected on non-Windows); diff suite
  treats Amcache as a stable section; Stage 7 capture path exercised against
  the real extracted code with a fake Procmon (arg construction, quoting,
  bounded wait, .pml detection); full CI contract suites pass.

## [1.7.20] - 2026-08-28
install-latest.ps1 same-version re-run no longer throws (owner report:
"Already installed at ... - pass -Force" on a plain `irm | iex` re-run):
- The release tag names the install folder, so an existing folder means this
  exact version is already present. The installer now detects a complete
  same-version install, skips the download, prints "already installed and up
  to date", and launches the existing START-HERE.bat (or respects -NoLaunch).
- Re-extracting blindly would have DELETED any AV scanners the technician
  already staged into `tools\AV` inside that folder - avoided.
- An existing folder that is incomplete or mismatched (missing VERSION /
  START-HERE.bat) is still re-installed fresh; -Force still re-extracts.
- Verified live against the real GitHub API: fresh install, same-version
  fast path (no re-download), -Force re-extract, broken-folder repair.

## [1.7.19] - 2026-08-28
KVRT "does not launch" (owner live report on v1.7.17) - third report on this
failure mode. Root-cause check: the official KVRT URL serves a real 114 MB PE
(verified from CI, passes the v1.7.17 PE-header guard), so download/staging
were cleared. The remaining blind spot was the LAUNCH itself:
- **The launcher could not tell "GUI open, technician scanning" from "process
  died instantly".** `Invoke-GUIScanner.ps1` did `Start-Process -PassThru` +
  `WaitForExit` and reported `Completed` on ANY exit - so a KVRT that was
  killed by the client's own AV, or a self-extracting launcher that exited
  while its child GUI was still starting (or failing), read as a successful
  scan.
- **NEW - 60s launch-grace probe (direct EXE scanners only).** If the launched
  process exits within 60s, the script now checks for a surviving child
  process (self-extractor hand-off) and waits on it if found; if there is no
  child, it reports `ExitedEarly` (exit code 5, shown in the report as
  `ExitedEarly`, never as a completed scan) with guidance: client AV
  blocking, stale staged copy (re-stage with `Get-AVTools.ps1 -Force`),
  SmartScreen. The winget path is exempt (cmd exits quickly by design).
- **NEW - richer scanner result JSON:** `ScannerPath`, `FileSizeBytes`,
  `PeValid`, `EarlyExit` for every session, so the report can name what
  actually happened instead of a bare status.
- `sc-cleanup.ps1` Stage 5 maps exit 5 to the `ExitedEarly` status.
- CI: new ScannerProcessContracts assertions for the grace probe + ExitedEarly.
- Verified: parse/ASCII clean; grace-probe logic exercised on Linux against
  the real extracted code (instant-exit -> ExitedEarly, alive-past-grace ->
  normal wait, winget path untouched).

## [1.7.18] - 2026-08-28
SPEC-axis review fixes (findings from the 2026-08-28 code review, items 1-9):
- **FIX - results.json was always null on the verification fields.** Stage 9 read
  `AfterSnapshot` / `DiffPath` / `RemovalManifest` from `$stage7Result` (Procmon,
  opt-in) instead of `$stage8Result` (after-snapshot + diff), so a normal run
  wrote `null` for all three. Now reads the correct stage result.
- **FIX - `-procmon` flag was inverted.** Stage 7's skip flag was named `procmon`,
  so passing `-procmon` logged "Stage 7 (Procmon) SKIPPED via -procmon" - the
  opposite of the documented "force the Procmon stage". The stage now gates on
  the flag itself: absence skips ("not requested via -procmon"), presence
  reaches the (still stub) run path.
- **NEW - scanner status in the report (docs/06 rules 9-10).**
  `New-InvestigationReport.ps1` gains `-ScannerSummary` and `-ScannersSkipped`;
  `sc-cleanup.ps1` Stage 9 passes the results file when Stage 5 ran, or the
  skipped marker when `-sa` was used. The HTML report now renders each
  scanner's Tool/Status/ExitCode and an explicit "Scanners were SKIPPED" block,
  so a skipped or failed scanner can never read as a clean malware verdict.
  Regression test: `tests/test_report_scanner_section.ps1` (portable).
- **REMOVED - dead flags `-safemode` and `-resume`** from `sc-cleanup.ps1`.
  Safe-mode relaunch was an unimplemented stub; reboot-resume lives inside
  `remove-screenconnect.ps1` (RunOnce key invoking the remover directly), so
  the orchestrator flags did nothing and were removed. Flags docs updated.
- **Docs aligned to the real 10-stage pipeline (0-9).** README ("9-stage
  (Stages 0-8)" -> 10 stages), `docs/02` (added the Stage 6 "Uninstall installed
  AV" stage, renumbered Procmon/after+diff/report to 7/8/9, replaced the stale
  CLI scanner-adapter contract with the attended-GUI operation, dropped MSERT,
  snapshot schema block updated to SchemaVersion 2 with the retro sections),
  `docs/06` (rule 2 now documents the `-ExecuteRemoval` lab-only exception),
  `docs/07` (Q1 un-blocked from M5, M3/M6 stage numbers, Amcache formally kept
  open, incident window now consumed by Stages 1+8), `docs/01` (D1 status),
  `docs/00`, `docs/09`, `plan-schema-example.json` (added `RemovalConfirmed`),
  `START-HERE.bat` header (Step 5 is automatic, not "asks first"), and the
  `Invoke-ReviewAndRemove.ps1` header.
- **TEST FIX - `Test-WindowsIntegration.ps1`** no longer passes the removed
  `-TechName` / `-ClientName` args to `sc-cleanup.ps1` (pre-existing breakage
  after the no-prompt directive removed those params).
- `$ScriptVersion` banner in `sc-cleanup.ps1` aligned to the VERSION file.

## [1.7.17] - 2026-08-27
KVRT still "does not launch" (owner live report on v1.7.14) - root cause
nailed: the staging "usable copy" check was SIZE-ONLY, so a broken-but-big
file (e.g. a download interrupted at 30 MB, or any >1-MB non-executable) was
treated as valid, SKIPPED by the v1.7.10 skip logic forever, and then
launched to nothing. Fixed with a structural **PE-header validation** (MZ +
PE\0\0 signature at e_lfanew) at every point that touches a staged exe:
- **Get-AVTools.ps1**: Test-ToolUsable now requires a valid PE header (not
  just >= 1 MB), so a corrupt copy is NEVER skipped - it is re-fetched.
  Fresh downloads are PE-validated on the .part file BEFORE the atomic swap,
  so a corrupt exe can never be staged. -Verify flags such files CORRUPT.
- **Invoke-GUIScanner.ps1**: launch-time guard - if the resolved scanner exe
  exists but fails the PE check, it now says exactly that
  ("Scanner file is corrupt/truncated (not a valid executable): <path>")
  and exits 3, instead of Start-Process silently doing nothing.
- CI: new scanner-contract assertions for the PE check in both scripts and
  the corrupt messages.
- Verified with crafted-PE fixtures + a request-counted local server:
  3-MB zeros file (valid size, no PE) is now flagged corrupt, re-downloaded
  and swapped for a valid PE; valid-PE copies still skip with ZERO requests;
  the launch guard exits 3 with the message on a corrupt KVRT.exe and lets a
  valid PE through. Full CI suite green.

## [1.7.16] - 2026-08-27
Snapshot speed-up (round 2) + live progress bar in the cmd window (owner
directives: "can you improve the snapshot before and after logic to speed up"
and "add a progress bar inside the cmd so I can know its still going"):
- **Concurrent GROUPS instead of sequential waves.** v1.7.12 ran 4 waves one
  after another (wall-clock = SUM of the waves). v1.7.16 starts all 4 groups
  at once - CIM (scheduled tasks/services/accounts/WMI), network
  (connections/firewall/processes/installed programs), registry (autoruns/
  BAM-DAM/UserAssist/startup folders) and files (prefetch/ShimCache) - so
  wall-clock = the SLOWEST group. Same 4-process peak as one old wave, only 4
  job spawns instead of 14. Per-group sequential fallback and -NoParallel are
  unchanged.
- **Live progress ticker**: while collecting, the console shows
  `[snapshot before] 12/17 sections, 34s elapsed` on a self-overwriting line.
  It is NOT gated by -Quiet (the guided runner passes -Quiet and this is
  exactly what the technician needs to see), and it labels before/after.
- **CRITICAL FIX - flat section arrays restored.** The v1.7.12 wave merge used
  the comma-wrap idiom (", @(...)") which double/triple-nested every section
  in the output JSON: v1.7.12-15 shipped "[[[rows]]]" instead of "[rows]" (and
  "[[]]" for empty sections). The diff/report still ran, but section arrays
  were wrapped 2-3 levels deep. v1.7.16 stores rows flat (capture-then-
  collect), verified with empty and non-empty synthetic data through the
  whole receive/merge pipeline, and the diff-snapshots chain returns
  "Verdict: CLEAN".
- CI: new C6 contracts (group mode, {Sections} envelope, group runner, ticker
  with before/after label). Verified: Linux e2e rc=0 with all 17 sections
  flat, group-mode envelope smoke, -NoParallel e2e, diff chain, full suite.

## [1.7.15] - 2026-08-27
One-liner install via irm | iex (owner directive: "can you create a irm/iex
cmd line version of this tool and add to readme"):
- **`install-latest.ps1`** (repo root + shipped in the zip): resolves the
  latest GitHub release via the API, downloads the deploy zip, extracts it to
  `Desktop\ScreenConnect-Cleanup\<version>\` (versions coexist, -Force
  overwrites), sanity-checks VERSION + START-HERE.bat, then launches the
  guided runner. No admin needed to install; the runner self-elevates only
  when a step needs it. Refuses to clobber an existing version folder without
  -Force; -NoLaunch skips the launch; -Destination overrides the folder.
- **README**: new "Quick start — one-liner" section at the top:
  `irm https://raw.githubusercontent.com/pupontech/screenconnect-cleanup/main/install-latest.ps1 | iex`
  with a security note (review the script first; zip not hash-verified;
  manual download alternative).
- `make-deploy-bundle.sh` now ships install-latest.ps1 inside the zip too.
- Verified live: fresh install against the real GitHub API resolved v1.7.14,
  downloaded the real asset, extracted + lifted the inner folder, refused a
  no-Force re-install, -Force re-installed; full CI suite green (19 scripts
  parse, 44 files house-rules-clean).

## [1.7.14] - 2026-08-27
AV scanners were STILL re-downloading on the owner's machine even though the
v1.7.10 skip logic is correct in isolation. Root cause found: **the download
itself was never atomic** - `Invoke-WebRequest -OutFile` wrote straight to
`KVRT.exe`, so an interrupted download left a partial file AT THE FINAL PATH.
Every Step 1 run then saw a sub-1-MB file, treated it as corrupt, deleted it
and re-downloaded - the exact loop reported. The old code also deleted the
corrupt file BEFORE fetching, so a failed download left nothing staged.
Fixed with atomic staging in `tools/Get-AVTools.ps1`:
- **Download to `<name>.part`, verify (>= 1 MB), then `Move-Item` into
  place.** An interrupted/partial download can never leave a broken file at
  the final path again - the previous copy (or its absence) stays untouched
  until a verified replacement exists, so the skip check stays honest.
- **A failed fetch no longer deletes the old file.** The corrupt copy is kept
  until the fresh download actually succeeds (then swapped), so a flaky
  network degrades to a loud FAILED + the previous state, never to nothing.
- New diagnostics: `not staged in <dir> yet - downloading` vs `existing copy
  is corrupt/partial ... fetching a fresh copy` - Step 1 now SAYS why it is
  downloading instead of just doing it.
- CI: new scanner-contract assertions for the .part staging file, the atomic
  Move-Item swap, and a guard that the destination is never deleted before
  the download.
- Verified with a local HTTP server (request-counted): valid copies present =
  ZERO requests; missing = exactly 2 requests + clean swap, no .part left;
  truncated download = loud FAILED, nothing staged, .part cleaned; corrupt
  old file + failed fetch = old file PRESERVED; corrupt old file + good
  fetch = swapped. Full CI suite green.

## [1.7.13] - 2026-08-27
The last step now OPENS the report folder and the report itself (owner
directive: "on the last step the folder with the report should be opened and
the report itself should be opened as well"):
- **`START-HERE.bat` Step 10**: after the report is confirmed written, the
  runner opens the folder with the report file selected
  (`explorer /select,"%~dp0report.html"`) and opens the report in the default
  browser (`start "" "%~dp0report.html"`). Only when the report actually
  exists; the [WARN] paths are unchanged.
- **`sc-cleanup.ps1` Stage 9** (orchestrator path): same behavior - Explorer
  opens the work dir with report.html selected, then the report opens in the
  default browser. Both opens are non-fatal (logged as WARN if they fail;
  the report is already on disk).
- CI: new C5 contract in Test-PipelineLauncherContracts.ps1 asserts both
  auto-open lines exist in the bat Step 10 and both Start-Process calls in
  sc-cleanup.ps1 Stage 9.
- Verified: full CI suite green, bat all-CRLF (278 lines), zip byte-verified.

## [1.7.12] - 2026-08-27
Snapshot collection refactored to run in parallel WAVES (owner directive:
"can it be refactored to speed up faster"). Previously only 3 of 18 sections
(scheduled tasks, firewall rules, network connections) ran in background
jobs; the other ~11 slow sections - CIM queries, registry walks, file
parsing - ran strictly one after another, so wall-clock was the SUM of every
section. Now:
- **Wave A** (unchanged, since v1.7.6): scheduled tasks, connections, firewall.
- **Wave B** (new): services, processes, local accounts, WMI persistence.
- **Wave C** (new): registry autoruns, installed programs, BAM/DAM, UserAssist.
- **Wave D** (new): Prefetch, ShimCache, startup folders.
  Wall-clock drops from sum-of-sections to ~sum-of-waves: each wave is capped
  at 4 concurrent background jobs so a weak client never spawns a
  powershell.exe per section (~4 x 150 MB peak, not 15 x).
- Every job keeps the v1.7.6 guarantees: collect one section via -Section
  mode, one-line JSON envelope, silent sequential fallback on ANY failure
  (spawn/timeout/bad payload), and -NoParallel still forces fully serial
  collection. RecentFiles stays serial (it owns the cap flag) and is skipped
  instantly at the default 0-day window.
- The -Section single-section mode now covers all 14 job-able sections (was 3).
- Verified: 18 sections end-to-end on Linux (rc=0, graceful per-section
  errors), -Section smoke tests for the new sections, wave-overlap proof
  (4 x 3s jobs = 4.6s vs ~12s serial), full CI suite green. Real Windows
  timing still needs the owner's live test (matrix item 3.1).

## [1.7.11] - 2026-08-27
Before/after snapshots run AUTOMATICALLY in the guided runner - no more [Y/n]
toggle (owner directive: "keep them both but do it automatically withouth yes
no toggles it should just be done"):
- **`START-HERE.bat` Step 3** (BEFORE snapshot) and **Step 9** (after-snapshot
  + diff) no longer prompt; both run unconditionally. sc-cleanup.ps1 already
  ran them unconditionally - the bat was the only prompting path.
- Step 3 gains the same `[WARN] ... errorlevel N` diagnostic as steps 6a/6b so
  a failed collector is loud instead of silent; the stale "step 8 will skip
  the diff" text is corrected to step 9. The baseline-missing and
  resurrection WARN paths are unchanged.
- Verified: Steps 3/9 contain zero `set /p` prompts, both
  `collect-snapshot.ps1 -Label before/after` lines are unconditional, bat
  stays all-CRLF (275 lines), full CI suite green.

## [1.7.10] - 2026-08-27
Step 1 no longer re-downloads scanners that are already on disk (owner
directive: "check if the tools are already downloaded - if they are, dont
download them again"). Get-ToolPack.ps1 already skipped via its manifest;
**Get-AVTools.ps1** was the offender - it fetched KVRT + ESET fresh on every
single run (~150 MB of downloads each session):
- **Skip-existing staging**: a staged KVRT.exe / esetonlinescanner.exe that is
  present AND at least 1 MB (the v1.7.8 sanity threshold) is kept and skipped
  with `already present (N MB) - skipping download`. Only missing or
  corrupt/partial copies are fetched.
- **Corrupt copies self-heal**: a present-but-under-1-MB file (0-byte / partial
  / HTML error page - the v1.7.8 "KVRT does not launch" class) is removed and
  re-downloaded automatically, so a broken stage can never silently persist.
- **-Force** switch re-downloads even valid copies (fresh KVRT is desirable
  before a big job); documented in the header.
- **-Verify upgraded**: now flags under-1-MB copies as CORRUPT (red, exit 1)
  instead of claiming "present" - verification and the skip logic share the
  same 1 MB usability rule.
- CI: new scanner-contract assertions for the -Force switch, the skip message,
  the corrupt-re-download path, the 1 MB constant and the Verify CORRUPT flag.
- Verified: harness scenarios - valid copies skipped with zero downloads;
  0-byte KVRT flagged corrupt then re-downloaded while valid EOS was skipped;
  -Verify exit 1 on corrupt / 0 on valid; -Force re-downloads both. Full CI
  suite green.

## [1.7.9] - 2026-08-27
Malwarebytes now LAUNCHES after the winget install (owner directive) - it was
installed but never opened, so the technician had to find it in the Start Menu
to run the scan. Both launch paths fixed:
- **`START-HERE.bat` Step 6c**: after a successful `winget install`, the bat
  locates `mbam.exe` under `%ProgramFiles%\Malwarebytes\Anti-Malware` (with a
  `%ProgramFiles(x86)%` fallback) and `start`s the Malwarebytes UI. If the
  install fails (errorlevel != 0) it skips the launch; if mbam.exe is not found
  at either standard path it says so instead of failing silently.
- **`Invoke-GUIScanner.ps1` Malwarebytes branch** (used by `sc-cleanup.ps1`
  Stage 5): after winget exits 0, the launcher finds mbam.exe (Program Files /
  Program Files (x86), braced `${env:ProgramFiles(x86)}` form for PS 5.1) and
  starts it, then WAITS for the Malwarebytes UI to close - the same attended
  model as KVRT/ESET, so the pipeline stays paused while the technician runs
  the scan. mbam missing or launch failure degrades to a visible WARN, never a
  crash; the timeout cap still applies and never kills the GUI.
- CI: new scanner-contract assertions for both paths (mbam.exe launch markers,
  the x86 braced lookup, the bat's `:mbam_found` label + `start "" "%MBAMEXE%"`,
  and the `%ProgramFiles(x86)%` fallback line).
- Verified on Linux: fake-cmd/fake-mbam harness - install-ok+mbam-present
  launches and waits (duration includes the scan), mbam-missing degrades with
  WARN, winget-failure does NOT launch; full CI suite green.

## [1.7.8] - 2026-08-27
KVRT "no longer launches" on the latest zip (owner live report) - the KVRT launch code itself is byte-identical to the version where it worked, so the failure was environmental and silent. Fixed by making staging and launch failures LOUD:
- **`START-HERE.bat` Steps 6a/6b** now echo `[WARN] ... errorlevel N` when KVRT/ESET launch fails (previously the failure was swallowed and the step looked like a no-op). The `if exist` gate passed for a 0-byte/partial exe, and Start-Process then failed silently.
- **`tools/Get-AVTools.ps1`** now sanity-checks every download: a staged KVRT/ESET smaller than 1 MB (HTML error page, partial or interrupted download) is deleted and reported FAILED instead of leaving a broken exe that "launches" to nothing. A corrupt/0-byte KVRT.exe from an earlier failed staging is the most likely cause of the report.
- Verified: KVRT launch path regression-checked on Linux (rc=0), Get-AVTools -Verify passes with staged KVRT+EOS, reject-threshold logic checked, bat paren/CRLF scan clean, full CI suite green.

## [1.7.7] - 2026-08-27
Crash right after the Malwarebytes step (owner live report) - fixed the two crash classes in that neighborhood:
- **`Invoke-GUIScanner.ps1` Malwarebytes launch**: winget on Windows 10/11 is an App Execution Alias (0-byte WindowsApps reparse stub). `Start-Process -FilePath` on the stub is unreliable in PS 5.1 (silent `$null` process handle, or "not a valid Win32 application") and the next line called `$proc.WaitForExit(...)` on a possibly-null process - an unhandled exception that killed the launcher right after the Malwarebytes launch. winget is now launched through `cmd.exe /c winget install -e --id Malwarebytes.Malwarebytes` (the OS resolves the alias; console stays visible), and a null-process guard reports LaunchFailed cleanly instead of crashing.
- **`START-HERE.bat` Step 6c**: rewritten from a nested `if/else` paren block to goto-style flow (the proven WPD pattern) - no parens-in-echo, no nested blocks; winget exit code is now echoed so failures are visible. Step 9 echoes the after-snapshot errorlevel too.
- Verified on Linux: fake-cmd harness captures the exact `/c winget install -e --id Malwarebytes.Malwarebytes` argv and completes rc=0; KVRT path regression-checked; bat paren/CRLF scan clean; full CI suite green (new scanner-contract asserts for the alias-via-cmd launch and the null guard).

## [1.7.6] - 2026-08-27
Technician tags/dates removed + snapshot collection sped up (owner directives: "remove the technician tags and dates and what not I dont need that step"; "can you speed them up").
- **No more tech/client prompts or tags.** `preflight.ps1` no longer prompts for technician name / client (prompt function, params, master-log lines and the handoff's Technician/Client/IncidentDate fields removed). `sc-cleanup.ps1` no longer prompts for tech/client (Prompt-IfMissing removed; `-TechName`/`-ClientName` params gone; plan + summary no longer carry the tags). Plan files (`Invoke-ReviewAndRemove.ps1` and Stage 3) now carry only GeneratedUtc/ComputerName/Decision/SourceFindings/RemovalConfirmed/Instances. `-IncidentDate` remains a never-prompted internal anchor for the snapshot's recent-files window (defaults to today).
- **Snapshot speedup.** The three slowest, independent collectors (ScheduledTasks, FirewallRules, Connections) now run in background jobs in parallel by default and are merged back; any job failure falls back to the sequential in-process path (`-NoParallel` disables). Firewall rules are filtered server-side (`-Direction Inbound -Action Allow -Enabled True`) instead of enumerating every rule. RecentFiles already had its own walk budget (120s / 40k dirs / depth 6) and returns instantly when the window is 0.
- Verified on Linux: parallel-success (fake section script -> merged rows), parallel-failure -> sequential fallback, -NoParallel, and the real script end-to-end (rc=0, all 18 sections, graceful section errors). Full CI suite green.

## [1.7.5] - 2026-08-27
AV-uninstall leftover sweep - some vendor uninstallers "don't seem to work" (observed live with ESET) and leave the product's Start Menu shortcuts + install folder behind. `Invoke-AVUninstaller.ps1` now sweeps leftovers after every uninstall attempt and MOVES them (never deletes - quarantine-never-delete stays the invariant) to `<LogDir>\av-uninstall-quarantine`, logging every move.
- New `Clear-ProductLeftovers`: keyword-matched sweep of the Start Menu (all-users + current user), the install folder (registry InstallLocation, else a `*<kw>*` folder under Program Files / (x86)), and the matching temp folder (covers ESET Online Scanner's runtime dir). Targets are moved to a timestamped quarantine dir; locked items are recorded as MoveFailed, not silently skipped.
- Runs automatically after each product's uninstall (winget or vendor GUI); new `-NoLeftoverSweep` disables it. Results gain `LeftoversMoved` + `Leftovers` (source/destination/status per item) and the JSON root carries `QuarantineRoot`.
- Report: the AV-uninstall section gains a "Leftovers" column and a note pointing at the quarantine root.
- Verified on Linux with a synthetic ESET layout: Start Menu "ESET", Program Files\ESET and TEMP\"ESET Online Scanner" all moved to quarantine; a decoy other-vendor folder untouched. A PS parse bug (`$env:'ProgramFiles(x86)'`) was caught by the harness and fixed to `${env:ProgramFiles(x86)}`.

## [1.7.4] - 2026-08-27
Guided runner removes the ScreenConnect check/removal prompts - it now just runs, removes and logs (owner directive: "remove the prompts asking to check for screenconnect and just run and remove and log").
- `START-HERE.bat` **Step 4** (detection) runs automatically with no prompt: full scan (`detect-remote-access.ps1 -All -NoPause`).
- `START-HERE.bat` **Step 5** (removal) runs automatically with no prompt: `Invoke-ReviewAndRemove.ps1 -Yes` - every detected ScreenConnect instance is marked REMOVE, `-Execute` applied, everything logged to `removal-manifest.json` + `removal-report.txt`. The prominent red banner still prints before removal; quarantine-never-delete and ScreenConnect-only targeting are unchanged.
- `Invoke-ReviewAndRemove.ps1 -Yes` is now the automatic mode used by the guided runner (was "unattended lab use"); the interactive per-instance gate and typed confirmation remain for direct runs without `-Yes` and for `sc-cleanup.ps1` Stage 3 (unchanged).
- Docs (README, safety model, START-HERE, live-test matrix) updated to record the owner-directive exception to the review gate.

## [1.7.3] - 2026-08-27
Malwarebytes is now installed and uninstalled via winget (owner directive: "change malwarebytes to installing and uninstalling via winget via winget install -e --id Malwarebytes.Malwarebytes"). No more MBSetup.exe staging or GUI-installer launch.
- `tools/Get-AVTools.ps1` stages **KVRT.exe + esetonlinescanner.exe only**; the Malwarebytes download (downloads.malwarebytes.com) and the InternalShare MBSetup fallback are removed.
- `Invoke-GUIScanner.ps1 -Scanner Malwarebytes` now runs `winget install -e --id Malwarebytes.Malwarebytes` (visible console, bounded wait, JSON result; exits 3 with a clear message when winget is missing; `-ToolPath` still overrides). KVRT/ESET keep the staged-EXE launch.
- `Invoke-AVUninstaller.ps1` uninstalls Malwarebytes via `winget uninstall -e --id Malwarebytes.Malwarebytes` (result carries `Method=winget` + `ExitCode`); if winget is absent it falls back to the vendor uninstaller GUI. All other detected AV products still open their vendor uninstaller attended.
- `START-HERE.bat` Step 6c installs Malwarebytes via winget (warns when winget is missing); Step 1/6/8 wording updated.
- CI contracts updated: stager must NOT stage/download MBSetup, scanner must map Malwarebytes to the winget package id, AV-uninstaller must run `winget uninstall -e --id`.

## [1.7.2] - 2026-08-27
Bundle the General Fix tool ("Tikun HaKlali", `tools/GeneralFix/תיקון הכללי v10.bat`) in the deploy zip so it never needs to be staged from a network share at runtime.
- The script is fully self-contained - verified: no UNC paths, no `net use`, no URLs; it only uses built-in Windows commands and its embedded VBS/WSF jobs. It was never bundled because `tools/.gitignore` whitelists only the downloader scripts; it now ships under `tools/GeneralFix/` with the original filename and byte layout (CRLF + cp1255) preserved.
- `make-deploy-bundle.sh` copies `tools/GeneralFix/` when present; `tools/.gitignore` un-ignores it. `Test-HouseRules.ps1` already excludes `tools/GeneralFix\` from the pure-ASCII code scan (intentional cp1255 third-party batch that self-sets `chcp 1255`).

## [1.7.1] - 2026-08-27
Two live-run fixes, both observed on DESTROYERLTC202 (2026-08-27).
- `remove-screenconnect.ps1` computes the manifest summary counts **before**
  writing `removal-report.txt`. The report referenced `$successCount` /
  `$failedCount` / etc. under `Set-StrictMode -Version 2.0` before they were
  assigned, throwing "The variable '$successCount' cannot be retrieved because
  it has not been set." — the manifest was written but the run exited 1 despite
  every action succeeding. Reproduced on Linux from `HEAD` with a StrictMode
  tail-harness; fixed harness now writes the report and exits 0.
- `Invoke-GUIScanner.ps1` now searches the `tools\AV\` staging sibling **first** —
  the default directory `tools/Get-AVTools.ps1` downloads KVRT.exe /
  esetonlinescanner.exe / MBSetup.exe into. The old lookup only checked `AV\`,
  the script root, `..\tools\AV`, `%USERPROFILE%\Downloads` and `%TEMP%`, so a
  freshly staged scanner reported "Scanner not found" (exit 3) even though the
  download had succeeded. Verified on Linux with a synthetic `tools\AV` layout:
  fixed resolves and launches (exit 0), `HEAD` version still exits 3.
- CI regression contracts for both fixes: `Test-RemovalRuntimeContracts.ps1`
  Test 10 (counts assigned before the report block) and
  `Test-ScannerProcessContracts.ps1` (Invoke-GUIScanner must search `tools\AV\`).

## [1.7.0] - 2026-08-27
Restore KVRT and ESET as staged scanner downloads.
- `tools/Get-AVTools.ps1` again downloads **KVRT.exe** from Kaspersky's official
  current KVRT URL and **esetonlinescanner.exe** from ESET's official Online
  Scanner URL, while keeping **MBSetup.exe** from Malwarebytes' official URL.
- `Invoke-GUIScanner.ps1` now accepts `-Scanner KVRT`, `-Scanner ESET`, and
  `-Scanner Malwarebytes`; all three are visible attended launches with no
  invented silent scan/clean flags. AdwCleaner and Defender remain removed.
- Stage 5 in `sc-cleanup.ps1` records all three attended scanner sessions and
  treats missing tools as nonfatal scanner results.
- `START-HERE.bat`, docs and CI scanner contracts updated for the restored
  KVRT/ESET/Malwarebytes line-up.

## [1.6.1] - 2026-08-27
Human-readable removal report.
- `remove-screenconnect.ps1` now also writes **`removal-report.txt`** (plain
  English) alongside `removal-manifest.json`: problems/failures called out up
  top, a summary, and a full chronological action log. The JSON is retained for
  the report stage + resurrection logic; the .txt is the human-facing file.
- `sc-cleanup.ps1` Stage 4 return carries `ReportTxtPath`; the HTML report's
  removal section points to `removal-report.txt`.

## [1.6.0] - 2026-08-27
Uninstall-installed-AV option (owner directive: "add an option to uninstall the installed av as the third to last option, open the uninstaller, add it to the report").
- New `Invoke-AVUninstaller.ps1`: discovers installed third-party AV via the
  Uninstall registry keys, opens each product's uninstaller as an attended GUI
  (waits for the technician to finish; never silent-uninstalls), and writes
  `av-uninstall-results.json`. Windows Defender / MSRT excluded (OS component).
- New Stage 6 in `sc-cleanup.ps1` (skip via `-avu`); wired into the report.
- `New-InvestigationReport.ps1` gains an "Installed antivirus / security
  products uninstalled" section (driven by `-AVUninstall`).
- `START-HERE.bat` is now 10 steps; Step 8 = uninstall installed AV (third-to-last:
  8 uninstall-AV, 9 after-snap+diff, 10 report).
- CI contract test extended to assert the AV-uninstaller is attended-only.

## [1.5.0] - 2026-08-26
Malwarebytes-only scanner line-up (owner decision: "i just want malwarebytes").
- `Get-AVTools.ps1` stages **only MBSetup.exe** (Malwarebytes MB5); KVRT, ESET,
  AdwCleaner, and Defender removed from staging.
- Stage 5 launches Malwarebytes attended via `Invoke-GUIScanner.ps1` (GUI
  launch-and-wait); the KVRT/ESET adapter scripts were deleted.
- `START-HERE.bat` Step 6 now offers Malwarebytes only.

## [1.4.0] - 2026-08-26
Final cleanup of the scanner line-up (owner decisions, 2026-08-26).
- Remove Microsoft Defender from Stage 5 (line-up was KVRT + ESET).
- Incident date auto-defaults to the computer's clock; no technician prompt.
- (Includes 1.3.0 AdwCleaner removal + 1.2.0 manifest-truth fix + 1.1.0 GUI
  scanners + 1.0.0 crash fixes.)

## [1.3.0] - 2026-08-26
- Remove AdwCleaner from AV staging. `Get-AVTools.ps1` fetches KVRT / ESET
  Online Scanner / Malwarebytes MB5 only.

## [1.2.0] - 2026-08-26
- Manifest truth fix: no misleading `Uninstall: Failed` with an empty Target
  on the manual-surgery fallback path (field-validated on INPIRON4SANITY2).

## [1.1.0] - 2026-08-26
- Add `Invoke-GUIScanner.ps1` launch-and-wait runner (ESET / Malwarebytes).
- Stage AV tools from official vendor URLs (`Get-AVTools.ps1`).

## [1.0.0] - 2026-08-26
- Crash fixes adopted from owner's upstream: P0 uninstaller pipe deadlock +
  3010 reboot-resume, P1 scanner drains, truthful pipeline exits, batch UAC
  elevation, StrictMode property crashes, WhatIf PropertyNotFoundStrict.
- Windows CI green on windows-2022 / windows-2025 (PS 5.1 + pwsh).

## [0.9.0] - 2026-08-25
- Field build: Stage 3/4 removal live, lab-only `-ExecuteRemoval` switch,
  `Invoke-ReviewAndRemove.ps1` guided runner. (Historical; pre-semver.)

## [0.8.0] - 2026-08-25
- Audit build: full safety/docs/CI audit; Stage 4 removal implemented
  (dry-run default). (Historical; pre-semver.)
