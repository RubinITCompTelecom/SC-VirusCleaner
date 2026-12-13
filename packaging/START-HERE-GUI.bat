@echo off
rem ============================================================================
rem  START-HERE-GUI.bat - top of the SC-VirusCleaner package.
rem  Double-click this to open the window. Everything else (the scripts, the
rem  console launchers, docs and tools) is in the "files" folder next to it;
rem  this file only starts files\START-HERE-GUI.bat, which asks for
rem  administrator rights once.
rem  Same hand-over pattern as START-HERE-OFFLINE.bat: %~dp0 is captured into a
rem  variable and used outside any ( ) block, so a folder name with parentheses
rem  - for example "SC-VirusCleaner (1)" - cannot break it.
rem  Pure ASCII, no BOM, CRLF.
rem ============================================================================
set "SCC_TOP_DP0=%~dp0"
if not exist "%SCC_TOP_DP0%files\START-HERE-GUI.bat" goto :missing
call "%SCC_TOP_DP0%files\START-HERE-GUI.bat" %*
set "SCC_TOP_RC=%errorlevel%"
if "%SCC_TOP_RC%"=="225" goto :virus_false_positive
if "%SCC_TOP_RC%"=="226" goto :virus_false_positive
exit /b %SCC_TOP_RC%

:missing
echo.
echo  [ERROR] The "files" folder is missing next to this file.
echo          Extract the WHOLE zip (not just this file) and run it again.
echo.
pause
exit /b 1

:virus_false_positive
echo.
echo  [FALSE POSITIVE] Microsoft Defender ^(or your antivirus^) flagged SC-VirusCleaner.
echo  VirusTotal results: https://www.virustotal.com/gui/file/55143747409e65d201d2a09e90b2a19a6b66ba729a0f79532ae86b6a73395355
echo.
pause
exit /b 1
