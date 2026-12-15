#!/usr/bin/env bash
# Build a clean deploy bundle: scripts + docs only, no Sysinternals binaries.
# Output: <parent>/SC-VirusCleaner-deploy.zip
#
# tools/Get-ToolPack.ps1 (Sysinternals) and tools/Get-AVTools.ps1 (AV scanner
# stager) are bundled when present; both are committed to the repo. Get-AVTools
# stages KVRT.exe and esetonlinescanner.exe from official vendor URLs; Malwarebytes
# is installed by the visible winget path at runtime.
set -euo pipefail
PYTHON="${PYTHON:-python3}"
SRC="$(cd "$(dirname "$0")" && pwd)"
OUT_BASE="$(dirname "$SRC")/SC-VirusCleaner"
# Refuse dirty/untracked input before touching an existing artifact.
if [ -n "$(git -C "$SRC" status --porcelain --untracked-files=all)" ]; then
  echo 'ERROR: a clean committed checkout is required for bundle provenance.' >&2
  exit 1
fi
SOURCE_SHA="$(git -C "$SRC" rev-parse HEAD)"
STAGE="$(mktemp -d)"
INPUT="$(mktemp -d)"
trap 'rm -rf "$STAGE" "$INPUT"' EXIT
# Package only immutable committed bytes; ignored local documents cannot enter.
git -C "$SRC" archive "$SOURCE_SHA" | tar -x -C "$INPUT"
SRC="$INPUT"
VER="$(tr -d '[:space:]' < "$SRC/VERSION")"
OUT="${OUT_BASE}-v${VER}.zip"
# Package layout: SC-VirusCleaner/START-HERE-GUI.bat is the only file at the top (a small
# launcher, packaging/START-HERE-GUI.bat); everything else goes into SC-VirusCleaner/files/
# in the repository's own relative layout, so the scripts find each other exactly as in the repo.
PKG="$STAGE/SC-VirusCleaner"
D="$PKG/files"
mkdir -p "$D/tools"

# Core scripts + docs (all required). Fail loudly if any are missing.
for f in sc-cleanup.ps1 preflight.ps1 collect-snapshot.ps1 diff-snapshots.ps1 \
         detect-remote-access.ps1 remove-screenconnect.ps1 install-latest.ps1 \
         Invoke-ReviewAndRemove.ps1 Invoke-GUIScanner.ps1 Get-ScannerFindings.ps1 Get-MalwarebytesDownloadDiagnostics.ps1 Invoke-AVUninstaller.ps1 Run-DetectRemoteAccess.bat START-HERE.bat \
         START-HERE-OFFLINE.bat START-HERE-ONLINE.bat START-HERE-GUI.bat OFFLINE-ONLINE-SPLIT.md \
         targets.json New-InvestigationReport.ps1 Submit-ConnectWiseReport.ps1 Write-ScannerSummary.ps1 \
         Invoke-PersistenceScan.ps1 Invoke-PersistenceInventoryWorker.ps1 Show-PersistenceReview.ps1 Persistence.Inventory.psm1 Persistence.Removal.psm1 QuarantineZip.psm1 \
         SystemRestore.psm1 \
         Repair-PowerOptions.ps1 PowerOptionsRepair.Core.psm1 PowerOptionsRepair.Windows.psm1 \
         microbin-url.txt DEPLOY.md; do
  cp "$SRC/$f" "$D/"
done
[ -f "$SRC/README.md" ] && cp "$SRC/README.md" "$D/"
[ -f "$SRC/CHANGELOG.md" ] && cp "$SRC/CHANGELOG.md" "$D/"
[ -d "$SRC/docs" ] && cp -r "$SRC/docs" "$D/docs"

# The GUI front end (START-HERE-GUI.bat): a window over the same scripts. All four files are required;
# without them the launcher stops with a clear message and START-HERE.bat is unaffected.
mkdir -p "$D/gui"
for f in Gui.Core.psm1 Start-CleanupGui.ps1 MainWindow.xaml steps.json; do
  cp "$SRC/gui/$f" "$D/gui/"
done

# Keep-awake and battery-confirmation helpers are required by START-HERE.bat.
cp "$SRC/tools/Keep-Awake.ps1" "$D/tools/"
cp "$SRC/tools/Confirm-OnBattery.ps1" "$D/tools/"
# Offline/online split: the run finder and phase marker are required by START-HERE.bat.
cp "$SRC/tools/Find-OfflineRun.ps1" "$D/tools/"
cp "$SRC/tools/Write-PhaseMarker.ps1" "$D/tools/"
# Locks the offline run folder; Find-OfflineRun.ps1 trusts only locked folders.
cp "$SRC/tools/RunRootSecurity.psm1" "$D/tools/"
# Names the Desktop copy of a report and keeps the backup copy in C:\RIT-SCC\Reports.
cp "$SRC/tools/ReportCopies.psm1" "$D/tools/"
# Lets an update keep the tools Part 1 already downloaded (install-latest, Get-ToolPack, Get-AVTools).
cp "$SRC/tools/StagedTools.psm1" "$D/tools/"

# Optional tool-pack downloader/stager scripts. Copy when present, warn when not.
missing_tools=""
for f in Get-ToolPack.ps1 Get-AVTools.ps1; do
  if [ -f "$SRC/tools/$f" ]; then
    cp "$SRC/tools/$f" "$D/tools/"
  else
    missing_tools="$missing_tools $f"
  fi
done
if [ -n "$missing_tools" ]; then
  echo "WARNING: missing from repo, not bundled:$missing_tools" >&2
  echo "         (rebuild these downloaders from official vendor URLs before" >&2
  echo "          staging the tool pack / AV scanners on a client machine)" >&2
fi

# Stamp the version into the bundle so it is self-identifying even if the
# file is renamed. Do NOT overwrite an existing VERSION (keep the repo one).
if [ ! -f "$D/VERSION" ]; then
  cp "$SRC/VERSION" "$D/VERSION"
fi

# The one file at the top of the package: it only starts files\START-HERE-GUI.bat.
cp "$SRC/packaging/START-HERE-GUI.bat" "$PKG/START-HERE-GUI.bat"

"$PYTHON" - "$OUT" "$STAGE" "$SOURCE_SHA" "$VER" <<'PY'
import sys, zipfile, os, hashlib
out, stage = sys.argv[1], sys.argv[2]
sha, version = sys.argv[3], sys.argv[4]
bundle = os.path.join(stage, 'SC-VirusCleaner')
files_dir = os.path.join(bundle, 'files')
if len(sha) != 40:
    raise SystemExit('A full source commit is required for package provenance.')
# Build info and the manifest live in files/ with everything else; the manifest lists every
# other file by its path in the package (START-HERE-GUI.bat, files/...).
with open(os.path.join(files_dir, 'BUILD-INFO.txt'), 'w', encoding='ascii', newline='\n') as f:
    f.write('SC-VirusCleaner ' + version + '\nSource commit: ' + sha + '\n')
    f.write('Owner live Windows acceptance required. See CHANGELOG.md and DEPLOY.md.\n')
members = []
for root, dirs, files in os.walk(bundle):
    dirs.sort()
    for name in sorted(files):
        p = os.path.join(root, name)
        relative = os.path.relpath(p, bundle).replace(os.sep, '/')
        with open(p, 'rb') as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        members.append((relative, digest))
with open(os.path.join(files_dir, 'SHA256SUMS.txt'), 'w', encoding='ascii', newline='\n') as f:
    for relative, digest in sorted(members):
        f.write(digest + '  ' + relative + '\n')
if os.path.exists(out):
    os.remove(out)
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
    for root, dirs, files in os.walk(stage):
        dirs.sort()
        for f in sorted(files):
            p = os.path.join(root, f)
            z.write(p, os.path.relpath(p, stage))
print('wrote', out)
PY

echo "Bundle: $(basename "$OUT")"
"$PYTHON" -c "import zipfile,sys; [print(i.filename, i.file_size) for i in zipfile.ZipFile(sys.argv[1]).infolist()]" "$OUT"
