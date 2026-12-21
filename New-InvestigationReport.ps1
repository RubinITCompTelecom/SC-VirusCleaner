<#
  New-InvestigationReport.ps1

  Turns findings.json (produced by detect-remote-access.ps1) into a single
  self-contained HTML report that a technician can hand to a client, or
  print/PDF for a file. Read-only: never touches the input JSON or anything
  else on disk except the report file it writes.

  Windows PowerShell 5.1 compatible. Pure ASCII source, no BOM.
#>

param(
    [Parameter(Mandatory=$true)][string]$FindingsJson,
    [string]$OutputPath,
    [string]$DiffPath,
    [string]$RemovalManifest,
    [string]$AVUninstall,
    [string]$ScannerSummary,
    [string]$PersistenceInventory,
    [string]$PersistenceRemoval,
    [string]$PersistenceResult,
    [string]$PowerOptionsRepair,
    [string]$KeptInstances,
    [switch]$ScannersSkipped,
    [switch]$PassThru
)

$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

function Encode-Html {
    # Escapes text so it can never be interpreted as markup. Applied to every
    # value that came from the scanned machine's JSON before it is written
    # into the report.
    param([object]$Value)
    if ($null -eq $Value) { return '' }
    $s = [string]$Value
    $s = $s.Replace('&', '&amp;')
    $s = $s.Replace('<', '&lt;')
    $s = $s.Replace('>', '&gt;')
    $s = $s.Replace('"', '&quot;')
    $s = $s.Replace("'", '&#39;')
    return $s
}

function Get-Prop {
    # Safe property getter for PSCustomObject coming out of ConvertFrom-Json.
    # Returns $Default when the property is absent OR its value is null.
    param($Obj, [string]$Name, $Default = $null)
    if ($null -eq $Obj) { return $Default }
    $names = @($Obj.PSObject.Properties.Name)
    if ($names -contains $Name) {
        $v = $Obj.$Name
        if ($null -eq $v) { return $Default }
        return $v
    }
    return $Default
}

function Get-Items {
    # Normalizes a JSON-derived value into a PowerShell array, undoing two
    # well-known PowerShell 5.1 ConvertTo-Json quirks that show up throughout
    # findings.json:
    #   - a zero-element array is written as "{}" (an empty object), and
    #   - a one-element array is written as a bare object/scalar (no []).
    # Without this, a single hit/instance/process silently disappears from
    # loops written with "foreach ($x in $value)".
    param($Value)
    if ($null -eq $Value) { return @() }
    if ($Value -is [string]) { return @($Value) }
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $props = @($Value.PSObject.Properties)
        if ($props.Count -eq 0) { return @() }
        return @($Value)
    }
    if ($Value -is [System.Array]) { return $Value }
    if ($Value -is [System.Collections.IEnumerable]) { return @($Value) }
    return @($Value)
}

function Fmt {
    # Escaped scalar text for display, with a placeholder for null/blank.
    param($Value, [string]$Empty = '-')
    if ($null -eq $Value) { return (Encode-Html $Empty) }
    $s = [string]$Value
    if ($s.Trim() -eq '') { return (Encode-Html $Empty) }
    return (Encode-Html $s)
}

function FmtBool {
    param($Value, [string]$Empty = '-')
    if ($null -eq $Value) { return (Encode-Html $Empty) }
    if ($Value -is [bool]) { if ($Value) { return 'Yes' } else { return 'No' } }
    $s = [string]$Value
    if ($s -eq 'True') { return 'Yes' }
    if ($s -eq 'False') { return 'No' }
    return (Encode-Html $s)
}

function FmtList {
    # Escaped, joined text for an array-ish value.
    param($Value, [string]$Sep = ', ', [string]$Empty = '-')
    $items = @(Get-Items $Value)
    if ($items.Count -eq 0) { return (Encode-Html $Empty) }
    $strs = New-Object System.Collections.ArrayList
    foreach ($it in $items) {
        if ($null -eq $it) { continue }
        [void]$strs.Add([string]$it)
    }
    if ($strs.Count -eq 0) { return (Encode-Html $Empty) }
    return (Encode-Html ($strs -join $Sep))
}

function Get-KvPairs {
    # Enumerates a JSON "dictionary" (an ordered hashtable serialized as an
    # object) into Name/Value pairs, skipping blank values. Safe against an
    # empty {} object.
    param($Obj)
    $out = New-Object System.Collections.ArrayList
    if ($null -eq $Obj) { return $out }
    if ($Obj -is [System.Management.Automation.PSCustomObject]) {
        foreach ($p in $Obj.PSObject.Properties) {
            if ($null -eq $p.Value) { continue }
            $s = [string]$p.Value
            if ($s.Trim() -eq '') { continue }
            [void]$out.Add([PSCustomObject]@{ Name = $p.Name; Value = $p.Value })
        }
    }
    return $out
}

function Row {
    # One <tr> for a definition-style table. Omits the row entirely when the
    # value is empty, unless -AlwaysShow is passed.
    param([string]$Label, $Value, [switch]$AlwaysShow, [string]$Empty = '-')
    $isBlank = ($null -eq $Value) -or ([string]::IsNullOrWhiteSpace([string]$Value))
    if ($isBlank -and -not $AlwaysShow) { return '' }
    $v = if ($isBlank) { Encode-Html $Empty } else { Fmt $Value }
    return "<tr><th>$(Encode-Html $Label)</th><td>$v</td></tr>`n"
}

function SessionBadgeInfo {
    param($SessionType)
    if ($null -eq $SessionType -or [string]::IsNullOrWhiteSpace([string]$SessionType)) {
        return @{ Text = 'Unknown'; Class = 'badge-unknown'; Note = 'Session type could not be determined from the launch parameters.' }
    }
    $st = ([string]$SessionType).Trim()
    if ($st -ieq 'Access') {
        return @{ Text = 'Access'; Class = 'badge-high'; Note = 'Persistent unattended access - the connection does not require someone at the keyboard to approve it. Highest-risk session type.' }
    }
    if ($st -ieq 'Support') {
        return @{ Text = 'Support'; Class = 'badge-low'; Note = 'One-time support session - normally requires the user to accept the connection.' }
    }
    if ($st -ieq 'Meeting') {
        return @{ Text = 'Meeting'; Class = 'badge-medium'; Note = 'Meeting session type.' }
    }
    return @{ Text = $st; Class = 'badge-medium'; Note = 'Non-standard session type value - review manually.' }
}

function SignatureBadgeClass {
    param($Status)
    if ($null -eq $Status -or [string]::IsNullOrWhiteSpace([string]$Status)) { return 'badge-unknown' }
    if (([string]$Status) -ieq 'Valid') { return 'badge-low' }
    return 'badge-high'
}

# ---------------------------------------------------------------------------
# Load input
# ---------------------------------------------------------------------------

if (-not (Test-Path -LiteralPath $FindingsJson)) {
    throw "Findings file not found: $FindingsJson"
}

$rawText = Get-Content -LiteralPath $FindingsJson -Raw -Encoding UTF8
try {
    $findings = $rawText | ConvertFrom-Json
} catch {
    throw "Could not parse '$FindingsJson' as JSON: $($_.Exception.Message)"
}

if (-not $OutputPath) {
    $parent = Split-Path -Path $FindingsJson -Parent
    if (-not $parent) { $parent = "." }
    $OutputPath = Join-Path $parent "report.html"
}

# Resolve relative and bare filenames in the caller's PowerShell location.
$OutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)

# ---------------------------------------------------------------------------
# Top-level fields
# ---------------------------------------------------------------------------

$computerName    = Get-Prop $findings 'ComputerName'
$osCaption       = Get-Prop $findings 'OSCaption'
$generatedUtc    = Get-Prop $findings 'GeneratedUtc'
$runAsUser       = Get-Prop $findings 'RunAsUser'
$isAdmin         = Get-Prop $findings 'IsAdmin'
$toolName        = Get-Prop $findings 'Tool'
$toolVersion     = Get-Prop $findings 'Version'
$psVersion       = Get-Prop $findings 'PSVersion'
$targetsSource   = Get-Prop $findings 'TargetsSource'
$targetsSelected = @(Get-Items (Get-Prop $findings 'TargetsSelected'))
$eventLogError   = Get-Prop $findings 'EventLogError'
$scResult        = Get-Prop $findings 'ScreenConnect'
$otherTargets    = @(Get-Items (Get-Prop $findings 'OtherTargets'))
$disguisedData   = Get-Prop $findings 'DisguisedAgents'
$disguisedFindings = @(Get-Items (Get-Prop $disguisedData 'Findings'))
$disguisedHigh   = @($disguisedFindings | Where-Object { [string](Get-Prop $_ 'Level') -eq 'High' })
$leftoverFolders = @(Get-Items (Get-Prop $findings 'LeftoverItems'))

$removalEntries = @()
$removalManifestError = $null
if ($RemovalManifest) {
    if (Test-Path -LiteralPath $RemovalManifest) {
        try {
            $manifestObject = (Get-Content -LiteralPath $RemovalManifest -Raw -Encoding UTF8) | ConvertFrom-Json
            $removalEntries = @(Get-Items (Get-Prop $manifestObject 'Entries'))
        }
        catch { $removalManifestError = $_.Exception.Message }
    } else { $removalManifestError = 'Manifest file not found.' }
}
# Outcome of removing a hidden agent (remove-screenconnect.ps1 Invoke-AgentRemoval).
$agentOutcomes = @($removalEntries | Where-Object { [string](Get-Prop $_ 'Action') -eq 'AgentRemoval' })
$agentRemoved = @($agentOutcomes | Where-Object { [string](Get-Prop $_ 'Result') -in @('Success', 'Skipped') })
$agentNotRemoved = @($agentOutcomes | Where-Object { [string](Get-Prop $_ 'Result') -eq 'Failed' })
$agentFailedSteps = @($removalEntries | Where-Object { ([string](Get-Prop $_ 'InstanceId')) -like 'agent-removal-*' -and [string](Get-Prop $_ 'Result') -eq 'Failed' -and [string](Get-Prop $_ 'Action') -ne 'AgentRemoval' })

$diffData = $null
$diffError = $null
if ($DiffPath) {
    if (Test-Path -LiteralPath $DiffPath) {
        try {
            $diffData = (Get-Content -LiteralPath $DiffPath -Raw -Encoding UTF8) | ConvertFrom-Json
            $beforeFlag = Get-Prop $diffData 'BeforeCollectionComplete'
            $afterFlag = Get-Prop $diffData 'AfterCollectionComplete'
            $verdict = [string](Get-Prop $diffData 'Verdict')
            $beforeFlagValid = $beforeFlag -is [bool] -or ($verdict -ceq 'INCOMPLETE' -and $null -eq $beforeFlag)
            $afterFlagValid = $afterFlag -is [bool] -or ($verdict -ceq 'INCOMPLETE' -and $null -eq $afterFlag)
            if (-not $beforeFlagValid -or -not $afterFlagValid -or
                $verdict -cnotin @('CLEAN','RESURRECTION','INCOMPLETE') -or
                -not $diffData.PSObject.Properties['BeforeCollectionComplete'] -or
                -not $diffData.PSObject.Properties['AfterCollectionComplete'] -or
                -not $diffData.PSObject.Properties['BeforeCollectionErrors'] -or
                -not $diffData.PSObject.Properties['AfterCollectionErrors']) {
                throw 'Diff completeness metadata is missing or invalid; this comparison cannot be verified.'
            }
            if ($verdict -cne 'RESURRECTION' -and (
                -not $beforeFlag -or -not $afterFlag -or
                @(Get-Items (Get-Prop $diffData 'BeforeCollectionErrors')).Count -gt 0 -or
                @(Get-Items (Get-Prop $diffData 'AfterCollectionErrors')).Count -gt 0)) {
                $diffData.Verdict = 'INCOMPLETE'
            }
        }
        catch { $diffError = $_.Exception.Message }
    } else { $diffError = 'Diff file not found.' }
}

$scInstances    = @()
$scParseIssues  = @()
$scHistorical   = @()
$scRawFiles     = @()
$scInstallerFiles = @()
$scReviewFindings = @()
$scActivityEvents = @()
$scProcessLineage = @()
$scScanCoverage   = @()
if ($null -ne $scResult) {
    $scInstances   = @(Get-Items (Get-Prop $scResult 'Instances'))
    $scParseIssues = @(Get-Items (Get-Prop $scResult 'ParseIssues'))
    $scHistorical  = @(Get-Items (Get-Prop $scResult 'Historical'))
    $scRawFiles    = @(Get-Items (Get-Prop $scResult 'RawFilesSaved'))
    $scInstallerFiles = @(Get-Items (Get-Prop $scResult 'InstallerFiles'))
    $scReviewFindings = @(Get-Items (Get-Prop $scResult 'ReviewFindings'))
    $scActivityEvents = @(Get-Items (Get-Prop $scResult 'ActivityEvents'))
    $scProcessLineage = @(Get-Items (Get-Prop $scResult 'ProcessLineage'))
    $scScanCoverage   = @(Get-Items (Get-Prop $scResult 'ScanCoverage'))
}

$otherHitTotal = 0
$otherProductsWithHits = 0
$otherAgentGroups = New-Object System.Collections.ArrayList
foreach ($t in $otherTargets) {
    $hits = @(Get-Items (Get-Prop $t 'Hits'))
    if ($hits.Count -gt 0) {
        $otherHitTotal += $hits.Count
        $otherProductsWithHits++
    }
    [void]$otherAgentGroups.Add([PSCustomObject]@{
        Id   = Get-Prop $t 'Id'
        Name = Get-Prop $t 'Name'
        Hits = $hits
    })
}

$reportGeneratedLocal = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")

# Persistence evidence is local-only. Escape every displayed field; commands
# and identities belong in this local report, never in the sanitized share.
$expectedPersistenceDir = Join-Path (Split-Path -Parent $OutputPath) 'persistence'
$persistenceFiles = @(
    @{ Label='Inventory'; Path=$(if ($PersistenceInventory) { $PersistenceInventory } else { Join-Path $expectedPersistenceDir 'inventory.json' }) },
    @{ Label='Removal'; Path=$(if ($PersistenceRemoval) { $PersistenceRemoval } else { Join-Path $expectedPersistenceDir 'removal.json' }) },
    @{ Label='Result'; Path=$(if ($PersistenceResult) { $PersistenceResult } else { Join-Path $expectedPersistenceDir 'result.json' }) }
)
$persistenceData = @{}
$persistenceLoadErrors = New-Object System.Collections.ArrayList
foreach ($pf in $persistenceFiles) {
    if (-not $pf.Path) { continue }
    if (-not (Test-Path -LiteralPath $pf.Path -PathType Leaf)) { [void]$persistenceLoadErrors.Add(($pf.Label + ': file not found.')); continue }
    try { $persistenceData[$pf.Label] = (Get-Content -LiteralPath $pf.Path -Raw -Encoding UTF8) | ConvertFrom-Json }
    catch { [void]$persistenceLoadErrors.Add(($pf.Label + ': could not parse JSON.')) }
}
$persistenceSectionHtml = ''
if ($true) {
    $inventoryData = $persistenceData['Inventory']
    $removalData = $persistenceData['Removal']
    $resultData = $persistenceData['Result']
    $inventoryStatus = if ($null -eq $inventoryData) { 'Missing or unavailable' } else { Get-Prop $inventoryData 'Status' 'Unknown' }
    $resultStatus = Get-Prop $resultData 'Status' 'Missing or unavailable'
    $removalStatus = Get-Prop $removalData 'Status' 'Missing or unavailable'
    if ($null -eq $removalData -and $resultData -and (Get-Prop $resultData 'RemovalStatus') -eq 'Skipped') { $removalStatus = 'Skipped (no removal manifest)' }
    $resultInventoryStatus = if ($resultData) { Get-Prop $resultData 'InventoryStatus' 'Unknown' } else { 'Missing or unavailable' }
    $resultRemovalStatus = if ($resultData) { Get-Prop $resultData 'RemovalStatus' 'Unknown' } else { 'Missing or unavailable' }
    if ($resultData -and $resultInventoryStatus -ne 'Complete') { $inventoryStatus = 'Incomplete or unknown' }
    if ($resultData -and $resultRemovalStatus -eq 'Incomplete') { $removalStatus = 'Incomplete' }
    if ($resultData -and $resultRemovalStatus -eq 'Unknown') { $removalStatus = 'Unknown' }
    if ($resultData -and $removalData -and $resultRemovalStatus -notin @('Unknown',$removalStatus)) { $removalStatus = 'Incomplete or inconsistent' }
    $sectionCoverageIncomplete = $false
    $coverageSections = Get-Prop $inventoryData 'Sections'
    if ($coverageSections -is [System.Management.Automation.PSCustomObject]) {
        foreach ($coverageSection in $coverageSections.PSObject.Properties) {
            if ((Get-Prop $coverageSection.Value 'Status' 'Unknown') -ne 'Complete' -or @(Get-Items (Get-Prop $coverageSection.Value 'Errors')).Count -gt 0) { $sectionCoverageIncomplete = $true }
        }
    } else { $sectionCoverageIncomplete = $true }
    if (@(Get-Items (Get-Prop $inventoryData 'Errors')).Count -gt 0 -or $sectionCoverageIncomplete) { $inventoryStatus = 'Incomplete' }
    if (@(Get-Items (Get-Prop $removalData 'Errors')).Count -gt 0) { $removalStatus = 'Incomplete' }
    foreach ($actionResult in (Get-Items (Get-Prop $removalData 'Actions'))) {
        if ((Get-Prop $actionResult 'Status') -notin @('Removed','Failed') -or (Get-Prop $actionResult 'Status') -eq 'Failed' -or (Get-Prop $actionResult 'Error')) { $removalStatus = 'Incomplete' }
    }
    $pStatus = $resultStatus
    $inventoryUnreadable = @($persistenceLoadErrors | Where-Object { $_ -like 'Inventory:*' }).Count -gt 0
    $resultUnreadable = @($persistenceLoadErrors | Where-Object { $_ -like 'Result:*' }).Count -gt 0
    $resultHasErrors = @(Get-Items (Get-Prop $resultData 'Errors')).Count -gt 0
    $removalMissingExpectedSkip = ($null -eq $removalData -and $resultData -and (Get-Prop $resultData 'RemovalStatus') -eq 'Skipped')
    $removalUnreadable = @($persistenceLoadErrors | Where-Object { $_ -like 'Removal:*' -and ($_ -notlike '*file not found*' -or -not $removalMissingExpectedSkip) }).Count -gt 0
    if ($resultStatus -eq 'Complete' -and ($inventoryStatus -ne 'Complete' -or $inventoryUnreadable -or $resultUnreadable -or $resultHasErrors -or $removalUnreadable -or ($removalStatus -notmatch '^(Completed|Declined|Skipped|Skipped \(no removal manifest\)|NoCandidates)$'))) { $pStatus = 'Incomplete or inconsistent evidence' }
    $pRows = ''
    foreach ($finding in (Get-Items (Get-Prop $inventoryData 'Findings'))) {
        $pRows += "<tr><td>$(Fmt (Get-Prop $finding 'Kind'))</td><td>$(Fmt (Get-Prop $finding 'Target'))</td><td>$(Fmt (Get-Prop $finding 'Command'))</td><td>$(Fmt (Get-Prop $finding 'Reason'))</td><td>$(FmtBool (Get-Prop $finding 'ReviewOnly'))</td></tr>`n"
    }
    if (-not $pRows) { $pRows = '<tr><td colspan="5">No findings were recorded. This is not a malware verdict.</td></tr>' }
    $signedRows = ''
    foreach ($skip in (Get-Items (Get-Prop (Get-Prop (Get-Prop $inventoryData 'Sections') 'StartupEntriesNotFlagged') 'Items'))) {
        $why = if ((Get-Prop $skip 'Verdict') -eq 'Missing') { 'Program no longer exists; entry does nothing' } else { 'Signed by ' + [string](Get-Prop $skip 'Signer') }
        $signedRows += "<tr><td>$(Fmt (Get-Prop $skip 'Kind'))</td><td>$(Fmt (Get-Prop $skip 'Target'))</td><td>$(Fmt (Get-Prop $skip 'Program'))</td><td>$(Fmt $why)</td></tr>`n"
    }
    $signedHtml = if ($signedRows) { "<h3>Startup entries left alone</h3><p class=`"muted`">Programs with a valid digital signature (OneDrive, Teams, Zoom and similar) and entries whose program no longer exists. Listed for the record; not offered for removal.</p><div class=`"table-scroll`"><table class=`"data-table`"><thead><tr><th>Kind</th><th>Target</th><th>Program</th><th>Why</th></tr></thead><tbody>$signedRows</tbody></table></div>" } else { '' }
    $outcomeRows = ''
    foreach ($action in (Get-Items (Get-Prop $removalData 'Actions'))) {
        $outcomeRows += "<tr><td>$(Fmt (Get-Prop $action 'Kind'))</td><td>$(Fmt (Get-Prop $action 'Target'))</td><td>$(Fmt (Get-Prop $action 'Status'))</td><td>$(Fmt (Get-Prop $action 'BackupPath'))</td><td>$(Fmt (Get-Prop $action 'Error'))</td></tr>`n"
    }
    if (-not $outcomeRows) { $outcomeRows = '<tr><td colspan="5">No removal outcomes recorded (not run, missing, or no actions).</td></tr>' }
    $errorItems = ''
    foreach ($err in (Get-Items (Get-Prop $inventoryData 'Errors'))) { $errorItems += "<li>Inventory: $(Fmt $err)</li>`n" }
    foreach ($err in (Get-Items (Get-Prop $removalData 'Errors'))) { $errorItems += "<li>Removal: $(Fmt $err)</li>`n" }
    foreach ($err in (Get-Items (Get-Prop $resultData 'Errors'))) { $errorItems += "<li>Stage: $(Fmt $err)</li>`n" }
    foreach ($err in $persistenceLoadErrors) { $errorItems += "<li>$(Fmt $err)</li>`n" }
    if (-not $errorItems) { $errorItems = '<li>No collection errors were recorded.</li>' }
    $sectionRows = ''
    $sectionsObject = Get-Prop $inventoryData 'Sections'
    if ($sectionsObject -is [System.Management.Automation.PSCustomObject]) {
        foreach ($sectionProperty in $sectionsObject.PSObject.Properties) {
            $section = $sectionProperty.Value
            $notes = @(Get-Items (Get-Prop $section 'Errors')) -join '; '
            $itemCount=@(Get-Items (Get-Prop $section 'Items')).Count
            if($sectionProperty.Name -eq 'PrivacyOmissions'){$notes=@(Get-Items (Get-Prop $section 'Items')) -join '; '}
            $sectionRows += "<tr><td>$(Fmt $sectionProperty.Name)</td><td>$(Fmt (Get-Prop $section 'Status' 'Unknown'))</td><td>$(Fmt $itemCount)</td><td>$(Fmt $notes)</td></tr>`n"
        }
    }
    if (-not $sectionRows) { $sectionRows = '<tr><td colspan="4">No section coverage details available.</td></tr>' }
    $persistenceSectionHtml = @"
<section id="persistence">
  <h2>Persistence review</h2>
  <p class="warn-line">Current-run persistence status: $(Fmt $pStatus). Inventory status: $(Fmt $inventoryStatus). Removal status: $(Fmt $removalStatus). Collection completeness is not a malware verdict. Script-host and writable-location heuristics are review leads only.</p>
  <h3>Collection errors and coverage</h3><ul>$errorItems</ul>
  <h3>Section coverage</h3><div class="table-scroll"><table class="data-table"><thead><tr><th>Section</th><th>Status</th><th>Items</th><th>Coverage note</th></tr></thead><tbody>$sectionRows</tbody></table></div>
  <h3>Findings</h3><div class="table-scroll"><table class="data-table"><thead><tr><th>Kind</th><th>Target</th><th>Command / action</th><th>Reason</th><th>Review only</th></tr></thead><tbody>$pRows</tbody></table></div>
  $signedHtml
  <h3>Removal action outcomes</h3><div class="table-scroll"><table class="data-table"><thead><tr><th>Kind</th><th>Target</th><th>Result</th><th>Backup</th><th>Error</th></tr></thead><tbody>$outcomeRows</tbody></table></div>
</section>
"@
}

# ---------------------------------------------------------------------------
# Header
# ---------------------------------------------------------------------------

$elevatedText = FmtBool $isAdmin
$elevatedClass = 'badge-low'
if ($isAdmin -is [bool] -and -not $isAdmin) { $elevatedClass = 'badge-medium' }

$headerHtml = @"
<header>
  <h1>Remote Access Investigation Report</h1>
  <table class="header-table">
    <tr><th>Computer</th><td>$(Fmt $computerName)</td><th>Operating system</th><td>$(Fmt $osCaption)</td></tr>
    <tr><th>Scan performed (UTC)</th><td>$(Fmt $generatedUtc)</td><th>Run as</th><td>$(Fmt $runAsUser)</td></tr>
    <tr><th>Elevated (admin)</th><td><span class="badge $elevatedClass">$elevatedText</span></td><th>Scan tool</th><td>$(Fmt $toolName) $(Fmt $toolVersion)</td></tr>
  </table>
  <p class="muted">Report generated $(Fmt $reportGeneratedLocal) from a point-in-time scan. Re-run the scan to confirm anything has changed.</p>
</header>
"@

# ---------------------------------------------------------------------------
# Summary banner
# ---------------------------------------------------------------------------

$scCount = @($scInstances).Count
$scCardClass = 'stat-ok'
if ($scCount -gt 0) { $scCardClass = 'stat-danger' }

$otherCardClass = 'stat-ok'
if ($otherHitTotal -gt 0) { $otherCardClass = 'stat-warn' }

$parseCardClass = 'stat-ok'
if ($scParseIssues.Count -gt 0) { $parseCardClass = 'stat-danger' }

$histCardClass = 'stat-ok'
if ($scHistorical.Count -gt 0) { $histCardClass = 'stat-warn' }

$eventLogNoteHtml = ''
if ($eventLogError) {
    $eventLogNoteHtml = "<p class='warn-line'>Service-install history (Windows Event ID 7045) was not available during this scan: $(Fmt $eventLogError) Historical entries below may be incomplete.</p>"
}

$summaryHtml = @"
<section id="summary">
  <h2>Summary</h2>
  <div class="stat-row">
    <div class="stat-card $scCardClass">
      <div class="stat-number">$scCount</div>
      <div class="stat-label">ScreenConnect instance(s) found</div>
    </div>
    <div class="stat-card $otherCardClass">
      <div class="stat-number">$otherHitTotal</div>
      <div class="stat-label">Other remote-access artifact(s) across $otherProductsWithHits product(s)</div>
    </div>
    <div class="stat-card $parseCardClass">
      <div class="stat-number">$($scParseIssues.Count)</div>
      <div class="stat-label">Parse problem(s)</div>
    </div>
    <div class="stat-card $histCardClass">
      <div class="stat-number">$($scHistorical.Count)</div>
      <div class="stat-label">Historical install event(s), agent no longer present</div>
    </div>
  </div>
  $eventLogNoteHtml
</section>
"@

# ---------------------------------------------------------------------------
# ScreenConnect instances
# ---------------------------------------------------------------------------

function Build-InstanceHtml {
    param($inst)

    $identifier = Get-Prop $inst 'Identifier'
    $key        = Get-Prop $inst 'Key'
    $title      = $identifier
    if ([string]::IsNullOrWhiteSpace([string]$title)) { $title = $key }
    if ([string]::IsNullOrWhiteSpace([string]$title)) { $title = '(unidentified instance)' }

    $relayHost = Get-Prop $inst 'RelayHost'
    $relayPort = Get-Prop $inst 'RelayPort'
    $sessionType = Get-Prop $inst 'SessionType'
    $sb = SessionBadgeInfo $sessionType

    $file = Get-Prop $inst 'File'
    $sigStatus = $null
    $signerSubject = $null
    if ($null -ne $file) {
        $sigStatus = Get-Prop $file 'SignatureStatus'
        $signerSubject = Get-Prop $file 'SignerSubject'
    }
    $sigClass = SignatureBadgeClass $sigStatus
    $sigText = Fmt $sigStatus 'Not captured'

    $installDirCreated = Get-Prop $inst 'InstallDirCreatedUtc'

    $renamedHtml = ''
    if ((Get-Prop $inst 'Renamed') -eq $true) {
        $renamedHtml = "<div class='relay-box relay-missing'><div class='relay-label'>RENAMED COPY</div><div class='relay-value'>Found only by its ScreenConnect launch string</div><div class='relay-sub'>The service, folder or files do not carry the ScreenConnect name, so it was found by the launch string it is started with (session type, relay host, session ID). A renamed copy is a strong sign of an intruder. Automatic removal does not take it: stop and delete the service, end the process and quarantine the executable by hand (paths below).</div></div>"
    }

    # Known-campaign warnings (detector: Get-ScInstanceWarnings). High = a
    # published indicator matched; Review = worth a look, not proof.
    $warningsHtml = ''
    foreach ($wn in @(Get-Items (Get-Prop $inst 'Warnings'))) {
        $lvl = [string](Get-Prop $wn 'Level')
        $label = if ((Get-Prop $wn 'Code') -eq 'TamperedBinary') { 'SIGNATURE HASH MISMATCH' } elseif ($lvl -eq 'High') { 'KNOWN CAMPAIGN INDICATOR' } else { 'CHECK THIS' }
        $cls = if ($lvl -eq 'High') { 'relay-missing' } else { 'relay-present' }
        $warningsHtml += "<div class='relay-box $cls'><div class='relay-label'>$label</div><div class='relay-sub'>$(Fmt (Get-Prop $wn 'Text'))</div></div>"
    }

    $relayHtml = ''
    if ([string]::IsNullOrWhiteSpace([string]$relayHost)) {
        $relayHtml = "<div class='relay-box relay-missing'><div class='relay-label'>RELAY HOST</div><div class='relay-value'>NOT DETERMINED</div><div class='relay-sub'>The tool could not extract a relay host for this instance (see Parse problems below, or the raw evidence files). Treat this instance as unverified until the relay host is confirmed manually - this is the field that separates an authorized install from an attacker's.</div></div>"
    } else {
        $portSuffix = ''
        if (-not [string]::IsNullOrWhiteSpace([string]$relayPort)) { $portSuffix = ":$(Fmt $relayPort)" }
        $relayHtml = "<div class='relay-box relay-present'><div class='relay-label'>RELAY HOST</div><div class='relay-value'>$(Fmt $relayHost)$portSuffix</div><div class='relay-sub'>Confirm this host is the client's own authorized ScreenConnect/ConnectWise server. If it is not one your organization or the client's IT provider controls, this instance is unauthorized.</div></div>"
    }

    $sessionRow = "<div class='key-fact'><span class='key-fact-label'>Session type</span><span class='badge $($sb.Class)'>$(Encode-Html $sb.Text)</span><span class='key-fact-note'>$(Encode-Html $sb.Note)</span></div>"
    $installRow = "<div class='key-fact'><span class='key-fact-label'>Install directory created (UTC)</span><span>$(Fmt $installDirCreated)</span></div>"
    $sigRow = "<div class='key-fact'><span class='key-fact-label'>File signature</span><span class='badge $sigClass'>$sigText</span><span class='key-fact-note'>$(Fmt $signerSubject '')</span></div>"

    # --- identity / install details table ---
    $detailRows = ''
    $detailRows += Row 'Identifier' $identifier
    $detailRows += Row 'Relay port' $relayPort
    $detailRows += Row 'Role' (Get-Prop $inst 'Role')
    $detailRows += Row 'Session id' (Get-Prop $inst 'SessionId')
    $detailRows += Row 'Server key fingerprint' (Get-Prop $inst 'ServerKeyFingerprint')
    $detailRows += Row 'Launch-parameter source' (Get-Prop $inst 'ParamBlobSource')
    $detailRows += Row 'Install directory' (Get-Prop $inst 'InstallDir')
    $detailRows += Row 'Found via' (FmtList (Get-Prop $inst 'Sources'))
    $detailRows += Row 'Uninstall entry name' (Get-Prop $inst 'UninstallDisplayName')
    $detailRows += Row 'Publisher' (Get-Prop $inst 'Publisher')
    $detailRows += Row 'Version' (Get-Prop $inst 'DisplayVersion')
    $detailRows += Row 'Install date (registry)' (Get-Prop $inst 'InstallDate')
    $detailRows += Row 'Uninstall command' (Get-Prop $inst 'UninstallString')

    $detailHtml = ''
    if ($detailRows -ne '') {
        $detailHtml = "<h4>Install details</h4><table class='fact-table'>$detailRows</table>"
    }

    # --- service details ---
    $svcRows = ''
    $svcRows += Row 'Service name' (Get-Prop $inst 'ServiceName')
    $svcRows += Row 'Display name' (Get-Prop $inst 'ServiceDisplayName')
    $svcRows += Row 'State' (Get-Prop $inst 'ServiceState')
    $svcRows += Row 'Start mode' (Get-Prop $inst 'ServiceStartMode')
    $svcRows += Row 'Log on as' (Get-Prop $inst 'ServiceAccount')
    $svcRows += Row 'Image path' (Get-Prop $inst 'ServiceImagePath')
    $svcHtml = ''
    if ($svcRows -ne '') {
        $svcHtml = "<h4>Service</h4><table class='fact-table'>$svcRows</table>"
    }

    # --- file details ---
    $fileHtml = ''
    if ($null -ne $file) {
        $fileRows = ''
        $fileRows += Row 'Main executable' (Get-Prop $file 'Path')
        $fileRows += Row 'File version' (Get-Prop $file 'FileVersion')
        $fileRows += Row 'Product name' (Get-Prop $file 'ProductName')
        $fileRows += Row 'Company name' (Get-Prop $file 'CompanyName')
        $fileRows += Row 'Signer' (Get-Prop $file 'SignerSubject')
        $details = Get-Prop $inst 'SignatureDetails'
        $fileRows += Row 'Certificate thumbprint' (Get-Prop $details 'SignerThumbprint')
        $fileRows += Row 'Certificate issuer' (Get-Prop $details 'SignerIssuer')
        $fileRows += Row 'Certificate valid from (UTC)' (Get-Prop $details 'SignerNotBeforeUtc')
        $fileRows += Row 'Certificate valid until (UTC)' (Get-Prop $details 'SignerNotAfterUtc')
        $fileRows += Row 'Signature details' (Get-Prop $details 'SignatureStatusMessage')
        $fileRows += Row 'SHA-256' (Get-Prop $file 'Sha256')
        $fileRows += Row 'Created (UTC)' (Get-Prop $file 'CreatedUtc')
        $fileRows += Row 'Modified (UTC)' (Get-Prop $file 'ModifiedUtc')
        if ($fileRows -ne '') {
            $fileHtml = "<h4>File details</h4><table class='fact-table'>$fileRows</table>"
        }
    }

    # --- custom properties ---
    $customHtml = ''
    $customPairs = @(Get-KvPairs (Get-Prop $inst 'CustomProperties'))
    if ($customPairs.Count -gt 0) {
        $rows = ''
        foreach ($p in $customPairs) { $rows += "<tr><th>$(Fmt $p.Name)</th><td>$(Fmt $p.Value)</td></tr>`n" }
        $customHtml = "<h4>Custom properties (set by whoever deployed this install)</h4><table class='fact-table'>$rows</table>"
    }

    # --- unknown / unmapped parameters ---
    $unknownHtml = ''
    $unknownPairs = @(Get-KvPairs (Get-Prop $inst 'UnknownParams'))
    if ($unknownPairs.Count -gt 0) {
        $rows = ''
        foreach ($p in $unknownPairs) { $rows += "<tr><th>$(Fmt $p.Name)</th><td>$(Fmt $p.Value)</td></tr>`n" }
        $unknownHtml = "<h4>Unrecognized launch parameters</h4><p class='muted'>These keys were found in the launch string but are not understood by this version of the tool. They do not affect the fields above, but review the raw evidence files if anything here looks unusual.</p><table class='fact-table'>$rows</table>"
    }

    # --- processes ---
    $procHtml = ''
    $procs = @(Get-Items (Get-Prop $inst 'Processes'))
    if ($procs.Count -gt 0) {
        $rows = ''
        foreach ($p in $procs) {
            $rows += "<tr><td>$(Fmt (Get-Prop $p 'ProcessId'))</td><td>$(Fmt (Get-Prop $p 'ParentProcessId'))</td><td>$(Fmt (Get-Prop $p 'Name'))</td><td>$(Fmt (Get-Prop $p 'ExecutablePath'))</td><td>$(Fmt (Get-Prop $p 'StartedUtc'))</td></tr>`n"
        }
        $procHtml = "<h4>Running processes at scan time</h4><div class='table-scroll'><table class='data-table'><thead><tr><th>PID</th><th>PPID</th><th>Name</th><th>Path</th><th>Started (UTC)</th></tr></thead><tbody>$rows</tbody></table></div>"
    }

    # --- connections ---
    $connHtml = ''
    $conns = @(Get-Items (Get-Prop $inst 'Connections'))
    if ($conns.Count -gt 0) {
        $rows = ''
        foreach ($c in $conns) {
            $local = "$(Fmt (Get-Prop $c 'LocalAddress'))`:$(Fmt (Get-Prop $c 'LocalPort'))"
            $remote = "$(Fmt (Get-Prop $c 'RemoteAddress'))`:$(Fmt (Get-Prop $c 'RemotePort'))"
            $rows += "<tr><td>$local</td><td>$remote</td><td>$(Fmt (Get-Prop $c 'State'))</td></tr>`n"
        }
        $connHtml = "<h4>Network connections at scan time</h4><div class='table-scroll'><table class='data-table'><thead><tr><th>Local</th><th>Remote</th><th>State</th></tr></thead><tbody>$rows</tbody></table></div>"
    }

    # --- related service-install events ---
    $evtHtml = ''
    $evts = @(Get-Items (Get-Prop $inst 'ServiceInstallEvents'))
    if ($evts.Count -gt 0) {
        $rows = ''
        foreach ($e in $evts) {
            $rows += "<tr><td>$(Fmt (Get-Prop $e 'TimeUtc'))</td><td>$(Fmt (Get-Prop $e 'Message'))</td></tr>`n"
        }
        $evtHtml = "<h4>Related service-install events</h4><div class='table-scroll'><table class='data-table'><thead><tr><th>Time (UTC)</th><th>Message</th></tr></thead><tbody>$rows</tbody></table></div>"
    }

    # --- config files captured ---
    $cfgHtml = ''
    $cfgs = @(Get-Items (Get-Prop $inst 'ConfigFiles'))
    if ($cfgs.Count -gt 0) {
        $rows = ''
        foreach ($c in $cfgs) {
            $rows += "<tr><td>$(Fmt (Get-Prop $c 'Name'))</td><td>$(Fmt (Get-Prop $c 'Path'))</td><td>$(Fmt (Get-Prop $c 'ModifiedUtc'))</td></tr>`n"
        }
        $cfgHtml = "<h4>Config files captured (verbatim copies saved to the raw evidence folder)</h4><div class='table-scroll'><table class='data-table'><thead><tr><th>Name</th><th>Path</th><th>Modified (UTC)</th></tr></thead><tbody>$rows</tbody></table></div>"
    }

    $cardHtml = @"
<div class="instance-card">
  <h3>Instance: $(Fmt $title)</h3>
  $warningsHtml
  $renamedHtml
  $relayHtml
  <div class="key-facts">
    $sessionRow
    $installRow
    $sigRow
  </div>
  $detailHtml
  $svcHtml
  $fileHtml
  $customHtml
  $unknownHtml
  $procHtml
  $connHtml
  $evtHtml
  $cfgHtml
</div>
"@
    return $cardHtml
}

$scSectionHtml = ''
$failedCoverage = @($scScanCoverage | Where-Object { [string](Get-Prop $_ 'Status') -in @('Unavailable', 'Failed') })
if ($null -eq $scResult) {
    $scSectionHtml = "<section id='screenconnect'><h2>ScreenConnect instances</h2><p class='muted'>ScreenConnect was not included as a scan target in this run (see Targets scanned in the Environment section).</p></section>"
} elseif ($scCount -eq 0) {
    if ($scReviewFindings.Count -gt 0 -or $failedCoverage.Count -gt 0) {
        $noteParts = @()
        if ($scReviewFindings.Count -gt 0) { $noteParts += "$($scReviewFindings.Count) review-only finding(s) require manual inspection below" }
        if ($failedCoverage.Count -gt 0) { $noteParts += "$($failedCoverage.Count) collector(s) could not be read (see Detection scan coverage)" }
        $scSectionHtml = "<section id='screenconnect'><h2>ScreenConnect instances</h2><p class='warn-line'>No standard ScreenConnect instance was detected, but " + (Fmt ($noteParts -join ' and ')) + ".</p></section>"
    } else {
        $scSectionHtml = "<section id='screenconnect'><h2>ScreenConnect instances</h2><p class='ok-line'>None found. No ScreenConnect / ConnectWise Control service, process, install directory, or uninstall entry was detected on this machine.</p></section>"
    }
} else {
    $cards = ''
    # Instances the technician marked legitimate in select mode (kept-instances.json): shown, but labelled KEPT.
    $keptKeys = @{}
    if ($KeptInstances -and (Test-Path -LiteralPath $KeptInstances)) {
        try {
            $keptDoc = (Get-Content -LiteralPath $KeptInstances -Raw -Encoding UTF8) | ConvertFrom-Json
            foreach ($ki in @(Get-Items (Get-Prop $keptDoc 'Kept'))) {
                $kid = Get-Prop $ki 'Identifier'
                if (-not $kid) { $kid = Get-Prop $ki 'Key' }
                if ($kid) { $keptKeys[[string]$kid] = $true }
            }
        } catch { }
    }
    $keptShown = 0
    foreach ($inst in $scInstances) {
        $iid = Get-Prop $inst 'Identifier'
        if (-not $iid) { $iid = Get-Prop $inst 'Key' }
        if ($iid -and $keptKeys.ContainsKey([string]$iid)) {
            $keptShown++
            $cards += "<p class='warn-line'><strong>KEPT:</strong> the technician marked this instance as legitimate and left it installed. It was not removed or modified.</p>"
        }
        $cards += (Build-InstanceHtml $inst)
    }
    $keptNote = ''
    if ($keptShown -gt 0) { $keptNote = " - $keptShown kept as legitimate" }
    $scSectionHtml = "<section id='screenconnect'><h2>ScreenConnect instances ($scCount$keptNote)</h2>$cards</section>"
}

# ScreenConnect installer files left in user folders (Downloads, Desktop,
# Documents, Temp). Removal moves them to quarantine with the instances.
if ($scInstallerFiles.Count -gt 0) {
    # Installer files the technician chose to leave in place (kept-instances.json LeftInstallerFiles).
    $leftPaths = @{}
    if ($KeptInstances -and (Test-Path -LiteralPath $KeptInstances)) {
        try {
            $leftDoc = (Get-Content -LiteralPath $KeptInstances -Raw -Encoding UTF8) | ConvertFrom-Json
            foreach ($lf in @(Get-Items (Get-Prop $leftDoc 'LeftInstallerFiles'))) {
                $lp = [string](Get-Prop $lf 'Path')
                if ($lp) { $leftPaths[$lp.ToLowerInvariant()] = $true }
            }
        } catch { }
    }
    $leftShown = 0
    $rows = ''
    foreach ($f in $scInstallerFiles) {
        $sig = [string](Get-Prop $f 'SignatureStatus')
        $signer = Get-Prop $f 'SignerSubject'
        if ($signer) { $sig += ' (' + $signer + ')' }
        $fp = [string](Get-Prop $f 'Path')
        $leftTag = ''
        if ($fp -and $leftPaths.ContainsKey($fp.ToLowerInvariant())) {
            $leftShown++
            $leftTag = "<br><strong class='warn-line'>LEFT IN PLACE by the technician (not quarantined)</strong>"
        }
        $hostUrl = [string](Get-Prop $f 'HostUrl')
        $urlTag = if ($hostUrl) { "<br><span class='muted'>Download URL: $(Fmt $hostUrl)</span>" } else { '' }
        $relay = [string](Get-Prop $f 'EmbeddedRelayHost')
        if ($relay -and (Get-Prop $f 'EmbeddedPort')) { $relay += ':' + (Get-Prop $f 'EmbeddedPort') }
        $rows += "<tr><td class='mono'>$(Fmt (Get-Prop $f 'Path'))$urlTag$leftTag</td><td>$(Fmt (Get-Prop $f 'Owner'))</td><td>$(Fmt (Get-Prop $f 'MatchedBy'))</td><td>$(Fmt $relay)</td><td>$(Fmt $sig)</td><td>$(Fmt (Get-Prop $f 'ModifiedUtc'))</td><td class='mono'>$(Fmt (Get-Prop $f 'Sha256'))</td></tr>`n"
    }
    $scSectionHtml += @"
<section id='screenconnect-installers'><h2>ScreenConnect installer files in user folders ($($scInstallerFiles.Count)$(if ($leftShown -gt 0) { ' - ' + $leftShown + ' left in place' }))</h2>
<p class='muted'>Installer or client files found in Downloads, Desktop, Documents or Temp. An approved removal moves them to quarantine (never deleted); see the removal manifest for what happened to each.</p>
<div class="table-scroll">
<table class="data-table">
  <thead><tr><th>Path</th><th>User</th><th>Found by</th><th>Installer or download relay</th><th>Signature</th><th>Modified (UTC)</th><th>SHA256</th></tr></thead>
  <tbody>$rows</tbody>
</table>
</div>
</section>
"@
}

if ($scReviewFindings.Count -gt 0) {
    $rfRows = ''
    foreach ($rf in $scReviewFindings) {
        $matched = (@(Get-Items (Get-Prop $rf 'MatchedBy')) -join ', ')
        $rfRows += "<tr><td>$(Fmt (Get-Prop $rf 'Kind'))</td><td>$(Fmt (Get-Prop $rf 'Source'))</td><td class='mono'>$(Fmt (Get-Prop $rf 'Identity'))</td><td class='mono'>$(Fmt (Get-Prop $rf 'Path'))</td><td>$(Fmt $matched)</td><td>$(Fmt (Get-Prop $rf 'Reason'))</td></tr>`n"
    }
    $scSectionHtml += @"
<section id='screenconnect-review'><h2>Review-only ScreenConnect findings ($($scReviewFindings.Count))</h2>
<p class='muted'>Additional evidence collected for technician review (binary metadata, ClickOnce/Support clients, persistence/uninstall references, cloud-only placeholders, or registry-only services). Never auto-removed.</p>
<div class="table-scroll">
<table class="data-table">
  <thead><tr><th>Kind</th><th>Source</th><th>Identity</th><th>Path / Target</th><th>Matched by</th><th>Reason</th></tr></thead>
  <tbody>$rfRows</tbody>
</table>
</div>
</section>
"@
}

$sessionFiles = @(Get-Items (Get-Prop (Get-Prop $scResult 'SessionEvidence') 'Files'))
$sessionPaths = @{}
$sessionNames = @{}
if ($sessionFiles.Count) {
    $fileRows = foreach ($file in $sessionFiles) {
        $sessionPath = ([string](Get-Prop $file 'Path')).Replace('/', '\')
        if ($sessionPath -and -not $sessionPaths.ContainsKey($sessionPath)) {
            $sessionPaths[$sessionPath] = $true
            $leaf = ($sessionPath -split '\\')[-1]
            $sessionNames[$leaf] = 1 + [int]$sessionNames[$leaf]
        }
        "<tr><td>$(Fmt (Get-Prop $file 'Path'))</td><td>$(Fmt (Get-Prop $file 'SizeBytes'))</td><td>$(Fmt (Get-Prop $file 'CreatedUtc'))</td><td>$(Fmt (Get-Prop $file 'ModifiedUtc'))</td><td>$(Fmt (Get-Prop $file 'Sha256'))</td><td>$(Fmt (Get-Prop $file 'ScriptStringMatch'))</td></tr>"
    }
    $scSectionHtml += @"
<section id='screenconnect-session-files'><h2>ScreenConnect session files</h2>
<p>Local review only. A file in a session directory does not establish who ran or transferred it.</p>
<div class="table-scroll"><table class="data-table">
<thead><tr><th>Path</th><th>Bytes</th><th>Created (UTC)</th><th>Modified (UTC)</th><th>SHA256</th><th>Campaign text match</th></tr></thead>
<tbody>$($fileRows -join '')</tbody></table></div></section>
"@
}

if ($scActivityEvents.Count -gt 0) {
    $aeRows = ''
    $aeShown = @($scActivityEvents | Select-Object -First 100)
    foreach ($ae in $aeShown) {
        $action = Get-Prop $ae 'SessionAction' (Get-Prop $ae 'Activity')
        $user = Get-Prop $ae 'SessionUser'
        $detail = Fmt (Get-Prop $ae 'Detail')
        if ($user) { $detail += "<br>Session user: $(Fmt $user)" }
        foreach ($transfer in @(Get-Items (Get-Prop $ae 'TransferredFiles'))) {
            if ([string]::IsNullOrWhiteSpace($transfer)) { continue }
            # Compare only collected metadata. Never open a path supplied by an event.
            $targetPath = ([string]$transfer).Replace('/', '\')
            $matchesOnDisk = [int]$sessionNames[$targetPath]
            $note = if (-not $sessionPaths.Count) { 'no session files collected' }
                    elseif ($sessionPaths.ContainsKey($targetPath)) { 'same path on disk' }
                    elseif ($matchesOnDisk -eq 1) { 'same name on disk' }
                    elseif ($matchesOnDisk -gt 1) { "$matchesOnDisk same-name files on disk" }
                    else { 'no match in collected files' }
            $detail += "<br>Transfer: $(Fmt $transfer) ($note)"
        }
        $aeRows += "<tr><td>$(Fmt (Get-Prop $ae 'TimeUtc'))</td><td>$(Fmt (Get-Prop $ae 'LogName'))</td><td>$(Fmt (Get-Prop $ae 'EventId'))</td><td>$(Fmt $action)</td><td>$detail</td></tr>`n"
    }
    $aeCapNote = if ($scActivityEvents.Count -gt $aeShown.Count) { " Showing the newest $($aeShown.Count) of $($scActivityEvents.Count) events; see findings.json for the full list." } else { '' }
    $scSectionHtml += @"
<section id='screenconnect-activity'><h2>ScreenConnect activity events ($($scActivityEvents.Count))</h2>
<p class='muted'>Client Application log events and related service/MSI/PowerShell activity.$aeCapNote</p>
<div class="table-scroll">
<table class="data-table">
  <thead><tr><th>Time (UTC)</th><th>Log</th><th>Event ID</th><th>Activity</th><th>Detail</th></tr></thead>
  <tbody>$aeRows</tbody>
</table>
</div>
</section>
"@
}

$clickChildren = @($scProcessLineage | Where-Object { (Get-Prop $_ 'RootSource') -eq 'ClickOnceHost' })
$scProcessLineage = @($scProcessLineage | Where-Object { (Get-Prop $_ 'RootSource') -ne 'ClickOnceHost' })
foreach ($sharedHost in $false,$true) {
    if ($sharedHost) {
        $rows = $clickChildren
        $sectionId = 'clickonce-lineage'
        $heading = 'Unconfirmed ClickOnce activity'
        $description = 'The ClickOnce host can run unrelated applications. These processes cannot be attributed to ScreenConnect.'
    } else {
        $rows = $scProcessLineage
        $sectionId = 'screenconnect-lineage'
        $heading = 'What was done through it'
        $description = 'Child processes under matched ScreenConnect processes at scan time.'
    }
    if (-not $rows.Count) { continue }
    $plRows = ''
    foreach ($pl in $rows) {
        $depthVal = Get-Prop $pl 'Depth'
        $levelLabel = if ($null -ne $depthVal -and [string]$depthVal -ne '') { 'L' + [string]$depthVal } else { '-' }
        $isShellVal = Get-Prop $pl 'IsShellOrScriptHost'
        $flagCell = if ($isShellVal -eq $true -or [string]$isShellVal -eq 'True') {
            "<span class='badge badge-medium'>Shell / script host</span>"
        } else {
            '-'
        }
        $procName = [string](Get-Prop $pl 'Name')
        $procId   = Get-Prop $pl 'ProcessId'
        $procCell = if ($procId) { (Fmt $procName) + " <span class='muted'>(PID $(Fmt $procId))</span>" } else { Fmt $procName }

        $parentName = [string](Get-Prop $pl 'ParentName')
        $parentId   = Get-Prop $pl 'ParentProcessId'
        $instKey    = [string](Get-Prop $pl 'InstanceKey')
        $parentCell = if ($parentId) { (Fmt $parentName) + " <span class='muted'>(PID $(Fmt $parentId))</span>" } else { Fmt $parentName }
        if ($instKey -and -not $sharedHost) { $parentCell += "<br><span class='muted'>Instance: $(Fmt $instKey)</span>" }

        $plRows += "<tr><td>$(Fmt $levelLabel)</td><td>$flagCell</td><td class='mono'>$procCell</td><td class='mono'>$parentCell</td><td>$(Fmt (Get-Prop $pl 'StartedUtc'))</td><td class='mono'>$(Fmt (Get-Prop $pl 'CommandLine'))</td><td class='mono'>$(Fmt (Get-Prop $pl 'ExecutablePath'))</td></tr>`n"
    }
    $scSectionHtml += @"
<section id='$sectionId'><h2>$heading</h2>
<h3>Running child processes ($($rows.Count))</h3>
<p class='muted'>$description Point-in-time view, up to 3 levels deep. Commands that finished before the scan are not shown here. Local report only - excluded from shared copies.</p>
<div class="table-scroll">
<table class="data-table">
  <thead><tr><th>Level</th><th>Flag</th><th>Process</th><th>Parent / Instance</th><th>Started (UTC)</th><th>Command line</th><th>Path</th></tr></thead>
  <tbody>$plRows</tbody>
</table>
</div>
</section>
"@
}

if ($scScanCoverage.Count -gt 0) {
    $covRows = ''
    foreach ($cov in $scScanCoverage) {
        $oldest = [string](Get-Prop $cov 'OldestEventReadUtc')
        $newest = [string](Get-Prop $cov 'NewestEventReadUtc')
        $range = if ($oldest -or $newest) { "$oldest to $newest" } else { '' }
        $readCount = Get-Prop $cov 'ItemsRead'
        if ($null -eq $readCount) { $readCount = Get-Prop $cov 'EventsRead' }
        $note = [string](Get-Prop $cov 'Error')
        $unparsed = Get-Prop $cov 'UnparsedSessionEvents'
        if ($unparsed) { $note = "$note Session events without verified details: $unparsed. Activity labels are keyword hints.".Trim() }
        $covRows += "<tr><td>$(Fmt (Get-Prop $cov 'Collector'))</td><td>$(Fmt (Get-Prop $cov 'Status'))</td><td>$(Fmt $readCount)</td><td>$(Fmt (Get-Prop $cov 'Truncated'))</td><td>$(Fmt $range)</td><td>$(Fmt $note)</td></tr>`n"
    }
    $scSectionHtml += @"
<section id='screenconnect-coverage'><h2>Detection scan coverage</h2>
<p class='muted'>Shows how far back each event log was read and whether any collector was capped, skipped, or unavailable.</p>
<div class="table-scroll">
<table class="data-table">
  <thead><tr><th>Collector</th><th>Status</th><th>Items / Events read</th><th>Truncated</th><th>Time window (UTC)</th><th>Error / Note</th></tr></thead>
  <tbody>$covRows</tbody>
</table>
</div>
</section>
"@
}

# ---------------------------------------------------------------------------
# Other remote-access agents
# ---------------------------------------------------------------------------

$otherSectionHtml = ''
$groupsWithHits = @($otherAgentGroups | Where-Object { $_.Hits.Count -gt 0 })
if ($groupsWithHits.Count -eq 0) {
    $otherSectionHtml = "<section id='other-agents'><h2>Other remote-access agents</h2><p class='ok-line'>None found among the products this scan checked for.</p></section>"
} else {
    $groupsHtml = ''
    foreach ($g in $groupsWithHits) {
        $rows = ''
        foreach ($h in $g.Hits) {
            $rows += "<tr><td>$(Fmt (Get-Prop $h 'Kind'))</td><td>$(Fmt (Get-Prop $h 'Name'))</td><td>$(Fmt (Get-Prop $h 'Detail'))</td><td>$(Fmt (Get-Prop $h 'Path'))</td><td>$(Fmt (Get-Prop $h 'State'))</td><td>$(Fmt (Get-Prop $h 'StartMode'))</td></tr>`n"
        }
        $groupsHtml += @"
<div class="agent-card">
  <h3>$(Fmt $g.Name) <span class="count-badge">$($g.Hits.Count) artifact(s)</span></h3>
  <div class="table-scroll">
  <table class="data-table">
    <thead><tr><th>Kind</th><th>Name</th><th>Detail</th><th>Path</th><th>State</th><th>Start mode</th></tr></thead>
    <tbody>$rows</tbody>
  </table>
  </div>
</div>
"@
    }
    $otherSectionHtml = "<section id='other-agents'><h2>Other remote-access agents</h2>$groupsHtml</section>"
}

# ---------------------------------------------------------------------------
# Installed-AV uninstall (Stage 6) - attended results
# ---------------------------------------------------------------------------
$avUninstallSectionHtml = ''
if ($AVUninstall) {
    $avData = $null
    $avError = $null
    if (Test-Path -LiteralPath $AVUninstall) {
        try { $avData = (Get-Content -LiteralPath $AVUninstall -Raw -Encoding UTF8) | ConvertFrom-Json }
        catch { $avError = $_.Exception.Message }
    } else { $avError = "results file not found: $AVUninstall" }

    $rows = ''
    if ($avData -and $avData.Results) {
        foreach ($r in $avData.Results) {
            $name  = Get-Prop $r 'DisplayName'
            $status = Get-Prop $r 'Status'
            $opened = Get-Prop $r 'OpenedAt'
            $closed = Get-Prop $r 'ClosedAt'
            $cmd = Get-Prop $r 'UninstallString'
            $left = Get-Prop $r 'LeftoversMoved'
            $leftCell = ''
            if ($left) { $leftCell = "$left item(s) quarantined" }
            $rows += "<tr><td>$(Fmt $name)</td><td>$(Fmt $status)</td><td>$(Fmt $opened)</td><td>$(Fmt $closed)</td><td class='mono'>$(Fmt $cmd)</td><td>$(Fmt $leftCell)</td></tr>`n"
        }
    }
    if (-not $rows) {
        if ($avError) {
            $rows = "<tr><td colspan='6'>Could not load AV-uninstall results: $(Fmt $avError)</td></tr>"
        } else {
            $rows = '<tr><td colspan="6">No installed third-party AV was detected (or the step was skipped).</td></tr>'
        }
    }
    $qRoot = Get-Prop $avData 'QuarantineRoot'
    $qNote = ''
    if ($qRoot) { $qNote = " <span class='muted'>Leftover shortcuts/folders were moved (not deleted) to <code>$(Fmt $qRoot)</code>.</span>" }
    $avNote = if ($avError) { "<p class='warn-line'>$(Fmt $avError)</p>" } else { "<p class='muted'>Uninstallers were opened for the technician to drive (attended). Source: $(Fmt $AVUninstall)</p>$qNote" }
    $avUninstallSectionHtml = @"
<section id="av-uninstall">
  <h2>Installed antivirus / security products uninstalled</h2>
  $avNote
  <div class="table-scroll"><table class="data-table"><thead><tr><th>Product</th><th>Status</th><th>Opened (local time)</th><th>Closed (local time)</th><th>Uninstall command</th><th>Leftovers</th></tr></thead><tbody>$rows</tbody></table></div>
  <p class="muted">These products were opened for attended removal. Confirm each was fully uninstalled before leaving the site; a machine should not be left without working AV unless a replacement is being deployed.</p>
</section>
"@
}

# ---------------------------------------------------------------------------
# Scanner status (Stage 5) - attended GUI scans. docs/06 rules 9-10: a skipped
# or failed scanner must appear as such in the report, and a skipped scanner
# run must never look like a clean malware verdict.
# ---------------------------------------------------------------------------
$scannerSectionHtml = ''
if ($ScannerSummary -or $ScannersSkipped) {
    if ($ScannersSkipped -and -not $ScannerSummary) {
        $scannerSectionHtml = @"
<section id="scanners">
  <h2>Antivirus / malware scanners</h2>
  <p class="warn-line">Scanners were SKIPPED for this run (no scanner output exists). This report makes no malware finding of any kind - neither "malware found" nor "clean".</p>
</section>
"@
    } else {
        $scannerData = $null
        $scannerError = $null
        if (Test-Path -LiteralPath $ScannerSummary) {
            try { $scannerData = (Get-Content -LiteralPath $ScannerSummary -Raw -Encoding UTF8) | ConvertFrom-Json }
            catch { $scannerError = $_.Exception.Message }
        } else { $scannerError = "results file not found: $ScannerSummary" }

        $rows = ''
        $scannerWarnings = ''
        $findingsDisplay = ''
        foreach ($s in @($scannerData)) {
            if ($null -eq $s) { continue }

            # Load per-scanner findings (threats detected) if available.
            $scannerFindings = $null
            $fPath = [string](Get-Prop $s 'FindingsPath')
            if ($fPath -and (Test-Path -LiteralPath $fPath)) {
                try { $scannerFindings = (Get-Content -LiteralPath $fPath -Raw -Encoding UTF8) | ConvertFrom-Json } catch { }
            }
            if (-not $scannerFindings) {
                $fObj = Get-Prop $s 'Findings'
                if ($fObj) { $scannerFindings = $fObj }
            }

            $scannerName = [string](Get-Prop $s 'Scanner')
            if (-not $scannerName) { $scannerName = [string](Get-Prop $s 'Tool') }
            $scannerExitCode = Get-Prop $s 'ExitCode'
            if ($null -eq $scannerExitCode) { $scannerExitCode = Get-Prop $s 'ProcessExitCode' }
            $findingsSummaryCell = ''
            if ($scannerFindings) {
                $findingsError = [string](Get-Prop $scannerFindings 'Error')
                $notParseable = [string](Get-Prop $scannerFindings 'NotParseable')
                if (-not [string]::IsNullOrWhiteSpace($findingsError) -or $notParseable -match '(?i)^(true|1|yes)$') {
                    $findingsSummaryCell = '<span class="muted">Results not available</span>'
                } else {
                    $threatCount = [int](Get-Prop $scannerFindings 'ThreatCount')
                    if ($threatCount -gt 0) {
                        $findingsSummaryCell = '<span class="stat-danger">' + $threatCount + ' threat(s) detected</span>'
                    } else {
                        $findingsSummaryCell = '<span class="stat-ok">Clean</span>'
                    }
                }
            }

            $rows += "<tr><td>$(Fmt $scannerName)</td><td>$(Fmt (Get-Prop $s 'Tool'))</td><td>$(Fmt (Get-Prop $s 'Status'))</td><td>$(Fmt $scannerExitCode)</td><td>$findingsSummaryCell</td></tr>`n"
            $filterSuspected = [string](Get-Prop $s 'FilterSuspected')
            if ($filterSuspected -match '(?i)^(true|1|yes)$') {
                $classification = [string](Get-Prop $s 'FilterClassification')
                if ([string]::IsNullOrWhiteSpace($classification)) { $classification = 'FilterOrProxySuspected' }
                $diagnosticPath = [string](Get-Prop $s 'ResultPath')
                $pathNote = if ($diagnosticPath) { " Review the diagnostic artifact: $(Fmt $diagnosticPath)." } else { '' }
                $filterNames = @(Get-Items (Get-Prop $s 'FilterNames'))
                $namesNote = if ($filterNames.Count -gt 0) { " Named filter evidence: $(Fmt ($filterNames -join ', '))." } else { '' }
                $scannerWarnings += "<p class='warn-line'>Malwarebytes install failure: possible web-filter/proxy interference was reported ($(Fmt $classification)).$namesNote$pathNote</p>`n"
            }

            # Build detailed findings display for this scanner
            if ($scannerFindings) {
                $np = [string](Get-Prop $scannerFindings 'NotParseable')
                $findingsError = [string](Get-Prop $scannerFindings 'Error')
                if (-not [string]::IsNullOrWhiteSpace($findingsError) -or $np -match '(?i)^(true|1|yes)$') {
                    $parseNote = [string](Get-Prop $scannerFindings 'Error')
                    if ([string]::IsNullOrWhiteSpace($parseNote)) { $parseNote = 'Scan results are not available in a parseable format.' }
                    $findingsDisplay += "<p class='muted'><strong>$(Fmt $scannerName):</strong> $(Fmt $parseNote)</p>`n"
                } else {
                    $threats = @(Get-Items (Get-Prop $scannerFindings 'Threats'))
                    if ($threats.Count -gt 0) {
                        $findingsDisplay += "<h3>$(Fmt $scannerName) - $(Fmt $threats.Count) threat(s) detected</h3>`n"
                        $scanDate = [string](Get-Prop $scannerFindings 'ScanDate')
                        if (-not [string]::IsNullOrWhiteSpace($scanDate)) {
                            $findingsDisplay += "<p class='muted'>Scan date: $(Fmt $scanDate)</p>`n"
                        }
                        $findingsDisplay += '<div class="table-scroll"><table class="data-table"><thead><tr><th>Threat</th><th>Type</th><th>Object</th><th>Action</th></tr></thead><tbody>' + "`n"
                        foreach ($t in $threats) {
                            $findingsDisplay += "<tr><td>$(Fmt (Get-Prop $t 'ThreatName'))</td><td>$(Fmt (Get-Prop $t 'ThreatType'))</td><td>$(Fmt (Get-Prop $t 'Object'))</td><td>$(Fmt (Get-Prop $t 'Action'))</td></tr>`n"
                        }
                        $findingsDisplay += '</tbody></table></div>' + "`n"
                    } else {
                        $findingsDisplay += "<p class='stat-ok'><strong>$(Fmt $scannerName):</strong> No threats detected.</p>`n"
                    }
                }
            }
        }
        if (-not $rows) {
            if ($scannerError) {
                $rows = "<tr><td colspan='5'>Could not load scanner results: $(Fmt $scannerError)</td></tr>"
            } else {
                $rows = '<tr><td colspan="4">No scanner sessions were recorded.</td></tr>'
            }
        }
        if ($scannerError) {
            $scannerNote = "<p class='warn-line'>$(Fmt $scannerError)</p>"
        } else {
            $scannerNote = "<p class='muted'>Scanner sessions are attended by the technician. Any status other than Completed means the session was skipped, unavailable, failed or unverified - treat the scan as NOT done. Source: $(Fmt $ScannerSummary)</p>"
        }
        if ($scannerWarnings) { $scannerNote += $scannerWarnings }
        $scannerSectionHtml = @"
<section id="scanners">
  <h2>Antivirus / malware scanners</h2>
  $scannerNote
  <div class="table-scroll"><table class="data-table"><thead><tr><th>Scanner</th><th>Tool</th><th>Status</th><th>Exit code</th><th>Scan findings</th></tr></thead><tbody>$rows</tbody></table></div>
  $findingsDisplay
</section>
"@
    }
}

# ---------------------------------------------------------------------------
# Removal manifest and credential-reset reminder
# ---------------------------------------------------------------------------
$removalSectionHtml = ''
if ($RemovalManifest -or $removalManifestError) {
    $rows = ''
    foreach ($entry in $removalEntries) {
        $rows += "<tr><td>$(Fmt (Get-Prop $entry 'InstanceId'))</td><td>$(Fmt (Get-Prop $entry 'Action'))</td><td>$(Fmt (Get-Prop $entry 'Target'))</td><td>$(Fmt (Get-Prop $entry 'Result'))</td><td>$(Fmt (Get-Prop $entry 'Details'))</td></tr>`n"
    }
    if (-not $rows) { $rows = '<tr><td colspan="5">No removal actions were recorded.</td></tr>' }
    $manifestNote = if ($removalManifestError) { "<p class='warn-line'>Removal manifest could not be loaded: $(Fmt $removalManifestError)</p>" } else { "<p class='muted'>Machine-readable manifest: $(Fmt $RemovalManifest). A plain-English copy is in <code>removal-report.txt</code> alongside it.</p>" }
    $removalSectionHtml = @"
<section id="removal">
  <h2>Removed and quarantined items</h2>
  $manifestNote
  <div class="table-scroll"><table class="data-table"><thead><tr><th>Instance</th><th>Action</th><th>Target</th><th>Result</th><th>Details</th></tr></thead><tbody>$rows</tbody></table></div>
  <h3>Credential-reset checklist reminder</h3>
  <p class="warn-line">After containment, reset ScreenConnect/ConnectWise credentials and any local or service-account credentials that may have been exposed. Revoke active sessions/tokens, rotate API keys, and verify MFA and authorized relay hosts.</p>
</section>
"@
}

# ---------------------------------------------------------------------------
# Snapshot diff / collection completeness
# ---------------------------------------------------------------------------
$diffSectionHtml = ''
if ($DiffPath -or $diffError) {
    if ($diffError) {
        $diffSectionHtml = "<section id='snapshot-diff'><h2 class='danger-heading'>Before/after snapshot diff unavailable</h2><p class='warn-line'>$(Fmt $diffError)</p></section>"
    } else {
        $diffVerdict = Get-Prop $diffData 'Verdict' 'UNKNOWN'
        $diffClass = 'badge-low'
        if ($diffVerdict -eq 'INCOMPLETE') { $diffClass = 'badge-high' }
        elseif ($diffVerdict -eq 'RESURRECTION') { $diffClass = 'badge-high' }
        $beforeComplete = Get-Prop $diffData 'BeforeCollectionComplete'
        $afterComplete = Get-Prop $diffData 'AfterCollectionComplete'
        $beforeDiffErrors = @(Get-Items (Get-Prop $diffData 'BeforeCollectionErrors'))
        $afterDiffErrors = @(Get-Items (Get-Prop $diffData 'AfterCollectionErrors'))
        $diffErrors = @($beforeDiffErrors) + @($afterDiffErrors)
        $beforeDiffWarnings = @(Get-Items (Get-Prop $diffData 'BeforeCollectionWarnings'))
        $afterDiffWarnings = @(Get-Items (Get-Prop $diffData 'AfterCollectionWarnings'))
        $diffWarnings = @($beforeDiffWarnings) + @($afterDiffWarnings)
        $diffErrorHtml = ''
        if ($diffErrors.Count -gt 0) {
            $errorItems = ''
            foreach ($e in $diffErrors) { $errorItems += "<li>$(Fmt (Get-Prop $e 'Section')): $(Fmt (Get-Prop $e 'Error'))</li>`n" }
            $diffErrorHtml = "<h4>Collection errors</h4><ul>$errorItems</ul>"
        } else {
            $diffErrorHtml = '<p class="ok-line">No collection errors were recorded.</p>'
        }
        $diffWarningHtml = ''
        if ($diffWarnings.Count -gt 0) {
            $warningItems = ''
            foreach ($w in $diffWarnings) { $warningItems += "<li>$(Fmt (Get-Prop $w 'Section')): $(Fmt (Get-Prop $w 'Warning'))</li>`n" }
            $diffWarningHtml = "<h4>Collection warnings</h4><ul>$warningItems</ul>"
        }
        $diffRows = ''
        foreach ($d in (Get-Items (Get-Prop $diffData 'Sections'))) {
            $diffRows += "<tr><td>$(Fmt (Get-Prop $d 'Section'))</td><td>$(Fmt (Get-Prop $d 'Kind'))</td><td>$(Fmt @(Get-Items (Get-Prop $d 'Removed')).Count)</td><td>$(Fmt @(Get-Items (Get-Prop $d 'Added')).Count)</td><td>$(Fmt @(Get-Items (Get-Prop $d 'Changed')).Count)</td></tr>`n"
        }
        if (-not $diffRows) { $diffRows = '<tr><td colspan="5">No section diff rows were produced.</td></tr>' }
        $diffSectionHtml = @"
<section id="snapshot-diff">
  <h2>Before/after snapshot diff <span class="badge $diffClass">$(Fmt $diffVerdict)</span></h2>
  <p class="muted">Before collection complete: $(FmtBool $beforeComplete); after collection complete: $(FmtBool $afterComplete). Source: $(Fmt $DiffPath)</p>
  $diffErrorHtml
  $diffWarningHtml
  <div class="table-scroll"><table class="data-table"><thead><tr><th>Section</th><th>Kind</th><th>Removed</th><th>Added</th><th>Changed</th></tr></thead><tbody>$diffRows</tbody></table></div>
</section>
"@
    }
}

# ---------------------------------------------------------------------------
# Hidden or disguised remote-management agents (detector DisguisedAgents)
# ---------------------------------------------------------------------------

$disguisedSectionHtml = ''
if ($null -ne $disguisedData) {
    $dCov = Get-Prop $disguisedData 'Coverage'
    $dErr = [string](Get-Prop $dCov 'Error')
    if ($disguisedFindings.Count -eq 0) {
        $dParts = "<p class='ok-line'>None found. No service pretends to be part of Windows, and no ManageEngine Endpoint Central agent is installed.</p>"
    } else {
        $dParts = "<p class='warn-line'>These are remote-management programs: whoever runs their server can see and control this PC, run commands and install software.</p>"
        if ($agentNotRemoved.Count -gt 0) {
            $dWhy = @($agentNotRemoved + $agentFailedSteps | ForEach-Object { [string](Get-Prop $_ 'Action') + ': ' + [string](Get-Prop $_ 'Details') } | Where-Object { $_ } | Select-Object -Unique)
            $dParts += "<p class='warn-line'><strong>Removing the ManageEngine agent did not finish.</strong> Restart the PC and run the removal again. What failed:</p><ul>" + (($dWhy | ForEach-Object { '<li>' + (Fmt $_) + '</li>' }) -join '') + '</ul>'
        } elseif ($agentRemoved.Count -gt 0) {
            $dParts += "<p class='ok-line'><strong>The ManageEngine agent was removed by this run:</strong> its uninstaller ran, its services and driver were deleted, its folder is in quarantine and its registry key was backed up into quarantine, then removed. See ""Removed and quarantined items"" for each step.</p>"
        } else {
            $dParts += "<p class='muted'>A ManageEngine agent marked FOUND is offered for removal at the review step (tick box in the window, or its number in the list). Agents marked CHECK, and other services, are not removed automatically, because the customer's own IT may use the same product.</p>"
        }
        foreach ($f in $disguisedFindings) {
            $lvl = [string](Get-Prop $f 'Level')
            $badge = if ($lvl -eq 'High') { "<span class='badge badge-high'>FOUND</span>" } else { "<span class='badge badge-medium'>CHECK</span>" }
            $kind = [string](Get-Prop $f 'Kind')
            $title = if ($kind -eq 'ManageEngineAgent') { 'ManageEngine Endpoint Central agent' } else { 'Service pretending to be part of Windows' }
            $rows = ''
            foreach ($pair in @(
                @('Service', (Get-Prop $f 'ServiceName')), @('Display name', (Get-Prop $f 'DisplayName')), @('Description', (Get-Prop $f 'Description')),
                @('State', ([string](Get-Prop $f 'State') + ' / ' + [string](Get-Prop $f 'StartMode') + ' / runs as ' + [string](Get-Prop $f 'RunsAs'))),
                @('Program', (Get-Prop $f 'Path')),
                @('Signature', ([string](Get-Prop $f 'SignatureStatus') + $(if (Get-Prop $f 'SignerSubject') { ' - ' + [string](Get-Prop $f 'SignerSubject') } else { '' }))),
                @('SHA-256', (Get-Prop $f 'Sha256')))) {
                if ([string]::IsNullOrWhiteSpace(([string]$pair[1]).Trim(' /'))) { continue }
                $rows += Row $pair[0] $pair[1]
            }
            $srv = Get-Prop $f 'Server'
            if ($null -ne $srv) {
                $addr = @(@((Get-Prop $srv 'ServerName'), (Get-Prop $srv 'ServerAddress'), (Get-Prop $srv 'ServerAddress2'), (Get-Prop $srv 'LastServerUsed')) | Where-Object { $_ } | Select-Object -Unique)
                $port = [string](Get-Prop $srv 'ServerPort')
                if ($addr.Count -gt 0) { $rows += Row 'Reports to' (($addr -join ', ') + $(if ($port) { ' port ' + $port } else { '' })) }
                foreach ($pair in @(
                    @('Server PC name', (Get-Prop $srv 'ServerComputerName')), @('Edition', (Get-Prop $srv 'Edition')),
                    @('Customer on that server', $(if ((Get-Prop $srv 'CustomerName') -or (Get-Prop $srv 'CustomerId')) { [string](Get-Prop $srv 'CustomerName') + ' (#' + [string](Get-Prop $srv 'CustomerId') + ')' } else { '' })),
                    @('Installed (UTC)', (Get-Prop $srv 'InstalledUtc')), @('Last reached its server (UTC)', (Get-Prop $srv 'LastContactUtc')),
                    @('Installed from', (Get-Prop $srv 'InstalledFrom')), @('Install folder', (Get-Prop $srv 'InstallDir')),
                    @('Agent version', (Get-Prop $srv 'AgentVersion')), @('Registry', (Get-Prop $srv 'RegistryKey')))) {
                    if ([string]::IsNullOrWhiteSpace([string]$pair[1])) { continue }
                    $rows += Row $pair[0] $pair[1]
                }
            }
            $why = @(Get-Items (Get-Prop $f 'Reasons'))
            $whyHtml = if ($why.Count -gt 0) { '<ul>' + (($why | ForEach-Object { '<li>' + (Fmt $_) + '</li>' }) -join '') + '</ul>' } else { '' }
            $dParts += "<div class='agent-card'><h3>$badge $(Fmt $title)</h3><div class='table-scroll'><table class='fact-table'>$rows</table></div><h4>Why</h4>$whyHtml<p><strong>What to do:</strong> $(Fmt (Get-Prop $f 'Advice'))</p></div>"
        }
    }
    if ($dErr) { $dParts += "<p class='warn-line'>Not fully checked: $(Fmt $dErr)</p>" }
    $dParts += "<p class='muted'>Checked: every service on the PC (name, folder and signature) and the ManageEngine agent's registry record. A real Windows service runs from the Windows folder or a Microsoft folder and is signed by Microsoft.</p>"
    $disguisedSectionHtml = "<section id='disguised-agents'><h2>Hidden or disguised remote-management agents ($($disguisedFindings.Count))</h2>$dParts</section>"
}

# ---------------------------------------------------------------------------
# Leftover remote-tool folders (detector LeftoverItems; quarantined at review)
# ---------------------------------------------------------------------------

$leftoverSectionHtml = ''
if ($leftoverFolders.Count -gt 0) {
    $rows = ''
    foreach ($lf in $leftoverFolders) {
        $rows += "<tr><td>$(Fmt (Get-Prop $lf 'Product'))</td><td>$(Fmt (Get-Prop $lf 'Path'))</td><td>$(Fmt (Get-Prop $lf 'Owner'))</td><td>$(Fmt (Get-Prop $lf 'Files'))</td><td>$(Fmt (Get-Prop $lf 'NewestFileUtc'))</td><td>$(Fmt (Get-Prop $lf 'Reason'))</td></tr>`n"
    }
    $leftoverSectionHtml = "<section id='leftover-folders'><h2>Leftover remote-tool folders ($($leftoverFolders.Count))</h2><p class='muted'>Folders a remote-access tool left in a user profile, with nothing installed or running from them. Part 2 (Offline) offers them for quarantine with the installer files (moved, never deleted); whether they were moved is under ""Removed and quarantined items"". An AnyDesk folder holds its connection log (connection_trace.txt), which shows who connected and when: the quarantine keeps it.</p><div class='table-scroll'><table class='data-table'><thead><tr><th>Tool</th><th>Folder</th><th>User</th><th>Files</th><th>Newest file (UTC)</th><th>Why</th></tr></thead><tbody>$rows</tbody></table></div></section>"
}

# ---------------------------------------------------------------------------
# Known campaign check (detector CampaignCheck: SCKit / RelayTrap, 2026-11)
# ---------------------------------------------------------------------------

$campaignSectionHtml = ''
$campaign = Get-Prop $findings 'CampaignCheck'
if ($null -ne $campaign) {
    $cName = Get-Prop $campaign 'Name'
    $cAsOf = Get-Prop $campaign 'AsOf'
    $allF = @(Get-Items (Get-Prop $campaign 'Findings'))
    $shownF = @($allF | Where-Object { [string](Get-Prop $_ 'Level') -ne 'Info' })
    $infoF = @($allF | Where-Object { [string](Get-Prop $_ 'Level') -eq 'Info' })
    $cErrors = @(Get-Items (Get-Prop $campaign 'Errors'))
    $cChecked = @(Get-Items (Get-Prop $campaign 'Checked'))
    $parts = ''
    if ((Get-Prop $campaign 'MultipleClients') -eq $true) {
        $parts += "<p class='warn-line'>More than one ScreenConnect client is installed ($(Fmt (Get-Prop $campaign 'InstanceCount'))). This campaign adds a second client beside the customer's own one. Confirm the relay host of every instance above.</p>"
    }
    if ($shownF.Count -eq 0) {
        $parts += "<p class='ok-line'>No leftovers or log traces of it were found in what was checked.</p>"
    } else {
        $rows = ''
        foreach ($f in $shownF) {
            $lvl = [string](Get-Prop $f 'Level')
            $badge = if ($lvl -eq 'High') { "<span class='badge badge-high'>FOUND</span>" } else { "<span class='badge badge-medium'>CHECK</span>" }
            $rows += "<tr><td>$badge</td><td>$(Fmt (Get-Prop $f 'Kind'))</td><td>$(Fmt (Get-Prop $f 'Where'))</td><td>$(Fmt (Get-Prop $f 'Detail'))</td><td>$(Fmt (Get-Prop $f 'TimeUtc') '')</td></tr>`n"
        }
        $parts += "<div class='table-scroll'><table class='data-table'><thead><tr><th></th><th>What</th><th>Where</th><th>Detail</th><th>Time (UTC)</th></tr></thead><tbody>$rows</tbody></table></div>"
    }
    if ($infoF.Count -gt 0) {
        $rows = ''
        foreach ($f in $infoF) { $rows += "<tr><td>$(Fmt (Get-Prop $f 'TimeUtc'))</td><td>$(Fmt (Get-Prop $f 'Detail'))</td></tr>`n" }
        $parts += "<h4>ScreenConnect install history (Windows Installer log)</h4><p class='muted'>For the timeline: when ScreenConnect clients were installed on this PC. An install at a time nobody expected is worth asking about.</p><div class='table-scroll'><table class='data-table'><thead><tr><th>Time (UTC)</th><th>Event</th></tr></thead><tbody>$rows</tbody></table></div>"
    }
    if ($cErrors.Count -gt 0) {
        $parts += "<p class='warn-line'>Not checked: $(Fmt ($cErrors -join '; '))</p>"
    }
    $parts += "<p class='muted'>Checked: $(Fmt ($cChecked -join ', ')). Indicators as of $(Fmt $cAsOf) ($(Fmt (Get-Prop $campaign 'Source'))). A clean result is not proof: the kit has a cleanup stage that deletes its task, folder and Run key, which is why the event logs are checked too. Do not connect to a suspect PC through ScreenConnect: the kit tries to ride the technician's session back to the technician's own computer (technician clients should be on ScreenConnect 26.6.5 or later).</p>"
    $campaignSectionHtml = "<section id='campaign'><h2>Known ScreenConnect campaign: $(Fmt $cName)</h2>$parts</section>"
}

# ---------------------------------------------------------------------------
# Historical service-install events
# ---------------------------------------------------------------------------

$histSectionHtml = ''
if ($scHistorical.Count -eq 0) {
    if ($null -ne $scResult) {
        $histSectionHtml = "<section id='historical'><h2>Historical service installs</h2><p class='ok-line'>No ScreenConnect service-install events were found with no matching live install.</p></section>"
    }
} else {
    $rows = ''
    foreach ($h in $scHistorical) {
        $ident = Get-Prop $h 'Identifier'
        if ([string]::IsNullOrWhiteSpace([string]$ident)) { $ident = '(no identifier parsed)' }
        $rows += "<tr><td>$(Fmt (Get-Prop $h 'TimeUtc'))</td><td>$(Fmt $ident)</td><td>$(Fmt (Get-Prop $h 'Message'))</td><td>$(Fmt (Get-Prop $h 'Note'))</td></tr>`n"
    }
    $histSectionHtml = @"
<section id="historical">
  <h2>Historical service installs (agent installed at some point, not currently present)</h2>
  <p class="muted">Taken from Windows Event ID 7045 (service installed). This can reveal an agent that was installed and later removed or reinstalled under a different identifier.</p>
  <div class="table-scroll">
  <table class="data-table">
    <thead><tr><th>Time (UTC)</th><th>Identifier</th><th>Event message</th><th>Note</th></tr></thead>
    <tbody>$rows</tbody>
  </table>
  </div>
</section>
"@
}

# ---------------------------------------------------------------------------
# Parse problems
# ---------------------------------------------------------------------------

$parseSectionHtml = ''
if ($scParseIssues.Count -gt 0) {
    $rows = ''
    foreach ($p in $scParseIssues) {
        $ident = Get-Prop $p 'Identifier'
        $key = Get-Prop $p 'Key'
        if ([string]::IsNullOrWhiteSpace([string]$ident)) { $ident = $key }
        $extra = ''
        $svcImg = Get-Prop $p 'ServiceImagePath'
        if (-not [string]::IsNullOrWhiteSpace([string]$svcImg)) {
            $extra += "<div class='muted'>Service image path: $(Fmt $svcImg)</div>"
        }
        $cfgSeen = @(Get-Items (Get-Prop $p 'ConfigFilesSeen'))
        if ($cfgSeen.Count -gt 0) {
            $extra += "<div class='muted'>Config files seen: $(FmtList $cfgSeen)</div>"
        }
        $blob = Get-Prop $p 'ParamBlob'
        if (-not [string]::IsNullOrWhiteSpace([string]$blob)) {
            $extra += "<div class='muted'>Launch-parameter blob: $(Fmt $blob)</div>"
        }
        $keysSeen = @(Get-Items (Get-Prop $p 'KeysSeen'))
        if ($keysSeen.Count -gt 0) {
            $extra += "<div class='muted'>Keys seen in blob: $(FmtList $keysSeen)</div>"
        }
        $rows += @"
<div class="parse-issue">
  <div class="parse-issue-head">$(Fmt $ident) - $(Fmt (Get-Prop $p 'InstallDir') '')</div>
  <div class="parse-issue-body">$(Fmt (Get-Prop $p 'Issue'))</div>
  $extra
</div>
"@
    }
    $parseSectionHtml = @"
<section id="parse-problems">
  <h2 class="danger-heading">Parse problems ($($scParseIssues.Count)) - the tool could not fully read one or more instances</h2>
  <p class="warn-line">These instances could not be fully identified. Do not assume they are safe. The raw evidence folder from the scan (service ImagePath, .config files) has the verbatim data needed to investigate further or fix the parser.</p>
  $($rows -join "`n")
</section>
"@
}

# ---------------------------------------------------------------------------
# Environment / raw evidence
# ---------------------------------------------------------------------------

$rawFilesHtml = "<p class='muted'>No raw evidence files were saved by this scan.</p>"
if ($scRawFiles.Count -gt 0) {
    $items = ''
    foreach ($f in $scRawFiles) { $items += "<li>$(Fmt $f)</li>`n" }
    $rawFilesHtml = "<ul class='file-list'>$items</ul>"
}

$eventLogEnvHtml = ''
if ($eventLogError) {
    $eventLogEnvHtml = Row 'Event log status' "Unavailable - $eventLogError" -AlwaysShow
} else {
    $eventLogEnvHtml = Row 'Event log status' 'Available' -AlwaysShow
}

$envSectionHtml = @"
<section id="environment">
  <h2>Environment</h2>
  <table class="fact-table">
    $(Row 'Scan tool' "$(Fmt $toolName) (version $(Fmt $toolVersion))" -AlwaysShow)
    $(Row 'PowerShell version' $psVersion -AlwaysShow)
    $(Row 'Targets configuration source' $targetsSource -AlwaysShow)
    $(Row 'Targets scanned' (FmtList $targetsSelected) -AlwaysShow)
    $eventLogEnvHtml
  </table>
  <h3>Raw evidence files saved during the scan</h3>
  $rawFilesHtml
</section>
"@

# ---------------------------------------------------------------------------
# CSS
# ---------------------------------------------------------------------------

$css = @'
:root {
  --ink: #1b2430;
  --muted: #5c6773;
  --border: #d7dde3;
  --bg: #ffffff;
  --bg-alt: #f5f7f9;
  --danger-bg: #fdecea;
  --danger-border: #e0554a;
  --danger-text: #8a2b23;
  --warn-bg: #fff6e5;
  --warn-border: #d99a1b;
  --warn-text: #7a5a06;
  --ok-bg: #eaf6ec;
  --ok-border: #3f9450;
  --ok-text: #275c31;
}
* { box-sizing: border-box; }
td, code, pre { unicode-bidi: isolate; }
code, pre { direction: ltr; }
body {
  font-family: Segoe UI, Arial, Helvetica, sans-serif;
  color: var(--ink);
  background: var(--bg);
  margin: 0;
  padding: 24px;
  line-height: 1.45;
  font-size: 14px;
}
h1 { font-size: 22px; margin: 0 0 12px 0; }
h2 { font-size: 18px; margin: 28px 0 10px 0; padding-bottom: 6px; border-bottom: 2px solid var(--border); }
h3 { font-size: 15px; margin: 18px 0 8px 0; }
h4 { font-size: 13px; margin: 14px 0 6px 0; color: var(--muted); text-transform: uppercase; letter-spacing: 0.03em; }
p { margin: 6px 0; }
.muted { color: var(--muted); font-size: 13px; }
.ok-line { color: var(--ok-text); background: var(--ok-bg); border: 1px solid var(--ok-border); padding: 8px 12px; border-radius: 4px; }
.warn-line { color: var(--warn-text); background: var(--warn-bg); border: 1px solid var(--warn-border); padding: 8px 12px; border-radius: 4px; }
.danger-heading { color: var(--danger-text); }

header { border-bottom: 3px solid var(--ink); padding-bottom: 12px; margin-bottom: 8px; }
.header-table { width: 100%; border-collapse: collapse; }
.header-table th { text-align: left; color: var(--muted); font-weight: 600; padding: 3px 8px 3px 0; white-space: nowrap; font-size: 13px; }
.header-table td { padding: 3px 20px 3px 0; font-size: 13px; }

.stat-row { display: flex; flex-wrap: wrap; gap: 12px; margin: 10px 0; }
.stat-card { flex: 1 1 200px; border: 1px solid var(--border); border-left: 6px solid var(--border); border-radius: 4px; padding: 12px 14px; background: var(--bg-alt); }
.stat-card.stat-ok { border-left-color: var(--ok-border); }
.stat-card.stat-warn { border-left-color: var(--warn-border); }
.stat-card.stat-danger { border-left-color: var(--danger-border); }
.stat-number { font-size: 28px; font-weight: 700; }
.stat-label { font-size: 12.5px; color: var(--muted); }

.instance-card, .agent-card {
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 14px 16px;
  margin: 14px 0;
  background: var(--bg);
  page-break-inside: avoid;
}

.relay-box { border-radius: 6px; padding: 12px 16px; margin: 8px 0 14px 0; border: 2px solid; }
.relay-box.relay-present { border-color: var(--warn-border); background: var(--warn-bg); }
.relay-box.relay-missing { border-color: var(--danger-border); background: var(--danger-bg); }
.relay-label { font-size: 11px; letter-spacing: 0.08em; font-weight: 700; color: var(--muted); }
.relay-value { font-size: 26px; font-weight: 800; word-break: break-all; }
.relay-box.relay-missing .relay-value { color: var(--danger-text); }
.relay-sub { font-size: 12.5px; color: var(--muted); margin-top: 4px; }

.key-facts { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 6px; }
.key-fact { flex: 1 1 260px; border: 1px solid var(--border); border-radius: 4px; padding: 8px 10px; background: var(--bg-alt); }
.key-fact-label { display: block; font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.03em; margin-bottom: 4px; }
.key-fact-note { display: block; font-size: 11.5px; color: var(--muted); margin-top: 4px; }

.badge { display: inline-block; padding: 2px 9px; border-radius: 10px; font-size: 12px; font-weight: 700; border: 1px solid transparent; }
.badge-high { background: var(--danger-bg); color: var(--danger-text); border-color: var(--danger-border); }
.badge-medium { background: var(--warn-bg); color: var(--warn-text); border-color: var(--warn-border); }
.badge-low { background: var(--ok-bg); color: var(--ok-text); border-color: var(--ok-border); }
.badge-unknown { background: var(--bg-alt); color: var(--muted); border-color: var(--border); }
.count-badge { display: inline-block; font-size: 12px; font-weight: 600; color: var(--muted); background: var(--bg-alt); border: 1px solid var(--border); border-radius: 10px; padding: 1px 8px; margin-left: 8px; }

.fact-table { width: 100%; border-collapse: collapse; margin-bottom: 6px; }
.fact-table th { text-align: left; width: 240px; vertical-align: top; color: var(--muted); font-weight: 600; padding: 4px 10px 4px 0; border-bottom: 1px solid var(--border); font-size: 13px; }
.fact-table td { padding: 4px 0; vertical-align: top; border-bottom: 1px solid var(--border); word-break: break-word; font-size: 13px; }

.table-scroll { overflow-x: auto; max-width: 100%; }
.data-table { width: 100%; border-collapse: collapse; font-size: 12.5px; min-width: 480px; }
.data-table th { text-align: left; background: var(--bg-alt); border: 1px solid var(--border); padding: 5px 8px; }
.data-table td { border: 1px solid var(--border); padding: 5px 8px; vertical-align: top; word-break: break-word; }

.parse-issue { border: 1px solid var(--danger-border); background: var(--danger-bg); border-radius: 4px; padding: 10px 12px; margin: 10px 0; }
.parse-issue-head { font-weight: 700; color: var(--danger-text); margin-bottom: 4px; }
.parse-issue-body { margin-bottom: 4px; }

.file-list { font-size: 12.5px; word-break: break-all; }
.quick-summary { border: 2px solid var(--ink); border-radius: 8px; padding: 4px 18px 14px 18px; margin: 16px 0 8px 0; }
.quick-summary h2 { border-bottom: none; margin-top: 14px; }
.qs-verdict { font-size: 20px; font-weight: 800; padding: 12px 16px; border-radius: 6px; border: 2px solid; margin: 6px 0 12px 0; }
.qs-verdict.qs-ok { color: var(--ok-text); background: var(--ok-bg); border-color: var(--ok-border); }
.qs-verdict.qs-warn { color: var(--warn-text); background: var(--warn-bg); border-color: var(--warn-border); }
.qs-verdict.qs-danger { color: var(--danger-text); background: var(--danger-bg); border-color: var(--danger-border); }
.qs-grid { display: flex; flex-wrap: wrap; gap: 12px; }
.qs-box { flex: 1 1 300px; border: 1px solid var(--border); border-radius: 6px; padding: 4px 14px 10px 14px; background: var(--bg-alt); margin-bottom: 12px; }
.qs-box h3 { margin: 10px 0 6px 0; }
.qs-box ul { margin: 0; padding-left: 20px; }
.qs-box li { margin: 4px 0; }
.qs-box ul.qs-sub { margin: 4px 0; font-size: 12.5px; word-break: break-all; }
.qs-todo { border-left: 6px solid var(--warn-border); background: var(--bg); }
.qs-none { color: var(--ok-text); font-weight: 600; }
.details-divider { margin-top: 36px; font-size: 20px; border-bottom: 3px solid var(--ink); }
footer { margin-top: 30px; padding-top: 10px; border-top: 1px solid var(--border); color: var(--muted); font-size: 12px; }

@media print {
  body { padding: 0; font-size: 12px; }
  .stat-card, .instance-card, .agent-card, .relay-box, .key-fact, .parse-issue {
    background: #ffffff !important;
  }
  a { color: inherit; text-decoration: none; }
  section { page-break-inside: avoid; }
  h2 { break-before: auto; }
}
'@

# ---------------------------------------------------------------------------
# Optional PowerOptionsRepair evidence. Any supplied but unavailable or
# malformed evidence is explicitly incomplete; status text is never trusted
# to imply restoration beyond the recorded action outcomes.
# ---------------------------------------------------------------------------
$powerRepairSectionHtml = ''
if ($PowerOptionsRepair) {
    $repairData = $null
    $repairError = $null
    if (-not (Test-Path -LiteralPath $PowerOptionsRepair -PathType Leaf)) {
        $repairError = 'Repair result file is missing or is not a file.'
    } else {
        try {
            $repairData = (Get-Content -LiteralPath $PowerOptionsRepair -Raw -Encoding UTF8 -ErrorAction Stop) | ConvertFrom-Json -ErrorAction Stop
            if ($null -eq $repairData -or $repairData -isnot [System.Management.Automation.PSCustomObject]) { throw 'Repair evidence must be a JSON object.' }
            $rawActions = Get-Prop $repairData 'Actions'
            if ($null -ne $rawActions -and $rawActions -isnot [System.Array] -and $rawActions -isnot [System.Management.Automation.PSCustomObject]) { throw 'Actions must be an array or object.' }
            foreach ($action in (Get-Items $rawActions)) {
                if ($null -eq $action -or $action -isnot [System.Management.Automation.PSCustomObject]) { throw 'Each action must be an object.' }
            }
            foreach ($field in @('Notes','ManagementWarnings')) {
                $rawList = Get-Prop $repairData $field
                if ($null -ne $rawList -and $rawList -isnot [System.Array] -and $rawList -isnot [System.Management.Automation.PSCustomObject] -and $rawList -isnot [string]) { throw ($field + ' must be an array or scalar text.') }
            }
        } catch {
            $repairData = $null
            $repairError = $_.Exception.Message
        }
    }
    $repairStatus = Get-Prop $repairData 'Status'
    $isIncomplete = $repairError -or [string]::IsNullOrWhiteSpace([string]$repairStatus)
    if ($isIncomplete) { $repairStatus = 'Unknown / incomplete' }
    $statusClass = 'badge-unknown'
    if (-not $isIncomplete -and [string]$repairStatus -ieq 'Completed') { $statusClass = 'badge-medium' }
    elseif (-not $isIncomplete -and [string]$repairStatus -ieq 'Partial') { $statusClass = 'badge-high' }
    elseif (-not $isIncomplete) { $statusClass = 'badge-medium' }
    $repairBody = ''
    if ($repairError) { $repairBody += "<p class='warn-line'>Repair evidence unavailable or invalid: $(Fmt $repairError). No repair outcome can be confirmed.</p>" }
    elseif ([string]$repairStatus -ieq 'Completed') { $repairBody += "<p class='warn-line'>The result records Completed; this report does not independently verify restoration. Review each recorded action and confirm power options on the device.</p>" }
    else { $repairBody += "<p class='warn-line'>This evidence does not establish a completed restoration. Review the recorded outcomes and verify device state independently.</p>" }
    $backupRoot = Get-Prop $repairData 'BackupRoot'
    if (-not $backupRoot) { $backupRoot = Get-Prop $repairData 'BackupPath' }
    if ($backupRoot) { $repairBody += "<p>Backup location recorded: <code>$(Fmt $backupRoot)</code></p>" }
    $resetOptIn = Get-Prop $repairData 'ResetLocalGpo'
    if ($null -eq $resetOptIn) { $resetOptIn = Get-Prop $repairData 'ResetLocalGpoRequested' }
    $managedOptIn = Get-Prop $repairData 'AllowManagedDevice'
    if ($null -eq $managedOptIn) { $managedOptIn = Get-Prop (Get-Prop $repairData 'ManagementState') 'ExplicitOverride' }
    $repairBody += "<p>Reset local GPO opt-in: $(FmtBool $resetOptIn 'Unknown'); managed-device override opt-in: $(FmtBool $managedOptIn 'Unknown').</p>"
    $actionRows = ''
    foreach ($action in (Get-Items (Get-Prop $repairData 'Actions'))) {
        $actionRows += "<tr><td>$(Fmt (Get-Prop $action 'Action'))</td><td>$(Fmt (Get-Prop $action 'Status'))</td><td>$(Fmt (Get-Prop $action 'Detail'))</td></tr>`n"
    }
    if (-not $actionRows) { $actionRows = '<tr><td colspan="3">No action outcomes were recorded; restoration is unverified.</td></tr>' }
    foreach ($field in @('Notes','ManagementWarnings')) {
        $items = @(Get-Items (Get-Prop $repairData $field))
        if ($items.Count -gt 0) {
            $label = if ($field -eq 'Notes') { 'Repair notes' } else { 'Management warnings' }
            $listHtml = ''
            foreach ($item in $items) { $text = if ($item -is [System.Management.Automation.PSCustomObject]) { $item | ConvertTo-Json -Compress -Depth 4 } else { $item }; $listHtml += "<li>$(Fmt $text)</li>" }
            $repairBody += "<h3>$label</h3><ul>$listHtml</ul>"
        }
    }
    $powerRepairSectionHtml = @"
<section id="power-options-repair">
  <h2>Power options repair <span class="badge $statusClass">$(Fmt $repairStatus)</span></h2>
  $repairBody
  <div class="table-scroll"><table class="data-table"><thead><tr><th>Action</th><th>Outcome</th><th>Details</th></tr></thead><tbody>$actionRows</tbody></table></div>
</section>
"@
}

# ---------------------------------------------------------------------------
# Assemble document
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Quick summary (easy view): the few facts a technician needs, at the top.
# Everything below it is the full technician detail, unchanged. Built only
# from data already loaded above; it adds no new conclusions of its own.
# ---------------------------------------------------------------------------
function Format-QsList {
    # Up to $Max items as an HTML list, with "and N more" when cut.
    param([object[]]$Items, [int]$Max = 5)
    $all = @($Items | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if ($all.Count -eq 0) { return '' }
    $out = '<ul class="qs-sub">'
    foreach ($i in @($all | Select-Object -First $Max)) { $out += '<li>' + (Fmt $i) + '</li>' }
    if ($all.Count -gt $Max) { $out += '<li class="muted">and ' + ($all.Count - $Max) + ' more (see the details below)</li>' }
    return $out + '</ul>'
}

$qsKeptKeys = @{}
$qsLeftPaths = @{}
if ($KeptInstances -and (Test-Path -LiteralPath $KeptInstances)) {
    try {
        $qsKeptDoc = (Get-Content -LiteralPath $KeptInstances -Raw -Encoding UTF8) | ConvertFrom-Json
        foreach ($ki in @(Get-Items (Get-Prop $qsKeptDoc 'Kept'))) {
            $kid = Get-Prop $ki 'Identifier'; if (-not $kid) { $kid = Get-Prop $ki 'Key' }
            if ($kid) { $qsKeptKeys[[string]$kid] = $true }
        }
        foreach ($lf in @(Get-Items (Get-Prop $qsKeptDoc 'LeftInstallerFiles'))) {
            $lp = [string](Get-Prop $lf 'Path'); if ($lp) { $qsLeftPaths[$lp.ToLowerInvariant()] = $true }
        }
    } catch { }
}

# ScreenConnect instances: kept / renamed / to remove, with their relay hosts.
$qsKept = @(); $qsRenamed = @(); $qsActive = @(); $qsRelays = @()
foreach ($inst in $scInstances) {
    $iid = Get-Prop $inst 'Identifier'; if (-not $iid) { $iid = Get-Prop $inst 'Key' }
    $rh = [string](Get-Prop $inst 'RelayHost'); $rp = [string](Get-Prop $inst 'RelayPort')
    $relay = if ($rh) { $rh + $(if ($rp) { ':' + $rp } else { '' }) } else { 'relay host not determined' }
    if ($iid -and $qsKeptKeys.ContainsKey([string]$iid)) { $qsKept += $relay; continue }
    if ((Get-Prop $inst 'Renamed') -eq $true) {
        $exe = [string](Get-Prop $inst 'MainExe'); if (-not $exe) { $exe = [string](Get-Prop $inst 'ServiceImagePath') }
        $qsRenamed += ($relay + $(if ($exe) { ' - ' + $exe } else { '' }))
    } else { $qsActive += $inst }
    $qsRelays += $relay
}

# Removal manifest: real (not dry-run) actions, problems, reboot, the quarantine zip.
$qsRealEntries = @($removalEntries | Where-Object { [string](Get-Prop $_ 'Result') -notin @('DryRun', '') })
$qsRemovalRan = ($qsRealEntries.Count -gt 0)
$qsProblems = @($removalEntries | Where-Object { [string](Get-Prop $_ 'Result') -in @('Failed', 'Rejected', 'PRODUCT_VERIFICATION_FAILED', 'LaunchFailed', 'TimeoutLeftRunning') })
$qsDeferred = @($removalEntries | Where-Object { [string](Get-Prop $_ 'Result') -eq 'Deferred' })
$qsResumed = @($removalEntries | Where-Object { [string](Get-Prop $_ 'Action') -eq 'ResumeVerify' -and [string](Get-Prop $_ 'Result') -eq 'Success' })
$qsQuarantined = @($removalEntries | Where-Object { [string](Get-Prop $_ 'Action') -eq 'Quarantine' -and [string](Get-Prop $_ 'Result') -eq 'Success' })
$qsZip = @($removalEntries | Where-Object { [string](Get-Prop $_ 'Action') -eq 'QuarantineZip' } | Select-Object -Last 1)
$qsUnverified = @($removalEntries | Where-Object { [string](Get-Prop $_ 'Action') -eq 'ProductVerification' -and [string](Get-Prop $_ 'Result') -eq 'PRODUCT_VERIFICATION_FAILED' })

# Installer files, review-only, campaign, other tools, scanners, diff.
$qsInstallerLeft = @($scInstallerFiles | Where-Object { $p = [string](Get-Prop $_ 'Path'); $p -and $qsLeftPaths.ContainsKey($p.ToLowerInvariant()) })
$qsReviewFiles = @($scReviewFindings | Where-Object { (Get-Prop $_ 'Kind') -in @('Installer','BinaryMetadata','SupportClient') })
$qsReviewRegistry = @($scReviewFindings | Where-Object { (Get-Prop $_ 'Kind') -in @('RegistryService','UninstallMetadata','InstallerDatabase','SafeBootKey','ClickOnceRegistry') -or (Get-Prop $_ 'Source') -eq 'RunKey' })
$qsOtherReviewCount = $scReviewFindings.Count - $qsReviewFiles.Count - $qsReviewRegistry.Count
$qsLeftoverDirs = @($leftoverFolders | ForEach-Object { ([string](Get-Prop $_ 'Path')).TrimEnd([char]92) + '\' } | Where-Object { $_ -ne '\' })
$qsReviewPaths = @($scReviewFindings | Where-Object { $rp = [string](Get-Prop $_ 'Path'); -not ($rp -and @($qsLeftoverDirs | Where-Object { $rp.StartsWith($_, [System.StringComparison]::OrdinalIgnoreCase) }).Count -gt 0) } | ForEach-Object { $p = [string](Get-Prop $_ 'Path'); if (-not $p) { $p = [string](Get-Prop $_ 'Identity') }; $r = [string](Get-Prop $_ 'Reason'); $p + $(if ($r) { ' (' + $r + ')' } else { '' }) })
$qsCampaignHigh = @()
if ($null -ne $campaign) { $qsCampaignHigh = @(Get-Items (Get-Prop $campaign 'Findings') | Where-Object { [string](Get-Prop $_ 'Level') -eq 'High' }) }
$qsOtherNames = @($otherAgentGroups | Where-Object { @($_.Hits).Count -gt 0 } | ForEach-Object { [string]$_.Name + ' (' + @($_.Hits).Count + ')' })
$qsThreats = 0; $qsScanLines = @(); $qsScansNotDone = @(); $qsScansUnread = @()
if ($ScannerSummary -and $scannerData) {
    foreach ($s in @($scannerData)) {
        if ($null -eq $s) { continue }
        $sn = [string](Get-Prop $s 'Scanner'); if (-not $sn) { $sn = [string](Get-Prop $s 'Tool') }
        $st = [string](Get-Prop $s 'Status')
        $sf = $null; $fp = [string](Get-Prop $s 'FindingsPath')
        if ($fp -and (Test-Path -LiteralPath $fp)) { try { $sf = (Get-Content -LiteralPath $fp -Raw -Encoding UTF8) | ConvertFrom-Json } catch { } }
        if (-not $sf) { $sf = Get-Prop $s 'Findings' }
        $tc = 0; if ($sf) { $tc = [int](Get-Prop $sf 'ThreatCount') }
        $unread = ($sf -and ([string](Get-Prop $sf 'NotParseable') -eq 'True'))
        $qsThreats += $tc
        $qsScanLines += ($sn + ': ' + $(if ($st) { $st } else { 'status unknown' }) + $(if ($tc -gt 0) { ', ' + $tc + ' threat(s)' } elseif ($unread) { ', results could not be read' } elseif ($st -eq 'Completed') { ', clean' } else { '' }))
        if ($st -ne 'Completed') { $qsScansNotDone += $sn }
        elseif ($unread) { $qsScansUnread += $sn }
    }
}
$qsDiffVerdict = if ($diffData) { [string](Get-Prop $diffData 'Verdict' 'UNKNOWN') } elseif ($diffError) { 'UNAVAILABLE' } else { '' }

# One verdict, most serious first.
$qsVerdictClass = 'qs-ok'; $qsVerdict = 'No ScreenConnect found on this PC.'
if ($qsDiffVerdict -eq 'RESURRECTION') {
    $qsVerdictClass = 'qs-danger'; $qsVerdict = 'ScreenConnect came back after it was removed.'
} elseif ($disguisedHigh.Count -gt 0) {
    $qsVerdictClass = 'qs-danger'
    $qsVerdict = if ($agentRemoved.Count -gt 0 -and $agentNotRemoved.Count -eq 0 -and $disguisedHigh.Count -eq @($disguisedHigh | Where-Object { [string](Get-Prop $_ 'Kind') -eq 'ManageEngineAgent' }).Count) { 'A hidden remote-control program was on this PC. It was removed, but do not trust this PC.' } else { 'A hidden remote-control program is on this PC. Do not trust this PC.' }
} elseif ($qsActive.Count -gt 0 -and -not $qsRemovalRan) {
    $qsVerdictClass = 'qs-danger'; $qsVerdict = 'ScreenConnect is installed on this PC (' + $qsActive.Count + ' copy/copies, not removed in this run).'
} elseif ($qsRemovalRan -and ($qsProblems.Count -gt 0 -or $qsUnverified.Count -gt 0)) {
    $qsVerdictClass = 'qs-warn'; $qsVerdict = 'The removal ran, but some steps did not work.'
} elseif ($qsRemovalRan -and $qsDeferred.Count -gt 0 -and $qsResumed.Count -eq 0) {
    $qsVerdictClass = 'qs-warn'; $qsVerdict = 'The removal finishes after a restart.'
} elseif ($qsRenamed.Count -gt 0) {
    $qsVerdictClass = 'qs-danger'; $qsVerdict = 'A renamed ScreenConnect copy is on this PC. It must be removed by hand.'
} elseif ($qsRemovalRan -and $qsQuarantined.Count -gt 0) {
    $qsVerdictClass = 'qs-ok'; $qsVerdict = 'ScreenConnect was removed.'
} elseif ($qsKept.Count -gt 0 -and $qsActive.Count -eq 0) {
    $qsVerdictClass = 'qs-warn'; $qsVerdict = 'ScreenConnect is installed and was kept as legitimate.'
} elseif ($scReviewFindings.Count -gt 0 -or $scInstallerFiles.Count -gt 0 -or $qsCampaignHigh.Count -gt 0 -or $disguisedFindings.Count -gt 0) {
    $qsVerdictClass = 'qs-warn'; $qsVerdict = 'No installed ScreenConnect, but some findings need a look.'
} elseif ($null -eq $scResult) {
    $qsVerdictClass = 'qs-warn'; $qsVerdict = 'ScreenConnect was not part of this scan.'
}

# What was found.
$qsFound = @()
if ($null -ne $scResult) {
    if ($scCount -eq 0) { $qsFound += '<li>ScreenConnect installed: none</li>' }
    else {
        $parts = @(); if ($qsActive.Count) { $parts += ([string]$qsActive.Count + ' to remove') }; if ($qsKept.Count) { $parts += ([string]$qsKept.Count + ' kept as legitimate') }; if ($qsRenamed.Count) { $parts += ([string]$qsRenamed.Count + ' renamed') }
        $qsFound += ('<li>ScreenConnect installed: <strong>' + $scCount + '</strong> (' + (Fmt ($parts -join ', ')) + '). Relay host(s):' + (Format-QsList $qsRelays) + '</li>')
    }
    if ($scInstallerFiles.Count -gt 0) { $qsFound += ('<li>ScreenConnect installer files in user folders: <strong>' + $scInstallerFiles.Count + '</strong>' + $(if ($qsInstallerLeft.Count) { ' (' + $qsInstallerLeft.Count + ' left in place by the technician)' } else { '' }) + '</li>') }
    if ($qsReviewFiles.Count) { $qsFound += ('<li>Files that look like ScreenConnect and need a manual check: <strong>' + $qsReviewFiles.Count + '</strong></li>') }
    if ($qsReviewRegistry.Count) { $qsFound += ('<li>Registry records to review: <strong>' + $qsReviewRegistry.Count + '</strong></li>') }
    if ($qsOtherReviewCount) { $qsFound += ('<li>Other findings to review: <strong>' + $qsOtherReviewCount + '</strong></li>') }
    if ($clickChildren.Count) { $qsFound += ('<li>Unconfirmed ClickOnce activity (shared host): ' + $clickChildren.Count + '</li>') }
    if ($scProcessLineage.Count -gt 0) {
        $qsShellCount = @($scProcessLineage | Where-Object { (Get-Prop $_ 'IsShellOrScriptHost') -eq $true -or [string](Get-Prop $_ 'IsShellOrScriptHost') -eq 'True' }).Count
        $qsShellNote = if ($qsShellCount -gt 0) { ' (' + $qsShellCount + ' shell/script host)' } else { '' }
        $qsFound += ('<li>Running child processes under ScreenConnect at scan time (point-in-time): <strong>' + $scProcessLineage.Count + '</strong>' + $qsShellNote + '</li>')
    }
    if ($scHistorical.Count -gt 0) { $qsFound += ('<li>Installed in the past, gone now: ' + $scHistorical.Count + ' install event(s)</li>') }
}
if ($qsCampaignHigh.Count -gt 0) { $qsFound += ('<li>Known attack campaign traces: <strong>' + $qsCampaignHigh.Count + '</strong></li>') }
if ($null -ne $disguisedData) {
    $qsFound += $(if ($disguisedFindings.Count -gt 0) { '<li>Hidden or disguised remote-management agents: <strong>' + $disguisedFindings.Count + '</strong>' + $(if ($disguisedHigh.Count -gt 0) { ' (' + $disguisedHigh.Count + ' look like an attacker''s)' } else { '' }) + '</li>' } else { '<li>Hidden or disguised remote-management agents: none</li>' })
}
if ($leftoverFolders.Count -gt 0) { $qsFound += ('<li>Leftover remote-tool folders (nothing installed or running): <strong>' + $leftoverFolders.Count + '</strong></li>') }
$qsFound += $(if ($qsOtherNames.Count -gt 0) { '<li>Other remote-access tools: ' + (Fmt ($qsOtherNames -join ', ')) + '</li>' } else { '<li>Other remote-access tools: none</li>' })

# What was done in this run.
$qsDone = @()
if ($qsRemovalRan) {
    $qsDone += ('<li>Removal: ' + @($qsRealEntries | Where-Object { [string](Get-Prop $_ 'Result') -eq 'Success' }).Count + ' step(s) done, ' + $qsProblems.Count + ' problem(s).</li>')
    if ($qsZip.Count -gt 0 -and [string](Get-Prop $qsZip[0] 'Result') -eq 'Success') {
        $qsDone += ('<li>Quarantined files are kept in <code>' + (Fmt (Get-Prop $qsZip[0] 'Target')) + '</code> (checked against their SHA-256).</li>')
    } elseif ($qsQuarantined.Count -gt 0) {
        $why = if ($qsZip.Count -gt 0) { [string](Get-Prop $qsZip[0] 'Details') } else { '' }
        $qsDone += ('<li>Quarantined files are in the quarantine folder, not zipped' + $(if ($why) { ': ' + (Fmt $why) } else { '.' }) + '</li>')
    }
} elseif ($RemovalManifest -or $removalManifestError) {
    $qsDone += '<li>Removal: nothing was removed (dry run, declined or nothing to remove).</li>'
} else {
    $qsDone += '<li>Removal: not part of this run. Nothing was changed.</li>'
}
if ($persistenceData.Count -gt 0) {
    $pRemoved = @(Get-Items (Get-Prop $persistenceData['Removal'] 'Actions') | Where-Object { [string](Get-Prop $_ 'Status') -eq 'Removed' }).Count
    $qsDone += ('<li>Startup and persistence check: ' + (Fmt $pStatus) + $(if ($pRemoved) { ', ' + $pRemoved + ' item(s) removed' } else { '' }) + '.</li>')
}
if ($qsScanLines.Count -gt 0) { $qsDone += ('<li>Virus scans:' + (Format-QsList $qsScanLines 10) + '</li>') }
elseif ($ScannersSkipped) { $qsDone += '<li>Virus scans: skipped in this run.</li>' }
else { $qsDone += '<li>Virus scans: not part of this run.</li>' }
if ($AVUninstall -and $avData -and $avData.Results) { $qsDone += ('<li>Antivirus uninstallers opened: ' + @($avData.Results).Count + '</li>') }
if ($qsDiffVerdict) {
    $diffWords = switch ($qsDiffVerdict) { 'CLEAN' { 'nothing came back' } 'RESURRECTION' { 'something came back' } 'INCOMPLETE' { 'incomplete, could not be fully checked' } 'UNAVAILABLE' { 'not available' } default { $qsDiffVerdict } }
    $qsDone += ('<li>Before/after check: ' + (Fmt $diffWords) + '.</li>')
}

# What the technician still has to do.
$qsTodo = @()
if ($qsDiffVerdict -eq 'RESURRECTION') { $qsTodo += '<li><strong>Something put ScreenConnect back.</strong> Look at "Before/after snapshot diff" below to see what came back, remove what reinstalls it, then run Part 2 again.</li>' }
if ($isAdmin -is [bool] -and -not $isAdmin) { $qsTodo += '<li>Run the scan again as administrator. This scan could not see everything.</li>' }
if ($qsActive.Count -gt 0 -and -not $qsRemovalRan) { $qsTodo += '<li>Confirm each relay host above belongs to the client. If one does not, it is an intruder: run <strong>Part 2 (Offline)</strong> to remove it.</li>' }
if ($scInstallerFiles.Count -gt 0 -and -not $qsRemovalRan) { $qsTodo += ('<li>' + $scInstallerFiles.Count + ' ScreenConnect installer file(s) are in user folders. <strong>Part 2 (Offline)</strong> offers to quarantine them; leave a file only if you know it is legitimate.</li>') }
if ($leftoverFolders.Count -gt 0 -and -not $qsRemovalRan) { $qsTodo += ('<li>' + $leftoverFolders.Count + ' leftover remote-tool folder(s) are in user profiles. <strong>Part 2 (Offline)</strong> offers to quarantine them with the installer files.</li>') }
if ($qsRenamed.Count -gt 0) { $qsTodo += ('<li>Remove the renamed copy by hand: stop and delete the service, end the process, quarantine the program:' + (Format-QsList $qsRenamed) + '</li>') }
if ($qsReviewPaths.Count -gt 0) { $qsTodo += ('<li>Check these findings by hand (not removed automatically):' + (Format-QsList $qsReviewPaths) + '</li>') }
if ($qsProblems.Count -gt 0) { $qsTodo += ('<li>' + $qsProblems.Count + ' removal step(s) did not work. See "Removed and quarantined items" below.</li>') }
if ($qsUnverified.Count -gt 0) { $qsTodo += ('<li>' + $qsUnverified.Count + ' copy/copies could not be confirmed as ScreenConnect and were left installed. Check them by hand.</li>') }
if ($qsDeferred.Count -gt 0 -and $qsResumed.Count -eq 0) { $qsTodo += '<li>Restart the PC. Some files were in use; the removal finishes by itself after the restart.</li>' }
if ($qsCampaignHigh.Count -gt 0) { $qsTodo += '<li>Known attack campaign traces were found. Read "Known ScreenConnect campaign" below.</li>' }
$qsTodoFirst = @()
foreach ($df in $disguisedFindings) {
    $dsrv = Get-Prop $df 'Server'
    $dTo = if ($null -ne $dsrv) { [string](Get-Prop $dsrv 'ServerName') } else { '' }
    $dName = [string](Get-Prop $df 'ServiceName'); if (-not $dName) { $dName = [string](Get-Prop $df 'Path') }
    if ([string](Get-Prop $df 'Level') -eq 'High') {
        $dIsMe = [string](Get-Prop $df 'Kind') -eq 'ManageEngineAgent'
        $dState = if ($dIsMe -and $agentNotRemoved.Count -gt 0) { ' Removing it did not finish: restart the PC and run the removal again.' } elseif ($dIsMe -and $agentRemoved.Count -gt 0) { ' It was removed in this run, but whoever controlled it could have done anything in the meantime.' } elseif ($dIsMe) { ' It was not removed: run the removal and tick it.' } else { '' }
        $qsTodoFirst += ('<li><strong>A hidden remote-control program</strong> (' + (Fmt $dName) + $(if ($dTo) { ', reports to ' + (Fmt $dTo) } else { '' }) + ') gave someone full control of this PC.' + $dState + ' Do not trust this PC: back up the documents, wipe and reinstall Windows, and reset passwords from a clean device. See "Hidden or disguised remote-management agents" below.</li>')
    } else {
        $qsTodo += ('<li>Ask the customer whether their own IT manages this PC with ' + (Fmt $dName) + $(if ($dTo) { ' (server ' + (Fmt $dTo) + ')' } else { '' }) + '. If nobody does, treat it as an attacker''s.</li>')
    }
}
if ($scParseIssues.Count -gt 0) { $qsTodo += ('<li>' + $scParseIssues.Count + ' item(s) could not be read fully. See "Parse problems" below.</li>') }
if ($failedCoverage.Count -gt 0) { $qsTodo += ('<li>' + $failedCoverage.Count + ' check(s) could not run. See "Detection scan coverage" below.</li>') }
if ($qsDiffVerdict -eq 'INCOMPLETE' -or $qsDiffVerdict -eq 'UNAVAILABLE') { $qsTodo += '<li>The before/after check is incomplete, so a clean result is not proven. See the snapshot diff below.</li>' }
if ($qsThreats -gt 0) { $qsTodo += ('<li>The virus scans found ' + $qsThreats + ' threat(s). Check what each scanner did with them (below).</li>') }
if ($qsScansUnread.Count -gt 0) { $qsTodo += ('<li>The results of ' + (Fmt ($qsScansUnread -join ', ')) + ' could not be read, so "no threats" is not proven. Open the scanner''s own report on the PC (KVRT: C:\KVRT_Data\Reports) and check what it found.</li>') }
if ($qsScansNotDone.Count -gt 0) { $qsTodo += ('<li>These scans did not complete: ' + (Fmt ($qsScansNotDone -join ', ')) + '. Treat them as not done.</li>') }
if ($ScannersSkipped -and $qsScanLines.Count -eq 0) { $qsTodo += '<li>No virus scan was done. Run <strong>Part 3 (Online)</strong> when the PC can go online.</li>' }
if ($pStatus -and $persistenceData.Count -gt 0 -and $pStatus -notin @('Complete', 'Completed')) { $qsTodo += ('<li>The startup and persistence check is "' + (Fmt $pStatus) + '". See "Persistence review" below.</li>') }
if ($AVUninstall -and $avData -and $avData.Results) { $qsTodo += '<li>Make sure the PC has working antivirus before you leave.</li>' }
if ($qsRemovalRan -and $qsQuarantined.Count -gt 0) { $qsTodo += '<li>Reset the passwords that may have been exposed (checklist under "Removed and quarantined items").</li>' }
$qsTodo = @($qsTodoFirst) + @($qsTodo)
if ($qsTodo.Count -eq 0) { $qsTodo += '<li class="qs-none">Nothing else to do.</li>' }

$quickSummaryHtml = @"
<section id="quick-summary" class="quick-summary">
  <h2>Quick summary</h2>
  <div class="qs-verdict $qsVerdictClass">$(Fmt $qsVerdict)</div>
  <div class="qs-grid">
    <div class="qs-box"><h3>What was found</h3><ul>$($qsFound -join '')</ul></div>
    <div class="qs-box"><h3>What was done</h3><ul>$($qsDone -join '')</ul></div>
  </div>
  <div class="qs-box qs-todo"><h3>What you still need to do</h3><ul>$($qsTodo -join '')</ul></div>
  <p class="muted">This is the short version for the technician. All the data is below. <a href="#all-details">Go to all technician details</a></p>
</section>
<h2 id="all-details" class="details-divider">Technician details (all data)</h2>
"@

$titleText = "Remote Access Investigation Report"
if (-not [string]::IsNullOrWhiteSpace([string]$computerName)) {
    $titleText = "Remote Access Investigation Report - $computerName"
}

$html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>$(Encode-Html $titleText)</title>
<style>
$css
</style>
</head>
<body>
$headerHtml
<main>
$quickSummaryHtml
$summaryHtml
$persistenceSectionHtml
$powerRepairSectionHtml
$scSectionHtml
$campaignSectionHtml
$disguisedSectionHtml
$otherSectionHtml
$leftoverSectionHtml
$avUninstallSectionHtml
$scannerSectionHtml
$removalSectionHtml
$diffSectionHtml
$histSectionHtml
$parseSectionHtml
$envSectionHtml
</main>
<footer>
  Generated by $(Fmt $toolName) $(Fmt $toolVersion) findings, rendered by New-InvestigationReport.ps1. Read-only report - no changes were made to the scanned machine while producing it.
</footer>
</body>
</html>
"@

# ---------------------------------------------------------------------------
# Write output (UTF-8, no BOM)
# ---------------------------------------------------------------------------

$resolvedOutputDir = Split-Path -Path $OutputPath -Parent
if ($resolvedOutputDir -and -not (Test-Path -LiteralPath $resolvedOutputDir)) {
    New-Item -ItemType Directory -Path $resolvedOutputDir -Force | Out-Null
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($OutputPath, $html, $utf8NoBom)

Write-Host "Report written to: $OutputPath"

if ($PassThru) {
    return $OutputPath
}
