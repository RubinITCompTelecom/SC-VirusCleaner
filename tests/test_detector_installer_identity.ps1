# Read synthetic bytes only. Never execute an installer or submit a report.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'detect-remote-access.ps1'), [ref]$null, [ref]$null)
foreach ($name in 'Get-ScParamCandidate','Get-ScParameterPair','Test-ScLaunchBlob','Test-ScLaunchString','Get-ScParamBlobRank','Find-ScParamBlob','ConvertFrom-ScParamBlob','Get-Sha256Hex','Test-ScLocalFileAvailable','Get-ScInstallerIdentity') {
    $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
    if (-not $fn) { throw "Missing function $name" }
    . ([scriptblock]::Create($fn.Extent.Text))
}
$assign = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$script:BlobRegex' }, $true)
. ([scriptblock]::Create($assign.Extent.Text))
$path = [IO.Path]::GetTempFileName()
try {
    $token = [pscustomobject]@{Path=$path;HostUrl='https://example.org/?a=1&b=2&h=PrivateToken123'}
    $cut = [pscustomobject]@{Path=$path;HostUrl=('https://example.org/?e=Support&h=url.example&p=443&k='+('A'*425)).Substring(0,400)}
    $result = Get-ScInstallerIdentity @($token,$cut)
    if ($token.EmbeddedRelayHost -or $cut.EmbeddedKeyFingerprint -or -not $result.Truncated) { throw 'Unsafe URL fallback' }
    [IO.File]::WriteAllText($path, ('a'*9000)+'mode=Access')
    if ((Get-ScInstallerIdentity @($token)).Truncated) { throw 'False launch marker' }
    $launch = '?e=Access&h=relay.example&p=8041&s=12345678-1234-1234-1234-123456789abc&k=secret'
    $stream = [IO.File]::Create($path)
    try {
        $stream.Position = 1048413
        $data = [Text.Encoding]::Unicode.GetBytes($launch + ('Q'*120) + [char]0)
        $stream.Write($data,0,$data.Length)
    } finally { $stream.Dispose() }
    $split = [pscustomobject]@{Path=$path}
    $null = Get-ScInstallerIdentity @($split)
    if ($split.EmbeddedKeyFingerprint -ne (Get-Sha256Hex ('secret'+('Q'*120))).Substring(0,16)) { throw 'Split UTF16 key' }
    foreach ($encoding in [Text.Encoding]::ASCII, [Text.Encoding]::Unicode) {
        foreach ($offset in 2, 3, (1MB - 13)) {
            $padding = New-Object byte[] $offset
            $stream = [IO.File]::Create($path)
            try {
                $stream.Write($padding,0,$padding.Length)
                $data = $encoding.GetBytes($launch + [char]0)
                $stream.Write($data,0,$data.Length)
            } finally { $stream.Dispose() }
            $file = [pscustomobject]@{ Path = $path; HostUrl = 'https://example.org/?e=Access&h=url.example&p=443' }
            $cov = Get-ScInstallerIdentity -InstallerFiles @($file)
            if ($cov.Status -ne 'Complete' -or $file.EmbeddedRelayHost -ne 'relay.example' -or
                $file.EmbeddedPort -ne 8041 -or $file.EmbeddedSessionType -ne 'Access' -or
                $file.EmbeddedKeyFingerprint -ne (Get-Sha256Hex 'secret').Substring(0,16)) { throw "Wrong identity for $encoding at offset $offset. $($cov.Error)" }
        }
    }
    [IO.File]::WriteAllText($path,'?e=Support&h=bad.example&s=invalid')
    $file = [pscustomobject]@{ Path = $path; HostUrl = 'https://example.org/?e=Support&h=url.example&p=443' }
    $cov = Get-ScInstallerIdentity @($file)
    if ($file.EmbeddedRelayHost -ne 'url.example' -or $file.EmbeddedPort -ne 443) { throw 'Missing download URL identity' }
    $conflicts = @(foreach ($tail in '&h=PrivateToken123.signature','&H=PrivateToken123.signature','&%68=PrivateToken123.signature','&e=Access','&p=444','&s=invalid','&k=a&k=b') {
        [pscustomobject]@{Path=$path; HostUrl="https://example.org/?e=Support&h=url.example&p=443$tail"}
    })
    $conflicts += @(foreach ($query in 'h&h=PrivateToken123.signature','%68&h=PrivateToken123.signature','s&h=url.example','h=url.example&k') {
        [pscustomobject]@{Path=$path; HostUrl="https://example.org/?e=Support&$query&p=443"}
    })
    $null = Get-ScInstallerIdentity $conflicts
    $bad = [pscustomobject]@{ Path = $path; HostUrl = 'https://example.org/?e=Support&h=user%3Apass%40url.example&p=443' }
    $cov = Get-ScInstallerIdentity @($bad)
    if ($bad.EmbeddedRelayHost) { throw 'Accepted invalid relay or invalid launch' }
    if ((Get-ScInstallerIdentity @($bad) -MaxBytes 10).Status -ne 'Partial') { throw 'Byte limit missed' }
    if ((Get-ScInstallerIdentity @($bad) -BudgetSeconds 0).Status -ne 'Partial') { throw 'Time limit missed' }
    if ((Get-ScInstallerIdentity @([pscustomobject]@{Path = "$path.absent"})).Status -ne 'Unavailable') { throw 'Unreadable file not reported' }

    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'Submit-ConnectWiseReport.ps1'), [ref]$null, [ref]$null)
    foreach ($fn in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
        . ([scriptblock]::Create($fn.Extent.Text))
    }
    foreach ($mode in $true,$false) {
        $script:AnonymizeForShare = $mode
        $mixed = New-SafeReport ([pscustomobject]@{ScreenConnect=[pscustomobject]@{InstallerFiles=@($split,$file)}})
        if ($mixed.ScreenConnect.InstallerFiles.Count -ne 1 -or $mixed.ScreenConnect.InstallerFiles[0].EmbeddedRelayHost -ne 'relay.example') {
            throw 'Only identities from installer bytes may be shared'
        }
        $shared = New-SafeReport ([pscustomobject]@{ScreenConnect=[pscustomobject]@{InstallerFiles=$conflicts}})
        if ($shared.ScreenConnect.InstallerFiles.Count -or ($shared | ConvertTo-Json -Depth 12) -match 'PrivateToken123') {
            throw "Ambiguous download identity shared (anonymized=$mode)"
        }
    }
    if (@($conflicts | Where-Object EmbeddedRelayHost).Count) { throw 'Ambiguous download identity recorded' }
    $script:AnonymizeForShare = $true
    $safe = New-SafeReport ([pscustomobject]@{ ScreenConnect = [pscustomobject]@{ InstallerFiles = @($split,$file,@{EmbeddedRelayHost="PrivateToken123"}) } })
    $json = $safe | ConvertTo-Json -Depth 12
    if ($json -notmatch 'relay.example' -or $json -match 'url.example|https://example.org|HostUrl|secret|PrivateToken123') { throw 'Installer identity share boundary' }
    Write-Host 'PASS: bounded installer identity and sanitized report'
} finally { Remove-Item -LiteralPath $path -Force }
