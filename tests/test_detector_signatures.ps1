# Synthetic signatures only. Never contact certificate servers.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'detect-remote-access.ps1'), [ref]$null, [ref]$null)
foreach ($name in 'Get-FileFacts','Get-ScHexIds','Test-ScHostInList','Get-ScInstanceWarnings') {
    $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
    . ([scriptblock]::Create($fn.Extent.Text))
}
function Get-AuthenticodeSignature {
    [CmdletBinding()] param([string]$LiteralPath)
    [pscustomobject]@{
        Status = 'Valid'; StatusMessage = 'Verified'
        SignerCertificate = [pscustomobject]@{
            Subject = 'CN=ConnectWise, LLC'; Issuer = 'CN=Example CA'; Thumbprint = 'ABCD'
            NotBefore = [datetime]'2025-03-04T00:00:00Z'; NotAfter = [datetime]'2026-03-04T00:00:00Z'
        }
    }
}
$file = Get-FileFacts $PSCommandPath
if ($file.SignerThumbprint -ne 'ABCD' -or $file.SignerIssuer -ne 'CN=Example CA' -or
    $file.SignerNotBeforeUtc -ne '2025-03-04 00:00:00' -or $file.SignerNotAfterUtc -ne '2026-03-04 00:00:00' -or
    $file.SignatureStatusMessage -ne 'Verified') { throw 'Missing signer facts or dates are not UTC' }

$inst = @{ File = $file; RelayHost = 'relay.example'; RelayPort = '8041' }
$ind = @{ usualRelayPorts = @(443,8041) }
if (@(Get-ScInstanceWarnings $inst $ind @($inst)).Count) { throw 'Expected normal signer and relay' }
$file.SignerSubject = 'CN=NotConnectWise'
foreach ($case in @(
    @('Valid','NonConnectWiseSigner','Review'),
    @('HashMismatch','TamperedBinary','High'),
    @('NotSigned','UnsignedBinary','Review'),
    @('NotTrusted','SignatureNotTrusted','Review')
)) {
    $file.SignatureStatus = $case[0]
    $warnings = @(Get-ScInstanceWarnings $inst $ind @($inst))
    if ($warnings.Count -ne 1 -or $warnings[0].Code -ne $case[1] -or $warnings[0].Level -ne $case[2]) { throw "Wrong warning for $($case[0])" }
}
$inst.File = $null
$inst.RelayHost = 'a.xn--example.test'
$inst.RelayPort = '9999'
$warnings = @(Get-ScInstanceWarnings $inst $ind @($inst))
if ($warnings.Code -notcontains 'PunycodeRelay' -or $warnings.Code -notcontains 'UnusualPort') { throw 'Relay warnings missing' }
$ind.usualRelayPorts += 9999
$inst.RelayHost = 'notxn--example.test'
if (@(Get-ScInstanceWarnings $inst $ind @($inst)).Count) { throw 'Custom port or ordinary host flagged' }
Write-Host 'PASS: signature facts and review warnings'
