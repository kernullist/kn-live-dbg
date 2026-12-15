#Requires -Version 7.2
# Call from the capture controller with its own ordered log and in-memory key.
# Never infer the slot count or the original ordinals from a replay directory.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][Security.Cryptography.ECDsa]$SigningKey,
    [Parameter(Mandatory)][string]$SessionId,
    [Parameter(Mandatory)][string]$SeriesSha256,
    [Parameter(Mandatory)][string]$CaptureStop,
    [Parameter(Mandatory)][string]$CaptureSegmentCount,
    [Parameter(Mandatory)][System.Collections.IDictionary[]]$Members
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function ConvertTo-PtBase64Url([byte[]]$Bytes) {
    [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function Read-PtSlot([string]$Decimal) {
    [UInt64]$value = 0
    if ($Decimal -cnotmatch '\A[1-9][0-9]{0,19}\z' -or ![UInt64]::TryParse($Decimal, [ref]$value)) {
        throw 'Expected a positive decimal capture slot within UInt64'
    }
    $value
}

$hex = '\A[0-9a-f]{64}\z'
if ($SessionId -cnotmatch '\A[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\z' -or
    [Guid]$SessionId -eq [Guid]::Empty -or $SeriesSha256 -cnotmatch $hex -or
    $CaptureStop -cnotmatch '\A(?:completed|interrupted)\z' -or $Members.Count -lt 2 -or $Members.Count -gt 8) {
    throw 'Invalid PT capture identity, stop status or member count'
}
$limit = Read-PtSlot $CaptureSegmentCount
[UInt64]$previous = 0
$unique = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$rows = foreach ($member in $Members) {
    $position = $member['Ordinal']
    $digest = $member['StatementSha256']
    if ($member.psbase.Count -ne 2 -or $position -isnot [string] -or $digest -isnot [string]) {
        throw 'Expected an Ordinal and a StatementSha256 string for each member'
    }
    $ordinal = Read-PtSlot $position
    if ($ordinal -le $previous -or $ordinal -gt $limit -or $digest -cnotmatch $hex -or !$unique.Add($digest)) {
        throw 'Invalid PT capture order or member statement digest'
    }
    $previous = $ordinal
    [ordered]@{
        pt_capture_ordinal = $position
        statement_file_sha256 = $digest
    }
}

$public = $SigningKey.ExportParameters($false)
if ($public.Curve.Oid.Value -cne [Security.Cryptography.ECCurve+NamedCurves]::nistP256.Oid.Value -or
    $public.Q.X.Length -ne 32 -or $public.Q.Y.Length -ne 32) {
    throw 'Expected a P-256 controller key'
}
$schema = 'kn.intel_pt_series_statement.v1'
$header = [ordered]@{
    alg = 'ES256'
    typ = $schema + '+jws'
} | ConvertTo-Json -Compress
$claims = [ordered]@{
    schema = $schema
    role = 'capture_controller'
    session_id = $SessionId
    pt_series_sha256 = $SeriesSha256
    pt_capture_stop = $CaptureStop
    pt_capture_segment_count = $CaptureSegmentCount
    pt_capture_members = $rows
} | ConvertTo-Json -Depth 4 -Compress
$encoding = [Text.Encoding]::UTF8
$message = (ConvertTo-PtBase64Url $encoding.GetBytes($header)) + '.' + (ConvertTo-PtBase64Url $encoding.GetBytes($claims))
$hash = [Security.Cryptography.HashAlgorithmName]::SHA256
$format = [Security.Cryptography.DSASignatureFormat]::IeeeP1363FixedFieldConcatenation
$signature = $SigningKey.SignData($encoding.GetBytes($message), $hash, $format)
if ($signature.Length -ne 64 -or !$SigningKey.VerifyData($encoding.GetBytes($message), $signature, $hash, $format)) {
    throw 'PT controller could not verify its signature'
}
$token = $encoding.GetBytes($message + '.' + (ConvertTo-PtBase64Url $signature))
[pscustomobject]@{
    Statement = $token
    StatementSha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($token)).ToLowerInvariant()
    ControllerPoint = [Convert]::ToHexString([byte[]](@(4) + $public.Q.X + $public.Q.Y)).ToLowerInvariant()
}
