param([Parameter(Mandatory)][string]$LiteralPath)

# Check public fixtures against their embedded signer certificates using signature-only verification.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security.Cryptography.Pkcs

function Get-Sha256([byte[]]$Bytes) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}

function Read-Message([byte[]]$Bytes) {
    $asn = [System.Formats.Asn1.AsnReader]::new($Bytes, [System.Formats.Asn1.AsnEncodingRules]::DER)
    $encoded = $asn.ReadEncodedValue().ToArray()
    $cms = [Security.Cryptography.Pkcs.SignedCms]::new()
    $cms.Decode($encoded)
    $source = [System.Formats.Asn1.AsnReader]::new($cms.ContentInfo.Content, [System.Formats.Asn1.AsnEncodingRules]::DER)
    $indirect = $source.ReadSequence()
    $image = $indirect.ReadSequence()
    $objectId = $image.ReadObjectIdentifier()
    $digest = $indirect.ReadSequence()
    $algorithm = $digest.ReadSequence().ReadObjectIdentifier()
    $signed = [Convert]::ToHexString($digest.ReadOctetString()).ToLowerInvariant()
    $indirect.ThrowIfNotEmpty()
    $source.ThrowIfNotEmpty()
    $signers = @(foreach ($s in $cms.SignerInfos) {
        $certificateHash = Get-Sha256 $s.Certificate.RawData
        if ($certificateHash -notin @($cms.Certificates | ForEach-Object { Get-Sha256 $_.RawData })) { throw 'Signer certificate missing from public message' }
        $verified = $true
        try { $s.CheckSignature($true) } catch [Security.Cryptography.CryptographicException] { $verified = $false }
        $nested = @(foreach ($attribute in $s.UnsignedAttributes) {
            if ($attribute.Oid.Value -eq '1.3.6.1.4.1.311.2.4.1') {
                foreach ($value in $attribute.Values) { Read-Message $value.RawData }
            }
        })
        $signature = $s.GetSignature()
        [pscustomobject]@{
            commonName = $s.Certificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
            cert = $certificateHash
            digestOid = $s.DigestAlgorithm.Value
            signatureOid = $s.SignatureAlgorithm.Value
            valid = $verified
            signatureBytes = $signature.Length
            signatureHash = (Get-Sha256 $signature)
            nested = $nested
        }
    })
    [pscustomobject]@{
        content = $cms.ContentInfo.ContentType.Value
        objectId = $objectId
        digestOid = $algorithm
        signed = $signed
        bytes = $encoded.Length
        sha = (Get-Sha256 $encoded)
        signers = $signers
    }
}

$stream = [IO.File]::OpenRead((Get-Item -LiteralPath $LiteralPath).FullName)
try {
    $pe = [Reflection.PortableExecutable.PEReader]::new($stream, [Reflection.PortableExecutable.PEStreamOptions]::LeaveOpen)
    try { $dir = $pe.PEHeaders.PEHeader.CertificateTableDirectory } finally { $pe.Dispose() }
    $stream.Position = $dir.RelativeVirtualAddress
    $reader = [IO.BinaryReader]::new($stream)
    $entries = @(while ($stream.Position -lt [long]$dir.RelativeVirtualAddress + $dir.Size) {
        $at = $stream.Position
        $length = $reader.ReadUInt32()
        $revision = $reader.ReadUInt16()
        $type = $reader.ReadUInt16()
        if ($length -lt 8 -or $length -gt $dir.Size -or $revision -ne 512 -or $type -ne 2) { throw 'Unexpected public certificate table' }
        $message = Read-Message $reader.ReadBytes($length - 8)
        [pscustomobject]@{offset = $at; length = $length; message = $message}
        $stream.Position = $at + (([long]$length + 7) -band (-bnot 7))
    })
    [pscustomobject]@{offset=$dir.RelativeVirtualAddress; bytes=$dir.Size; entries=$entries} | ConvertTo-Json -Depth 24 -Compress
} finally { $stream.Dispose() }
