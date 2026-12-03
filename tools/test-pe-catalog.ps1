param(
    [Parameter(Mandatory)][string]$Image,
    [string]$Catalog,
    [switch]$AllRows
)

# Independent reader for the validation fixtures. Installed catalog discovery is used only by this test.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security.Cryptography.Pkcs
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class CatalogFileOracle {
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    struct CatalogInfo {
        public uint size;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst=260)] public string path;
    }
    [DllImport("wintrust.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool CryptCATAdminAcquireContext2(out IntPtr admin, IntPtr subsystem, string algorithm, IntPtr policy, uint flags);
    [DllImport("wintrust.dll", SetLastError=true)]
    static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr admin, SafeFileHandle file, ref uint size, byte[] hash, uint flags);
    [DllImport("wintrust.dll", SetLastError=true)]
    static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr admin, byte[] hash, uint size, uint flags, IntPtr previous);
    [DllImport("wintrust.dll", SetLastError=true)]
    static extern bool CryptCATCatalogInfoFromContext(IntPtr catalog, ref CatalogInfo info, uint flags);
    [DllImport("wintrust.dll")]
    static extern bool CryptCATAdminReleaseCatalogContext(IntPtr admin, IntPtr catalog, uint flags);
    [DllImport("wintrust.dll")]
    static extern bool CryptCATAdminReleaseContext(IntPtr admin, uint flags);

    public static string[] Digest(string path, string algorithm, bool discover) {
        IntPtr admin;
        if (!CryptCATAdminAcquireContext2(out admin,IntPtr.Zero,algorithm,IntPtr.Zero,0)) throw new Win32Exception();
        try {
            using (var file=File.OpenRead(path)) {
                uint size=0;
                if (!CryptCATAdminCalcHashFromFileHandle2(admin,file.SafeFileHandle,ref size,null,0) || size>64) throw new Win32Exception();
                var digest=new byte[size];
                if (!CryptCATAdminCalcHashFromFileHandle2(admin,file.SafeFileHandle,ref size,digest,0)) throw new Win32Exception();
                string cat=null;
                if (discover) {
                    var item=CryptCATAdminEnumCatalogFromHash(admin,digest,size,0,IntPtr.Zero);
                    if (item==IntPtr.Zero) throw new Win32Exception();
                    try {
                        var info=new CatalogInfo {size=(uint)Marshal.SizeOf<CatalogInfo>()};
                        if (!CryptCATCatalogInfoFromContext(item,ref info,0)) throw new Win32Exception();
                        cat=info.path;
                    } finally { CryptCATAdminReleaseCatalogContext(admin,item,0); }
                }
                return new string[] {Convert.ToHexString(digest).ToLowerInvariant(),cat};
            }
        } finally { CryptCATAdminReleaseContext(admin,0); }
    }
}
'@

function Get-Hex([byte[]]$Bytes) { [Convert]::ToHexString($Bytes).ToLowerInvariant() }
function Get-Sha([byte[]]$Bytes) { Get-Hex ([Security.Cryptography.SHA256]::HashData($Bytes)) }
$pe = (Get-Item -LiteralPath $Image).FullName
$first = [CatalogFileOracle]::Digest($pe, 'SHA256', !$Catalog)
$sha1 = [CatalogFileOracle]::Digest($pe, 'SHA1', $false)[0]
if (!$Catalog) { $Catalog = $first[1] }
$path = (Get-Item -LiteralPath $Catalog).FullName
$bytes = [IO.File]::ReadAllBytes($path)
$cms = [Security.Cryptography.Pkcs.SignedCms]::new()
$cms.Decode($bytes)
if ($cms.ContentInfo.ContentType.Value -ne '1.3.6.1.4.1.311.10.1') { throw 'Expected signed CTL' }
$signers = @(foreach ($signer in $cms.SignerInfos) {
    $verified = $true
    try { $signer.CheckSignature($true) } catch [Security.Cryptography.CryptographicException] { $verified = $false }
    $cert = Get-Sha $signer.Certificate.RawData
    if ($cert -notin @($cms.Certificates | ForEach-Object { Get-Sha $_.RawData })) { throw 'Missing embedded signer certificate' }
    $signature = $signer.GetSignature()
    [pscustomobject]@{cert=$cert; valid=$verified; hashOid=$signer.DigestAlgorithm.Value; signatureHash=(Get-Sha $signature); signatureBytes=$signature.Length}
})
$der = [System.Formats.Asn1.AsnEncodingRules]::DER
$reader = [System.Formats.Asn1.AsnReader]::new($cms.ContentInfo.Content, $der)
$ctl = $reader.ReadSequence()
$reader.ThrowIfNotEmpty()
$oids = @()
$table = $null
while ($ctl.HasData) {
    $tag = $ctl.PeekTag()
    $encoded = $ctl.ReadEncodedValue()
    if ($tag.TagClass -ne 'Universal' -or $tag.TagValue -ne 16) { continue }
    $seq = [System.Formats.Asn1.AsnReader]::new($encoded, $der).ReadSequence()
    if ($seq.HasData -and $seq.PeekTag().TagValue -eq 6) { $oids += $seq.ReadObjectIdentifier() }
    else {
        if ($null -ne $table) { throw 'Duplicate member table' }
        $table = $seq
    }
}
if ($oids.Count -ne 2 -or $oids[0] -ne '1.3.6.1.4.1.311.12.1.1' -or $null -eq $table) { throw 'Unexpected catalog layout' }
$legacy = $oids[1] -eq '1.3.6.1.4.1.311.12.1.2'
if (!$legacy -and $oids[1] -ne '1.3.6.1.4.1.311.12.1.3') { throw 'Unexpected catalog identifiers' }
$count = 0
$rows = @(while ($table.HasData) {
    $ordinal = $count++
    $row = $table.ReadSequence()
    $identifier = $row.ReadOctetString()
    $tag = if ($legacy) { [Text.Encoding]::Unicode.GetString($identifier).TrimEnd([char]0).ToLowerInvariant() } else { Get-Hex $identifier }
    $attrs = $row.ReadSetOf($true)
    $row.ThrowIfNotEmpty()
    $indirect = $null
    $memberInfo = $null
    while ($attrs.HasData) {
        $attr = $attrs.ReadSequence()
        $oid = $attr.ReadObjectIdentifier()
        if ($oid -in '1.3.6.1.4.1.311.12.2.2','1.3.6.1.4.1.311.12.2.3') {
            $memberInfo = Get-Sha $attr.ReadSetOf($true).ReadEncodedValue().ToArray()
        }
        if ($oid -ne '1.3.6.1.4.1.311.2.1.4') { continue }
        $value = $attr.ReadSetOf($true).ReadEncodedValue()
        $ind = [System.Formats.Asn1.AsnReader]::new($value, $der).ReadSequence()
        $object = $ind.ReadSequence().ReadObjectIdentifier()
        $digest = $ind.ReadSequence()
        $algorithm = $digest.ReadSequence().ReadObjectIdentifier()
        $hex = Get-Hex $digest.ReadOctetString()
        $indirect = [pscustomobject]@{sha=(Get-Sha $value.ToArray()); bytes=$value.Length; object=$object; algorithm=$algorithm; hex=$hex}
    }
    if ($AllRows -or $tag -in $first[0],$sha1 -or ($indirect -and $indirect.hex -in $first[0],$sha1)) {
        [pscustomobject]@{ordinal=$ordinal; id=(Get-Sha $identifier); tag=$tag; info=$memberInfo; indirect=$indirect}
    }
})
[pscustomobject]@{sha1=$sha1; sha256=$first[0]; catalog=$path; catalogSha=(Get-Sha $bytes); ctlSha=(Get-Sha $cms.ContentInfo.Content)
    format=$oids[1]; signers=$signers; count=$count; rows=$rows} | ConvertTo-Json -Depth 9 -Compress
