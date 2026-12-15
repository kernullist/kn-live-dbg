#Requires -Version 7.4
# Run inside the trusted supervisor. The key stays in this process.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][Security.Cryptography.ECDsa]$SigningKey,
    [Parameter(Mandatory)][string]$Challenge,
    [Parameter(Mandatory)][string]$PythonExe,
    [Parameter(Mandatory)][string]$PythonSha256,
    [Parameter(Mandatory)][string]$Package,
    [Parameter(Mandatory)][string]$PackageSha256,
    [Parameter(Mandatory)][string]$WriterExe,
    [Parameter(Mandatory)][string]$WriterSha256,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string[]]$Cpu = @(),
    [switch]$ProbeLoss
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (!$IsWindows) { throw 'Windows is required' }

if (!('KnLiveDbg.CanaryLaunchFiles' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace KnLiveDbg {
    public sealed class CanaryLaunchFiles {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share,
            IntPtr security, uint creation, uint flags, IntPtr template);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetFileInformationByHandleEx(SafeFileHandle h, int kind, [Out] byte[] data, int size);

        public static SafeFileHandle Hold(string path, bool directory) {
            // Open the component itself and deny deletion throughout launch.
            var h = CreateFileW(path, directory ? 0x81u : 0x80000000u, directory ? 3u : 1u,
                IntPtr.Zero, 3, 0x02300000u, IntPtr.Zero);
            var data = new byte[8];
            if (h.IsInvalid || !GetFileInformationByHandleEx(h, 9, data, data.Length) ||
                (BitConverter.ToUInt32(data, 0) & 0x441410u) != (directory ? 0x10u : 0u)) {
                h.Dispose();
                throw new IOException("Expected a local component without redirection or recall");
            }
            return h;
        }

        public static string Identity(SafeFileHandle h) {
            var data = new byte[24];
            if (!GetFileInformationByHandleEx(h, 18, data, data.Length) ||
                new Guid(new ReadOnlySpan<byte>(data, 8, 16)) == Guid.Empty)
                throw new IOException("File identity unavailable");
            return Convert.ToHexString(data);
        }
    }
}
'@
}

function ConvertTo-ObserverBase64Url([byte[]]$Bytes) {
    [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function Get-ObserverPath([string]$Name) {
    if ($Name -notmatch '^[A-Za-z]:[\\/]' -or $Name.Substring(2) -match '[:*?"<>|\x00-\x1f]' -or
        $Name -match '(?:[. ](?:[\\/]|$))' -or [IO.DriveInfo]::new($Name.Substring(0,3)).DriveType -ne 'Fixed') {
        throw 'Use an absolute path on a fixed local drive'
    }
    $path = [IO.Path]::GetFullPath($Name)
    $dir = [IO.Directory]::GetParent($path)
    if ($null -eq $dir) { throw 'Expected a file or new directory' }
    $parts = [Collections.Generic.Stack[string]]::new()
    while ($null -ne $dir.Parent) {
        $parts.Push($dir.FullName)
        $dir = $dir.Parent
    }
    foreach ($part in $parts) {
        if ($directories.Add($part)) {
            $leases.Push([KnLiveDbg.CanaryLaunchFiles]::Hold($part, $true))
        }
    }
    $path
}

function Open-ObserverInput([string]$File, [string]$Pin, [string]$Extension, [long]$Limit) {
    $path = Get-ObserverPath $File
    if ([IO.Path]::GetExtension($path) -ne $Extension -or $Pin -notmatch '\A[a-f0-9]{64}\z') {
        throw 'Invalid launch input'
    }
    $handle = [KnLiveDbg.CanaryLaunchFiles]::Hold($path, $false)
    $leases.Push($handle)
    $stream = [IO.FileStream]::new($handle, [IO.FileAccess]::Read)
    $leases.Push($stream)
    if (!$stream.Length -or $stream.Length -gt $Limit -or
        [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)) -ine $Pin) {
        throw 'Launch file digest or size mismatch'
    }
    [pscustomobject]@{ Path = $path; Identity = [KnLiveDbg.CanaryLaunchFiles]::Identity($handle) }
}

function Read-ObserverTick([object]$Value) {
    [long]$number = 0
    if ($Value -isnot [string] -or $Value -cnotmatch '\A[1-9][0-9]{0,18}\z' -or
        ![long]::TryParse($Value, [ref]$number)) { throw 'Invalid receipt clock' }
    $number
}

$public = $SigningKey.ExportParameters($false)
if ($public.Curve.Oid.Value -cne [Security.Cryptography.ECCurve+NamedCurves]::nistP256.Oid.Value -or
    $public.Q.X.Length -ne 32 -or $public.Q.Y.Length -ne 32 -or
    $Challenge -notmatch '\A[a-f0-9]{64}\z' -or $Challenge -eq ('0' * 64) -or $Cpu.Count -gt 64) {
    throw 'Expected P-256, a nonzero 32-byte challenge and at most 64 CPUs'
}
$Challenge = $Challenge.ToLowerInvariant()
$directories = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$leases = [Collections.Generic.Stack[IDisposable]]::new()
$observer = [Diagnostics.Process]::new()
$started = $false
try {
    $python = Open-ObserverInput $PythonExe $PythonSha256 '.exe' 64MB
    $bundle = Open-ObserverInput $Package $PackageSha256 '.pyz' 4MB
    $writer = Open-ObserverInput $WriterExe $WriterSha256 '.exe' 64MB
    $folder = Get-ObserverPath $OutputDirectory
    if ([IO.Path]::Exists($folder)) { throw 'Choose a fresh observation directory' }
    $info = $observer.StartInfo
    $info.FileName = $python.Path
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.WorkingDirectory = [IO.Path]::GetDirectoryName($python.Path)
    $info.RedirectStandardInput = $info.RedirectStandardOutput = $info.RedirectStandardError = $true
    foreach ($arg in @('-I', '-S', '-B', $bundle.Path, '--exe', $writer.Path, '--exe-sha256', $WriterSha256,
                       '--output', $folder, '--supervisor-challenge', $Challenge)) {
        $info.ArgumentList.Add($arg)
    }
    foreach ($number in $Cpu) {
        if ($number -cnotmatch '\A0:(?:[0-9]|[1-5][0-9]|6[0-3])\z') { throw 'Invalid CPU request' }
        $info.ArgumentList.Add('--cpu')
        $info.ArgumentList.Add($number)
    }
    if ($ProbeLoss) { $info.ArgumentList.Add('--probe-loss') }
    $begin = [Diagnostics.Stopwatch]::GetTimestamp()
    $started = $observer.Start()
    if (!$started) { throw 'Observer launch failed' }
    $observer.StandardInput.Close()
    $output = $observer.StandardOutput.ReadToEndAsync()
    $errors = $observer.StandardError.ReadToEndAsync()
    $created = $observer.StartTime.ToFileTimeUtc()
    $running = [KnLiveDbg.CanaryLaunchFiles]::Hold($observer.MainModule.FileName, $false)
    $leases.Push($running)
    if ([KnLiveDbg.CanaryLaunchFiles]::Identity($running) -cne $python.Identity) { throw 'Unexpected running interpreter' }
    if (!$observer.WaitForExit(180000)) { throw 'Observer timeout' }
    $end = [Diagnostics.Stopwatch]::GetTimestamp()
    $exited = $observer.ExitTime.ToFileTimeUtc()
    if (!$output.Wait(5000) -or !$errors.Wait(5000) -or $observer.ExitCode -ne 0 -or
        $errors.Result.Length -or $output.Result.Length -gt 8192) { throw 'Observer did not finish cleanly' }
    $r = ConvertFrom-Json -InputObject $output.Result -AsHashtable -NoEnumerate
    if ($r.schema -cne 'kn.etl_canary_observation.v2' -or $r.status -cne 'matched' -or
        $r.observer_challenge -cne $Challenge -or $r.observer_pid -ne $observer.Id -or
        (Read-ObserverTick $r.observer_create_filetime) -ne $created -or $r.exe_sha256 -ine $WriterSha256 -or
        (Read-ObserverTick $r.qpc_frequency) -ne [Diagnostics.Stopwatch]::Frequency -or
        $begin -gt (Read-ObserverTick $r.witness_begin_qpc) -or (Read-ObserverTick $r.witness_end_qpc) -gt $end -or
        (Read-ObserverTick $r.process_exit_filetime) -gt $exited) { throw 'Observer lifetime or launch mismatch' }
    foreach ($field in 'canary_report_sha256','writer_witness_sha256','etl_sha256') {
        if ($r[$field] -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Missing evidence digest' }
    }
    # The observer's read leases ended when it exited. Reopen and hash
    # the entire set before signing, and retain it through publication.
    if ($r.session_id -cnotmatch '\A[0-9A-F]{8}-(?:[0-9A-F]{4}-){3}[0-9A-F]{12}\z' -or
        $r.etl_name -cne ('kn-etw-canary-' + $r.session_id + '.etl')) { throw 'Unexpected ETL name' }
    $null = Open-ObserverInput ([IO.Path]::Combine($folder, $r.etl_name)) $r.etl_sha256 '.etl' 4MB
    $null = Open-ObserverInput ([IO.Path]::Combine($folder, 'writer.json')) $r.canary_report_sha256 '.json' 512KB
    $null = Open-ObserverInput ([IO.Path]::Combine($folder, 'writer-witness.json')) $r.writer_witness_sha256 '.json' 8KB
    $schema = 'kn.etl_canary_supervision.v1'
    $header = [ordered]@{ alg = 'ES256'; typ = $schema + '+jws' } | ConvertTo-Json -Compress
    $claims = [ordered]@{
        schema = $schema
        role = 'canary_supervisor'
        observer_challenge = $Challenge
        observer_python_sha256 = $PythonSha256.ToLowerInvariant()
        observer_package_sha256 = $PackageSha256.ToLowerInvariant()
        session_id = $r.session_id
        provider_id = $r.provider_id
        etl_sha256 = $r.etl_sha256
        exe_sha256 = $WriterSha256.ToLowerInvariant()
        canary_report_sha256 = $r.canary_report_sha256
        writer_witness_sha256 = $r.writer_witness_sha256
        observer_pid = $observer.Id
        observer_create_filetime = [string]$created
        observer_exit_filetime = [string]$exited
        observer_exit_code = $observer.ExitCode
        qpc_frequency = [string][Diagnostics.Stopwatch]::Frequency
        supervisor_begin_qpc = [string]$begin
        supervisor_end_qpc = [string]$end
    } | ConvertTo-Json -Compress
    $enc = [Text.Encoding]::UTF8
    $body = (ConvertTo-ObserverBase64Url $enc.GetBytes($header)) + '.' + (ConvertTo-ObserverBase64Url $enc.GetBytes($claims))
    $hash = [Security.Cryptography.HashAlgorithmName]::SHA256
    $format = [Security.Cryptography.DSASignatureFormat]::IeeeP1363FixedFieldConcatenation
    $sig = $SigningKey.SignData($enc.GetBytes($body), $hash, $format)
    if ($sig.Length -ne 64 -or !$SigningKey.VerifyData($enc.GetBytes($body), $sig, $hash, $format)) {
        throw 'Supervisor could not verify the statement'
    }
    $token = $enc.GetBytes($body + '.' + (ConvertTo-ObserverBase64Url $sig))
    $target = Get-ObserverPath ([IO.Path]::Combine($folder, 'observer.jws'))
    $sink = [IO.File]::Open($target, 'CreateNew', 'Write', 'None')
    try { $sink.Write($token); $sink.Flush($true) } finally { $sink.Dispose() }
    [pscustomobject]@{
        StatementSha256 = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($token)).ToLowerInvariant()
        Receipt = $r
    }
}
finally {
    try {
        if ($started -and !$observer.HasExited) {
            $observer.Kill($true)
            if (!$observer.WaitForExit(15000)) { throw 'Observer exit was not confirmed' }
        }
    }
    finally {
        $observer.Dispose()
        while ($leases.Count) { $leases.Pop().Dispose() }
    }
}
