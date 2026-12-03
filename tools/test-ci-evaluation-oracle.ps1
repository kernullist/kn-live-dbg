param([Parameter(Mandatory)][string]$Archive, [string]$ExportLeaf, [uint64]$WitnessOnly)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$channel = 'Microsoft-Windows-CodeIntegrity/Operational'
$decisions = @(3004, 3033, 3034, 3076, 3077)
function Hash-Bytes([byte[]]$Bytes) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}
if ($ExportLeaf) {
    if ($ExportLeaf -cnotmatch '^kn-ci-[a-f0-9]{32}\.dll$') { throw 'Expected the owned resource fixture name' }
    $until = [DateTime]::UtcNow.AddSeconds(12)
    do {
        $found = @(Get-WinEvent -FilterHashtable @{LogName=$channel; Id=$decisions} -MaxEvents 256 -ErrorAction SilentlyContinue | Where-Object {
            $name = @((([xml]$_.ToXml()).Event.EventData.Data) | Where-Object Name -in 'FileNameBuffer','File Name' | ForEach-Object { $_.'#text' })
            $name.Count -eq 1 -and [IO.Path]::GetFileName($name[0]) -ceq $ExportLeaf
        })
        $activity = if ($found.Count -eq 1 -and $found[0].ActivityId) { $found[0].ActivityId.ToString('B') }
        if ($activity) {
            $correlation = "Correlation[@ActivityID='$activity']"
            $detail = Get-WinEvent -LogName $channel -FilterXPath "*[System[EventID=3089 and $correlation]]" -MaxEvents 1 -ErrorAction SilentlyContinue
            if ($detail) { break }
        }
        Start-Sleep -Milliseconds 200
    } while ([DateTime]::UtcNow -lt $until)
    if (!$activity -or !$detail) { throw 'Missing recorded decision or signature detail for the owned resource image' }
    $filter = if ($WitnessOnly) { "*[System[EventRecordID='$WitnessOnly' and $correlation]]" } else { "*[System[$correlation]]" }
    & wevtutil.exe epl $channel $Archive "/q:$filter"
    if ($LASTEXITCODE) { throw 'Could not export the owned activity' }
}
$events = @(Get-WinEvent -Path $Archive -Oldest)
$computers = @{}
$rows = @(foreach ($r in $events | Where-Object { $_.Id -in ($decisions + 3089) }) {
    $raw = $r.ToXml()
    $xml = [xml]$raw
    $data = @($xml.Event.EventData.Data)
    $props = $r.Properties
    if ($r.ProviderName -cne 'Microsoft-Windows-CodeIntegrity' -or $r.LogName -cne $channel -or
        $r.ProviderId.ToString('D') -cne '4ee76bd8-3cf4-44a0-a0ac-3937643e37a3' -or $data.Count -ne $props.Count -or
        ([guid]$xml.Event.System.Correlation.ActivityID) -ne $r.ActivityId -or
        [DateTimeOffset]::Parse($xml.Event.System.TimeCreated.SystemTime).UtcDateTime.ToFileTimeUtc() -ne $r.TimeCreated.ToFileTimeUtc()) {
        throw 'Unexpected recorded metadata or property count'
    }
    $values = [ordered]@{}
    $file = $null
    for ($i=0; $i -lt $data.Count; $i++) {
        $key = [string]$data[$i].Name
        $p = $props[$i].Value
        $text = [string]$data[$i].'#text'
        if ($p -is [string]) {
            if ($text -cne $p) { throw 'Recorded string differs from XML' }
            if ($key -cin 'FileNameBuffer','File Name') { $file = [IO.Path]::GetExtension($p).ToLowerInvariant() }
            $value = if ($key -cin 'PublisherName','IssuerName','FileVersion') { $p } else {
                @{utf16le_sha256=(Hash-Bytes ([Text.Encoding]::Unicode.GetBytes($p)))}
            }
        } elseif ($p -is [byte[]]) {
            $value = [Convert]::ToHexString($p).ToLowerInvariant()
            if ($text -ine $value) { throw 'Recorded binary differs from XML' }
        } elseif ($p -is [DateTime]) {
            $value = [string]$p.ToFileTimeUtc()
            if ([string][DateTimeOffset]::Parse($text).UtcDateTime.ToFileTimeUtc() -cne $value) { throw 'Recorded time differs from XML' }
        } elseif ($p -is [Guid]) { $value = $text.ToLowerInvariant(); if ([Guid]$text -ne $p) { throw 'Recorded GUID differs from XML' }
        } elseif ($p -is [bool]) { $value = $p; if ([bool]::Parse($text) -ne $value) { throw 'Recorded boolean differs from XML' }
        } elseif ($p -is [uint64]) { $value=[string]$p; if ($value -cne $text) { throw 'Recorded UInt64 differs from XML' }
        } else {
            $value = if ($p -is [int32]) { [BitConverter]::ToUInt32([BitConverter]::GetBytes($p),0) } else { [uint64]$p }
            $num = if ($text.StartsWith('0x')) { [Convert]::ToUInt64($text,16) } else { [uint64]$text }
            if ($num -ne $value) { throw 'Recorded number differs from XML' }
        }
        if ($values.Contains($key)) { throw 'Duplicate manifest field' }
        $values[$key] = $value
    }
    $kind = switch ($file) { '.sys' {'sys_extension'} '.exe' {'exe_extension'} '.dll' {'dll_extension'} default {if($file){'other'}else{$null}} }
    $computers[[string]$r.RecordId] = $r.MachineName
    [pscustomobject]@{ event_record_id=[string]$r.RecordId; event_id=$r.Id; version=$r.Version;
        time_created_filetime=[string]$r.TimeCreated.ToFileTimeUtc(); activity_id=$r.ActivityId.ToString('D');
        rendered_xml_utf16le_sha256=(Hash-Bytes ([Text.Encoding]::Unicode.GetBytes($raw))); recorded_file_kind=$kind; manifest_fields=$values }
})
[pscustomobject]@{ rows=$rows; computers=$computers; total=$events.Count } | ConvertTo-Json -Depth 7 -Compress
