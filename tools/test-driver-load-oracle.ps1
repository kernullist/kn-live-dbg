param([Parameter(Mandatory)][string]$Archive, [switch]$Export)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$name = 'Microsoft-Windows-Sysmon'
$channel = 'Microsoft-Windows-Sysmon/Operational'
$guid = [guid]'5770385f-c22a-43e0-bf4c-06f5698ffbd9'
$filter = "*[System[Provider[@Name='$name'] and EventID=6]]"
if ($Export) {
    if (Test-Path -LiteralPath $Archive) { throw 'Archive destination already exists' }
    try {
        $null = Get-WinEvent -ListLog $channel -ErrorAction Stop
        $latest = @(Get-WinEvent -LogName $channel -FilterXPath $filter -MaxEvents 8 -ErrorAction Stop)
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingLogsFound,*') { $reason = 'channel_absent' }
        elseif ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound,*') { $reason = 'no_driver_load_records' }
        else { throw }
        [pscustomobject]@{availability=$reason;rows=@()} | ConvertTo-Json -Compress
        return
    }
    $oldest = $latest[-1].RecordId
    $newest = $latest[0].RecordId
    $bounded = "*[System[Provider[@Name='$name'] and EventID=6 and EventRecordID >= $oldest and EventRecordID <= $newest]]"
    & wevtutil.exe epl $channel $Archive "/q:$bounded"
    if ($LASTEXITCODE) { throw 'Could not export the bounded original driver loads' }
}
$rows = @(foreach ($e in (Get-WinEvent -Path $Archive -FilterXPath $filter -Oldest)) {
    $text = $e.ToXml()
    $doc = ([xml]$text).Event
    $data = @($doc.EventData.Data)
    $native = @($e.Properties)
    $ticks = $e.TimeCreated.ToFileTimeUtc()
    # EventLogRecord exposes the unsigned field through a signed Int64 property.
    $record = [BitConverter]::ToUInt64([BitConverter]::GetBytes([long]$e.RecordId), 0)
    if ($e.ProviderId -ne $guid -or [guid]$doc.System.Provider.Guid -ne $guid -or $doc.System.Provider.Name -cne $name -or
        $e.LogName -cne $channel -or $doc.System.Channel -cne $channel -or $e.Id -ne 6 -or [int]$doc.System.EventID -ne $e.Id -or
        $e.Version -ne [int]$doc.System.Version -or $record -ne [uint64]$doc.System.EventRecordID -or
        $doc.System.Computer -cne $e.MachineName -or $ticks -ne [DateTimeOffset]::Parse($doc.System.TimeCreated.SystemTime).UtcDateTime.ToFileTimeUtc() -or
        $data.Count -ne $native.Count) { throw 'Original Sysmon metadata differs from the typed record' }
    $fields = [ordered]@{}
    for ($i=0; $i -lt $data.Count; $i++) {
        $key = $data[$i].GetAttribute('Name')
        $value = $native[$i].Value
        if ($fields.Contains($key)) { throw 'Duplicate native property name' }
        if ($key -ceq 'SequenceNumber') {
            if ($value -isnot [uint64] -or $value -ne [uint64]$data[$i].InnerText) { throw 'Native sequence number differs' }
        } elseif ($value -isnot [string] -or $value -cne $data[$i].InnerText) { throw 'Native Unicode property differs' }
        $fields[$key] = [string]$value
    }
    $utc = [DateTimeOffset]::ParseExact($fields.UtcTime,'yyyy-MM-dd HH:mm:ss.fff',
        [Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::AssumeUniversal)
    [pscustomobject]@{record=[string]$record;version=$e.Version;computer=$e.MachineName;ticks=[string]$ticks;
        load_ticks=[string]$utc.UtcDateTime.ToFileTimeUtc();fields=$fields;
        xml_hash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::Unicode.GetBytes($text))).ToLowerInvariant()}
})
if ($Export -and (($rows.record -join ',') -cne (($latest | Sort-Object RecordId | ForEach-Object RecordId) -join ','))) {
    throw 'Original record selection changed during export'
}
$other = if (!$Export) {
    Get-WinEvent -Path $Archive -FilterXPath "*[System[Provider[@Name='$name'] and EventID != 6]]" -Oldest -MaxEvents 1 -ErrorAction SilentlyContinue |
        ForEach-Object { [string]$_.RecordId }
}
[pscustomobject]@{availability='read';rows=$rows;other_record=$other} | ConvertTo-Json -Compress -Depth 5
