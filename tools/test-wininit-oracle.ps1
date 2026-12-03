param([Parameter(Mandatory)][string]$Archive, [switch]$Export)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$name = 'Microsoft-Windows-Wininit'
$guid = [guid]'206f6dea-d3c5-4d10-bc72-989f03c8b84b'
$query = "Provider[@Name='$name'] and (EventID=13 or EventID=14 or EventID=15 or EventID=16 or EventID=17)"
if ($Export) {
    if (Test-Path -LiteralPath $Archive) { throw 'The archive destination is occupied' }
    $boot = Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-Kernel-General'; Id=12} -MaxEvents 1
    & wevtutil.exe epl System $Archive "/q:*[System[($query) or EventRecordID='$($boot.RecordId)']]"
    if ($LASTEXITCODE) { throw 'Could not export Wininit and the boot control' }
}
$saved = @(Get-WinEvent -Path $Archive -FilterXPath "*[System[$query]]" -Oldest)
$other = Get-WinEvent -Path $Archive -FilterXPath "*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=12]]" -MaxEvents 1 -ErrorAction SilentlyContinue
$rows = @(foreach ($e in $saved) {
    $raw = $e.ToXml()
    $xml = ([xml]$raw).Event
    if ($e.ProviderId -ne $guid -or [guid]$xml.System.Provider.Guid -ne $guid -or $xml.System.Provider.Name -cne $name -or
        $e.LogName -cne 'System' -or $xml.System.Channel -cne $e.LogName -or $xml.System.Computer -cne $e.MachineName -or
        [uint64]$xml.System.EventRecordID -ne $e.RecordId -or [int]$xml.System.EventID -ne $e.Id -or [int]$xml.System.Version -ne $e.Version -or
        [DateTimeOffset]::Parse($xml.System.TimeCreated.SystemTime).UtcDateTime.ToFileTimeUtc() -ne $e.TimeCreated.ToFileTimeUtc()) {
        throw 'Wininit metadata differs between the Windows Event Log and rendered XML'
    }
    $nodes = @($xml.SelectNodes("*[local-name()='EventData']/*"))
    $fields = [ordered]@{}
    if ($e.Properties.Count -ne $nodes.Count) { throw 'Different Wininit payload sizes' }
    for ($i=0; $i -lt $nodes.Count; $i++) {
        $n = $nodes[$i]
        $key = $n.GetAttribute('Name')
        $text = $n.InnerText
        $value = $e.Properties[$i].Value
        $number = if ($text.StartsWith('0x',[StringComparison]::OrdinalIgnoreCase)) { [Convert]::ToUInt32($text,16) } else { [uint32]$text }
        if ($value -isnot [uint32] -or $number -ne $value -or !$key -or $fields.Contains($key)) { throw 'Wininit native field differs from XML' }
        $fields[$key] = $value
    }
    [pscustomobject]@{ record=[string]$e.RecordId; computer=$e.MachineName; event=$e.Id; version=$e.Version; fields=$fields;
        ticks=[string]$e.TimeCreated.ToFileTimeUtc(); xml_sha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::Unicode.GetBytes($raw))).ToLowerInvariant() }
})
$manifest = @{}
foreach ($e in (Get-WinEvent -ListProvider $name).Events | Where-Object { $_.Id -in (13..17) -and $_.Version -eq 0 }) {
    $fields = @(if ($e.Template) { foreach ($n in ([xml]$e.Template).template.data) { "$($n.name) $($n.inType)" } })
    $manifest[[string]$e.Id] = $fields
}
[pscustomobject]@{rows=$rows; other=if($other){[string]$other.RecordId}else{$null}; manifest=$manifest} | ConvertTo-Json -Depth 5 -Compress
