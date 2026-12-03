param([Parameter(Mandatory)][string]$Archive, [switch]$Export)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$general = 'Microsoft-Windows-Kernel-General'
$kernel = 'Microsoft-Windows-Kernel-Boot'
$events = "(Provider[@Name='$general'] and EventID=12) or (Provider[@Name='$kernel'] and (EventID=153 or EventID=156))"
if ($Export) {
    if (Test-Path -LiteralPath $Archive) { throw 'Archive destination already exists' }
    $recent = @(Get-WinEvent -LogName System -FilterXPath "*[System[$events]]" -MaxEvents 32)
    $ranges = @(foreach ($policy in ($recent | Where-Object ProviderName -CEQ $kernel | Select-Object -First 3)) {
        $boot = $recent | Where-Object { $_.ProviderName -ceq $general -and $_.MachineName -ceq $policy.MachineName -and $_.RecordId -lt $policy.RecordId } | Select-Object -First 1
        if ($boot -and $policy.RecordId - $boot.RecordId -le 64) {
            "(EventRecordID >= $($boot.RecordId) and EventRecordID <= $($policy.RecordId))"
        }
    })
    if (!$ranges.Count) { throw 'No bounded boot and VBS record range was available' }
    & wevtutil.exe epl System $Archive "/q:*[System[$($ranges -join ' or ')]]"
    if ($LASTEXITCODE) { throw 'Could not export the original System record ranges' }
}
function Read-U32($entry, $node, $value) {
    if ($node.GetAttribute('Name') -cne $entry -or $value -isnot [uint32]) { throw 'Unexpected native or named field' }
    $text = $node.InnerText
    $n = if ($text.StartsWith('0x',[StringComparison]::OrdinalIgnoreCase)) { [Convert]::ToUInt32($text,16) } else { [uint32]$text }
    if ($n -ne $value) { throw 'Native and rendered numeric values differ' }
    $n
}
$saved = @(Get-WinEvent -Path $Archive -FilterXPath "*[System[$events]]" -Oldest)
$boots = @(foreach ($e in $saved | Where-Object ProviderName -CEQ $general) {
    $raw = ([xml]$e.ToXml()).Event
    $start = [DateTimeOffset]::Parse(($raw.EventData.Data | Where-Object Name -CEQ 'StartTime').'#text').UtcDateTime.ToFileTimeUtc()
    if ($e.Version -ne 0 -or $start -ne $e.Properties[6].Value.ToFileTimeUtc() -or $raw.System.Computer -cne $e.MachineName) { throw 'Unexpected boot start' }
    [pscustomobject]@{id=[string]$e.RecordId; start=[string]$start; computer=$e.MachineName; build=$e.Properties[2].Value; revision=$e.Properties[3].Value}
})
$rows = @(foreach ($e in $saved | Where-Object ProviderName -CEQ $kernel) {
    $xmlText = $e.ToXml()
    $raw = ([xml]$xmlText).Event
    $fields = @($raw.EventData.Data)
    if ($e.ProviderId -ne [guid]'15ca44ff-4d7a-4baa-bba5-0998955e531e' -or [guid]$raw.System.Provider.Guid -ne $e.ProviderId -or
        $raw.System.Provider.Name -cne $kernel -or $raw.System.Channel -cne 'System' -or $e.LogName -cne 'System' -or
        $raw.System.Computer -cne $e.MachineName -or [long]$raw.System.EventRecordID -ne $e.RecordId -or [int]$raw.System.EventID -ne $e.Id -or
        [int]$raw.System.Version -ne $e.Version -or $e.Version -ne 0 -or $fields.Count -ne 3 -or $e.Properties.Count -ne 3 -or
        [DateTimeOffset]::Parse($raw.System.TimeCreated.SystemTime).UtcDateTime.ToFileTimeUtc() -ne $e.TimeCreated.ToFileTimeUtc()) {
        throw 'Windows Event Log identity differs from the rendered XML'
    }
    $anchor = $boots | Where-Object { $_.computer -ceq $e.MachineName -and [uint64]$_.id -lt $e.RecordId } | Select-Object -Last 1
    $interior = @(if ($anchor -and $e.RecordId - [uint64]$anchor.id -in (2..64)) {
        $filter = "*[System[(EventRecordID > $($anchor.id) and EventRecordID < $($e.RecordId))]]"
        foreach ($r in (Get-WinEvent -Path $Archive -FilterXPath $filter -Oldest -ErrorAction SilentlyContinue)) {
            [pscustomobject]@{id=[string]$r.RecordId; event=$r.Id; provider=$r.ProviderName; same_host=($r.MachineName -ieq $e.MachineName); system=($r.LogName -ceq 'System')}
        }
    })
    [pscustomobject]@{id=[string]$e.RecordId; event=$e.Id; ticks=[string]$e.TimeCreated.ToFileTimeUtc(); computer=$e.MachineName;
        status=(Read-U32 'Status' $fields[0] $e.Properties[0].Value); reason=(Read-U32 'EnableDisableReason' $fields[1] $e.Properties[1].Value);
        policy=(Read-U32 'VsmPolicy' $fields[2] $e.Properties[2].Value); anchor=$anchor; interior=$interior;
        xml_sha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::Unicode.GetBytes($xmlText))).ToLowerInvariant()}
})
[pscustomobject]@{boots=$boots; policies=$rows} | ConvertTo-Json -Depth 6 -Compress
