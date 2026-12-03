param([Parameter(Mandatory)][string]$Archive, [switch]$Export)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$name = 'Microsoft-Windows-Security-Auditing'
$guid = [guid]'54849625-5478-4994-a5ba-3e3b0328c30d'
$filter = "*[System[Provider[@Name='$name'] and EventID=4826]]"
if ($Export) {
    if (Test-Path -LiteralPath $Archive) { throw 'Archive destination already exists' }
    $latest = @(Get-WinEvent -LogName Security -FilterXPath $filter -MaxEvents 8)
    $oldest = $latest[-1].RecordId
    $newest = $latest[0].RecordId
    $bounded = "*[System[Provider[@Name='$name'] and EventID=4826 and EventRecordID >= $oldest and EventRecordID <= $newest]]"
    & wevtutil.exe epl Security $Archive "/q:$bounded"
    if ($LASTEXITCODE) { throw 'Could not export the original boot configuration audits' }
}
$layout = @('SubjectUserSid','SubjectUserName','SubjectDomainName','SubjectLogonId','LoadOptions',
    'AdvancedOptions','ConfigAccessPolicy','RemoteEventLogging','KernelDebug','VsmLaunchType','TestSigning',
    'FlightSigning','DisableIntegrityChecks','HypervisorLoadOptions','HypervisorLaunchType','HypervisorDebug')
$rows = @(foreach ($e in (Get-WinEvent -Path $Archive -FilterXPath $filter -Oldest)) {
    $text = $e.ToXml()
    $xml = ([xml]$text).Event
    $fields = @($xml.EventData.Data)
    $ticks = $e.TimeCreated.ToFileTimeUtc()
    if ($e.ProviderId -ne $guid -or [guid]$xml.System.Provider.Guid -ne $guid -or $xml.System.Provider.Name -cne $name -or
        $e.LogName -cne 'Security' -or $xml.System.Channel -cne $e.LogName -or $xml.System.Computer -cne $e.MachineName -or
        $e.Id -ne 4826 -or [int]$xml.System.EventID -ne $e.Id -or $e.Version -ne 0 -or [int]$xml.System.Version -ne $e.Version -or
        [uint64]$xml.System.EventRecordID -ne $e.RecordId -or [DateTimeOffset]::Parse($xml.System.TimeCreated.SystemTime).UtcDateTime.ToFileTimeUtc() -ne $ticks -or
        $fields.Count -ne $layout.Count -or $e.Properties.Count -ne $layout.Count) { throw 'Inconsistent source audit identity or layout' }
    $settings = [ordered]@{}
    for ($i=0; $i -lt $layout.Count; $i++) {
        $field = $fields[$i]
        $v = $e.Properties[$i].Value
        if ($field.GetAttribute('Name') -cne $layout[$i]) { throw 'Unexpected audit field order' }
        if ($i -eq 0) {
            if ($v -isnot [Security.Principal.SecurityIdentifier] -or $v.Value -cne $field.InnerText) { throw 'SID mismatch' }
        } elseif ($i -eq 3) {
            if ($v -isnot [uint64] -or $v -ne [Convert]::ToUInt64($field.InnerText,16)) { throw 'Logon ID mismatch' }
        } else {
            if ($v -isnot [string] -or $v -cne $field.InnerText) { throw 'Native and XML strings differ' }
            if ($i -ge 5 -and $i -ne 13) { $settings[$layout[$i]] = $v }
        }
    }
    [pscustomobject]@{record=[string]$e.RecordId;computer=$e.MachineName;ticks=[string]$ticks;settings=$settings;
        digest=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::Unicode.GetBytes($text))).ToLowerInvariant()}
})
$startups = @(Get-WinEvent -Path $Archive -FilterXPath "*[System[Provider[@Name='$name'] and EventID=4608]]" -Oldest -ErrorAction SilentlyContinue |
    ForEach-Object { [string]$_.RecordId })
[pscustomobject]@{rows=$rows;startup_records=$startups} | ConvertTo-Json -Depth 5 -Compress
