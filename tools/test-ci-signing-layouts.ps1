param([Parameter(Mandatory)][string]$OutputFile)
$ErrorActionPreference = 'Stop'
$provider = Get-WinEvent -ListProvider 'Microsoft-Windows-CodeIntegrity'
$events = @($provider.Events | Where-Object { $_.Id -in 3004,3033,3034,3076,3077,3089 } | Sort-Object Id,Version)
$lines = @(foreach ($e in $events) {
    $limit = switch ($e.Id) { 3004 {1} 3033 {0} 3034 {0} 3076 {5} 3077 {5} 3089 {3} }
    if ($e.Version -gt $limit) { continue }
    "#$($e.Id)`t$($e.Version)"
    foreach ($field in ([xml]$e.Template).template.data) {
        "$($field.name)`t$($field.inType -replace '^win:','')"
    }
    'end'
})
[IO.File]::WriteAllLines($OutputFile, [string[]]$lines, [Text.Encoding]::ASCII)
