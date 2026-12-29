param([switch]$Sanitize, [string]$Cli, [string]$OpenSsl)
$ErrorActionPreference = 'Stop'
if ($OpenSsl -and -not $Cli) { throw 'Clock witness validation requires -Cli.' }
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
. (Join-Path $PSScriptRoot 'msvc-validation-environment.ps1')
$validationEnvironment = Get-MsvcValidationEnvironment -Sanitize:$Sanitize
$variant = if ($Sanitize) { 'Release-asan' } else { 'Release' }
$output = Join-Path $repo ('.build\temporal-facts\' + $variant)
New-Item -ItemType Directory -Force -Path $output | Out-Null
$program = Join-Path $output 'temporal-facts-selftest.exe'
$flags = '/O2 /MD'
if ($Sanitize) {
    $flags += ' /fsanitize=address /Zi'
    Copy-Item -LiteralPath $validationEnvironment.AsanRuntimePath -Destination $output -Force
}
$sources = @('tools\temporal-facts-selftest.cpp', 'tools\temporal-event-clock-fixture.cpp', 'user\TemporalFactStore.cpp', 'user\EvidencePublication.cpp', 'user\EvidenceArrival.cpp',
    'tools\temporal-mapping-fixture.cpp', 'user\EvidenceMapping.cpp', 'user\EvidenceEventTime.cpp', 'user\SnapshotBootReceipt.cpp', 'user\EvidenceBundle.cpp', 'user\AnalystSnapshot.cpp') |
    ForEach-Object { '"' + (Join-Path $repo $_) + '"' }
$command = 'call "{0}" >nul && cl /nologo /std:c++17 /EHsc /W4 /WX /DWIN32_LEAN_AND_MEAN /DNOMINMAX {1} {2} /Fe:"{3}" /Fo:"{4}" /Fd:"{4}temporal.pdb" /link /INCREMENTAL:NO' -f $validationEnvironment.VcVarsPath, $flags, ($sources -join ' '), $program, ($output.Replace('\', '/') + '/')
$batch = Join-Path $output 'compile.cmd'
Set-Content -LiteralPath $batch -Value (@('@echo off', $command, 'exit /b %errorlevel%') -join [Environment]::NewLine) -Encoding ascii
& $batch
if ($LASTEXITCODE -ne 0) { throw "Temporal facts compilation failed: $LASTEXITCODE" }
$oracleArgs = @((Join-Path $PSScriptRoot 'test-temporal-facts.py'), '--exe', $program, '--output', $output)
if ($Cli) { $oracleArgs += @('--cli', (Resolve-Path -LiteralPath $Cli).Path) }
& python @oracleArgs
if ($LASTEXITCODE -ne 0) { throw "Temporal facts validation failed: $LASTEXITCODE" }
if ($Cli) {
    $recorder = Join-Path $output 'event-clock-recorder.exe'
    $recorderCommand = 'call "{0}" >nul && cl /nologo /std:c++17 /EHsc /W4 /WX /O2 /MD /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN /DNOMINMAX "{1}" /Fe:"{2}" /Fo:"{3}" /link /INCREMENTAL:NO' -f $validationEnvironment.VcVarsPath, (Join-Path $PSScriptRoot 'etl-statement-capture.cpp'), $recorder, ($output.Replace('\', '/') + '/')
    $recorderBatch = Join-Path $output 'compile-event-recorder.cmd'
    Set-Content -LiteralPath $recorderBatch -Value (@('@echo off', $recorderCommand, 'exit /b %errorlevel%') -join [Environment]::NewLine) -Encoding ascii
    & $recorderBatch
    if ($LASTEXITCODE -ne 0) { throw "Event clock recorder compilation failed: $LASTEXITCODE" }
    & python (Join-Path $PSScriptRoot 'test-evidence-event-time.py') --cli $Cli --fixture $program --recorder $recorder
    if ($LASTEXITCODE -ne 0) { throw "Evidence event clock validation failed: $LASTEXITCODE" }
    & python (Join-Path $PSScriptRoot 'test-etw-deliveries.py') --cli $Cli --fixture $program --recorder $recorder
    if ($LASTEXITCODE -ne 0) { throw "Evidence ETW delivery validation failed: $LASTEXITCODE" }
    & python -I -B (Join-Path $PSScriptRoot 'test-temporal-input-reads.py') --cli $Cli --fixture $program --recorder $recorder
    if ($LASTEXITCODE -ne 0)
    {
        throw "Temporal input read validation failed: $LASTEXITCODE"
    }
    & python (Join-Path $PSScriptRoot 'test-evidence-arrival.py') --cli $Cli --fixture $program
    if ($LASTEXITCODE -ne 0) { throw "Evidence arrival validation failed: $LASTEXITCODE" }
    & python (Join-Path $PSScriptRoot 'test-evidence-mapping.py') --cli $Cli --fixture $program
    if ($LASTEXITCODE -ne 0) { throw "Evidence mapping validation failed: $LASTEXITCODE" }
    & python -B (Join-Path $PSScriptRoot 'test-temporal-page-content.py') --cli $Cli --fixture $program
    if ($LASTEXITCODE -ne 0) { throw "Temporal page content validation failed: $LASTEXITCODE" }
    & python -B (Join-Path $PSScriptRoot 'test-evidence-allocation.py') --cli $Cli --fixture $program
    if ($LASTEXITCODE -ne 0) { throw "Evidence allocation validation failed: $LASTEXITCODE" }
    & python -B (Join-Path $PSScriptRoot 'test-evidence-allocation-order.py') --cli $Cli --fixture $program
    if ($LASTEXITCODE -ne 0) { throw "Allocation read and query ordering validation failed: $LASTEXITCODE" }
    & python -B (Join-Path $PSScriptRoot 'test-intervening-mappings.py') --cli $Cli --fixture $program
    if ($LASTEXITCODE -ne 0) { throw "Intervening mapping validation failed: $LASTEXITCODE" }
    & python (Join-Path $PSScriptRoot 'test-evidence-publication.py') --cli $Cli --fixture $program
    if ($LASTEXITCODE -ne 0) { throw "Evidence publication validation failed: $LASTEXITCODE" }
}
if ($OpenSsl) {
    & python (Join-Path $PSScriptRoot 'test-capture-clock-witness.py') --exe $Cli --fixture $program --openssl $OpenSsl
    if ($LASTEXITCODE -ne 0) { throw "Capture clock witness validation failed: $LASTEXITCODE" }
}
