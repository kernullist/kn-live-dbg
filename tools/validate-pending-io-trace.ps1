param([switch]$Sanitize)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
. (Join-Path $PSScriptRoot 'msvc-validation-environment.ps1')
$validationEnvironment = Get-MsvcValidationEnvironment -Sanitize:$Sanitize
$variant = if ($Sanitize) { 'Release-asan' } else { 'Release' }
$output = Join-Path $repo ('.build\pending-io-trace\' + $variant)
New-Item -ItemType Directory -Force -Path $output | Out-Null
$exe = Join-Path $output 'pending-io-trace-selftest.exe'
$flags = '/O2 /MD'
if ($Sanitize)
{
    $flags += ' /fsanitize=address /Zi'
    Copy-Item -LiteralPath $validationEnvironment.AsanRuntimePath -Destination $output -Force
}
$source = Join-Path $repo 'tools\pending-io-trace-selftest.cpp'
$command = 'call "{0}" >nul && cl /nologo /std:c++17 /EHsc /W4 /WX /DWIN32_LEAN_AND_MEAN /DNOMINMAX {1} "{2}" /Fe:"{3}" /Fo:"{4}" /Fd:"{4}compiler.pdb" /link /INCREMENTAL:NO' -f $validationEnvironment.VcVarsPath, $flags, $source, $exe, ($output.Replace('\', '/') + '/')
$batch = Join-Path $output 'compile.cmd'
Set-Content -LiteralPath $batch -Value ("@echo off`r`n" + $command + "`r`nexit /b %errorlevel%") -Encoding ascii
& $batch
if ($LASTEXITCODE -ne 0) { throw "Pending I/O trace compilation failed: $LASTEXITCODE" }
& python -B (Join-Path $PSScriptRoot 'test-pending-io-trace.py') --exe $exe
if ($LASTEXITCODE -ne 0) { throw "Pending I/O trace validation failed: $LASTEXITCODE" }
& python -B (Join-Path $PSScriptRoot 'test-scheduler-pending-reads.py') --exe $exe
if ($LASTEXITCODE -ne 0) { throw "Pending READ scheduler validation failed: $LASTEXITCODE" }
& python -I -B (Join-Path $PSScriptRoot 'test-pending-read-final.py') --exe $exe
if ($LASTEXITCODE -ne 0) { throw "Pending READ final audit validation failed: $LASTEXITCODE" }
& python -I -B (Join-Path $PSScriptRoot 'test-pending-read-cost.py') --exe $exe
if ($LASTEXITCODE -ne 0) { throw "Pending READ cost validation failed: $LASTEXITCODE" }
& python -I -B (Join-Path $PSScriptRoot 'test-pipe-read-control.py')
if ($LASTEXITCODE -ne 0) { throw "Pipe READ validation failed: $LASTEXITCODE" }
& python -I -B (Join-Path $PSScriptRoot 'test-pipe-event-waits.py')
if ($LASTEXITCODE -ne 0) { throw "Pipe completion event validation failed: $LASTEXITCODE" }
& python -I -B (Join-Path $PSScriptRoot 'test-pipe-observer-schedule.py')
if ($LASTEXITCODE -ne 0) { throw "Pipe observer scheduler validation failed: $LASTEXITCODE" }
& python -I -B (Join-Path $PSScriptRoot 'test-pipe-scheduler-clock.py')
if ($LASTEXITCODE -ne 0) { throw "Pipe scheduler clock validation failed: $LASTEXITCODE" }
& python -I -B (Join-Path $PSScriptRoot 'test-pipe-scheduler-cost.py')
if ($LASTEXITCODE -ne 0) { throw "Pipe scheduler cost validation failed: $LASTEXITCODE" }
