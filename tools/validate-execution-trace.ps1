param([switch]$Sanitize, [string]$Cli)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
. (Join-Path $PSScriptRoot 'msvc-validation-environment.ps1')
$validationEnvironment = Get-MsvcValidationEnvironment -Sanitize:$Sanitize
$variant = 'Release'
if ($Sanitize)
{
    $variant += '-asan'
}
$output = Join-Path $repo ('.build\execution-trace\' + $variant)
New-Item -ItemType Directory -Force -Path $output | Out-Null
$exe = Join-Path $output 'execution-trace-selftest.exe'
$flags = '/O2 /MD'
if ($Sanitize)
{
    $flags += ' /fsanitize=address /Zi'
    Copy-Item -LiteralPath $validationEnvironment.AsanRuntimePath -Destination $output -Force
}
$sources = @('tools\execution-trace-selftest.cpp', 'user\ExecutionTrace.cpp', 'user\EtlTracePage.cpp', 'user\V8Profile.cpp', 'user\ReferenceArtifact.cpp', 'user\ExecutableImage.cpp')
$quotedSources = ($sources | ForEach-Object { '"' + (Join-Path $repo $_) + '"' }) -join ' '
$command = 'call "{0}" >nul && cl /nologo /std:c++17 /EHsc /W4 /WX /DWIN32_LEAN_AND_MEAN /DNOMINMAX {1} {2} /Fe:"{3}" /Fo:"{4}" /Fd:"{4}compiler.pdb" /link /INCREMENTAL:NO' -f $validationEnvironment.VcVarsPath, $flags, $quotedSources, $exe, ($output.Replace('\', '/') + '/')
$batch = Join-Path $output 'compile.cmd'
Set-Content -LiteralPath $batch -Value ("@echo off`r`n" + $command + "`r`nexit /b %errorlevel%") -Encoding ascii
& $batch
if ($LASTEXITCODE -ne 0)
{
    throw "execution-trace compilation failed: $LASTEXITCODE"
}
& $exe --etl-record-check
if ($LASTEXITCODE -ne 0)
{
    throw "ETL profile record layout checks failed with exit $LASTEXITCODE"
}
& $exe --cancel-check
if ($LASTEXITCODE -ne 0)
{
    throw "execution-trace controls failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-execution-trace.py') --exe $exe
if ($LASTEXITCODE -ne 0)
{
    throw "execution-trace JSON oracle failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-v8-profile.py') --exe $exe --standalone
if ($LASTEXITCODE -ne 0)
{
    throw "V8 profile controls failed with exit $LASTEXITCODE"
}
if ($Cli)
{
    & python -I -B (Join-Path $PSScriptRoot 'test-restricted-launch.py') --exe $Cli
    if ($LASTEXITCODE -ne 0)
    {
        throw "Restricted launch validation failed with exit $LASTEXITCODE"
    }
}
