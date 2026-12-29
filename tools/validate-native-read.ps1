param([switch]$Sanitize, [switch]$LiveConnection)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
. (Join-Path $PSScriptRoot 'msvc-validation-environment.ps1')
$validationEnvironment = Get-MsvcValidationEnvironment -Sanitize:$Sanitize
$variant = if ($Sanitize) { 'Release-asan' } else { 'Release' }
$output = Join-Path $repo ('.build\native-read\' + $variant)
New-Item -ItemType Directory -Force -Path $output | Out-Null
$exe = Join-Path $output 'native-read-selftest.exe'
$flags = '/O2 /MD'
if ($Sanitize)
{
    $flags += ' /fsanitize=address /Zi'
    Copy-Item -LiteralPath $validationEnvironment.AsanRuntimePath -Destination $output -Force
}
$sources = @((Join-Path $PSScriptRoot 'native-read-selftest.cpp')) + @(Get-DeviceClientValidationSources -RepoRoot $repo)
$sourceArguments = ($sources | ForEach-Object { '"' + $_ + '"' }) -join ' '
$command = 'call "{0}" >nul && cl /nologo /std:c++17 /EHsc /W4 /WX /DWIN32_LEAN_AND_MEAN /DNOMINMAX {1} {2} /Fe:"{3}" /Fo:"{4}" /Fd:"{4}compiler.pdb" /link FltLib.lib /INCREMENTAL:NO' -f $validationEnvironment.VcVarsPath, $flags, $sourceArguments, $exe, ($output.Replace('\', '/') + '/')
$batch = Join-Path $output 'compile.cmd'
Set-Content -LiteralPath $batch -Value ("@echo off`r`n" + $command + "`r`nexit /b %errorlevel%") -Encoding ascii
& $batch
if ($LASTEXITCODE -ne 0) { throw "Native read compilation failed: $LASTEXITCODE" }
$options = @('--exe', $exe)
if ($LiveConnection)
{
    $options += '--live-connection'
}
& python -I -B (Join-Path $PSScriptRoot 'test-native-read.py') @options
if ($LASTEXITCODE -ne 0) { throw "Native read validation failed: $LASTEXITCODE" }
