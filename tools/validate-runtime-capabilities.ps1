param(
    [switch]$Sanitize,
    [string]$Product,
    [ValidateSet('any', 'absent', 'busy', 'legacy', 'extended')][string]$ExpectNative = 'any'
)

$ErrorActionPreference = 'Stop'
if (!$Product -and $ExpectNative -ne 'any')
{
    throw '-ExpectNative requires -Product'
}
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
. (Join-Path $PSScriptRoot 'msvc-validation-environment.ps1')
$validationEnvironment = Get-MsvcValidationEnvironment -Sanitize:$Sanitize
$variant = if ($Sanitize) { 'Release-asan' } else { 'Release' }
$output = Join-Path $repo ('.build\runtime-capabilities\' + $variant)
New-Item -ItemType Directory -Force -Path $output | Out-Null
$exe = Join-Path $output 'runtime-capabilities-selftest.exe'
$flags = '/O2 /MD'
if ($Sanitize)
{
    $flags += ' /fsanitize=address /Zi'
    Copy-Item -LiteralPath $validationEnvironment.AsanRuntimePath -Destination $output -Force
}
$sources = @('tools\runtime-capabilities-selftest.cpp', 'user\CommandRegistry.cpp', 'user\TraceCpuProbe.cpp') |
    ForEach-Object { '"' + (Join-Path $repo $_) + '"' }
$command = 'call "{0}" >nul && cl /nologo /std:c++17 /EHsc /W4 /WX /DWIN32_LEAN_AND_MEAN /DNOMINMAX {1} {2} /Fe:"{3}" /Fo:"{4}" /Fd:"{4}compiler.pdb" /link /INCREMENTAL:NO' -f $validationEnvironment.VcVarsPath, $flags, ($sources -join ' '), $exe, ($output.Replace('\', '/') + '/')
$batch = Join-Path $output 'compile.cmd'
Set-Content -LiteralPath $batch -Value ("@echo off`r`n" + $command + "`r`nexit /b %errorlevel%") -Encoding ascii
& $batch
if ($LASTEXITCODE -ne 0) { throw "Runtime capability policy compilation failed: $LASTEXITCODE" }
& $exe
if ($LASTEXITCODE -ne 0) { throw "Runtime capability policy controls failed: $LASTEXITCODE" }
$options = @('--policy-exe', $exe)
if ($Product)
{
    $controller = (Resolve-Path -LiteralPath $Product).Path
    & python -I -B (Join-Path $PSScriptRoot 'test-probe-matrix.py') --exe $controller --compiled-only
    if ($LASTEXITCODE -ne 0)
    {
        throw "Compiled matrix verification failed: $LASTEXITCODE"
    }
    $options += @('--exe', $controller, '--expect-native', $ExpectNative.ToLowerInvariant())
}
else
{
    $options += '--controls-only'
}
& python -I -B (Join-Path $PSScriptRoot 'test-runtime-capabilities.py') @options
if ($LASTEXITCODE -ne 0)
{
    throw "Runtime capability oracle failed: $LASTEXITCODE"
}
