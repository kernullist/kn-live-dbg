param([switch]$Sanitize, [switch]$LiveConnection, [ValidateNotNullOrEmpty()][string]$ClangCl)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
. (Join-Path $PSScriptRoot 'msvc-validation-environment.ps1')
$variant = 'Release'
if ($Sanitize)
{
    $variant += '-asan'
    if ($ClangCl)
    {
        $variant += '-clang'
    }
}
$output = Join-Path $repo ('.build\native-read\' + $variant)
$exe = Join-Path $output 'native-read-selftest.exe'
$sources = @((Join-Path $PSScriptRoot 'native-read-selftest.cpp')) + @(Get-DeviceClientValidationSources -RepoRoot $repo)
Invoke-KnValidationBuild -Executable $exe -Sources $sources -Sanitize:$Sanitize -ClangCl $ClangCl -FilterLibrary
$options = @('--exe', $exe)
if ($LiveConnection)
{
    $options += '--live-connection'
}
& python -I -B (Join-Path $PSScriptRoot 'test-native-read.py') @options
if ($LASTEXITCODE -ne 0)
{
    throw "Native read validation failed: $LASTEXITCODE"
}
