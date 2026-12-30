param([switch]$Sanitize, [ValidateNotNullOrEmpty()][string]$ClangCl)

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
$output = Join-Path $repo ('.build\hidden-process\' + $variant)
$exe = Join-Path $output 'hidden-process-selftest.exe'
$sources = foreach ($item in @(
    'tools\hidden-process-selftest.cpp', 'user\HiddenProcessPolicy.cpp', 'user\HiddenProcessPolicyTests.cpp',
    'user\HiddenProcessReport.cpp', 'user\HiddenProcessScheduler.cpp', 'user\HiddenProcessSchedulerTests.cpp'
))
{
    Join-Path $repo $item
}
Invoke-KnValidationBuild -Executable $exe -Sources $sources -Sanitize:$Sanitize -ClangCl $ClangCl
& $exe
if ($LASTEXITCODE -ne 0)
{
    throw "hidden-process controls failed: $LASTEXITCODE"
}
& python -I -B (Join-Path $PSScriptRoot 'test-hidden-process-report.py') --exe $exe
if ($LASTEXITCODE -ne 0)
{
    throw "hidden-process JSON oracle failed: $LASTEXITCODE"
}
& python -I -B (Join-Path $PSScriptRoot 'test-process-discovery.py') --exe $exe
if ($LASTEXITCODE -ne 0)
{
    throw "process discovery controls failed: $LASTEXITCODE"
}
& python -I -B (Join-Path $PSScriptRoot 'test-process-cid.py') --exe $exe
if ($LASTEXITCODE -ne 0)
{
    throw "CID inventory controls failed: $LASTEXITCODE"
}
& python -I -B (Join-Path $PSScriptRoot 'test-candidate-gaps.py') --exe $exe
if ($LASTEXITCODE -ne 0)
{
    throw "candidate gap controls failed: $LASTEXITCODE"
}
