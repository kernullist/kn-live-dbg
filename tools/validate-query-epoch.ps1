$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
. (Join-Path $PSScriptRoot 'msvc-validation-environment.ps1')
$vcvars = (Get-MsvcValidationEnvironment).VcVarsPath
$output = Join-Path $repo '.build\query-epoch\Release'
New-Item -ItemType Directory -Force -Path $output | Out-Null
$batch = Join-Path $output 'compile.cmd'
$commands = @(
    '@echo off',
    'setlocal',
    ('call "{0}" >nul' -f $vcvars),
    'if errorlevel 1 exit /b 1',
    'cd /d "%~dp0" || exit /b 1',
    'set "src=..\..\..\tools"',
    'cl /nologo /std:c++17 /permissive- /EHsc /W4 /WX /sdl /O2 /Oi /GL /Gy /MT /Zi ^',
    '   /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN /DNOMINMAX /DZYDIS_STATIC_BUILD ^',
    '   "%src%\kmon-query-epoch-selftest.cpp" "%src%\kmon-query-epoch-peer.cpp" ^',
    '   /Fe:query-epoch.exe /link /LTCG /INCREMENTAL:NO',
    'exit /b %errorlevel%'
)
Set-Content -LiteralPath $batch -Value $commands -Encoding ascii
Push-Location -LiteralPath $output
try
{
    & $batch
    if ($LASTEXITCODE -ne 0)
    {
        throw "Query epoch LTCG build failed: $LASTEXITCODE"
    }
    & (Join-Path $output 'query-epoch.exe')
    if ($LASTEXITCODE -ne 0)
    {
        throw "Query epoch checks failed: $LASTEXITCODE"
    }
}
finally
{
    Pop-Location
}
