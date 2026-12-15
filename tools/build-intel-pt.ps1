# Build the optional x64 offline reader from a local Git object, never a working copy.
param(
    [Parameter(Mandatory)][string]$Libipt,
    [string]$CMake = 'cmake.exe',
    [string]$OpenSsl,
    [switch]$Test
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
. (Join-Path $PSScriptRoot 'msvc-validation-environment.ps1')
$vs = Get-MsvcValidationEnvironment
$cmakeExe = (Get-Command -Name $CMake -CommandType Application -ErrorAction Stop).Source
$source = (Resolve-Path -LiteralPath $Libipt).Path
$pin = 'd26d6b5d97568c1e6fcd0c4fd2da14cbacd748e4' # intel/libipt v2.2.1
$commit = git --no-replace-objects -C $source rev-parse --verify "$pin^{commit}"
if ($LASTEXITCODE -or $commit -ne $pin) { throw 'Local Git repository lacks the required libipt commit' }
$root = Join-Path $repo ('.build\intel-pt\run-' + [guid]::NewGuid().ToString('N'))
$inputDir = Join-Path $root 'libipt'
$decoder = Join-Path $root 'decoder'
$out = Join-Path $root 'out'
$obj = Join-Path $root 'obj'
$archive = Join-Path $root 'libipt.zip'
$zydis = Join-Path $repo 'third_party\zydis\amalgamated'
$exe = Join-Path $out 'KnPtReplay.exe'
if (($repo + $vs.VcVarsPath) -match '[^\x20-\x7e]|[%!]') { throw 'Use an ASCII build path without % or !' }
New-Item -ItemType Directory -Path $out,$obj | Out-Null
git --no-replace-objects -C $source archive --format=zip --output=$archive $pin
if ($LASTEXITCODE) { throw 'Could not export the pinned libipt tree' }
Expand-Archive -LiteralPath $archive -DestinationPath $inputDir
& $cmakeExe -S $inputDir -B $decoder -G 'Visual Studio 17 2022' -A x64 -DBUILD_SHARED_LIBS=OFF -DCMAKE_POLICY_DEFAULT_CMP0091=NEW -DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded
if ($LASTEXITCODE) { throw 'Could not configure libipt' }
& $cmakeExe --build $decoder --config Release --target libipt --parallel 4
if ($LASTEXITCODE) { throw 'Could not compile libipt' }

$sources = @('tools\intel-pt\Main.cpp', 'tools\intel-pt\Flow.cpp', 'tools\intel-pt\CrossCheck.cpp',
    'user\ParserWorkerProcess.cpp', 'user\ExecutionTrace.cpp', 'user\EtlTracePage.cpp', 'user\EtlCaptureStatement.cpp',
    'user\V8Profile.cpp', 'user\ReferenceArtifact.cpp', 'user\ExecutableImage.cpp') |
    ForEach-Object { '"' + (Join-Path $repo $_) + '"' }
$batch = Join-Path $root 'build.cmd'
$commands = @"
@echo off
call "$($vs.VcVarsPath)" >nul
if errorlevel 1 exit /b 1
cl /nologo /W0 /O2 /MT /c /DZYDIS_STATIC_BUILD /DZYCORE_STATIC_BUILD /I"$zydis" "$zydis\Zydis.c" /Fo:"$obj\Zydis.obj"
if errorlevel 1 exit /b 1
cl /nologo /std:c++17 /utf-8 /EHsc /W4 /WX /MT /O2 /MP4 /DWIN32_LEAN_AND_MEAN /DNOMINMAX /D_WIN32_WINNT=0x0A00 /DZYDIS_STATIC_BUILD /DZYCORE_STATIC_BUILD /external:I"$zydis" /external:I"$decoder\libipt\include" /external:W0 $($sources -join ' ') "$obj\Zydis.obj" "$decoder\lib\Release\libipt.lib" /Fe:"$exe" /Fo:"$obj/" /link /INCREMENTAL:NO
exit /b %errorlevel%
"@
Set-Content -LiteralPath $batch -Value $commands -Encoding ascii
& $batch
if ($LASTEXITCODE) { throw 'Could not compile KnPtReplay' }
Copy-Item -LiteralPath (Join-Path $inputDir 'LICENSE') -Destination (Join-Path $out 'LICENSE-libipt.txt')
Copy-Item -LiteralPath (Join-Path $zydis 'LICENSE-Zydis.txt'),(Join-Path $zydis 'LICENSE-Zycore.txt') -Destination $out
if ($Test) {
    $checks = @"
@echo off
call "$($vs.VcVarsPath)" >nul
if errorlevel 1 exit /b 1
cl /nologo /std:c++17 /utf-8 /EHsc /W4 /WX /MT /O2 /DWIN32_LEAN_AND_MEAN /DNOMINMAX /D_WIN32_WINNT=0x0A00 "$repo\tools\intel-pt\Checks.cpp" "$obj\Zydis.obj" "$obj\Flow.obj" "$obj\CrossCheck.obj" "$decoder\lib\Release\libipt.lib" /Fe:"$obj\Checks.exe" /Fo:"$obj/" /link /INCREMENTAL:NO
exit /b %errorlevel%
"@
    $testBuild = Join-Path $root 'checks.cmd'
    Set-Content -LiteralPath $testBuild -Value $checks -Encoding ascii
    & $testBuild
    if ($LASTEXITCODE) { throw 'Could not compile Intel PT controls' }
    & (Join-Path $obj 'Checks.exe')
    if ($LASTEXITCODE) { throw 'Intel PT protocol checks failed' }
    $signerArgs = @()
    if ($OpenSsl) {
        $signerArgs = @('--openssl', (Get-Command -Name $OpenSsl -CommandType Application -ErrorAction Stop).Source)
    }
    & python -I -B (Join-Path $PSScriptRoot 'test-intel-pt.py') --exe $exe @signerArgs
    if ($LASTEXITCODE) { throw 'Intel PT replay controls failed' }
}
Write-Output "KnPtReplay=$exe"
Write-Output "SHA256=$((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant())"
