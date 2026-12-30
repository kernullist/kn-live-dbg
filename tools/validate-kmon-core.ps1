param(
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release',
    [switch]$Sanitize,
    [ValidateNotNullOrEmpty()][string]$PressureInput,
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$PressureSha256,
    [ValidateNotNullOrEmpty()][string]$WaitControlInput,
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$WaitControlSha256
)

$ErrorActionPreference = 'Stop'
if ($PSBoundParameters.ContainsKey('PressureInput') -ne $PSBoundParameters.ContainsKey('PressureSha256') -or
    $PSBoundParameters.ContainsKey('WaitControlInput') -ne $PSBoundParameters.ContainsKey('WaitControlSha256'))
{
    throw 'Each native pressure recording requires its own saved SHA-256'
}
$ordinaryArgs = @()
$controlArgs = @()
if ($PressureInput)
{
    $ordinaryArgs = @('--input', (Resolve-Path -LiteralPath $PressureInput).Path, '--sha256', $PressureSha256)
}
if ($WaitControlInput)
{
    $controlArgs = @('--control', (Resolve-Path -LiteralPath $WaitControlInput).Path, $WaitControlSha256)
}
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
. (Join-Path $PSScriptRoot 'msvc-validation-environment.ps1')
$validationEnvironment = Get-MsvcValidationEnvironment -Sanitize:$Sanitize
$variant = $Configuration
if ($Sanitize)
{
    $variant += '-asan'
}
$output = Join-Path $repo ('.build\kmon-core\' + $variant)
New-Item -ItemType Directory -Force -Path $output | Out-Null
$vcvars = $validationEnvironment.VcVarsPath
$source = Join-Path $PSScriptRoot 'kmon-core-selftest.cpp'
$exe = Join-Path $output "kmon-core-$Configuration.exe"
$flags = '/O2 /MD'
if ($Configuration -eq 'Debug')
{
    $flags = '/Od /Zi /MDd'
}
if ($Sanitize)
{
    $flags += ' /fsanitize=address /Zi'
    Copy-Item -LiteralPath $validationEnvironment.AsanRuntimePath -Destination $output -Force
}
$sources = @($source, (Join-Path $repo 'user\ExecutableImage.cpp'), (Join-Path $repo 'user\ExecutableImageVerifier.cpp'), (Join-Path $repo 'user\ReferenceArtifact.cpp'), (Join-Path $repo 'user\CodeTargetResolver.cpp'), (Join-Path $repo 'user\GameBuildManifest.cpp'))
$quotedSourceList = foreach ($item in $sources)
{
    '"' + $item + '"'
}
$quotedSources = $quotedSourceList -join ' '
$command = 'call "{0}" >nul && cl /nologo /std:c++17 /EHsc /W4 /WX /DWIN32_LEAN_AND_MEAN /DNOMINMAX {1} {2} /Fe:"{3}" /Fo:"{4}" /Fd:"{4}compiler.pdb" /link /INCREMENTAL:NO' -f $vcvars, $flags, $quotedSources, $exe, ($output.Replace('\', '/') + '/')
$batch = Join-Path $output 'compile.cmd'
Set-Content -LiteralPath $batch -Value ("@echo off`r`n" + $command + "`r`nexit /b %errorlevel%") -Encoding ascii
& $batch
if ($LASTEXITCODE -ne 0)
{
    throw "kmon core compilation failed: $LASTEXITCODE"
}
& $exe
if ($LASTEXITCODE -ne 0)
{
    throw "kmon core self-test failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-execution-evidence.py') --exe $exe
if ($LASTEXITCODE -ne 0)
{
    throw "execution evidence JSON oracle failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-reference-scheduling.py') --core-exe $exe
if ($LASTEXITCODE -ne 0)
{
    throw "reference scheduling JSON oracle failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-publication-scheduling.py') --core-exe $exe
if ($LASTEXITCODE -ne 0)
{
    throw "publication scheduling JSON oracle failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-publication-load.py')
if ($LASTEXITCODE -ne 0)
{
    throw "publication load interval controls failed: $LASTEXITCODE"
}

& python (Join-Path $PSScriptRoot 'test-page-reporting.py')
if ($LASTEXITCODE -ne 0)
{
    throw "page reporting controls failed: $LASTEXITCODE"
}

& python (Join-Path $PSScriptRoot 'test-diagnostic-drain.py')
if ($LASTEXITCODE -ne 0)
{
    throw "diagnostic drain controls failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-record-events.py')
if ($LASTEXITCODE -ne 0)
{
    throw "record event controls failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-consumer-gaps.py')
if ($LASTEXITCODE -ne 0)
{
    throw "consumer gap controls failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-image-drain.py')
if ($LASTEXITCODE -ne 0)
{
    throw "image drain controls failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-analysis-load.py')
if ($LASTEXITCODE -ne 0)
{
    throw "analysis load controls failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-preparation-load.py')
if ($LASTEXITCODE -ne 0)
{
    throw "preparation load controls failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-analysis-idle.py')
if ($LASTEXITCODE -ne 0)
{
    throw "analysis idle controls failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-idle-load.py')
if ($LASTEXITCODE -ne 0)
{
    throw "idle load controls failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-idle-load-campaign.py') @ordinaryArgs
if ($LASTEXITCODE -ne 0)
{
    throw "idle load campaign controls failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-writer-wait.py') @controlArgs
if ($LASTEXITCODE -ne 0)
{
    throw "writer wait controls failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-analysis-scheduling.py') --core-exe $exe
if ($LASTEXITCODE -ne 0)
{
    throw "analysis scheduling JSON oracle failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-user-deep.py') --core-exe $exe
if ($LASTEXITCODE -ne 0)
{
    throw "user deep scheduling JSON oracle failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-user-inventory.py') --core-exe $exe
if ($LASTEXITCODE -ne 0)
{
    throw "user inventory JSON oracle failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-user-admission.py') --core-exe $exe
if ($LASTEXITCODE -ne 0)
{
    throw "user inventory admission oracle failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-user-module-debt.py') --core-exe $exe
if ($LASTEXITCODE -ne 0)
{
    throw "user module observation debt oracle failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-owned-module-benchmark.py') --core-exe $exe
if ($LASTEXITCODE -ne 0)
{
    throw "owned native module workload or offline replay failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-owned-module-campaign.py') --core-exe $exe
if ($LASTEXITCODE -ne 0)
{
    throw "owned acquisition campaign validation failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-owned-module-image.py') --core-exe $exe
if ($LASTEXITCODE -ne 0)
{
    throw "image workload validation failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-owned-module-burst.py') --core-exe $exe
if ($LASTEXITCODE -ne 0)
{
    throw "burst workload validation failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-owned-module-pipeline.py') --core-exe $exe
if ($LASTEXITCODE -ne 0)
{
    throw "pipeline workload validation failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-owned-module-removal.py') --core-exe $exe
if ($LASTEXITCODE -ne 0)
{
    throw "removal workload validation failed: $LASTEXITCODE"
}
& python (Join-Path $PSScriptRoot 'test-discovery-scheduling.py') --core-exe $exe
if ($LASTEXITCODE -ne 0)
{
    throw "discovery scheduling JSON oracle failed: $LASTEXITCODE"
}
if ($Configuration -eq 'Release' -and !$Sanitize)
{
    & (Join-Path $PSScriptRoot 'validate-query-epoch.ps1')
}
