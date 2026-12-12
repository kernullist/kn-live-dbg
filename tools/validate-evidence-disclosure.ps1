param(
    [switch]$Sanitize,
    [Parameter(Mandatory=$true)][string]$ImageSliceFixtures,
    [Parameter(Mandatory=$true)][string]$ImageRecipeFixtures,
    [string]$Cli,
    [string]$IrpFixtures,
    [string]$IrpPublisher
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($IrpFixtures) -ne [string]::IsNullOrWhiteSpace($IrpPublisher)) {
    throw 'Supply IrpFixtures and IrpPublisher together.'
}
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
. (Join-Path $PSScriptRoot 'msvc-validation-environment.ps1')
$validationEnvironment = Get-MsvcValidationEnvironment -Sanitize:$Sanitize
$variant = if ($Sanitize) { 'Release-asan' } else { 'Release' }
$output = Join-Path $repo ('.build\evidence-disclosure\' + $variant)
New-Item -ItemType Directory -Force -Path $output | Out-Null
$exe = Join-Path $output 'evidence-disclosure-selftest.exe'
$flags = '/O2 /MD'
if ($Sanitize)
{
    $flags += ' /fsanitize=address /Zi'
    Copy-Item -LiteralPath $validationEnvironment.AsanRuntimePath -Destination $output -Force
}
$sources = @('tools\evidence-disclosure-selftest.cpp', 'user\EvidenceDisclosure.cpp', 'user\EvidenceDisclosureFacts.cpp', 'user\IrpDisclosureFacts.cpp',
    'user\PendingIrpEvidence.cpp', 'user\PendingIrpClaims.cpp', 'user\PendingIrpBinding.cpp', 'user\TypeSchema.cpp',
    'user\EvidencePrivacy.cpp', 'user\AiProvider.cpp', 'user\AiModelCatalog.cpp',
    'user\ReferenceArtifact.cpp', 'user\ImageRecipeJson.cpp', 'user\ImageClaimPublication.cpp', 'user\ImageScopeClaimPublication.cpp', 'user\ImageVerificationRecipe.cpp',
    'user\ImageRecipeReadSet.cpp', 'user\ImageProcessMappings.cpp', 'user\ImageSliceRecipe.cpp', 'user\ImageScopeClaims.cpp', 'user\ImageSweepManifest.cpp', 'user\ImageSweepReplay.cpp',
    'user\ObservationReadRoutingJson.cpp', 'user\ImageProof.cpp', 'user\ExecutableImage.cpp',
    'user\ExecutableImageVerifier.cpp', 'user\AnalystSnapshot.cpp') | ForEach-Object { '"' + (Join-Path $repo $_) + '"' }
$command = 'call "{0}" >nul && cl /nologo /std:c++17 /EHsc /W4 /WX /DWIN32_LEAN_AND_MEAN /DNOMINMAX {1} {2} /Fe:"{3}" /Fo:"{4}" /Fd:"{4}disclosure.pdb" /link /INCREMENTAL:NO winhttp.lib ws2_32.lib crypt32.lib shell32.lib' -f $validationEnvironment.VcVarsPath, $flags, ($sources -join ' '), $exe, ($output.Replace('\', '/') + '/')
$batch = Join-Path $output 'compile.cmd'
Set-Content -LiteralPath $batch -Value (@('@echo off', $command, 'exit /b %errorlevel%') -join [Environment]::NewLine) -Encoding ascii
& $batch
if ($LASTEXITCODE -ne 0) { throw "Evidence disclosure compilation failed: $LASTEXITCODE" }
& python -I -B (Join-Path $PSScriptRoot 'test-ai-offline-policy.py') --exe $exe
if ($LASTEXITCODE -ne 0) { throw "AI transport policy validation failed: $LASTEXITCODE" }
& python -I -B (Join-Path $PSScriptRoot 'test-ai-cli-input.py') --exe $exe
if ($LASTEXITCODE -ne 0) { throw "External AI standard input validation failed: $LASTEXITCODE" }
$oracleArgs = @((Join-Path $PSScriptRoot 'test-evidence-disclosure.py'), '--exe', $exe, '--output', $output,
    '--slices', $ImageSliceFixtures, '--recipes', $ImageRecipeFixtures)
if (-not [string]::IsNullOrWhiteSpace($Cli)) { $oracleArgs += @('--cli', (Resolve-Path -LiteralPath $Cli).Path) }
if (-not [string]::IsNullOrWhiteSpace($IrpFixtures)) {
    $oracleArgs += @('--irps', (Resolve-Path -LiteralPath $IrpFixtures).Path, '--irp-publisher', (Resolve-Path -LiteralPath $IrpPublisher).Path)
}
& python @oracleArgs
if ($LASTEXITCODE -ne 0) { throw "Evidence disclosure validation failed: $LASTEXITCODE" }
if (-not [string]::IsNullOrWhiteSpace($Cli)) {
    & python -I -B (Join-Path $PSScriptRoot 'test-image-followup.py') --cli $Cli --fixtures $ImageSliceFixtures --efs
    if ($LASTEXITCODE -ne 0) { throw "Image sweep follow-up validation failed: $LASTEXITCODE" }
}
if (-not [string]::IsNullOrWhiteSpace($Cli) -and -not [string]::IsNullOrWhiteSpace($IrpFixtures)) {
    & python -I -B (Join-Path $PSScriptRoot 'test-irp-followup.py') --cli $Cli --fixtures $IrpFixtures --publisher $IrpPublisher --efs
    if ($LASTEXITCODE -ne 0) { throw "IRP report follow-up validation failed: $LASTEXITCODE" }
    & python -I -B (Join-Path $PSScriptRoot 'test-followup-resolution.py') --cli $Cli --slices $ImageSliceFixtures --irps $IrpFixtures --publisher $IrpPublisher --efs
    if ($LASTEXITCODE -ne 0) { throw "Follow-up resolution validation failed: $LASTEXITCODE" }
}
