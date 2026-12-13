param([switch]$Sanitize)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
. (Join-Path $PSScriptRoot 'msvc-validation-environment.ps1')
$validationEnvironment = Get-MsvcValidationEnvironment -Sanitize:$Sanitize
$variant = if ($Sanitize) { 'Release-asan' } else { 'Release' }
$output = Join-Path $repo ('.build\evidence-journal\' + $variant)
New-Item -ItemType Directory -Force -Path $output | Out-Null
$exe = Join-Path $output 'evidence-journal-selftest.exe'
$flags = '/O2 /MD'
if ($Sanitize) {
    $flags += ' /fsanitize=address /Zi'
    Copy-Item -LiteralPath $validationEnvironment.AsanRuntimePath -Destination $output -Force
}
$sources = @('tools\evidence-journal-selftest.cpp', 'user\EvidenceJournal.cpp', 'user\EvidenceStoreCatalog.cpp', 'user\EvidenceStoreFiles.cpp', 'user\CollectionRetentionBudget.cpp', 'user\ImageArchiveDependencies.cpp', 'user\ProcessImageSourceReceipt.cpp',
    'user\ImageSweepManifest.cpp', 'user\AnalystSnapshot.cpp') |
    ForEach-Object { '"' + (Join-Path $repo $_) + '"' }
$command = 'call "{0}" >nul && cl /nologo /std:c++17 /EHsc /W4 /WX /DWIN32_LEAN_AND_MEAN /DNOMINMAX {1} {2} /Fe:"{3}" /Fo:"{4}" /Fd:"{4}journal.pdb" /link /INCREMENTAL:NO' -f $validationEnvironment.VcVarsPath, $flags, ($sources -join ' '), $exe, ($output.Replace('\', '/') + '/')
$batch = Join-Path $output 'compile.cmd'
Set-Content -LiteralPath $batch -Value (@('@echo off', $command, 'exit /b %errorlevel%') -join [Environment]::NewLine) -Encoding ascii
& $batch
if ($LASTEXITCODE -ne 0) { throw "Evidence journal compilation failed: $LASTEXITCODE" }
$fixtures = Join-Path $output ('run-' + [Guid]::NewGuid().ToString('N'))
& $exe $fixtures
if ($LASTEXITCODE -ne 0) { throw "Evidence journal controls failed: $LASTEXITCODE; fixtures=$fixtures" }
& python (Join-Path $PSScriptRoot 'test-evidence-journal.py') --exe $exe --fixtures $fixtures
if ($LASTEXITCODE -ne 0) { throw "Evidence journal independent validation failed: $LASTEXITCODE; fixtures=$fixtures" }
& python (Join-Path $PSScriptRoot 'test-evidence-store.py') --exe $exe --fixtures $output
if ($LASTEXITCODE -ne 0) { throw "Evidence store independent validation failed: $LASTEXITCODE" }
& python (Join-Path $PSScriptRoot 'test-store-impact.py') --exe $exe --fixtures $output
if ($LASTEXITCODE -ne 0) { throw "Collection retirement impact controls failed with exit code $LASTEXITCODE" }
& python (Join-Path $PSScriptRoot 'test-store-comparison.py') --exe $exe --fixtures $output
if ($LASTEXITCODE -ne 0) { throw "Stopped store comparison controls failed with exit code $LASTEXITCODE" }
& python (Join-Path $PSScriptRoot 'test-store-gaps.py') --exe $exe --fixtures $output
if ($LASTEXITCODE -ne 0) { throw "Store input gap controls failed with exit code $LASTEXITCODE" }
& python (Join-Path $PSScriptRoot 'test-store-chains.py') --exe $exe --fixtures $output
if ($LASTEXITCODE -ne 0) { throw "Store input chain controls failed with exit code $LASTEXITCODE" }
& python (Join-Path $PSScriptRoot 'test-store-paths.py') --exe $exe --fixtures $output
if ($LASTEXITCODE -ne 0) { throw "Store path requirement controls failed with exit code $LASTEXITCODE" }
& python (Join-Path $PSScriptRoot 'test-store-peer-guard.py') --exe $exe --fixtures $output
if ($LASTEXITCODE -ne 0) { throw "Store peer retention controls failed with exit code $LASTEXITCODE" }
& python (Join-Path $PSScriptRoot 'test-store-catalog-scan.py') --exe $exe --fixtures $output
if ($LASTEXITCODE -ne 0) { throw "Resumable collection scan controls failed: $LASTEXITCODE" }
& python (Join-Path $PSScriptRoot 'test-store-file-scan.py') --exe $exe --fixtures $output
if ($LASTEXITCODE -ne 0) { throw "Resumable physical file checks failed: $LASTEXITCODE" }
& python (Join-Path $PSScriptRoot 'test-store-retention-receipts.py') --exe $exe --fixtures $output
if ($LASTEXITCODE -ne 0) { throw "Receipt-checked retention controls failed: $LASTEXITCODE" }
& python (Join-Path $PSScriptRoot 'test-evidence-gc.py') --exe $exe --fixtures $output
if ($LASTEXITCODE -ne 0) { throw "Evidence GC independent validation failed: $LASTEXITCODE" }
& python (Join-Path $PSScriptRoot 'test-evidence-retirement.py') --exe $exe --fixtures $output
if ($LASTEXITCODE -ne 0) { throw "Closed collection retirement controls failed: $LASTEXITCODE" }
& python (Join-Path $PSScriptRoot 'test-collection-retention-budget.py') --exe $exe --fixtures $output
if ($LASTEXITCODE -ne 0) { throw "Cross-collection routine budget controls failed: $LASTEXITCODE" }
& python (Join-Path $PSScriptRoot 'test-routine-gc-policy.py') --exe $exe --fixtures $output
if ($LASTEXITCODE -ne 0) { throw "Routine file selection controls failed with exit code $LASTEXITCODE" }
& python (Join-Path $PSScriptRoot 'test-irp-journal.py') --exe $exe --fixtures $output
if ($LASTEXITCODE -ne 0) { throw "IRP journal independent validation failed: $LASTEXITCODE" }
Write-Output "[journal.validation] fixtures=$fixtures"
