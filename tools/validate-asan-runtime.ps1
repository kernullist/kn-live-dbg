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
$output = Join-Path $repo ".build\asan-runtime\$variant"
$exe = Join-Path $output 'asan-runtime-selftest.exe'
$source = Join-Path $PSScriptRoot 'asan-runtime-selftest.cpp'
Invoke-KnValidationBuild -Executable $exe -Sources @($source) -Sanitize:$Sanitize -ClangCl $ClangCl
$run = Join-Path $output ('run-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $run -ErrorAction Stop | Out-Null
$rows = [Collections.Generic.List[object]]::new()
$lease = [IO.File]::Open($exe, 'Open', 'Read', 'Read')
$runtimeLease = $null
$runtimeHash = $null
try
{
    $hash = (Get-FileHash -LiteralPath $exe).Hash
    if ($Sanitize)
    {
        $runtime = Join-Path $output 'clang_rt.asan_dynamic-x86_64.dll'
        $runtimeLease = [IO.File]::Open($runtime, 'Open', 'Read', 'Read')
        $runtimeHash = (Get-FileHash -LiteralPath $runtime).Hash
    }
    foreach ($mode in 'startup', 'throw', 'rethrow')
    {
        $stdout = Join-Path $run "$mode.json"
        $stderr = Join-Path $run "$mode.stderr.txt"
        $process = Start-Process -FilePath $exe -ArgumentList $mode -WorkingDirectory $output -WindowStyle Hidden `
            -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru -ErrorAction Stop
        try
        {
            $timedOut = !$process.WaitForExit(30000)
            if ($timedOut)
            {
                try
                {
                    $process.Kill()
                }
                catch
                {
                    if (!$process.HasExited)
                    {
                        throw
                    }
                }
                if (!$process.WaitForExit(10000))
                {
                    throw 'Runtime control exit could not be confirmed'
                }
            }
            $process.WaitForExit()
            $exit = $process.ExitCode
        }
        finally
        {
            $process.Dispose()
        }
        $report = $null
        $valid = $false
        try
        {
            $report = Get-Content -LiteralPath $stdout -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            $expected = 0
            if ($mode -eq 'rethrow')
            {
                $expected = 2
            }
            $valid = $null -ne $report -and @($report.PSObject.Properties).Count -eq 4 -and
                $report.mode -is [string] -and $report.mode -ceq $mode -and
                $report.instrumented -is [bool] -and $report.instrumented -eq [bool]$Sanitize -and
                $report.runtime_loaded -is [bool] -and (!$Sanitize -or $report.runtime_loaded) -and
                ($report.finished -is [int] -or $report.finished -is [long]) -and
                $report.finished -eq $expected
        }
        catch
        {
            $valid = $false
        }
        $passed = !$timedOut -and $exit -eq 0 -and $valid
        $rows.Add([PSCustomObject]@{
            mode = $mode
            exit_code = $exit
            timed_out = $timedOut
            passed = $passed
            report = $report
        })
        Write-Output "$mode exit=$exit timeout=$timedOut passed=$passed"
    }
    if ((Get-FileHash -LiteralPath $exe).Hash -cne $hash)
    {
        throw 'Runtime control binary changed'
    }
    $saved = Join-Path $run 'diagnostics.json'
    [PSCustomObject]@{
        binary_sha256 = $hash
        asan_runtime_sha256 = $runtimeHash
        sanitize = [bool]$Sanitize
        results = @($rows.ToArray())
    } | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $saved -Encoding utf8 -ErrorAction Stop
    Write-Output "Runtime diagnostics saved to $saved"
}
finally
{
    if ($null -ne $runtimeLease)
    {
        $runtimeLease.Dispose()
    }
    $lease.Dispose()
}
if (@($rows | Where-Object { !$_.passed }).Count)
{
    throw 'Runtime controls failed'
}
