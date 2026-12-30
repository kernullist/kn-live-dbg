function Get-MsvcValidationEnvironment
{
    param([switch]$Sanitize)

    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    $candidates = [Collections.Generic.List[string]]::new()
    if (Test-Path -LiteralPath $vswhere)
    {
        $components = @('Microsoft.VisualStudio.Component.VC.Tools.x86.x64')
        if ($Sanitize)
        {
            $components += 'Microsoft.VisualStudio.Component.VC.ASAN'
        }
        $installations = & $vswhere -products '*' -requires $components -sort -property installationPath
        if ($LASTEXITCODE -ne 0)
        {
            throw "Visual Studio discovery failed: $LASTEXITCODE"
        }
        foreach ($installation in $installations)
        {
            if (-not [string]::IsNullOrWhiteSpace($installation))
            {
                $candidates.Add($installation.Trim())
            }
        }
    }

    foreach ($root in @($env:ProgramFiles, ${env:ProgramFiles(x86)}))
    {
        if ([string]::IsNullOrWhiteSpace($root))
        {
            continue
        }
        $fallbacks = @(Get-Item (Join-Path $root 'Microsoft Visual Studio\*\*\VC\Auxiliary\Build\vcvars64.bat') `
            -ErrorAction SilentlyContinue | Sort-Object FullName -Descending)
        foreach ($fallback in $fallbacks)
        {
            $candidates.Add((Split-Path (Split-Path (Split-Path (Split-Path $fallback.FullName)))))
        }
    }

    foreach ($installation in $candidates)
    {
        $vcvars = Join-Path $installation 'VC\Auxiliary\Build\vcvars64.bat'
        if (-not (Test-Path -LiteralPath $vcvars))
        {
            continue
        }
        $runtime = $null
        if ($Sanitize)
        {
            $versionPath = Join-Path $installation 'VC\Auxiliary\Build\Microsoft.VCToolsVersion.default.txt'
            if (-not (Test-Path -LiteralPath $versionPath))
            {
                continue
            }
            $version = (Get-Content -LiteralPath $versionPath -Raw).Trim()
            $runtime = Join-Path $installation "VC\Tools\MSVC\$version\bin\Hostx64\x64\clang_rt.asan_dynamic-x86_64.dll"
            if (-not (Test-Path -LiteralPath $runtime -PathType Leaf))
            {
                continue
            }
        }
        return [PSCustomObject]@{
            InstallPath = $installation
            VcVarsPath = $vcvars
            AsanRuntimePath = $runtime
        }
    }

    if ($Sanitize)
    {
        throw 'Visual C++ x64 tools with the matching AddressSanitizer runtime were not found'
    }
    throw 'Visual C++ x64 build tools were not found'
}

function Invoke-KnValidationBuild
{
    param(
        [Parameter(Mandatory)][string]$Executable,
        [Parameter(Mandatory)][string[]]$Sources,
        [ValidateSet('Release', 'Debug')][string]$Configuration = 'Release',
        [switch]$Sanitize,
        [string]$ClangCl,
        [switch]$FilterLibrary
    )

    if ($ClangCl -and !$Sanitize)
    {
        throw 'Use -ClangCl with -Sanitize'
    }
    if ($ClangCl -and $Configuration -ne 'Release')
    {
        throw 'clang-cl ASan requires the Release runtime'
    }
    $tools = Get-MsvcValidationEnvironment -Sanitize:($Sanitize -and !$ClangCl)
    $compiler = 'cl'
    $runtime = $tools.AsanRuntimePath
    $flags = '/O2 /MD'
    if ($Configuration -eq 'Debug')
    {
        $flags = '/Od /Zi /MDd'
    }
    if ($ClangCl)
    {
        $selected = Get-Item -LiteralPath $ClangCl -ErrorAction Stop
        if ($selected.PSIsContainer -or $selected.Name -ine 'clang-cl.exe')
        {
            throw 'Expected the path to clang-cl.exe'
        }
        $resource = @(& $selected.FullName -print-resource-dir)
        if ($LASTEXITCODE -ne 0 -or $resource.Count -ne 1 -or ![IO.Path]::IsPathRooted($resource[0]))
        {
            throw 'Cannot locate the selected compiler resource directory'
        }
        $library = Join-Path $resource[0] 'lib\windows'
        $runtime = Join-Path $library 'clang_rt.asan_dynamic-x86_64.dll'
        foreach ($name in 'clang_rt.asan_dynamic-x86_64.dll', 'clang_rt.asan_dynamic-x86_64.lib', 'clang_rt.asan_dynamic_runtime_thunk-x86_64.lib')
        {
            if (!(Test-Path -LiteralPath (Join-Path $library $name) -PathType Leaf))
            {
                throw "Incomplete x64 ASan toolchain, missing $name"
            }
        }
        $compiler = '"%KNDBG_VALIDATION_CLANG_CL%"'
        # Keep frame pointers and call sites in sanitizer reports.
        $flags = '/MD --target=x86_64-pc-windows-msvc /clang:-O1 /clang:-fno-omit-frame-pointer /clang:-fno-optimize-sibling-calls'
    }
    $output = Split-Path -Parent $Executable
    New-Item -ItemType Directory -Force -Path $output -ErrorAction Stop | Out-Null
    if ($Sanitize)
    {
        $flags += ' /fsanitize=address'
        if ($Configuration -eq 'Release')
        {
            $flags += ' /Zi'
        }
        $local = Join-Path $output (Split-Path -Leaf $runtime)
        Copy-Item -LiteralPath $runtime -Destination $local -Force -ErrorAction Stop
        if ((Get-FileHash -LiteralPath $local -ErrorAction Stop).Hash -ne (Get-FileHash -LiteralPath $runtime -ErrorAction Stop).Hash)
        {
            throw 'ASan runtime copy mismatch'
        }
    }
    $link = '/link /INCREMENTAL:NO'
    if ($FilterLibrary)
    {
        $link += ' FltLib.lib'
    }
    $quoted = foreach ($source in $Sources)
    {
        '"' + $source + '"'
    }
    $files = $quoted -join ' '
    $directory = $output.Replace('\', '/') + '/'
    $batch = Join-Path $output 'compile.cmd'
    $commands = @(
        '@echo off',
        'setlocal DisableDelayedExpansion',
        ('call "{0}" >nul' -f $tools.VcVarsPath),
        'if not "%errorlevel%"=="0" exit /b 1',
        'cd /d "%~dp0" || exit /b 1',
        ('{0} /nologo /std:c++17 /EHsc /W4 /WX /DWIN32_LEAN_AND_MEAN /DNOMINMAX {1} {2} /Fe:"{3}" /Fo:"{4}" /Fd:"{4}compiler.pdb" {5}' -f
            $compiler, $flags, $files, $Executable, $directory, $link),
        'if not "%errorlevel%"=="0" exit /b 1'
    )
    if ($Sanitize)
    {
        $commands += 'dumpbin /nologo /dependents "{0}" > dependents.txt' -f $Executable
        $commands += 'if not "%errorlevel%"=="0" exit /b 1'
    }
    $commands += 'exit /b 0'
    Set-Content -LiteralPath $batch -Value $commands -Encoding ascii -ErrorAction Stop
    # Keep the optional compiler path out of the generated batch source.
    $previous = $env:KNDBG_VALIDATION_CLANG_CL
    try
    {
        if ($ClangCl)
        {
            $env:KNDBG_VALIDATION_CLANG_CL = $selected.FullName
        }
        & $batch
        if ($LASTEXITCODE -ne 0)
        {
            throw "Validation compilation failed with exit $LASTEXITCODE"
        }
        if ($Sanitize)
        {
            $dependencies = Join-Path $output 'dependents.txt'
            if (!(Select-String -LiteralPath $dependencies -Pattern '^\s*clang_rt\.asan_dynamic-x86_64\.dll\s*$' -Quiet -ErrorAction Stop))
            {
                throw 'Missing x64 ASan runtime dependency'
            }
        }
    }
    finally
    {
        if ($ClangCl)
        {
            $env:KNDBG_VALIDATION_CLANG_CL = $previous
        }
    }
}

# Standalone DeviceClient tests link the real timeline ownership and
# private-store implementation, including teardown of retained files.
function Get-DeviceClientValidationSources {
    param([Parameter(Mandatory)][string]$RepoRoot)
    foreach ($source in @(
        'DeviceClient.cpp', 'TimelineControlObservation.cpp', 'TimelineImageReference.cpp',
        'EvidencePrivacy.cpp', 'ReferenceArtifact.cpp', 'AnalystSnapshot.cpp'
    )) {
        Join-Path $RepoRoot "user\$source"
    }
}
