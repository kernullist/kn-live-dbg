# Build a disposable MCP component test input. This is never a release package.
param(
    [Parameter(Mandatory = $true)][string]$Controller,
    [Parameter(Mandatory = $true)][string]$SourceRoot,
    [Parameter(Mandatory = $true)][string]$Destination,
    [Parameter(Mandatory = $true)][string]$PythonExecutable
)

$ErrorActionPreference = "Stop"
$IncludePrivateSymbols = $false
$Controller = (Resolve-Path -LiteralPath $Controller).Path
$SourceRoot = (Resolve-Path -LiteralPath $SourceRoot).Path
if ([IO.Path]::GetFileName($Controller) -cne "KnLiveDbg.exe") { throw "Expected the Release controller" }

# As in validate-release-privacy.ps1, exercise the production copy and ZIP
# functions without invoking the release workflow or writing release assets.
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot "release.ps1"), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw "Cannot parse release.ps1" }
foreach ($definition in $ast.FindAll({
            param($node)
            $node -is [Management.Automation.Language.FunctionDefinitionAst]
        }, $false))
{
    . ([scriptblock]::Create($definition.Extent.Text))
}
$validator = Join-Path $PSScriptRoot "validate-public-content.py"
$packagePathRules = Get-PackagePathRules -PythonExecutable $PythonExecutable -ValidatorPath $validator
$root = (New-Item -ItemType Directory -Path $Destination).FullName
$staging = (New-Item -ItemType Directory -Path (Join-Path $root "staging")).FullName
$entries = [Collections.Generic.List[object]]::new()
$copied = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
Copy-PackageFile -SourceRoot (Split-Path -Parent $Controller) -SourcePath $Controller `
    -DestinationDir $staging -Copied $copied -Entries $entries
foreach ($tool in "mcp-bridge.ps1", "mcp-observe-tls.py", "mcp-oauth-client.py", "mcp-oauth-principal.py")
{
    Copy-PackageRelativeFile -SourceRoot $SourceRoot -DestinationRoot $staging `
        -RelativePath ("tools\" + $tool) -Entries $entries
}
$manifest = [pscustomobject]@{
    name = "KnLiveDbg-MCP-TEST-ONLY"
    version = (Get-Item -LiteralPath $Controller).VersionInfo.FileVersion
    configuration = "Release"
    platform = "x64"
    created_at = (Get-Date).ToString("o")
    files = $entries
}
$manifest | ConvertTo-Json -Depth 5 |
    Set-Content -LiteralPath (Join-Path $staging "kn-live-dbg-version.json") -Encoding ascii
& $PythonExecutable -I -B $validator --tree --root $staging
if ($LASTEXITCODE) { throw "Private fixture content validation failed" }
New-ZipFromDirectory -SourceDir $staging -ZipPath (Join-Path $root "mcp-test-only.zip")
