param(
    [Parameter(Mandatory)][string]$Python,
    [Parameter(Mandatory)][string]$Exe
)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_OS -ne 'Windows') { throw 'This test uses the disposable Windows runner' }
$owned = New-Item -ItemType Directory -Path (Join-Path $env:RUNNER_TEMP ([guid]::NewGuid().ToString('N')))
$image = Join-Path $owned.FullName 'scan.vhd'
$spec = Join-Path $owned.FullName 'create.txt'
$existingNumbers = @(Get-Disk | ForEach-Object Number)
$attached = $false
try {
    if (Test-Path -LiteralPath $image) { throw 'Expected a new image file' }
    Set-Content -LiteralPath $spec -Encoding ascii -Value ('create vdisk file="' + $image + '" maximum=1024 type=expandable')
    & diskpart.exe /s $spec | Out-Null
    if ($LASTEXITCODE -or !(Test-Path -LiteralPath $image -PathType Leaf)) { throw 'Could not create the owned image file' }
    $mounted = Mount-DiskImage -ImagePath $image -StorageType VHD -PassThru
    $attached = $true
    $disks = @($mounted | Get-Disk)
    if ($disks.Count -ne 1 -or $mounted.ImagePath -ne $image -or !$mounted.Attached) { throw 'Image binding failed' }
    $disk = $disks[0]
    if ($disk.Number -in $existingNumbers -or $disk.IsBoot -or $disk.IsSystem -or $disk.PartitionStyle -ne 'RAW' -or
        $disk.BusType -ne 'File Backed Virtual' -or $disk.Size -lt 1020MB -or $disk.Size -gt 1025MB) { throw 'Unexpected new virtual disk' }
    $initialized = $disk | Initialize-Disk -PartitionStyle GPT -PassThru
    $part = $initialized | New-Partition -UseMaximumSize -AssignDriveLetter
    if ($part.DiskNumber -ne $disk.Number -or !$part.DriveLetter -or $part.IsBoot -or $part.IsSystem) { throw 'Unexpected new partition' }
    $null = Format-Volume -Partition $part -FileSystem NTFS -NewFileSystemLabel 'KnScanFixture' -Confirm:$false
    $root = "$($part.DriveLetter):\"
    & $Python -I -B (Join-Path $PSScriptRoot 'test-hunt-defender-cost.py') --exe $Exe --scratch-parent $root --archives 64 --loose-csv --service-read-start --require-covered-folder
    if ($LASTEXITCODE) { throw 'Covered-volume scan verification failed' }
} finally {
    if ($attached) { Dismount-DiskImage -ImagePath $image }
    if (Test-Path -LiteralPath $image -PathType Leaf) { Remove-Item -LiteralPath $image }
    Remove-Item -LiteralPath $spec -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $owned.FullName
}
