param(
    [string]$Version = "1.0.0"
)

$ErrorActionPreference = "Stop"
$ProjectRoot = $PSScriptRoot
Set-Location $ProjectRoot

$DistRoot = Join-Path $ProjectRoot "dist"
$ReleaseRoot = Join-Path $DistRoot "FortiCoreSentinel-$Version-windows"
$BuildRoot = Join-Path $ProjectRoot "build"

New-Item -ItemType Directory -Path $ReleaseRoot -Force | Out-Null

python -m PyInstaller `
    --noconfirm `
    --clean `
    --distpath $DistRoot `
    --workpath $BuildRoot `
    "$ProjectRoot\FortiCoreSentinel.spec"

$PyInstallerOutput = Join-Path $DistRoot "FortiCoreSentinel"
if (-not (Test-Path $PyInstallerOutput)) {
    throw "PyInstaller não criou dist\FortiCoreSentinel."
}

Copy-Item -LiteralPath $PyInstallerOutput -Destination $ReleaseRoot -Recurse -Force

$ZipPath = Join-Path $DistRoot "FortiCoreSentinel-$Version-windows.zip"
if (Test-Path $ZipPath) {
    Remove-Item -LiteralPath $ZipPath -Force
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory(
    $ReleaseRoot,
    $ZipPath,
    [System.IO.Compression.CompressionLevel]::Optimal,
    $false
)

$Hash = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
"$Hash  $(Split-Path -Leaf $ZipPath)" |
    Set-Content -LiteralPath (Join-Path $DistRoot "SHA256SUMS.txt") -Encoding ASCII

$Version |
    Set-Content -LiteralPath (Join-Path $ReleaseRoot "VERSION.txt") -Encoding ASCII

Copy-Item -LiteralPath (Join-Path $ProjectRoot "README.md") `
    -Destination (Join-Path $ReleaseRoot "README.txt") -Force

Write-Host "Build concluída:"
Write-Host $ReleaseRoot
Write-Host $ZipPath
Write-Host "SHA256=$Hash"
