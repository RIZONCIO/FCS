param(
    [string]$Version = "1.0.0"
)

$ErrorActionPreference = "Stop"
$ProjectRoot = $PSScriptRoot
Set-Location $ProjectRoot

$DistRoot = Join-Path $ProjectRoot "dist"
$ReleaseRoot = Join-Path $DistRoot "FortiCoreSentinel-$Version-windows"
$BuildRoot = Join-Path $ProjectRoot "build"

python -c "import platform, struct, sys; assert sys.version_info[:2] == (3, 13), 'Use Python 3.13 for the committed python313.dll runtime'; assert struct.calcsize('P') == 8, 'Build an x64 distribution'; print('Build interpreter:', platform.python_version(), platform.architecture()[0])"
if ($LASTEXITCODE -ne 0) {
    throw "A build deve usar Python 3.13 x64."
}

if (Test-Path $ReleaseRoot) {
    throw "A pasta de release já existe; mova-a ou escolha outra versão para evitar sobrescrita."
}
New-Item -ItemType Directory -Path $ReleaseRoot -Force | Out-Null

python -m PyInstaller `
    --noconfirm `
    --clean `
    --distpath $DistRoot `
    --workpath $BuildRoot `
    "$ProjectRoot\FortiCoreSentinel.spec"
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller falhou com código $LASTEXITCODE."
}

$PyInstallerOutput = Join-Path $DistRoot "FortiCoreSentinel"
if (-not (Test-Path $PyInstallerOutput)) {
    throw "PyInstaller não criou dist\FortiCoreSentinel."
}

$PythonDll = Get-ChildItem -LiteralPath $PyInstallerOutput -Filter "python313.dll" -Recurse
if (-not $PythonDll) {
    throw "A distribuição onedir não contém python313.dll."
}
if (-not (Get-ChildItem -LiteralPath $PyInstallerOutput -Filter "qwindows.dll" -Recurse)) {
    throw "O plugin de plataforma Qt qwindows.dll não foi empacotado."
}
if (-not (Get-ChildItem -LiteralPath $PyInstallerOutput -Filter "windowsmediaplugin.dll" -Recurse)) {
    throw "O plugin de áudio Qt Windows Multimedia não foi empacotado."
}
foreach ($RuntimeDll in @("VCRUNTIME140.dll", "VCRUNTIME140_1.dll", "MSVCP140.dll")) {
    if (-not (Get-ChildItem -LiteralPath $PyInstallerOutput -Filter $RuntimeDll -Recurse)) {
        throw "Dependência nativa ausente na distribuição: $RuntimeDll"
    }
}
foreach ($RequiredAsset in @(
    "ui\assets\fonts\Geist-Variable.ttf",
    "ui\assets\fonts\JetBrainsMono-Variable.ttf",
    "img\Mascote-Urso-logo.ico"
)) {
    if (-not (Test-Path (Join-Path $PyInstallerOutput "_internal\$RequiredAsset"))) {
        throw "Recurso obrigatório não foi empacotado: $RequiredAsset"
    }
}

Copy-Item -LiteralPath $PyInstallerOutput -Destination $ReleaseRoot -Recurse -Force
Copy-Item -LiteralPath (Join-Path $ProjectRoot "README.md") `
    -Destination (Join-Path $ReleaseRoot "README.txt") -Force
$Version |
    Set-Content -LiteralPath (Join-Path $ReleaseRoot "VERSION.txt") -Encoding ASCII

$ForbiddenFiles = Get-ChildItem -LiteralPath $ReleaseRoot -Recurse -File |
    Where-Object {
        $_.Name -match '(^|\.)(kdbx|hmac_key|hmac|recovery)$|^senha_mestre\.txt(\.bak)?$|^chave_2fa\.txt$|^authentication_security\.json$'
    }
if ($ForbiddenFiles) {
    throw "A distribuição contém arquivos de dados pessoais ou segredos."
}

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

Write-Host "Build concluída:"
Write-Host $ReleaseRoot
Write-Host $ZipPath
Write-Host "SHA256=$Hash"
