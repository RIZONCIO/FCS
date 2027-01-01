param(
    [string]$Version = "1.0.0",
    [string]$ISCC = "ISCC.exe"
)

$ErrorActionPreference = "Stop"
$ProjectRoot = $PSScriptRoot
$ReleaseRoot = Join-Path $ProjectRoot "dist\FortiCoreSentinel-$Version-windows"
$SetupScript = Join-Path $ProjectRoot "installer\FortiCoreSentinel.iss"
$Compiler = Get-Command $ISCC -ErrorAction SilentlyContinue

if (-not $Compiler) {
    throw "Inno Setup Compiler (ISCC.exe) não foi encontrado. Instale-o e informe o caminho em -ISCC."
}
if (-not (Test-Path (Join-Path $ReleaseRoot "FortiCoreSentinel\FortiCoreSentinel.exe"))) {
    throw "A distribuição onedir não existe. Execute build_windows.ps1 antes."
}

$PythonDll = Get-ChildItem -LiteralPath $ReleaseRoot -Filter "python313.dll" -Recurse
$QtPlatformPlugin = Get-ChildItem -LiteralPath $ReleaseRoot -Filter "qwindows.dll" -Recurse
if (-not $PythonDll -or -not $QtPlatformPlugin) {
    throw "A distribuição está incompleta: python313.dll ou qwindows.dll não encontrado."
}

$VCRedist = Join-Path $ProjectRoot "redist\vc_redist.x64.exe"
if (Test-Path $VCRedist) {
    $Signature = Get-AuthenticodeSignature -LiteralPath $VCRedist
    if ($Signature.Status -ne "Valid" -or
        $Signature.SignerCertificate.Subject -notmatch "Microsoft Corporation") {
        throw "O redistribuível VC++ local não possui assinatura válida da Microsoft."
    }
}

& $Compiler.Source "/DAppVersion=$Version" $SetupScript
if ($LASTEXITCODE -ne 0) {
    throw "ISCC.exe falhou com código $LASTEXITCODE."
}

$SetupPath = Join-Path $ProjectRoot "dist\installer\FortiCoreSentinel-$Version-Setup.exe"
if (-not (Test-Path $SetupPath)) {
    throw "O instalador não foi criado no caminho esperado: $SetupPath"
}
Write-Host "Instalador criado: $SetupPath"
