param(
    [switch]$SelfContained
)

$ErrorActionPreference = "Stop"
$projectDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$csproj = Join-Path $projectDir "AppPrivacyLock.csproj"
$issPath = Join-Path $projectDir "installer\AppPrivacyLock.iss"

# Locate Inno Setup 6 ISCC.exe
$isccCandidates = @(
    "$env:USERPROFILE\AppData\Local\Programs\Inno Setup 6\ISCC.exe",
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
    "C:\Program Files\Inno Setup 6\ISCC.exe"
)
$iscc = $isccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) {
    $cmd = Get-Command iscc.exe -ErrorAction SilentlyContinue
    if ($cmd) { $iscc = $cmd.Source }
}
if (-not $iscc) {
    Write-Error "未找到 Inno Setup 6 (ISCC.exe)。请先运行：winget install JRSoftware.InnoSetup"
    exit 1
}

# Read version from .csproj (explicit UTF-8 for PowerShell 5.1 on Chinese Windows)
[xml]$xml = Get-Content -Path $csproj -Encoding UTF8 -Raw
$version = $xml.Project.PropertyGroup.Version | Where-Object { $_ } | Select-Object -First 1
if (-not $version) { $version = "1.2.2" }

$scFlag = if ($SelfContained) { "true" } else { "false" }
$modeSuffix = if ($SelfContained) { "SCD" } else { "FDD" }
$pubDir = Join-Path $projectDir "bin\PublishInstaller_$modeSuffix"
$outDir = Join-Path $projectDir "release-assets"

Write-Host "[1/2] 正在发布 AppPrivacyLock v$version (SelfContained=$scFlag)..." -ForegroundColor Cyan
$pubArgs = @(
    "publish", $csproj, "-c", "Release", "-r", "win-x64",
    "--self-contained", $scFlag,
    "-p:PublishSingleFile=true",
    "-p:IncludeNativeLibrariesForSelfExtract=true",
    "-p:DebugType=none",
    "-p:DebugSymbols=false",
    "-o", $pubDir
)
if (-not $SelfContained) {
    $pubArgs += "--no-restore"
}
& dotnet @pubArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$exePath = Join-Path $pubDir "AppPrivacyLock.exe"
$readerPath = Join-Path $pubDir "AppPrivacyLock-BrowserReader.exe"
if (-not (Test-Path $readerPath)) {
    throw "浏览器隔离读取器未生成：$readerPath"
}
Write-Host "[2/2] 正在使用 Inno Setup 6 编译安装包..." -ForegroundColor Cyan
& $iscc "/DAppVersion=$version" "/DSourceExe=$exePath" "/DSourceReader=$readerPath" "/DOutputDir=$outDir" $issPath
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$setupExe = Join-Path $outDir "AppPrivacyLock-Setup-win-x64.exe"
Write-Host ""
Write-Host "本地安装包构建完成：$setupExe" -ForegroundColor Green
