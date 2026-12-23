# 一键打包为单文件独立绿色 EXE（不加壳、不混淆，降低杀软误报）
# 默认生成轻量依赖 .NET 8 Runtime 的单文件 EXE（约几百 KB）；加 -SelfContained 可打成全独立便携包

param(
    [switch]$SelfContained = $false,
    [string]$OutputDir = "$PSScriptRoot\bin\SingleFile"
)

$ErrorActionPreference = "Stop"
$sc = if ($SelfContained) { "true" } else { "false" }

Write-Host "正在发布单文件 AppPrivacyLock.exe (SelfContained=$sc)..." -ForegroundColor Cyan

dotnet publish "$PSScriptRoot\AppPrivacyLock.csproj" `
    -c Release `
    -r win-x64 `
    --self-contained $sc `
    -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:DebugType=none `
    -p:DebugSymbols=false `
    -o "$OutputDir"

if ($LASTEXITCODE -ne 0) {
    Write-Host "单文件发布失败。" -ForegroundColor Red
    exit $LASTEXITCODE
}

$exe = Get-Item "$OutputDir\AppPrivacyLock.exe"
$reader = Get-Item "$OutputDir\AppPrivacyLock-BrowserReader.exe" -ErrorAction SilentlyContinue
if (-not $reader) {
    Write-Host "浏览器读取隔离组件未生成。" -ForegroundColor Red
    exit 1
}
Write-Host ""
Write-Host "✅ 单文件打包完成：$($exe.FullName) ($([Math]::Round($exe.Length / 1KB, 1)) KB)" -ForegroundColor Green
Write-Host "   浏览器读取组件：$($reader.FullName)" -ForegroundColor Green
