# 将 AppPrivacyLock 安装/升级到 C:\Program Files\AppPrivacyLock
# 可选加 -InstallService 一并注册并启动 SYSTEM 守护服务（免内核签名、0 蓝屏、防普通用户强杀）

param(
    [string]$SourceDir = "$PSScriptRoot\bin\SingleFile",
    [string]$InstallDir = "C:\Program Files\AppPrivacyLock",
    [switch]$InstallService = $false
)

$ErrorActionPreference = "Stop"

# 自动请求管理员权限（用于写入 C:\Program Files 及管理服务）
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "正在请求管理员权限以安装到 $InstallDir ..." -ForegroundColor Yellow
    $svcArg = if ($InstallService) { " -InstallService" } else { "" }
    $argList = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -SourceDir `"$SourceDir`" -InstallDir `"$InstallDir`"$svcArg"
    Start-Process powershell.exe -Verb RunAs -ArgumentList $argList
    exit 0
}

if (-not (Test-Path "$SourceDir\AppPrivacyLock.exe")) {
    $fallback = "$PSScriptRoot\bin\Release_v11"
    if (Test-Path "$fallback\AppPrivacyLock.exe") {
        $SourceDir = $fallback
    } else {
        Write-Host "未找到已编译的 AppPrivacyLock.exe，请先执行编译或 Publish-SingleFile.ps1。" -ForegroundColor Red
        Read-Host "按回车退出"
        exit 1
    }
}

# 如已安装 SYSTEM 守护服务，升级前先暂停服务防止文件占用
$existingSvc = Get-Service -Name "AppPrivacyLockSvc" -ErrorAction SilentlyContinue
if ($null -ne $existingSvc -and $existingSvc.Status -eq "Running") {
    Write-Host "检测到旧版 SYSTEM 守护服务正在运行，正在暂时停止以便覆盖升级..." -ForegroundColor Yellow
    sc.exe stop AppPrivacyLockSvc | Out-Null
    Start-Sleep -Seconds 1
}

# 检查桌面端进程是否仍在运行
while ($null -ne (Get-Process -Name "AppPrivacyLock" -ErrorAction SilentlyContinue)) {
    Write-Host ""
    Write-Host "⚠️  检测到 AppPrivacyLock 桌面端正在运行中。" -ForegroundColor Yellow
    Write-Host "请先在桌面右下角系统托盘右键点击图标，选择「完全退出」，然后按回车继续安装..." -ForegroundColor Yellow
    Read-Host
}

Write-Host "源目录：$SourceDir" -ForegroundColor Cyan
Write-Host "目标安装目录：$InstallDir" -ForegroundColor Cyan

New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
Copy-Item -Path "$SourceDir\*" -Destination $InstallDir -Recurse -Force

$installedExe = Join-Path $InstallDir "AppPrivacyLock.exe"

# 在桌面创建快捷方式
$desktop = [Environment]::GetFolderPath("Desktop")
$shortcutPath = Join-Path $desktop "应用界面隐私锁.lnk"
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($shortcutPath)
$shortcut.TargetPath = $installedExe
$shortcut.WorkingDirectory = $InstallDir
$shortcut.Description = "AppPrivacyLock - 应用界面隐私锁"
$shortcut.Save()

# 询问或自动安装 SYSTEM 守护服务
$shouldInstallSvc = $InstallService.IsPresent -or ($null -ne $existingSvc)
if (-not $shouldInstallSvc) {
    $ans = Read-Host "是否同时安装并启动 SYSTEM 守护服务（开机自启 + 防普通用户强杀 + ProgramData 三级备份）？[Y/N]"
    if ($ans -match "^[Yy]") {
        $shouldInstallSvc = $true
    }
}

if ($shouldInstallSvc) {
    Write-Host "正在注册并启动 SYSTEM 守护服务 (AppPrivacyLockSvc)..." -ForegroundColor Cyan
    & $installedExe --install-service
    if ($LASTEXITCODE -eq 0) {
        Write-Host "✅ SYSTEM 守护服务已安装并启动成功！" -ForegroundColor Green
    } else {
        Write-Host "⚠️  SYSTEM 守护服务注册返回代码 $LASTEXITCODE，可在软件「自我保护」页手动安装。" -ForegroundColor Yellow
    }
}

Write-Host ""
Write-Host "✅ 安装完成！" -ForegroundColor Green
Write-Host "程序位置：$installedExe" -ForegroundColor Green
Write-Host "桌面快捷方式：$shortcutPath" -ForegroundColor Green
Read-Host "按回车键退出"
