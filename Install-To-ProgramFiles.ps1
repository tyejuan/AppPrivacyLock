# 将 AppPrivacyLock 安装/升级到 C:\Program Files\AppPrivacyLock
# 借助 Windows 原生 Program Files 权限防止普通用户误删或恶意删除程序主文件夹（不修改危险 ACL，不触发杀软误报）

param(
    [string]$SourceDir = "$PSScriptRoot\bin\SingleFile",
    [string]$InstallDir = "C:\Program Files\AppPrivacyLock"
)

$ErrorActionPreference = "Stop"

# 自动请求管理员权限（用于写入 C:\Program Files）
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "正在请求管理员权限以安装到 $InstallDir ..." -ForegroundColor Yellow
    $argList = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -SourceDir `"$SourceDir`" -InstallDir `"$InstallDir`""
    Start-Process powershell.exe -Verb RunAs -ArgumentList $argList
    exit 0
}

if (-not (Test-Path "$SourceDir\AppPrivacyLock.exe")) {
    $fallback = "$PSScriptRoot\bin\Release_v10"
    if (Test-Path "$fallback\AppPrivacyLock.exe") {
        $SourceDir = $fallback
    } else {
        Write-Host "未找到已编译的 AppPrivacyLock.exe，请先执行编译或 Publish-SingleFile.ps1。" -ForegroundColor Red
        Read-Host "按回车退出"
        exit 1
    }
}

# 检查是否已有旧实例正在运行，避免覆盖安装报文件占用错误
while ($null -ne (Get-Process -Name "AppPrivacyLock" -ErrorAction SilentlyContinue)) {
    Write-Host ""
    Write-Host "⚠️  检测到 AppPrivacyLock 正在运行中。" -ForegroundColor Yellow
    Write-Host "请先在桌面右下角系统托盘右键点击图标，选择「完全退出」（若开启了自我保护需验证密码），然后按回车继续安装..." -ForegroundColor Yellow
    Read-Host
}

Write-Host "源目录：$SourceDir" -ForegroundColor Cyan
Write-Host "目标安装目录：$InstallDir" -ForegroundColor Cyan

New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
Copy-Item -Path "$SourceDir\*" -Destination $InstallDir -Recurse -Force

# 在桌面创建快捷方式
$desktop = [Environment]::GetFolderPath("Desktop")
$shortcutPath = Join-Path $desktop "应用界面隐私锁.lnk"
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($shortcutPath)
$shortcut.TargetPath = Join-Path $InstallDir "AppPrivacyLock.exe"
$shortcut.WorkingDirectory = $InstallDir
$shortcut.Description = "AppPrivacyLock - 应用界面隐私锁"
$shortcut.Save()

Write-Host ""
Write-Host "✅ 安装完成！" -ForegroundColor Green
Write-Host "程序位置：$InstallDir\AppPrivacyLock.exe" -ForegroundColor Green
Write-Host "桌面快捷方式：$shortcutPath" -ForegroundColor Green
Write-Host "提示：普通用户权限无法删除 C:\Program Files\AppPrivacyLock 文件夹；启动后程序会自动同步开机自启路径至新位置。" -ForegroundColor Gray
Read-Host "按回车键退出"
