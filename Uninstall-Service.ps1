# 停止并彻底卸载 AppPrivacyLock SYSTEM 守护服务

$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "正在请求管理员权限以卸载 SYSTEM 守护服务..." -ForegroundColor Yellow
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    exit 0
}

Write-Host "正在停止并卸载 AppPrivacyLockSvc..." -ForegroundColor Cyan
sc.exe stop AppPrivacyLockSvc 2>$null | Out-Null
Start-Sleep -Seconds 1
sc.exe delete AppPrivacyLockSvc 2>$null | Out-Null

Write-Host "✅ SYSTEM 守护服务已卸载完成。" -ForegroundColor Green
Read-Host "按回车键退出"
