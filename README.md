# AppPrivacyLock（应用界面隐私锁）

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%20%2F%2011-0078D6.svg)](#环境要求)
[![.NET](https://img.shields.io/badge/.NET-8.0%20WPF-512BD4.svg)](#从源码编译)

一款轻量、开源、完全离线的 **Windows 应用界面隐私锁**。

> **核心理念**：不终止目标进程、不影响后台下载 / 微信消息接收 / 挂机运行，**仅锁定应用窗口界面**；查看被锁软件或管理本工具本身，均需通过 **Windows Hello（指纹 / 人脸 / 系统 PIN）** 或 **独立密码** 验证。

---

## 核心特性

### 1. 零闪屏窗口保护 & 双模式混合运行
- **最小化拦截模式（推荐）**：通过 DWM 合成层全透明隐身（`WS_EX_LAYERED` + `Alpha = 0`）+ 禁用窗口过渡动画 + 新建窗口前置拦截，点击任务栏、按 `Alt+Tab` 或点微信/QQ 托盘图标完全不闪屏，直接毫秒级弹出解锁框，连任务栏缩略图预览也防窥。
- **实时遮罩覆盖模式**：目标窗口保留在原位，上方精准贴合像素坐标覆盖原生硬件合成暗色锁屏层并禁用底层点击，完美适配多屏高 DPI 及窗口 Z 序。
- **单应用独立策略**：可为每个受保护软件单独配置「锁定模式」、「超时重锁时间」与「最小化/隐入托盘即重锁」，支持不同应用混合运行不同策略。

### 2. 毫秒级无动画解锁体验
- 热预热复用解锁窗体 + Windows 11 原生硬件圆角边框 + 禁用 DWM 淡入缩放动画；
- 自动识别目标窗口或鼠标所在显示器居中弹出，自动抢占键盘焦点，直接盲打密码回车解锁。

### 3. 双重身份验证 + 应急恢复密钥 + 防暴破
- 原生调用 Windows Hello（`UserConsentVerifierInterop.RequestVerificationForWindowAsync`）与 PBKDF2-SHA256（10 万次迭代 + 随机盐）独立密码；
- **阶梯防暴破冷却**：连续输错密码 5 / 8 / 10+ 次分别触发 30 秒 / 60 秒 / 180 秒冷却（加密持久化保存，重启无法绕过）；
- **一次性 20 位应急恢复密钥**：忘记密码且 Windows Hello 失效时，可在解锁界面验证恢复密钥重设新密码并自动轮换密钥。

### 4. 双引擎网页守卫 & 窗口标题关键词锁
- **引擎 A · 网页隐私锁 / 直接重定向 / 纯监控告警（回车访问触发 + 毫秒级切标签响应）**：由 WinEvent 毫秒级唤醒 + 热预热复用遮罩窗体驱动；实时检测浏览器地址栏焦点，**打字或自动补全期间绝不误弹**，按回车确认访问或切换至已加载敏感标签页时立即拦截；支持 **「添加当前已打开网页」** 一键勾选浏览器所有活动与后台标签页；支持 3 种拦截动作（保持遮罩 / 关闭该标签页 / 无剪贴板污染重定向至指定网址）、0ms 切走标签即重锁与单规则独立定时日程；
- **后台敏感标签页标题双方案隐藏**：内置**方案 1（免插件鼠标穿透标签遮罩条 + 域名标题自动学习）**默认开箱即用；同时在 `browser-extension/` 目录随安装包附带**方案 2（Chrome / Edge Manifest V3 轻量扩展）**，切走标签时原生伪装 `document.title` 与网站 Favicon 图标；
- **引擎 B · 强力网站黑名单屏蔽（零闪屏底层阻断）**：借助 SYSTEM 守护服务自动同步 Chrome / Edge / Brave / Firefox 官方企业策略（`URLBlocklist` / `WebsiteFilter`，支持可选 `hosts` 域名兜底），无视无痕模式、代理与加密 DNS（DoH），且零杀软误报；支持验证身份后一键「临时放行 10 分钟」与单规则独立定时日程；
- **窗口标题关键词锁 & 增强版老板键**：无需锁住整个软件，仅对窗口标题包含指定关键词（如“私密”“工资表”）的单个窗口上锁；全局一键锁屏快捷键支持可选联动「一键最小化桌面其他窗口」与「Core Audio 幂等静音」。

### 5. 配置防删防篡改 & SYSTEM 守护服务（免内核签名、0 蓝屏）
- **三级加密备份自恢复 + 运行期防删锁**：配置以当前 Windows 账号 DPAPI 加密存于 `config.dat`，同步镜像至 `HKCU\Software\AppPrivacyLock`，启用 SYSTEM 服务后更会在 `C:\ProgramData\AppPrivacyLock\`（仅 `SYSTEM` 与 `Administrators` 可读写）托管第三份加密备份；
- **SYSTEM 后台守护服务（Session 0 ↔ Session 1 跨会话拉起）**：复用同一个 `AppPrivacyLock.exe --service` 单文件运行 Windows NT Service，严格校验主进程路径防同名伪造、通过服务端管道模拟提取真实调用者 SID；
- **全链路操作鉴权（含防卸载 + 覆盖升级无感退出）**：启动、唤醒、右键退出、暂停、删规则、卸载服务（含 CLI 一次性令牌防绕过）、通过系统卸载程序以及覆盖升级安装，**全部强制验证密码 / Windows Hello**；覆盖升级时自动安全关闭运行中的旧进程并无感升级服务；
- **定时守护日程 & 跨电脑加密迁移**：支持按星期与时间段（含跨午夜）自动开启/休眠守护；支持将受保护软件、网站规则与日程策略以 `PBKDF2-SHA256 + AES-256-GCM` 独立口令加密导出/导入（`.aplk`）；
- **低误报分层防护**：常规模式零内核驱动、零测试模式、不影响游戏反作弊；支持锁定任务管理器（可一键管理员重启）、开机静默自启；较敏感的「进程 DACL 防结束」设为**默认关闭**的高级选项。

### 6. 极简 Fluent Dark 界面 & 持久化安全审计日志
- 零第三方 NuGet 依赖，内置多分辨率蓝宝石盾锁图标、动态托盘图标（绿盾保护中 / 黄盾已暂停）、暗色托盘右键菜单与目标软件真实图标提取；
- 5 个侧边栏页面采用预布局零重排切换（受保护应用 / 网页守卫 / 锁定与验证 / 自我保护 / 安全日志）；
- 支持自定义全局一键锁屏快捷键（默认 `Ctrl + Alt + L`，自动拦截系统常用快捷键冲突）与一键只读检查 GitHub 新版本。

---

## 下载与使用

### 方式一：图形化安装向导（最推荐，小白一键安装）
前往本仓库 **Releases** 页面下载 **`AppPrivacyLock-Setup-win-x64.exe`**，双击按向导安装即可：
- 内置独立运行库，**无需预先安装 .NET 8**；
- 自动安装到受系统保护的 `C:\Program Files\AppPrivacyLock\`；
- 可直接勾选安装 **SYSTEM 后台守护服务** 与桌面快捷方式；
- 支持在 Windows「设置 → 应用 → 已安装的应用」中一键正规卸载（自动停止服务并清理开机自启）。

### 方式二：绿色免安装版
同样可在 **Releases** 页面下载：
- `AppPrivacyLock-win-x64-portable.zip`：全独立便携包。解压后请保留主程序与 `AppPrivacyLock-BrowserReader.exe` 在同一目录，免安装运行库。
- `AppPrivacyLock-win-x64.exe` 与 `AppPrivacyLock-BrowserReader-win-x64.exe`：轻量版配套文件。需已安装 [.NET 8 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/8.0)。将读取器重命名为 `AppPrivacyLock-BrowserReader.exe`，并与主程序放在同一目录。
- `SHA256SUMS.txt`：由 GitHub Actions 云端自动构建生成的校验和

### 方式三：极客 PowerShell 脚本部署
在源码/发布目录右键使用 PowerShell 运行：
```powershell
.\Install-To-ProgramFiles.ps1
```
借助 Windows 原生 `Program Files` 目录权限防止普通用户删除程序本体（不修改危险目录 ACL）。

---

## 环境要求与从源码编译

### 环境要求
- Windows 10 (19041+) 或 Windows 11 (x64)
- 编译源码需要 [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)

### 编译命令
```powershell
# 常规 Release 编译
dotnet build AppPrivacyLock.csproj -c Release

# 一键打包单文件独立 EXE
.\Publish-SingleFile.ps1

# 打包零依赖全独立便携 EXE
.\Publish-SingleFile.ps1 -SelfContained
```

---

## 安全说明与常见疑问

1. **默认离线、零遥测上报**
   - 本项目无任何后台遥测、账号登录或云端同步，所有密码哈希、加密配置与审计日志均仅保存在本机；仅当你主动点击「检查 GitHub 新版本」时向 GitHub Releases API 发起一次只读版本查询。欢迎审查源码并自行编译。
2. **关于 Windows SmartScreen 与杀毒软件提示**
   - 开源个人项目未购买商业代码签名证书，首次下载 EXE 运行时 Windows 可能会弹出蓝色 SmartScreen（“未知发布者”）提示，这是微软对未签名新程序的常规提醒；您也可以直接从源码自编译。
   - 常规防护默认采用全低误报方案；仅在「自我保护」中手动勾选高级项 **「进程 DACL 防结束」** 时，部分安全软件可能对未签名程序的反终止行为弹出确认提醒。
3. **关于保护边界**
   - 本工具定位为**个人电脑用户态隐私防窥工具**（防临时离席偷看、借用电脑、投屏误露等），未安装内核驱动，无法对抗拥有本机最高管理员权限并刻意通过提权工具/安全模式强行干预的攻击者。

---

## 免责声明

本项目仅供合法的个人隐私保护与技术学习交流使用。请勿将本软件用于未经授权控制或干扰他人计算机设备。使用者需自行承担使用本软件所产生的一切责任，详见 [MIT License](LICENSE)。
