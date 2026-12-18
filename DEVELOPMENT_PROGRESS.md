# AppPrivacyLock 开发进度与交接文档（Codex 接手指南）

> **最后更新**：2026-12-18  
> **当前最新稳定版本**：`v1.2.8`（Commit `2ff4afa`，工作树干净）  
> **GitHub 仓库**：https://github.com/tyejuan/AppPrivacyLock （Public / MIT License）  
> **本地项目根目录**：`d:\SynologyDrive\codex\Projects\文件夹加锁\AppPrivacyLock`

---

## 一、项目定位与核心原则（必读约束）

**AppPrivacyLock（应用界面隐私锁）** 是一款纯 C# / .NET 8 WPF 开发的 Windows 10/11 桌面隐私保护软件：
- **核心理念**：不终止目标进程、不影响后台运行/下载/消息接收，**仅锁定运行界面**；查看被锁应用、敏感网页或管理/卸载/升级本工具本身，均需通过 **Windows Hello** 或 **独立密码** 验证。
- **硬性架构红线（后续开发务必遵守）**：
  1. **零第三方 NuGet 依赖**：全部基于 .NET 8 BCL + 原生 Win32 / DWM / UI Automation / Core Audio / Windows NT Service SCM P/Invoke，保持单文件精简且支持 `--no-restore` 离线编译。
  2. **低杀毒软件误报（零内核驱动 / 零破坏性行为）**：
     - 不开发或加载未签名内核驱动；
     - 不对安装目录写入 `Deny Delete` 等高危 NTFS ACL（依托 `Program Files` 原生权限与 SYSTEM 服务）；
     - 进程 DACL 防结束（`EnableProcessDaclHardening`）必须保持**默认关闭**的可选高级项；
     - 网页管控**严禁**使用本地代理劫持或注入自签名 HTTPS 根证书（避免与 Clash/VPN 冲突及触发杀软报毒）。
  3. **用户已定稿的 UI / 交互偏好**：
     - 解锁弹窗已定稿为 **方案 B（Spotlight 极简单行浮条）**：不显示被锁软件/网站名标题防泄密，右下恢复入口文案为 **「忘记密码」**，本机无 Windows Hello 设备时自动静默隐藏蓝钮且不弹红字“未检测到验证设备”；
     - 主窗口 5 个侧边栏页签使用 `Visibility="Hidden"` ↔ `"Visible"`（禁止改为 `Collapsed` 以免切页重排闪烁）；
     - **每次更新版本必须同时在本地生成一份安装包**放到 `release-assets\AppPrivacyLock-Setup-win-x64.exe`（已配置 `.\Build-Installer.ps1` 与本机 Inno Setup 6.7.3，且 `release-assets/` 已在 `.gitignore` 中忽略）。

---

## 二、版本演进与已完成功能总览

| 版本 | Commit | 核心内容 |
|---|---|---|
| `v0.1 – v1.0.0` | 初始正式版 | DWM 零闪屏透明隐身（`WS_EX_LAYERED` + `Alpha=0`）+ 实时遮罩覆盖双模式；热预热零动画解锁窗体；Windows Hello + PBKDF2-SHA256 密码 + 20 位一次性恢复密钥 + 防暴破阶梯冷却；DPAPI 加密配置 + 注册表双备份 + 防删文件锁；持久化审计日志；单应用独立策略；自定义全局快捷键；Fluent Dark 主题与暗色托盘菜单；开源至 GitHub 并配置 Actions 自动发版 |
| `v1.1.0 – v1.1.1` | 服务与安装包 | 无驱动零 NuGet 的 **SYSTEM 守护服务**（`AppPrivacyLock.exe --service`，Session 0 ↔ Session 1 `CreateProcessAsUserW` 跨会话拉起，命名管道校验调用方路径，`C:\ProgramData\AppPrivacyLock\` 三级加密备份）；Inno Setup 6 图形化安装包（`AppPrivacyLock-Setup-win-x64.exe`） |
| `v1.1.2` | `1fec230` | **防卸载身份验证**（Inno Setup `InitializeUninstall` 调用 `--verify-uninstall` + DPAPI 一次性退出令牌）；`ConfigService` 只读读取模式防文件锁冲突；`sc config` 原地更新防 SCM Error 1072；服务路径漂移检测（`RunningDifferentPath`）；服务启动 4 秒防竞态宽限 |
| `v1.2.0` | `4a1f65f` | **覆盖升级自动鉴权与无感退出**（`--verify-upgrade` + `PrepareToInstall`）；全量审计修复 9 项安全与稳定性漏洞（`--uninstall-service` 令牌防绕过、SYSTEM 服务严格比对进程完整路径防同名伪造、命名管道 `pipe.RunAsClient` 服务端识别真实 SID + 负载上限 + `ProgramData` 目录收紧 ACL、共享 `lockout.dat` 防卸载弹窗重置防暴破、遮罩最小化同步 `_disabledWindows`、单调时钟 `TickCount64`、`ZeroMemory` 擦除敏感明文）；**双引擎网页守卫**（引擎 A UIA 网页隐私锁 + 引擎 B Chrome/Edge/Brave/Firefox 官方 `HKLM\SOFTWARE\Policies` 底层硬屏蔽 + 可选 `hosts` 兜底）；窗口标题关键词锁；全局定时守护日程；`.aplk` 跨电脑加密导入导出（PBKDF2 + AES-256-GCM）；GitHub 只读新版本检查 |
| `v1.2.1` | `df79367` | 修复输入地址栏即误弹 → 改为**按回车访问时才拦截**；拦截动作支持 **保持遮罩 / 关闭标签 (`Ctrl+W`) / 无剪贴板污染重定向 (`SendInput` Unicode)** + 新增「直接拦截/重定向」与「仅监控告警」模式；网页隐私锁「切走标签页立刻重锁」；单应用 & 单网站独立定时日程；增强版老板键（清屏最小化 + Core Audio 幂等静音）；卸载/升级维护弹窗失败记录经 `audit_pending.dat` 同步合入 `audit.dat` |
| `v1.2.2` | `5711b05` | WinEvent 毫秒级唤醒 + 热预热复用网页遮罩 + 0ms 同浏览器切标签重锁；**方案 1 免插件后台敏感标签标题遮罩条**（`TabMaskWindow` + 域名标题自动学习）；**方案 2 配套 Chrome/Edge MV3 扩展**（`browser-extension/`，原生隐藏后台标签标题与网站图标）；**「添加已打开网页」选择器**（`OpenTabPickerWindow`，扫描所有浏览器活动网址与后台标签一键加入） |
| `v1.2.3` | `c5d69ed` | 修复高 DPI（125%~200%）屏幕下标签遮罩条被 `30px` 截断露字的问题；新增本地一键打包脚本 `Build-Installer.ps1` |
| `v1.2.4` | `05665ee` | 解锁界面重构为 **方案 B（Spotlight 单行浮条，右下「忘记密码」）**；修复 `TabMaskWindow` 缺少 `WS_EX_LAYERED` 导致无法鼠标穿透与圆角露黑边（加 `AllowsTransparency="True"` + `WM_NCHITTEST` 返回 `HTTRANSPARENT` + 相对 Z 序防压菜单）；修复跨线程并发、拖动残影、域名规则严格 Host/Path 匹配防搜索引擎 `?q=` 误伤、点住地址栏防躲避超时重锁、扩展默认 `/favicon.ico` 恢复、添加已打开网页预学习标签标题 |
| `v1.2.5` | `2a3ca27` | 弹出方案 B 解锁条时自动隐藏底层 `LockOverlayWindow` 中间大锁与按钮，彻底消除界面重叠 |
| `v1.2.6` | `aedc810` | **取消/关闭/重定向零闪现幕布机制**：取消时不提前撤罩，临时 `HWND_TOPMOST + SWP_NOACTIVATE` 幕布背后静默完成关闭或重定向，并在幕布背后检测下一个标签页是否受保护（连续受保护标签 0 帧露光无缝衔接）；移除关闭标签时的 1.4s 盲区冷却；新增 `< 0.1ms` 标题快速预落幕通道 |
| `v1.2.7` | `e69e309` | 修复多个受保护标签页连续取消到最后一个时死循环弹窗的问题（在主 UI 线程关联前台与浏览器线程确保聚焦成功再发 `Ctrl+W`，加一次聚焦失败重试与防 `beforeunload` 死循环自动最小化兜底） |
| `v1.2.8` | `2ff4afa` | 修复从**系统托盘**打开受保护软件短暂闪现的问题：新增 `Win32.IsTopLevelAppWindow(hwnd, includeHidden: true)`，在锁定/启动/隐藏入托盘（`EVENT_OBJECT_HIDE`）/定时巡检阶段预先给 `SW_HIDE` 隐藏主窗口加上 `Alpha = 0` 隐身，与任务栏恢复一样实现 0 帧零闪现 |

---

## 三、核心代码目录与模块索引

```text
AppPrivacyLock/
├── App.xaml / App.xaml.cs               # 入口分发：--service / --install-service / --uninstall-service(令牌校验)
│                                        # --verify-uninstall / --verify-upgrade / --watchdog / 单实例互斥与唤醒
├── AppPrivacyLock.csproj                # .NET 8 WPF 项目配置（Version、PerMonitorV2）
├── Build-Installer.ps1                  # 本地一键编译发布 + Inno Setup 6 打安装包到 release-assets/
├── Publish-SingleFile.ps1               # 本地单文件发布脚本
├── Install-To-ProgramFiles.ps1          # 极客 PowerShell 安装脚本
├── Uninstall-Service.ps1                # 管理员强制清理 SYSTEM 服务应急脚本
├── .github/workflows/release.yml        # GitHub Actions CI + 自动发布 4 个 Release 产物与 SHA256SUMS.txt
├── installer/AppPrivacyLock.iss         # Inno Setup 6 安装脚本（含覆盖升级鉴权、防卸载鉴权、打包扩展目录）
├── browser-extension/                   # 方案 2 配套 Chrome/Edge Manifest V3 轻量扩展
│   ├── manifest.json / content.js / popup.html / popup.js / README.md
├── Models/
│   ├── AppConfig.cs                     # 配置模型：ProtectedAppItem、WebGuardRule、TitleLockRule、ScheduleConfig
│   └── RunningAppInfo.cs                # 运行中进程视图模型
├── Native/
│   ├── Win32.cs                         # WinEventHook、DWM、Layered/Alpha、SendInput Unicode、顶层含隐藏窗口枚举
│   └── ServiceNative.cs                 # Windows NT Service SCM、WTSQueryUserToken、CreateProcessAsUserW、管道 PID
├── Resources/
│   ├── Theme.xaml                       # Fluent Dark 暗色全局控件样式
│   └── Icons.xaml                       # 纯 XAML 矢量图标集
├── Services/
│   ├── AppGuardService.cs               # 本地软件 & 窗口标题关键词锁引擎（零闪屏隐身、含托盘隐藏窗预隐身、实时遮罩、单应用日程）
│   ├── WebGuardService.cs               # 引擎 A：UIA 浏览器地址栏/标题监控、回车触发、零闪现取消幕布、标签遮罩池、已打开标签抓取
│   ├── WebPolicyService.cs              # 引擎 B：Chrome/Edge/Brave/Firefox 官方 HKLM URLBlocklist 策略 + 可选 hosts 兜底
│   ├── SystemGuardianService.cs         # Session 0 SYSTEM 守护服务（跨会话拉起、服务端 SID 模拟管道、ProgramData ACL 备份、代写网页策略）
│   ├── GuardianIpc.cs                   # 桌面端 ↔ SYSTEM 服务命名管道客户端
│   ├── GuardianServiceManager.cs        # sc.exe 服务状态查询、sc config 原地更新、卸载管理
│   ├── ConfigService.cs                 # DPAPI 三级备份配置、运行期防删文件锁、共享 lockout.dat、各类一次性令牌
│   ├── DpapiCrypto.cs                   # 原生 crypt32.dll DPAPI 封装 + 敏感内存擦除
│   ├── AuditLogService.cs               # DPAPI 加密审计日志（audit.dat + 维护弹窗外部队列 audit_pending.dat）
│   ├── ConfigBackupCrypto.cs            # .aplk 跨电脑迁移加密导入导出（PBKDF2-SHA256 + AES-256-GCM）
│   ├── WindowsHelloService.cs           # WinRT UserConsentVerifierInterop 封装
│   ├── WatchdogService.cs               # 用户态双进程看门狗（未装 SYSTEM 服务时生效）
│   ├── ProcessProtectionService.cs      # 管理员检测与可选进程 DACL 加固
│   ├── AutoStartService.cs              # 开机自启（注册表 / 高权限免 UAC 计划任务，并发读流防死锁）
│   ├── AudioMuteService.cs              # Core Audio COM 幂等系统静音（老板键用）
│   ├── UpdateCheckService.cs            # GitHub Releases 只读新版本检查
│   ├── ProcessCatalogService.cs         # 当前桌面运行中软件扫描
│   ├── AppIconService.cs                # 目标 exe 图标提取与内嵌托盘图标加载
│   └── DarkTrayMenuRenderer.cs          # WinForms 暗色托盘右键菜单渲染器
└── Views/
    ├── MainWindow.xaml(.cs)             # 5 页签主界面（受保护应用 / 网页守卫 / 锁定与验证 / 自我保护 / 安全日志）
    ├── UnlockWindow.xaml(.cs)           # 方案 B 极简单行 Spotlight 解锁条（热预热复用、无标题、忘记密码恢复面板）
    ├── LockOverlayWindow.xaml(.cs)      # 实时隐私遮罩层（支持热预热复用与隐藏中间卡片防重叠）
    ├── TabMaskWindow.xaml(.cs)          # 方案 1 鼠标穿透圆角标签遮罩条（AllowsTransparency + WS_EX_LAYERED|TRANSPARENT + WM_NCHITTEST）
    ├── OpenTabPickerWindow.xaml(.cs)    # 「添加已打开网页」浏览器标签扫描选择器
    ├── WebRuleWindow.xaml(.cs)          # 添加/编辑网站守卫规则（4 模式 + 3 拦截动作 + 重定向防循环 + 独立日程）
    ├── AppPickerWindow.xaml(.cs)        # 添加运行中软件选择器
    ├── AppPolicyWindow.xaml(.cs)        # 单应用独立策略与独立定时日程弹窗
    ├── TitleLockRuleWindow.xaml(.cs)    # 窗口标题关键词锁弹窗
    ├── SetPasswordWindow.xaml(.cs)      # 设置/修改独立密码
    ├── RecoveryKeyWindow.xaml(.cs)      # 应急恢复密钥展示与复制
    └── PassphrasePromptWindow.xaml(.cs) # .aplk 导入导出加密口令弹窗
```

---

## 四、本地工具链与标准构建/发版流程

### 已安装的本机工具
- **.NET 8 SDK**：`8.0.428`（已配置好离线依赖缓存，常规 FDD 构建可加 `--no-restore`）
- **Inno Setup 6**：`6.7.3`，编译器位于 `C:\Users\ctsan\AppData\Local\Programs\Inno Setup 6\ISCC.exe`
- **Git & GitHub CLI (`gh`)**：已登录账号 `tyejuan`，远程 `origin` 为 `https://github.com/tyejuan/AppPrivacyLock.git`

### 日常开发与发版命令（Windows PowerShell 5.1）
1. **快速本地编译验证（不覆盖正在运行的旧实例）**：
   ```powershell
   dotnet build AppPrivacyLock.csproj -c Release --no-restore -o bin\Release_check
   ```
2. **本地一键生成安装包到 `release-assets\AppPrivacyLock-Setup-win-x64.exe`**（每次更新必做）：
   ```powershell
   .\Build-Installer.ps1
   # 如需打包自带 .NET 8 运行库的全独立版（发给其他未装 .NET 8 的电脑）：
   # .\Build-Installer.ps1 -SelfContained
   ```
3. **版本同步清单（发新版本必须同步这 4 处）**：
   - `AppPrivacyLock.csproj` → `<Version>x.y.z</Version>`
   - `installer\AppPrivacyLock.iss` → `#define AppVersion "x.y.z"`
   - `Views\MainWindow.xaml` → 底部状态栏 `AppPrivacyLock vx.y.z`
   - Git tag：`git tag -a vx.y.z -m "AppPrivacyLock vx.y.z"` → `git push origin main vx.y.z`（自动触发 GitHub Actions 编译全独立版安装包、便携版、精简版与 `SHA256SUMS.txt` 并发布 Release）。

### 踩坑备忘（Codex 避免重复踩雷）
- **Windows PowerShell 5.1**：不支持 `&&` / `||` 和三元表达式 `? :`；读取含中文 XML 必须显式加 `-Encoding UTF8 -Raw`。
- **Inno Setup 6 Pascal 脚本**：不要使用 `CompareVersion`，用内置 `GetVersionNumbers(ExePath, VersionMS, VersionLS)` 比较 `Cardinal`（如 `$00010002` 代表 `1.2`）。
- **WPF 鼠标穿透窗体**：`WS_EX_TRANSPARENT` 单独设置无效，必须同时具备 `AllowsTransparency="True"` / `WS_EX_LAYERED`（并配 `WM_NCHITTEST` 返回 `HTTRANSPARENT`）。
- **单文件输出被占用**：若用户本机正运行 `bin\SingleFile\AppPrivacyLock.exe`，覆盖该目录会报 `MSB3021` / `IOException`，请使用独立输出目录或走 `Build-Installer.ps1`（输出到 `bin\PublishInstaller_FDD` 和 `release-assets`）。

---

## 五、当前状态与后续可推进事项（Backlog）

### 1. 待实测验证项
- [ ] **`v1.2.8` 系统托盘打开零闪现效果**：刚发布 `v1.2.8`，需由用户覆盖安装后实测微信/QQ/钉钉等软件从右下角托盘恢复是否彻底 0 闪现（若极少数特殊自绘/Electron/Qt 框架在 `ShowWindow` 时主动重置 `WS_EX_LAYERED`，可考虑补充 `EVENT_OBJECT_STATECHANGE` 或进一步核查对应软件窗口类）。
- [ ] **`v1.2.7` 连续多敏感标签页取消**：确认连续取消至最后一个标签页及带 `beforeunload` 提示页的体验。

### 2. 推荐下一阶段开发方向（按优先级）
1. **桌面端 ↔ 配套浏览器扩展一键规则同步**：目前 `browser-extension` 需在弹窗中单独添加网站；可考虑通过本地导出 JSON / Native Messaging 让扩展自动同步 AppPrivacyLock 的 `WebRules` 列表，避免维护两份名单。
2. **标签遮罩条明暗主题自适应**：目前 `TabMaskWindow` 固定为暗色 `#1E2430` 胶囊，在用户使用**浅色模式 Chrome/Edge**（如顶部蓝白标签栏）时对比偏深；可增加“标签遮罩外观：自动/深色/浅色”设置项，与浅色浏览器融为一体。
3. **跨浏览器兼容性深化**：
   - 验证 Firefox、360、QQ 浏览器、Arc 的 UIA 地址栏与 `TabItem` 坐标；
   - 优化超多标签页压缩宽度（`< 60px`）时标签遮罩的紧凑显示（如仅显示小锁图标不截断文字）。
4. **自动化测试补充**：为 `ScheduleConfig`、`WebGuardService.IsDomainOrPathPattern` / `MatchesDomainOrPathUrl`、`ConfigBackupCrypto` 加减密往返、`ConfigService` 防暴破冷却逻辑补充 xUnit/MSTest 单元测试，并在 GitHub Actions CI 中自动执行。
5. **RDP 远程桌面会话支持**：`SystemGuardianService` 目前通过 `WTSGetActiveConsoleSessionId()` 监控物理控制台会话，后续可扩展 `WTSEnumerateSessions` 同时支持 RDP 活跃会话。
