# AppPrivacyLock 开发进度与交接文档（Codex 接手指南）

> **最后更新**：2026-12-24  
> **当前最新稳定版本**：`v1.3.0`  
> **GitHub 仓库**：https://github.com/tyejuan/AppPrivacyLock （Public / MIT License）  
> **本地项目根目录**：`d:\SynologyDrive\codex\Projects\文件夹加锁\AppPrivacyLock`

---

## v1.3.0 文件夹与驱动器「深度隐藏 / 显示」功能

- **深度隐藏文件夹（方案 B1 · 同卷秒移 SYSTEM 隔离库）**：
  - 新增 [Services/StorageVaultService.cs](Services/StorageVaultService.cs)：同卷原子 `MoveFileExW`（<10ms 零拷贝）将目标 NTFS 文件夹移入 `<Vol>\$APVault\<v_GUID>`，容器 NTFS ACL 收紧为仅 `NT AUTHORITY\SYSTEM` 可访问（回退管理员模式时仅 SYSTEM + Administrators），无视资源管理器“显示隐藏文件 + 显示受保护的系统文件”，原位置在资源管理器、CMD `dir /a` 与 Everything 中 100% 不存在；
  - 容器清空后自动移除空 `$APVault`；恢复显示若原路径出现同名新目录自动安全避让为 `原名_已恢复` 绝不覆盖。
- **深度隐藏驱动器（双模式单盘切换）**：
  - **模式 1（默认 · 彻底卸载盘符）**：记录卷永久 `Volume GUID` 写入三级加密配置，经 `DeleteVolumeMountPointW` / `SetVolumeMountPointW` 毫秒级隐藏与恢复，全系统含 CMD/显示系统文件彻底不可见；
  - **模式 2（视图隐藏 · 保留后台运行）**：经 `HKLM\...\Policies\Explorer` 写入 `NoDrives` + `NoViewOnDrive` 26 位掩码，在资源管理器中完全隐身且不影响盘内已运行软件。
- **SYSTEM 守护服务免 UAC IPC 与五大安全护栏**：
  - [GuardianIpc.cs](Services/GuardianIpc.cs) 与 [SystemGuardianService.cs](Services/SystemGuardianService.cs) 新增 `VAULT_HIDE_FOLDER` / `VAULT_SHOW_FOLDER` / `VAULT_HIDE_DRIVE` / `VAULT_SHOW_DRIVE` / `VAULT_SYNC_NODRIVES` 五条鉴权管道命令，并在桌面 Session 1 同步 `SHChangeNotify` 即时刷新资源管理器；
  - 硬屏蔽系统盘（`C:\`）、`Windows`/`Program Files`/`ProgramData`/用户主目录/程序目录/含 `pagefile.sys` 卷；卸载前 `--verify-uninstall` 强制检测并一键恢复全部隐藏文件夹与驱动器，杜绝数据失踪；
  - 接入 **一键老板键** 与 **Win+L 系统锁屏** 自动重隐联动（占用时安全跳过并记审计日志）。
- **主界面新页签「文件与磁盘」与回归测试**：
  - [MainWindow.xaml](Views/MainWindow.xaml) 新增第 6 页签（`Hidden`/`Visible` 零闪烁切换）；[Tests/Program.cs](Tests/Program.cs) 扩充至 **42 / 42 全绿**（新增隔离库防穿越、卷 GUID、系统路径禁区、NoDrives 位掩码与冲突避让 6 项测试 + 真实 WPF 测试）。

## v1.2.22 Chrome/Edge 原子级 UIA 重定向引擎与网页模式精简

- **彻底修复 Chrome 重定向（含直接拦截重定向与取消解锁后重定向）**：
  - `BrowserReader` 新增 `seturl` 原子命令：先校验当前选中标签页身份防误操作，再直接调用地址栏 `SetFocus()` + `ValuePattern.SetValue(targetUrl)` 并由主线程发送 `Enter`，彻底绕过 `Ctrl+L` 快捷键冲突、中文输入法干扰、部分选中拼接与地址栏历史自动补全（不支持可写 `ValuePattern` 的浏览器仍无缝降级至 `Ctrl+L` / `Alt+D` + Unicode `SendInput`）；
  - `FindChromeElementsSkippingDocument` 额外跳过 `BookmarkBarView`（`view_1025`）、`ExtensionsToolbarDesktop`、`SavedTabGroupBar`、`MultiContentsView`，`FindBrowserTabItems` 精确定位单个 `TabStrip` 并按 `RuntimeId` 去重，大幅缩短 Chrome UIA 读取耗时并避免多书签/多扩展耗尽遍历预算；
  - 重定向确认阶段在约 750ms 未见跳转时自动静默重试一次，对抗页面加载期间抢焦点吞回车；
  - 已通过本机真实 Chrome 回归测试（`Tests/Regression.csproj --chrome` 36/36 全绿，含直接重定向、取消验证重定向、首次加载拦截与关闭单标签）。
- **网页守卫界面精简为两种核心管控模式**：
  - [WebRuleWindow.xaml](Views/WebRuleWindow.xaml)、[OpenTabPickerWindow.xaml](Views/OpenTabPickerWindow.xaml) 与 [MainWindow.xaml](Views/MainWindow.xaml) 仅保留「网页隐私锁」与「直接拦截 / 重定向」，移除底层硬屏蔽与仅监控告警入口，并修复浅色模式下卡片标题文字对比度。

## v1.2.21 深度审计与核心稳定性修复

- **修复网页受保护标签「直接点取消」高概率故障**：
  - `LockOverlayWindow.SyncPosition` 改为 `Math.Ceiling` DPI 逻辑尺寸 + `±2px` 容差，从临时 `HWND_TOPMOST` 退回普通层先显式清除置顶标志并对 UIPI 窗口回退，彻底消除 125%/150%/175% DPI 下误判遮罩失败导致的浏览器闪退最小化；
  - `BrowserReader` 改为跳过网页 `ControlType.Document` DOM 树的广度优先控件遍历（不再硬编码易变的 `view_21`/`view_1012` 且免受大网页 DOM 拖死），超时/关闭时主动 `Kill()` 防止僵尸进程占用升级文件，缩短冷却并允许关键取消/重定向流程等待冷却结束；
  - `ExecuteZeroFlashInterceptBehindCurtainAsync` 禁止在 `before.Count <= 0` 时盲发 `Ctrl+W`，支持对复用 `RuntimeId` 与空 `SelectedTab` 的同规则安全复核，增强取消后前台焦点恢复与 `Esc` 按键容错，对 `beforeunload` 阻断给出明确提示；
  - 补齐 Edge 中文版 `"新建标签页"` / `"空白页"` / `"无标题"` 等识别，消除关掉敏感标签落回新标签页后误入 `KeepForManualRetry` 黑屏；
  - `MonitorLoop` 增加受遮罩浏览器的自愈扫描兜底，彻底根除 `_pendingBrowserScan` 单次消费丢失导致的“纯黑无按钮死锁”。
- **修复网页重定向不完美问题**：
  - `IsExpectedDestination` 在严格维持 HTTPS 不降级、端口与显式路径约束的前提下，兼容真实站点常见的 `www.` / 区域子域（如 `bing.com` → `cn.bing.com/?mkt=zh-CN`）与根域名路径/参数跳转；
  - `HasReachedRedirectDestination` 兼容 Chrome / Edge 中文版 / Firefox 的 `about:blank` 本地化标题；
  - `SendUrlTextAndEnter` 改为先 `Ctrl+A` + `BackSpace` 清空再输入，并在回车前通过 `VK_DELETE` 消除地址栏内联历史自动补全；延迟重定向确认成功后自动归还浏览器前台焦点。
- **修复系统级与体验隐患**：
  - `SystemGuardianService.UpdateDesktopPolicies` 先显式创建非易失父键 `HKLM\Software\AppPrivacyLock` 再创建易失子键 `DesktopPolicyCache`，根除全新装机下 Win32 Error 1021 导致引擎 B 硬屏蔽失效的问题；
  - `GetDesktopSessions` 单会话查询失败改为 `continue` 容错；`WebPolicyService.CanWriteMachinePolicyDirectly` 在服务未运行且处于管理员权限下允许直接同步与卸载清理；
  - `AppGuardService` 分离应用防重弹 250ms 冷却与 `PromptBusy`，消除切入网页锁时的 250ms 假死窗口；
  - 浏览器任务栏悬停缩略图保护（`ProtectBrowserPreview`）收窄为仅在浏览器被保护遮罩覆盖时生效，普通浏览恢复正常缩略图；补齐 `AppAppearance` 悬停/按下色阶与 `TabMaskWindow` 主题适配。
- **回归测试**：新增 36/36 自动化回归校验（含真实 WPF 遮罩/皮肤/Z 序测试与真实网站重定向用例）。

## v1.2.13 – v1.2.20 阶段迭代（多主题 / 多会话 / 任务栏预览保护 / Chrome 实测）

- 新增多主题外观与 6 套皮肤系统（`Services/AppAppearance.cs`：跟随系统/浅色/深色 × Mist/Stone/Iris），全界面动态画刷与 DWM 深浅标题栏同步。
- 新增 `WindowRecovery.ProtectTaskbarPreview` 与 `WindowInputLocks` 失败重试追踪，并在主程序退出时通过 `App.RunExitCleanup` 隔离每步清理异常。
- `SystemGuardianService` 扩展支持多活跃桌面会话（含 RDP 场景）独立守护与多桌面网页策略合并（`WebPolicyService.MergeDesktopPolicies`）。
- 回归测试扩展至 `Tests/WindowRegression.cs`（`--windows`）与 `Tests/ChromeRegression.cs`（`--chrome`）。

## v1.2.12 阶段记录

- 应用与网页遮罩验证实际 Z 序和覆盖范围后才拦截输入；切换到临时置顶幕布后按目标 Z 序归位。TabMaskWindow 的样式与鼠标穿透保持原有行为。
- 应用与网页守卫分别标记本程序禁用的窗口输入，透明模式记录原分层属性。主程序重新启动后，在重新执行保护前恢复仍存活的目标窗口，并先把可见目标最小化。不使用磁盘记录窗口状态。
- 网页读取器在浏览器提供选中标签身份时将其用于授权复核。重定向确认目标地址再撤罩，读取故障时根据已知页面判断是否需要最小化。
- 守护服务管道的连接、读写均有时限；覆盖安装等待原服务退出，并尝试恢复原本运行中的服务。

## v1.2.11 本地候选版（尚未提交或发布）

- 现有网页 UI Automation 操作集中到同一只读读取器进程。读取器使用独立文件名 `AppPrivacyLock-BrowserReader.exe`，避免 SYSTEM 守护服务把它误认为桌面主程序。安装包、单文件打包脚本和 Release 工作流都必须携带该侧车程序。UIA 挂起由子进程看门限时终止，主托盘进程可继续运行。
- 网页授权按当前浏览器 HWND 与本次页面身份保存，同页命中的隐私规则一次认证，使用最短授权期限与最严格离开重锁策略。跨页、隐藏、销毁窗口会撤销当前页面授权。
- 解锁前必须创建并校验遮罩。遮罩按目标 DPI 设置 WPF 尺寸，并直接插入目标浏览器上方。遮罩持续校验期间如定位失败则最小化浏览器。验证浮条设为遮罩的 owned window，可从任务栏恢复，并在其它窗口打断时取消过期验证。
- 回归测试包含 19 项逻辑测试及一个真实 WPF 窗口层级/最小化恢复/弹窗打断测试。当前真实浏览器切标签和 SYSTEM 服务重启实测尚未完成。
- 独立读取器需与主程序 exe 放在同一目录。GitHub 便携发布会提供包含两者的 ZIP，安装包也会同时部署两者。

## v1.2.10 本地候选版（尚未提交或发布）

- 针对网页重复取消、任务栏恢复后重复验证和解锁浮条被遮挡，给网页扫描添加代次校验。预遮罩不再直接禁用输入，实际验证期间禁止旧扫描覆盖浮条。恢复时短暂读不到网址不单独视为离开页面，完全相同的隐私规则共用一次验证。
- 解锁浮条使用独立任务栏窗口样式，点击空白遮罩可找回当前验证窗口。关闭标签时只发一次关闭命令，缺少标签变化证据时再检查地址。无法确认仍保留手动处理入口。
- 已通过 15 项逻辑回归测试。真实浏览器任务栏恢复、连续取消及浮条层级仍待实测。

## v1.2.9 本地候选版（尚未提交或发布）

- 托盘隐藏主窗口恢复时结合近期输入触发验证。取消网页保护时核验前台窗口，单次发送关闭请求，通过 UIA 标签数量、选中项及标题判断变化，未确认时保留遮罩。仍需实测 Telegram、微信以及同标题连续标签和离开确认页。
- 重叠规则按强力屏蔽、直接拦截、隐私锁依次处理。全锁撤销临时放行，修复短时离开重锁、标题锁残留、路径匹配和配置导入状态。维护窗口使用密码或 Hello，忘记密码先在主程序重置。
- 浏览器策略仅清理新版有明确写入记录的值。v1.2.8 的旧记录无法证明具体槽位归属，可能保留旧屏蔽项。诊断默认关闭，可通过环境变量 `APPPRIVACYLOCK_DIAGNOSTICS=1` 开启本地事件日志。
- 零第三方依赖回归测试运行 `dotnet run --project Tests/Regression.csproj -c Release`。普通测试还原可能覆盖发布资产，打包前可用 `dotnet restore AppPrivacyLock.csproj -p:RuntimeIdentifier=win-x64 -p:PublishSingleFile=true -p:SelfContained=false -p:EnableRuntimePackDownload=false -p:NuGetAudit=false` 恢复发布目标。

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
