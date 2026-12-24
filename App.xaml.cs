using System.Threading;
using System.Windows;
using AppPrivacyLock.Services;
using AppPrivacyLock.Views;
using Microsoft.Win32;

namespace AppPrivacyLock;

public partial class App : System.Windows.Application
{
    private const string SingleInstanceMutexName = "Local\\AppPrivacyLock_SingleInstance_Mutex";
    private const string WakeUpEventName = "Local\\AppPrivacyLock_WakeUp_Event";
    private const string AuthorizedUninstallEventName = "Local\\AppPrivacyLock_AuthorizedUninstall_Event";
    public const string RestartTokenArg = "--restart-token";
    public const string VerifyUninstallArg = "--verify-uninstall";
    public const string VerifyUpgradeArg = "--verify-upgrade";

    private Mutex? _singleInstanceMutex;
    private EventWaitHandle? _wakeUpEvent;
    private EventWaitHandle? _authorizedUninstallEvent;
    private CancellationTokenSource? _wakeUpCts;
    private ConfigService? _configService;
    private AuditLogService? _auditLogService;
    private AppGuardService? _guardService;
    private WebGuardService? _webGuardService;
    private StorageVaultService? _storageVaultService;
    private WatchdogService? _watchdogService;
    private MainWindow? _mainWindow;
    private bool _ownsSingleInstanceMutex;

    protected override void OnStartup(StartupEventArgs e)
    {
        if (e.Args is [WebGuardService.ReaderArgument])
        {
            Environment.Exit(WebGuardService.RunBrowserReader());
            return;
        }

        // 0. Windows NT Service (SYSTEM / Session 0) mode
        if (e.Args.Length >= 1 &&
            string.Equals(e.Args[0], SystemGuardianService.ServiceArg, StringComparison.OrdinalIgnoreCase))
        {
            int svcCode = SystemGuardianService.RunAsWindowsService();
            Environment.Exit(svcCode);
            return;
        }

        // 0.5 Elevated one-shot helper args for installing/uninstalling SYSTEM Guardian Service
        if (e.Args.Length >= 1 &&
            string.Equals(e.Args[0], GuardianServiceManager.InstallServiceArg, StringComparison.OrdinalIgnoreCase))
        {
            bool ok = GuardianServiceManager.InstallAndStart(out _);
            Environment.Exit(ok ? 0 : 1);
            return;
        }
        if (e.Args.Length >= 1 &&
            string.Equals(e.Args[0], GuardianServiceManager.UninstallServiceArg, StringComparison.OrdinalIgnoreCase))
        {
            // Security gate: require a valid one-time service-uninstall token if password or self-protection is configured
            string? providedToken = e.Args.Length >= 2 ? e.Args[1] : null;
            bool authorized = true;
            try
            {
                using var roConfig = new ConfigService(readOnlyMode: true);
                if (roConfig.HasPassword() || roConfig.Config.EnableSelfProtection)
                {
                    authorized = roConfig.ConsumeOneTimeServiceUninstallToken(providedToken);
                }
            }
            catch
            {
                authorized = false;
            }

            if (!authorized)
            {
                Environment.Exit(5); // ERROR_ACCESS_DENIED
                return;
            }

            bool ok = GuardianServiceManager.StopAndUninstall(out _);
            Environment.Exit(ok ? 0 : 1);
            return;
        }

        // 0.6 Anti-Uninstall & Upgrade authentication gate invoked by Inno Setup
        if (e.Args.Length >= 1 &&
            string.Equals(e.Args[0], VerifyUninstallArg, StringComparison.OrdinalIgnoreCase))
        {
            base.OnStartup(e);
            int code = RunVerifyMaintenanceFlow(isUpgrade: false);
            Environment.Exit(code);
            return;
        }
        if (e.Args.Length >= 1 &&
            string.Equals(e.Args[0], VerifyUpgradeArg, StringComparison.OrdinalIgnoreCase))
        {
            base.OnStartup(e);
            int code = RunVerifyMaintenanceFlow(isUpgrade: true);
            Environment.Exit(code);
            return;
        }

        // 1. Watchdog child process mode (no UI, no single-instance mutex)
        if (e.Args.Length >= 3 &&
            string.Equals(e.Args[0], WatchdogService.WatchdogArg, StringComparison.OrdinalIgnoreCase) &&
            int.TryParse(e.Args[1], out int parentPid))
        {
            bool hardenDacl = e.Args.Any(a =>
                string.Equals(a, WatchdogService.HardenDaclArg, StringComparison.OrdinalIgnoreCase));
            int code = WatchdogService.RunWatchdogLoop(parentPid, e.Args[2], hardenDacl);
            Environment.Exit(code);
            return;
        }

        base.OnStartup(e);

        bool startMinimized = e.Args.Any(a =>
            string.Equals(a, WatchdogService.MinimizedArg, StringComparison.OrdinalIgnoreCase));

        string? restartToken = null;
        for (int i = 0; i < e.Args.Length - 1; i++)
        {
            if (string.Equals(e.Args[i], RestartTokenArg, StringComparison.OrdinalIgnoreCase))
            {
                restartToken = e.Args[i + 1];
                break;
            }
        }
        bool isRestarting = !string.IsNullOrWhiteSpace(restartToken);

        // 2. Single-instance check (with short retry when auto-relaunched by watchdog or UAC restart)
        bool createdNew = false;
        int maxRetries = (startMinimized || isRestarting) ? 15 : 1;
        for (int i = 0; i < maxRetries; i++)
        {
            _singleInstanceMutex?.Dispose();
            _singleInstanceMutex = new Mutex(true, SingleInstanceMutexName, out createdNew);
            if (createdNew)
                break;

            if (i < maxRetries - 1)
                Thread.Sleep(150);
        }

        if (!createdNew)
        {
            if (!startMinimized)
            {
                try
                {
                    using var existingWake = EventWaitHandle.OpenExisting(WakeUpEventName);
                    existingWake.Set();
                }
                catch
                {
                    System.Windows.MessageBox.Show(
                        "应用界面隐私锁已经在运行中，请检查右下角系统托盘图标。",
                        "AppPrivacyLock",
                        MessageBoxButton.OK,
                        MessageBoxImage.Information);
                }
            }
            Shutdown();
            return;
        }

        _ownsSingleInstanceMutex = true;
        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            if (args.IsTerminating)
                Diagnostics.ReportCritical("桌面程序异常终止", args.ExceptionObject as Exception);
        };
        Diagnostics.ReportCritical("桌面程序进入启动流程");
        WindowRecovery.RecoverAfterRestart();

        try { _configService = new ConfigService(); }
        catch (Exception ex)
        {
            Diagnostics.Report("配置加载失败", ex);
            System.Windows.MessageBox.Show("无法加载隐私锁配置，保护未启动。请检查账户、文件权限与备份后重试。",
                "配置恢复", MessageBoxButton.OK, MessageBoxImage.Error);
            Shutdown(1);
            return;
        }
        AppAppearance.Apply(_configService.Config);
        _auditLogService = new AuditLogService(_configService.ConfigDirectory);
        var helloService = new WindowsHelloService();

        if (_configService.WasRecoveredFromSystemServiceBackup)
        {
            _auditLogService.Record(
                AuditLevel.Alert,
                "三级配置自恢复",
                "检测到本地配置目录与用户注册表均被清空，已自动从 SYSTEM 服务托管的 ProgramData 加密备份恢复密码与受保护列表！");
        }
        else if (_configService.WasRecoveredFromRegistryBackup)
        {
            _auditLogService.Record(
                AuditLevel.Alert,
                "配置自恢复",
                "检测到本地配置目录或配置文件被异常删除/损坏，已自动从注册表安全备份恢复密码与受保护列表！");
        }
        else if (_configService.WasMigratedFromPlaintext)
        {
            _auditLogService.Record(
                AuditLevel.Info,
                "配置升级",
                "已将旧版明文 config.json 升级为 DPAPI 加密配置并同步至注册表备份");
        }

        bool validRestartToken = _configService.ConsumeOneTimeRestartToken(restartToken);

        // 3. Startup authentication gate (for normal interactive launches)
        if (!startMinimized && !validRestartToken && _configService.Config.RequireAuthOnStartup)
        {
            if (!_configService.HasPassword())
            {
                var setupWindow = new SetPasswordWindow(_configService, _auditLogService);
                setupWindow.Title = "首次启动 - 请先设置解锁密码";
                bool? setupOk = setupWindow.ShowDialog();
                if (setupOk != true || !_configService.HasPassword())
                {
                    Shutdown();
                    return;
                }

                if (!_configService.HasRecoveryKey())
                {
                    string key = _configService.GenerateAndStoreRecoveryKey();
                    _auditLogService.Record(AuditLevel.Info, "安全配置", "首次启动已自动生成应急恢复密钥");
                    var recoveryWin = new RecoveryKeyWindow(key);
                    recoveryWin.ShowDialog();
                }
            }
            else
            {
                var unlockWindow = new UnlockWindow(
                    _configService,
                    helloService,
                    "应用界面隐私锁",
                    "启动并进入应用界面隐私锁需要验证身份",
                    _auditLogService);

                bool? authOk = unlockWindow.ShowDialog();
                if (authOk != true || !unlockWindow.IsAuthenticated)
                {
                    _auditLogService.Record(AuditLevel.Warn, "启动拦截", "启动程序时未通过身份验证，已拒绝进入主界面");
                    Shutdown();
                    return;
                }
            }
        }

        _auditLogService.Record(
            AuditLevel.Info,
            "程序启动",
            startMinimized
                ? "程序以静默后台模式启动并恢复锁定保护"
                : validRestartToken
                    ? "程序已通过授权令牌切换权限重启"
                    : "程序已完成验证并启动主界面");

        // Keep protection running on recoverable UI exceptions; only uncloak/dispose on fatal terminating crashes
        DispatcherUnhandledException += (_, args) =>
        {
            _auditLogService?.Record(AuditLevel.Alert, "运行异常", $"界面线程捕获异常：{args.Exception.Message}");
            System.Windows.MessageBox.Show(
                $"程序遇到异常（后台保护仍在继续运行）：{args.Exception.Message}",
                "AppPrivacyLock",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            args.Handled = true;
        };

        // Ensure Windows shutdown / reboot / logoff is NEVER blocked by MinimizeToTray or SelfProtection
        SessionEnding += OnAppSessionEnding;
        SystemEvents.SessionEnding += OnSystemSessionEnding;

        var catalogService = new ProcessCatalogService();
        _guardService = new AppGuardService(_configService, helloService, _auditLogService, Dispatcher);
        _webGuardService = new WebGuardService(_configService, _guardService, _auditLogService, Dispatcher);
        _storageVaultService = new StorageVaultService(_configService, _auditLogService, Dispatcher);
        _watchdogService = new WatchdogService();

        _mainWindow = new MainWindow(
            _configService,
            helloService,
            catalogService,
            _guardService,
            _webGuardService,
            _storageVaultService,
            _watchdogService,
            _auditLogService);
        MainWindow = _mainWindow;

        StartWakeUpListener(_mainWindow);

        if (startMinimized)
        {
            _mainWindow.PrepareHiddenStart();
        }
        else
        {
            _mainWindow.Show();
        }

        bool systemServiceActive = GuardianIpc.IsServiceAlive();
        if (systemServiceActive)
        {
            _ = Task.Run(() =>
            {
                if (_configService.Config.ProtectionEnabled)
                    GuardianIpc.NotifyResumeGuard();
                else
                    GuardianIpc.NotifyPauseGuard();
            });
        }

        if (_configService.Config.EnableSelfProtection)
        {
            if (_configService.Config.EnableProcessDaclHardening)
            {
                ProcessProtectionService.EnableDaclProtection(out _);
            }
            // When SYSTEM Guardian Service is running, skip redundant user-mode watchdog child process
            if (_configService.Config.EnableWatchdogGuard && !systemServiceActive)
            {
                _watchdogService.SetEnabled(true, _configService.Config.EnableProcessDaclHardening);
            }
        }

        _guardService.Start();
        _webGuardService.Start();
        _storageVaultService.Start();
        Diagnostics.ReportCritical("桌面守卫已启动");
    }

    private void OnAppSessionEnding(object sender, SessionEndingCancelEventArgs e)
    {
        e.Cancel = false;
        _mainWindow?.HandleSystemSessionEnding();
    }

    private void OnSystemSessionEnding(object sender, SessionEndingEventArgs e)
    {
        Dispatcher.BeginInvoke(() => _mainWindow?.HandleSystemSessionEnding());
    }

    private static int RunVerifyMaintenanceFlow(bool isUpgrade)
    {
        try
        {
            using var roConfig = new ConfigService(readOnlyMode: true);
            using var extAudit = new AuditLogService(roConfig.ConfigDirectory, externalAppendOnly: true);
            bool needsAuth = roConfig.HasPassword() || roConfig.Config.EnableSelfProtection;

            if (needsAuth)
            {
                var helloService = new WindowsHelloService();
                var unlockWindow = new UnlockWindow(
                    roConfig,
                    helloService,
                    isUpgrade ? "升级安装应用界面隐私锁" : "卸载应用界面隐私锁",
                    isUpgrade
                        ? "覆盖升级程序并暂停当前守护需要验证身份"
                        : "卸载程序并移除所有隐私保护需要验证身份",
                    extAudit);

                bool? ok = unlockWindow.ShowDialog();
                if (ok != true || !unlockWindow.IsAuthenticated)
                {
                    extAudit.Record(
                        AuditLevel.Alert,
                        isUpgrade ? "升级拦截" : "卸载拦截",
                        isUpgrade ? "覆盖升级身份验证未通过或已取消，升级已中止" : "卸载程序身份验证未通过或已取消，卸载已中止");
                    return 1;
                }
            }

            extAudit.Record(
                AuditLevel.Warn,
                isUpgrade ? "覆盖升级" : "卸载授权",
                isUpgrade ? "已通过身份验证授权覆盖升级，通知主程序和平退出" : "已通过身份验证授权卸载，停止守护并清理策略");

            if (!isUpgrade)
            {
                // Safety Guardrail: before uninstalling, force-check and restore any hidden folders or drives
                // so the user NEVER loses access to hidden data after uninstall!
                int hiddenFolderCount = roConfig.Config.HiddenFolders.Count(f => f.IsHidden);
                int hiddenDriveCount = roConfig.Config.HiddenDrives.Count(d => d.IsHidden);
                if (hiddenFolderCount > 0 || hiddenDriveCount > 0)
                {
                    var answer = System.Windows.MessageBox.Show(
                        $"检测到当前还有 {hiddenFolderCount} 个隐藏文件夹、{hiddenDriveCount} 个隐藏驱动器尚未恢复显示！\n\n" +
                        "为防止卸载后找不到数据，卸载前将自动把它们全部恢复显示。\n是否立即全部恢复并继续卸载？",
                        "卸载前数据保护确认",
                        MessageBoxButton.YesNo,
                        MessageBoxImage.Warning);
                    if (answer != MessageBoxResult.Yes)
                    {
                        extAudit.Record(AuditLevel.Warn, "卸载中止", "存在未恢复的隐藏文件夹/驱动器，用户选择取消卸载");
                        return 1;
                    }

                    if (!StorageVaultService.RestoreAllHiddenForUninstall(roConfig.Config, out var restoreFailures))
                    {
                        System.Windows.MessageBox.Show(
                            "以下隐藏项目未能自动恢复，为保障数据安全已中止卸载，请先在主程序中手动恢复：\n\n• " +
                            string.Join("\n• ", restoreFailures),
                            "恢复失败 - 已中止卸载",
                            MessageBoxButton.OK,
                            MessageBoxImage.Error);
                        extAudit.Record(AuditLevel.Alert, "卸载中止", "卸载前自动恢复隐藏文件夹/驱动器失败，已中止卸载");
                        return 1;
                    }

                    extAudit.Record(AuditLevel.Info, "卸载恢复", $"卸载前已自动恢复全部 {hiddenFolderCount} 个文件夹与 {hiddenDriveCount} 个驱动器");
                }

                // Clear managed browser URLBlocklist/hosts policies and authorize --uninstall-service during uninstall
                try { WebPolicyService.ClearDesktopManagedPolicies(); } catch { }
                roConfig.CreateOneTimeServiceUninstallToken();
            }

            // Verified! Authorize SYSTEM service & running main tray app to shut down cleanly before files are replaced/deleted.
            GuardianIpc.NotifyAuthorizedExit(graceSeconds: isUpgrade ? 45 : 0);
            roConfig.CreateOneTimeAuthorizedExitToken(isUpgrade ? "UPGRADE" : "UNINSTALL");

            try
            {
                using var evt = EventWaitHandle.OpenExisting(AuthorizedUninstallEventName);
                evt.Set();
            }
            catch
            {
                // Main tray app is not running; nothing to signal
            }

            // Wait up to 3.5 seconds for the live tray instance in this session to exit and release exe/config file locks
            WaitForSiblingDesktopProcessesToExit(timeoutMs: 3500);
            return 0;
        }
        catch
        {
            return 1;
        }
    }

    private static void WaitForSiblingDesktopProcessesToExit(int timeoutMs)
    {
        int selfPid = Environment.ProcessId;
        int selfSession = System.Diagnostics.Process.GetCurrentProcess().SessionId;
        string? selfPath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(selfPath))
            return;

        string procName = System.IO.Path.GetFileNameWithoutExtension(selfPath);
        long deadline = Environment.TickCount64 + timeoutMs;

        while (Environment.TickCount64 < deadline)
        {
            bool anyAlive = false;
            try
            {
                var procs = System.Diagnostics.Process.GetProcessesByName(procName);
                try
                {
                    foreach (var p in procs)
                    {
                        if (p.Id == selfPid || p.SessionId != selfSession)
                            continue;

                        string? path = Native.Win32.TryGetProcessPath((uint)p.Id);
                        if (!string.IsNullOrWhiteSpace(path) &&
                            string.Equals(path, selfPath, StringComparison.OrdinalIgnoreCase))
                        {
                            anyAlive = true;
                            break;
                        }
                    }
                }
                finally
                {
                    foreach (var p in procs) p.Dispose();
                }
            }
            catch
            {
                break;
            }

            if (!anyAlive)
                break;

            Thread.Sleep(150);
        }
    }

    private void StartWakeUpListener(MainWindow mainWindow)
    {
        _wakeUpEvent = new EventWaitHandle(false, EventResetMode.AutoReset, WakeUpEventName);
        _authorizedUninstallEvent = new EventWaitHandle(false, EventResetMode.AutoReset, AuthorizedUninstallEventName);
        _wakeUpCts = new CancellationTokenSource();
        var token = _wakeUpCts.Token;

        _ = Task.Run(() =>
        {
            var handles = new WaitHandle[] { _wakeUpEvent, _authorizedUninstallEvent };
            while (!token.IsCancellationRequested)
            {
                try
                {
                    int idx = WaitHandle.WaitAny(handles, 500);
                    if (token.IsCancellationRequested)
                        break;

                    if (idx == 0)
                    {
                        Dispatcher.BeginInvoke(() => mainWindow.ShowMainWindowFromTray(requireAuthOverride: true));
                    }
                    else if (idx == 1 && _configService?.ConsumeOneTimeAuthorizedExitToken(out _) == true)
                    {
                        Dispatcher.BeginInvoke(mainWindow.HandleAuthorizedUninstallShutdown);
                        break;
                    }
                }
                catch
                {
                    break;
                }
            }
        }, token);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        try
        {
            RunExitCleanup(
                ("解除会话事件订阅", () =>
                {
                    SessionEnding -= OnAppSessionEnding;
                    SystemEvents.SessionEnding -= OnSystemSessionEnding;
                }),
                ("停止唤醒监听", () => _wakeUpCts?.Cancel()),
                ("通知唤醒等待", () => _wakeUpEvent?.Set()),
                ("释放唤醒事件", () => _wakeUpEvent?.Dispose()),
                ("通知维护等待", () => _authorizedUninstallEvent?.Set()),
                ("释放维护事件", () => _authorizedUninstallEvent?.Dispose()),
                ("释放唤醒令牌", () => _wakeUpCts?.Dispose()),
                ("释放网页守卫", () => _webGuardService?.Dispose()),
                ("释放文件与磁盘守卫", () => _storageVaultService?.Dispose()),
                ("释放应用守卫", () => _guardService?.Dispose()),
                ("释放看门狗", () => _watchdogService?.Dispose()),
                ("恢复进程访问权限", () => ProcessProtectionService.DisableDaclProtection()),
                ("释放审计日志", () => _auditLogService?.Dispose()),
                ("释放配置", () => _configService?.Dispose()),
                ("交还单实例互斥锁所有权", () =>
                {
                    if (_ownsSingleInstanceMutex) _singleInstanceMutex?.ReleaseMutex();
                }),
                ("释放单实例互斥锁", () => _singleInstanceMutex?.Dispose()));
        }
        finally
        {
            base.OnExit(e);
        }
    }

    internal static void RunExitCleanup(params (string Name, Action Cleanup)[] steps)
    {
        foreach (var (name, cleanup) in steps)
        {
            try { cleanup(); }
            catch (Exception error) { Diagnostics.ReportCritical(name + "失败", error); }
        }
    }
}
