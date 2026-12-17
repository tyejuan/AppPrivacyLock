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

    private Mutex? _singleInstanceMutex;
    private EventWaitHandle? _wakeUpEvent;
    private EventWaitHandle? _authorizedUninstallEvent;
    private CancellationTokenSource? _wakeUpCts;
    private ConfigService? _configService;
    private AuditLogService? _auditLogService;
    private AppGuardService? _guardService;
    private WatchdogService? _watchdogService;
    private MainWindow? _mainWindow;

    protected override void OnStartup(StartupEventArgs e)
    {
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
            bool ok = GuardianServiceManager.StopAndUninstall(out _);
            Environment.Exit(ok ? 0 : 1);
            return;
        }

        // 0.6 Anti-Uninstall authentication gate invoked by Inno Setup InitializeUninstall()
        if (e.Args.Length >= 1 &&
            string.Equals(e.Args[0], VerifyUninstallArg, StringComparison.OrdinalIgnoreCase))
        {
            base.OnStartup(e);
            int code = RunVerifyUninstallFlow();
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

        _configService = new ConfigService();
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

        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            if (args.IsTerminating)
            {
                _guardService?.Dispose();
                _watchdogService?.StopWatchdogAuthorized();
                ProcessProtectionService.DisableDaclProtection();
            }
        };

        // Ensure Windows shutdown / reboot / logoff is NEVER blocked by MinimizeToTray or SelfProtection
        SessionEnding += OnAppSessionEnding;
        SystemEvents.SessionEnding += OnSystemSessionEnding;

        var catalogService = new ProcessCatalogService();
        _guardService = new AppGuardService(_configService, helloService, _auditLogService, Dispatcher);
        _watchdogService = new WatchdogService();

        _mainWindow = new MainWindow(
            _configService,
            helloService,
            catalogService,
            _guardService,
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

    private static int RunVerifyUninstallFlow()
    {
        try
        {
            using var roConfig = new ConfigService(readOnlyMode: true);
            bool needsAuth = roConfig.HasPassword() || roConfig.Config.EnableSelfProtection;

            if (needsAuth)
            {
                var helloService = new WindowsHelloService();
                var unlockWindow = new UnlockWindow(
                    roConfig,
                    helloService,
                    "卸载应用界面隐私锁",
                    "卸载程序并移除所有隐私保护需要验证身份");

                bool? ok = unlockWindow.ShowDialog();
                if (ok != true || !unlockWindow.IsAuthenticated)
                {
                    return 1;
                }
            }

            // Verified! Authorize SYSTEM service & running main tray app to shut down cleanly before files are deleted.
            GuardianIpc.NotifyAuthorizedExit(graceSeconds: 0);
            roConfig.CreateOneTimeUninstallToken();

            try
            {
                using var evt = EventWaitHandle.OpenExisting(AuthorizedUninstallEventName);
                evt.Set();
                Thread.Sleep(500);
            }
            catch
            {
                // Main tray app is not running; nothing to signal
            }

            return 0;
        }
        catch
        {
            return 1;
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
                    else if (idx == 1 && _configService?.ConsumeOneTimeUninstallToken() == true)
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
        SessionEnding -= OnAppSessionEnding;
        SystemEvents.SessionEnding -= OnSystemSessionEnding;

        _wakeUpCts?.Cancel();
        _wakeUpEvent?.Set();
        _wakeUpEvent?.Dispose();
        _authorizedUninstallEvent?.Set();
        _authorizedUninstallEvent?.Dispose();
        _wakeUpCts?.Dispose();

        _guardService?.Dispose();
        _watchdogService?.Dispose();
        ProcessProtectionService.DisableDaclProtection();

        // Release locked config/audit file handles BEFORE releasing single-instance mutex
        _auditLogService?.Dispose();
        _configService?.Dispose();

        try
        {
            _singleInstanceMutex?.ReleaseMutex();
        }
        catch
        {
            // Ignore if not owned
        }
        _singleInstanceMutex?.Dispose();
        base.OnExit(e);
    }
}
