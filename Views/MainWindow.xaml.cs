using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using AppPrivacyLock.Models;
using AppPrivacyLock.Native;
using AppPrivacyLock.Services;
using Forms = System.Windows.Forms;

namespace AppPrivacyLock.Views;

public partial class MainWindow : Window
{
    private const int HOTKEY_LOCK_ALL_ID = 9001;

    private static readonly HashSet<string> CriticalSystemProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "AppPrivacyLock",
        "explorer",
        "dwm",
        "csrss",
        "winlogon",
        "wininit",
        "lsass",
        "services",
        "smss",
        "svchost",
        "sihost",
        "ShellExperienceHost",
        "StartMenuExperienceHost",
        "SearchHost",
        "LockApp",
        "TextInputHost",
        "conhost",
        "fontdrvhost"
    };

    private readonly ConfigService _configService;
    private readonly WindowsHelloService _helloService;
    private readonly ProcessCatalogService _catalogService;
    private readonly AppGuardService _guardService;
    private readonly WebGuardService _webGuardService;
    private readonly StorageVaultService _storageVaultService;
    private readonly WatchdogService _watchdogService;
    private readonly AuditLogService _auditLogService;

    private readonly ObservableCollection<ProtectedAppItem> _appsCollection;
    private readonly ObservableCollection<WebGuardRule> _webRulesCollection;
    private readonly ObservableCollection<TitleLockRule> _titleRulesCollection;
    private readonly ObservableCollection<HiddenFolderItem> _hiddenFoldersCollection;
    private readonly ObservableCollection<HiddenDriveItem> _hiddenDrivesCollection = new();
    private readonly ObservableCollection<AuditLogEntry> _auditCollection = new();
    private Forms.NotifyIcon? _trayIcon;
    private Icon? _trayActiveIcon;
    private Icon? _trayPausedIcon;
    private Forms.ToolStripMenuItem? _trayStatusItem;
    private Forms.ToolStripMenuItem? _trayLockAllItem;
    private Forms.ToolStripMenuItem? _trayToggleItem;
    private HwndSource? _hwndSource;
    private bool _isInitializing = true;
    private bool _forceExit = false;
    private bool _isPromptingAuth = false;

    public MainWindow(
        ConfigService configService,
        WindowsHelloService helloService,
        ProcessCatalogService catalogService,
        AppGuardService guardService,
        WebGuardService webGuardService,
        StorageVaultService storageVaultService,
        WatchdogService watchdogService,
        AuditLogService auditLogService)
    {
        InitializeComponent();

        _configService = configService;
        _helloService = helloService;
        _catalogService = catalogService;
        _guardService = guardService;
        _webGuardService = webGuardService;
        _storageVaultService = storageVaultService;
        _watchdogService = watchdogService;
        _auditLogService = auditLogService;

        _appsCollection = new ObservableCollection<ProtectedAppItem>(_configService.Config.ProtectedApps);
        _webRulesCollection = new ObservableCollection<WebGuardRule>(_configService.Config.WebRules);
        _titleRulesCollection = new ObservableCollection<TitleLockRule>(_configService.Config.TitleLockRules);
        _hiddenFoldersCollection = new ObservableCollection<HiddenFolderItem>(_configService.Config.HiddenFolders);
        ProtectedAppsItemsControl.ItemsSource = _appsCollection;
        WebRulesItemsControl.ItemsSource = _webRulesCollection;
        TitleLockRulesItemsControl.ItemsSource = _titleRulesCollection;
        HiddenFoldersItemsControl.ItemsSource = _hiddenFoldersCollection;
        HiddenDrivesItemsControl.ItemsSource = _hiddenDrivesCollection;
        AuditLogListView.ItemsSource = _auditCollection;

        InitializeScheduleCombos();

        _guardService.StatusLogged += msg => Dispatcher.BeginInvoke(() => LogStatusText.Text = msg);
        _guardService.LockStatesChanged += () => Dispatcher.BeginInvoke(RefreshUIState);
        _guardService.SessionLocked += () => Dispatcher.BeginInvoke(() =>
        {
            _webGuardService.LockAllWebRules("系统锁屏：已重新锁定全部网页隐私规则");
            _ = _storageVaultService.RehideTemporarilyRevealedAsync("系统锁屏 (Win+L)");
            AutoHideMainWindowIfProtected();
        });
        _webGuardService.StatusLogged += msg => Dispatcher.BeginInvoke(() => LogStatusText.Text = msg);
        _webGuardService.RulesStateChanged += () => Dispatcher.BeginInvoke(RefreshWebAndScheduleUI);
        _storageVaultService.StatusLogged += msg => Dispatcher.BeginInvoke(() => LogStatusText.Text = msg);
        _storageVaultService.StorageStateChanged += () => Dispatcher.BeginInvoke(RefreshStorageUI);
        _watchdogService.StatusLogged += msg => Dispatcher.BeginInvoke(() =>
        {
            LogStatusText.Text = msg;
            _auditLogService.Record(AuditLevel.Alert, "看门狗守护", msg);
        });
        _auditLogService.EntryAdded += entry => Dispatcher.BeginInvoke(() => OnAuditEntryAdded(entry));
        _auditLogService.EntriesReset += () => Dispatcher.BeginInvoke(RefreshAuditLogs);

        LoadSettingsToUI();
        InitializeTrayIcon();
        UpdatePrivilegeUI();
        RefreshAuditLogs();

        Loaded += MainWindow_Loaded;
        SourceInitialized += MainWindow_SourceInitialized;
        Closing += MainWindow_Closing;
        Microsoft.Win32.SystemEvents.UserPreferenceChanged += OnSystemAppearanceChanged;
        Closed += (_, _) => Microsoft.Win32.SystemEvents.UserPreferenceChanged -= OnSystemAppearanceChanged;
    }

    public void PrepareHiddenStart()
    {
        _isInitializing = false;
        new WindowInteropHelper(this).EnsureHandle();
        Hide();
        _ = SyncAutoStartPathAsync();

        _trayIcon?.ShowBalloonTip(
            2500,
            "应用隐私锁已在后台保护中",
            _configService.WasRecoveredFromRegistryBackup
                ? "检测到配置目录曾被删除，已自动从安全备份恢复密码与受保护列表。"
                : "受保护软件已进入隐私锁定状态，双击托盘图标可验证进入设置。",
            _configService.WasRecoveredFromRegistryBackup ? Forms.ToolTipIcon.Warning : Forms.ToolTipIcon.Info);
    }

    /// <summary>
    /// 响应系统关机/注销事件，立即和平退出并清理看门狗与窗口状态，绝不阻止 Windows 关机。
    /// </summary>
    public void HandleSystemSessionEnding()
    {
        if (_forceExit)
            return;

        _auditLogService.Record(AuditLevel.Info, "系统关机", "检测到系统关机或注销，程序自动和平退出");
        ForceShutdownAuthorized();
    }

    public void HandleAuthorizedUninstallShutdown()
    {
        if (_forceExit)
            return;

        _auditLogService.Record(AuditLevel.Warn, "卸载退出", "卸载向导已通过身份验证，主程序和平退出以配合卸载");
        ForceShutdownAuthorized();
    }

    private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
    {
        _isInitializing = false;
        RefreshUIState();

        var (available, statusText) = await _helloService.CheckAvailabilityAsync();
        HelloStatusText.Text = statusText;
        HelloStatusText.SetResourceReference(TextBlock.ForegroundProperty, available ? "SuccessFg" : "WarnFg");

        await SyncAutoStartPathAsync();
        await RefreshSystemServiceStatusAsync();
        RefreshStorageUI();

        if (_configService.WasRecoveredFromSystemServiceBackup)
        {
            LogStatusText.Text = "告警：检测到本地配置与注册表曾被清空，已自动从 SYSTEM 服务托管的 ProgramData 备份恢复（详情见安全日志）";
        }
        else if (_configService.WasRecoveredFromRegistryBackup)
        {
            LogStatusText.Text = "告警：检测到本地配置目录曾被异常删除，已自动从注册表备份恢复密码和保护列表（详情见安全日志）";
        }
        else if (!available && !_configService.HasPassword())
        {
            LogStatusText.Text = "提示：Windows Hello 当前不可用，建议前往「锁定与验证」设置独立密码";
        }
    }

    private async Task SyncAutoStartPathAsync()
    {
        var (actualAutoStart, syncMsg) = await Task.Run(AutoStartService.VerifyAndSyncCurrentPath);
        if (StartWithWindowsCheckBox.IsChecked != actualAutoStart)
        {
            _isInitializing = true;
            _configService.Config.StartWithWindows = actualAutoStart;
            StartWithWindowsCheckBox.IsChecked = actualAutoStart;
            _isInitializing = false;
        }

        if (!string.IsNullOrWhiteSpace(syncMsg))
        {
            _auditLogService.Record(AuditLevel.Info, "开机自启", syncMsg);
            LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] {syncMsg}";
        }
    }

    private async Task RefreshSystemServiceStatusAsync()
    {
        var state = await Task.Run(GuardianServiceManager.GetStatus);
        switch (state)
        {
            case GuardianServiceState.Running:
                SystemServiceStatusText.Text = "运行中（SYSTEM 守护）";
                SystemServiceStatusText.SetResourceReference(TextBlock.ForegroundProperty, "SuccessFg");
                SystemServiceBadge.SetResourceReference(Border.BackgroundProperty, "SuccessBg");
                InstallSystemServiceLabel.Text = "重新安装 / 刷新路径";
                UninstallSystemServiceButton.Visibility = Visibility.Visible;
                AutoStartHintText.Text = "SYSTEM 守护服务已接管开机自启与底层网页策略（无需重复配置计划任务）";
                break;

            case GuardianServiceState.RunningDifferentPath:
                SystemServiceStatusText.Text = "运行中（指向旧目录）";
                SystemServiceStatusText.SetResourceReference(TextBlock.ForegroundProperty, "WarnFg");
                SystemServiceBadge.SetResourceReference(Border.BackgroundProperty, "WarnBg");
                InstallSystemServiceLabel.Text = "刷新服务指向当前路径";
                UninstallSystemServiceButton.Visibility = Visibility.Visible;
                AutoStartHintText.Text = "检测到 SYSTEM 服务指向旧目录，建议前往「自我保护」刷新服务路径";
                break;

            case GuardianServiceState.Stopped:
                SystemServiceStatusText.Text = "已安装（未启动）";
                SystemServiceStatusText.SetResourceReference(TextBlock.ForegroundProperty, "WarnFg");
                SystemServiceBadge.SetResourceReference(Border.BackgroundProperty, "WarnBg");
                InstallSystemServiceLabel.Text = "启动 / 重装 SYSTEM 服务";
                UninstallSystemServiceButton.Visibility = Visibility.Visible;
                AutoStartHintText.Text = "管理员模式下自动使用免 UAC 计划任务静默拉起";
                break;

            default:
                SystemServiceStatusText.Text = "未安装";
                SystemServiceStatusText.SetResourceReference(TextBlock.ForegroundProperty, "TextSecondary");
                SystemServiceBadge.SetResourceReference(Border.BackgroundProperty, "BgSurfaceElevated");
                InstallSystemServiceLabel.Text = "安装并启动 SYSTEM 服务";
                UninstallSystemServiceButton.Visibility = Visibility.Collapsed;
                AutoStartHintText.Text = "管理员模式下自动使用免 UAC 计划任务静默拉起";
                break;
        }
        RefreshWebAndScheduleUI();
    }

    private async void InstallSystemServiceButton_Click(object sender, RoutedEventArgs e)
    {
        if (!_configService.HasPassword())
        {
            System.Windows.MessageBox.Show(
                this,
                "安装 SYSTEM 守护服务前，请先设置独立解锁密码（并保存好应急恢复密钥）。",
                "安全提示",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            return;
        }

        InstallSystemServiceButton.IsEnabled = false;
        try
        {
            var (ok, msg) = await Task.Run(() =>
            {
                bool success = GuardianServiceManager.InstallAndStart(out string m);
                return (success, m);
            });

            if (ok)
            {
                // Service takes over supervision -> stop redundant user-mode watchdog and sync backup + web policies immediately
                _watchdogService.StopWatchdogAuthorized();
                await Task.Run(() => GuardianIpc.NotifyResumeGuard());
                _configService.Save();
                _webGuardService.SyncHardBlockPoliciesAsync();

                _auditLogService.Record(AuditLevel.Info, "SYSTEM服务", msg);
                LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] {msg}";
            }
            else
            {
                System.Windows.MessageBox.Show(this, msg, "SYSTEM 守护服务", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }
        finally
        {
            InstallSystemServiceButton.IsEnabled = true;
            await RefreshSystemServiceStatusAsync();
        }
    }

    private async void UninstallSystemServiceButton_Click(object sender, RoutedEventArgs e)
    {
        if (!await PromptIdentityVerificationAsync("卸载 SYSTEM 守护服务", "停止并卸载 SYSTEM 后台守护服务需要验证身份"))
            return;

        UninstallSystemServiceButton.IsEnabled = false;
        try
        {
            // Issue a one-time DPAPI service-uninstall token so elevated --uninstall-service passes the security gate
            string svcToken = _configService.CreateOneTimeServiceUninstallToken();
            var (ok, msg) = await Task.Run(() =>
            {
                bool success = GuardianServiceManager.StopAndUninstall(out string m, svcToken);
                return (success, m);
            });

            if (ok)
            {
                if (_configService.Config.EnableSelfProtection && _configService.Config.EnableWatchdogGuard)
                {
                    _watchdogService.SetEnabled(true, _configService.Config.EnableProcessDaclHardening);
                }
                _auditLogService.Record(AuditLevel.Warn, "SYSTEM服务", msg);
                LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] {msg}";
            }
            else
            {
                System.Windows.MessageBox.Show(this, msg, "SYSTEM 守护服务", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }
        finally
        {
            UninstallSystemServiceButton.IsEnabled = true;
            await RefreshSystemServiceStatusAsync();
        }
    }

    private void MainWindow_SourceInitialized(object? sender, EventArgs e)
    {
        IntPtr hwnd = new WindowInteropHelper(this).Handle;
        Win32.EnableDarkTitleBar(hwnd);
        _hwndSource = HwndSource.FromHwnd(hwnd);
        _hwndSource?.AddHook(WndProc);

        RegisterConfiguredHotkey(showFailureLog: true);
    }

    private bool RegisterConfiguredHotkey(bool showFailureLog)
    {
        if (_hwndSource == null)
            return false;

        IntPtr hwnd = _hwndSource.Handle;
        Win32.UnregisterHotKey(hwnd, HOTKEY_LOCK_ALL_ID);

        uint mods = _configService.Config.LockHotkeyModifiers;
        uint vk = _configService.Config.LockHotkeyVirtualKey;
        if (mods == 0 || vk == 0)
        {
            mods = Win32.MOD_CONTROL | Win32.MOD_ALT;
            vk = Win32.VK_L;
            _configService.Config.LockHotkeyModifiers = mods;
            _configService.Config.LockHotkeyVirtualKey = vk;
            _configService.Config.LockHotkeyDisplay = "Ctrl + Alt + L";
        }

        bool registered = Win32.RegisterHotKey(hwnd, HOTKEY_LOCK_ALL_ID, mods | Win32.MOD_NOREPEAT, vk);
        UpdateHotkeyDisplayUI();

        if (!registered && showFailureLog)
        {
            LogStatusText.Text = $"提示：全局快捷键 {_configService.Config.LockHotkeyDisplay} 可能被其他软件占用，可在「锁定与验证」中自定义";
        }
        return registered;
    }

    private void UpdateHotkeyDisplayUI()
    {
        string display = string.IsNullOrWhiteSpace(_configService.Config.LockHotkeyDisplay)
            ? "Ctrl + Alt + L"
            : _configService.Config.LockHotkeyDisplay;

        SidebarHotkeyText.Text = $"快捷键：{display}";
        if (!HotkeyRecorderBox.IsFocused)
        {
            HotkeyRecorderBox.Text = display;
        }
        if (_trayLockAllItem != null)
        {
            _trayLockAllItem.Text = $"一键全部锁定  ({display})";
        }
    }

    private void AutoHideMainWindowIfProtected()
    {
        if (IsVisible && (_configService.Config.RequireAuthForSettings || _configService.Config.EnableSelfProtection))
        {
            Hide();
        }
    }

    private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg == Win32.WM_HOTKEY && wParam.ToInt32() == HOTKEY_LOCK_ALL_ID)
        {
            ExecuteBossKeyLock($"快捷键 {_configService.Config.LockHotkeyDisplay} 触发：已锁定全部受保护应用");
            AutoHideMainWindowIfProtected();
            handled = true;
        }
        else if (msg == Win32.WM_ENDSESSION && wParam != IntPtr.Zero)
        {
            HandleSystemSessionEnding();
        }
        return IntPtr.Zero;
    }

    private void NavTab_Checked(object sender, RoutedEventArgs e)
    {
        if (AppsPage == null || WebPage == null || StoragePage == null || SettingsPage == null || SecurityPage == null || AuditPage == null)
            return;

        // Toggle Hidden <-> Visible (instead of Collapsed) so all pages stay measured/arranged with 0ms reflow & 0 flicker
        AppsPage.Visibility = NavApps.IsChecked == true ? Visibility.Visible : Visibility.Hidden;
        WebPage.Visibility = NavWeb.IsChecked == true ? Visibility.Visible : Visibility.Hidden;
        StoragePage.Visibility = NavStorage.IsChecked == true ? Visibility.Visible : Visibility.Hidden;
        SettingsPage.Visibility = NavSettings.IsChecked == true ? Visibility.Visible : Visibility.Hidden;
        SecurityPage.Visibility = NavSecurity.IsChecked == true ? Visibility.Visible : Visibility.Hidden;
        AuditPage.Visibility = NavAudit.IsChecked == true ? Visibility.Visible : Visibility.Hidden;

        if (NavStorage.IsChecked == true)
            RefreshStorageUI();
    }

    private void UpdatePrivilegeUI()
    {
        bool isAdmin = ProcessProtectionService.IsElevated();
        if (isAdmin)
        {
            PrivilegeBadgeText.Text = "管理员权限";
            PrivilegeBadgeText.SetResourceReference(TextBlock.ForegroundProperty, "SuccessFg");
            PrivilegeBadge.SetResourceReference(Border.BackgroundProperty, "SuccessBg");
            ElevateButton.Visibility = Visibility.Collapsed;
        }
        else
        {
            PrivilegeBadgeText.Text = "普通权限";
            PrivilegeBadgeText.SetResourceReference(TextBlock.ForegroundProperty, "WarnFg");
            PrivilegeBadge.SetResourceReference(Border.BackgroundProperty, "WarnBg");
            ElevateButton.Visibility = Visibility.Visible;
        }
    }

    private void LoadSettingsToUI()
    {
        var cfg = _configService.Config;
        AppearanceSkinCombo.SelectedIndex = Enum.IsDefined(cfg.AppearanceSkin) ? (int)cfg.AppearanceSkin : 0;
        AppearanceModeCombo.SelectedIndex = Enum.IsDefined(cfg.AppearanceMode) ? (int)cfg.AppearanceMode : 0;
        AppAppearance.Apply(cfg);
        MinimizeModeRadio.IsChecked = cfg.LockMode == LockMode.MinimizeIntercept;
        OverlayModeRadio.IsChecked = cfg.LockMode == LockMode.BlurOverlay;
        EnableHelloCheckBox.IsChecked = cfg.EnableWindowsHello;
        AutoHelloCheckBox.IsChecked = cfg.AutoTriggerWindowsHello;
        RelockMinimizeCheckBox.IsChecked = cfg.RelockOnMinimize;
        RelockSessionCheckBox.IsChecked = cfg.RelockOnSessionLock;
        MinimizeToTrayCheckBox.IsChecked = cfg.MinimizeToTrayOnClose;
        BossKeyMinimizeCheckBox.IsChecked = cfg.BossKeyMinimizeOtherWindows;
        BossKeyMuteCheckBox.IsChecked = cfg.BossKeyMuteAudio;

        StartWithWindowsCheckBox.IsChecked = cfg.StartWithWindows;

        EnableSelfProtectCheckBox.IsChecked = cfg.EnableSelfProtection;
        EnableWatchdogCheckBox.IsChecked = cfg.EnableWatchdogGuard;
        RequireAuthStartupCheckBox.IsChecked = cfg.RequireAuthOnStartup;
        RequireAuthSettingsCheckBox.IsChecked = cfg.RequireAuthForSettings;
        ProtectTaskMgrCheckBox.IsChecked = cfg.ProtectTaskManager;
        EnableDaclHardeningCheckBox.IsChecked = cfg.EnableProcessDaclHardening;

        SelectRelockComboValue(cfg.AutoRelockSeconds);
        UpdatePasswordButtonLabel();
        UpdateHotkeyDisplayUI();
        UpdateSelfProtectSubControls();

        WebGuardEnabledCheckBox.IsChecked = cfg.WebGuardEnabled;
        HideSensitiveTabTitlesCheckBox.IsChecked = cfg.HideSensitiveTabTitles;
        EnableWebAuditCheckBox.IsChecked = cfg.EnableWebVisitAuditLog;
        UseHostsFallbackCheckBox.IsChecked = cfg.UseHostsFallbackForHardBlock;
        LoadScheduleToUI();
        RefreshWebAndScheduleUI();
    }

    private void Appearance_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (_isInitializing || AppearanceModeCombo.SelectedIndex < 0 || AppearanceSkinCombo.SelectedIndex < 0)
            return;

        var cfg = _configService.Config;
        cfg.AppearanceMode = (AppearanceMode)AppearanceModeCombo.SelectedIndex;
        cfg.AppearanceSkin = (AppearanceSkin)AppearanceSkinCombo.SelectedIndex;
        AppAppearance.Apply(cfg);
        _configService.Save();
    }

    private void OnSystemAppearanceChanged(object sender, Microsoft.Win32.UserPreferenceChangedEventArgs e)
    {
        if (e.Category is not (Microsoft.Win32.UserPreferenceCategory.General or Microsoft.Win32.UserPreferenceCategory.Color))
            return;

        Dispatcher.BeginInvoke(() =>
        {
            if (_configService.Config.AppearanceMode == AppearanceMode.System)
                AppAppearance.Apply(_configService.Config);
        });
    }

    private void UpdateSelfProtectSubControls()
    {
        bool selfProtectOn = _configService.Config.EnableSelfProtection;
        EnableWatchdogCheckBox.IsEnabled = selfProtectOn;
        EnableDaclHardeningCheckBox.IsEnabled = selfProtectOn;
    }

    private void SelectRelockComboValue(int seconds)
    {
        foreach (ComboBoxItem item in AutoRelockCombo.Items)
        {
            if (int.TryParse(item.Tag?.ToString(), out int val) && val == seconds)
            {
                AutoRelockCombo.SelectedItem = item;
                return;
            }
        }
        AutoRelockCombo.SelectedIndex = 3;
    }

    private void UpdatePasswordButtonLabel()
    {
        PasswordButtonLabel.Text = _configService.HasPassword()
            ? "修改独立密码（已设置）"
            : "设置独立密码（未设置）";
        RecoveryKeyButtonLabel.Text = _configService.HasRecoveryKey()
            ? "重置应急恢复密钥（已配置）"
            : "生成应急恢复密钥";
    }

    private void RefreshUIState()
    {
        EmptyStatePanel.Visibility = (_appsCollection.Count == 0 && _titleRulesCollection.Count == 0) ? Visibility.Visible : Visibility.Collapsed;
        TitleLockSection.Visibility = _titleRulesCollection.Count > 0 ? Visibility.Visible : Visibility.Collapsed;

        int total = _appsCollection.Count;
        int lockedCount = _appsCollection.Count(a => a.IsEnabled && !a.IsUnlocked);
        AppsSummaryBadgeText.Text = total == 0
            ? (_titleRulesCollection.Count > 0 ? $"{_titleRulesCollection.Count} 条标题锁" : "共 0 个")
            : $"共 {total} 个 · {lockedCount} 个已锁定";

        bool enabled = _configService.Config.ProtectionEnabled;
        bool scheduleActive = _guardService.IsGuardEffectivelyActiveNow();
        ToggleProtectionLabel.Text = enabled ? "暂停保护" : "恢复保护";
        ToggleProtectionIcon.Data = (Geometry)FindResource(enabled ? "IconPause" : "IconPlay");


        GuardStateText.Text = !enabled
            ? "已暂停保护"
            : (scheduleActive ? "保护运行中" : "日程休眠中");
        GuardStateText.SetResourceReference(TextBlock.ForegroundProperty, enabled && scheduleActive ? "SuccessFg" : "WarnFg");
        GuardStatusDot.SetResourceReference(System.Windows.Shapes.Shape.FillProperty, enabled && scheduleActive ? "SuccessFg" : "WarnFg");
        RefreshWebAndScheduleUI();

        if (_trayIcon != null)
        {
            _trayIcon.Icon = enabled ? (_trayActiveIcon ?? SystemIcons.Shield) : (_trayPausedIcon ?? SystemIcons.Shield);
            _trayIcon.Text = enabled
                ? "应用界面隐私锁 - 保护运行中"
                : "应用界面隐私锁 - 已暂停";
        }

        if (_trayStatusItem != null)
        {
            _trayStatusItem.Text = enabled ? "● 隐私保护运行中" : "● 隐私保护已暂停";
        }
        if (_trayToggleItem != null)
        {
            _trayToggleItem.Text = enabled ? "暂停保护" : "恢复保护";
        }
    }

    private void InitializeTrayIcon()
    {
        _trayActiveIcon = AppIconService.LoadEmbeddedTrayIcon(active: true);
        _trayPausedIcon = AppIconService.LoadEmbeddedTrayIcon(active: false);

        bool enabled = _configService.Config.ProtectionEnabled;
        _trayIcon = new Forms.NotifyIcon
        {
            Icon = enabled ? _trayActiveIcon : _trayPausedIcon,
            Text = enabled ? "应用界面隐私锁 - 保护运行中" : "应用界面隐私锁 - 已暂停",
            Visible = true
        };

        var menu = new Forms.ContextMenuStrip
        {
            Renderer = new DarkTrayMenuRenderer(),
            ShowImageMargin = false,
            Font = new Font("Microsoft YaHei UI", 9.5f),
            Padding = new Forms.Padding(2, 4, 2, 4)
        };

        _trayStatusItem = new Forms.ToolStripMenuItem(enabled ? "● 隐私保护运行中" : "● 隐私保护已暂停")
        {
            Enabled = false
        };
        menu.Items.Add(_trayStatusItem);
        menu.Items.Add(new Forms.ToolStripSeparator());

        menu.Items.Add("打开主界面", null, (_, _) => Dispatcher.BeginInvoke(() => ShowMainWindowFromTray()));

        string hkDisplay = string.IsNullOrWhiteSpace(_configService.Config.LockHotkeyDisplay)
            ? "Ctrl + Alt + L"
            : _configService.Config.LockHotkeyDisplay;
        _trayLockAllItem = new Forms.ToolStripMenuItem($"一键全部锁定  ({hkDisplay})", null, (_, _) =>
            Dispatcher.BeginInvoke(() => ExecuteBossKeyLock("托盘菜单触发：已锁定全部应用")));
        menu.Items.Add(_trayLockAllItem);

        _trayToggleItem = new Forms.ToolStripMenuItem(enabled ? "暂停保护" : "恢复保护", null, (_, _) =>
            Dispatcher.BeginInvoke(() => ToggleProtectionButton_Click(this, new RoutedEventArgs())));
        menu.Items.Add(_trayToggleItem);

        menu.Items.Add(new Forms.ToolStripSeparator());

        var exitItem = new Forms.ToolStripMenuItem("完全退出", null, (_, _) => Dispatcher.BeginInvoke(RequestAuthorizedShutdown))
        {
            Tag = "danger"
        };
        menu.Items.Add(exitItem);

        _trayIcon.ContextMenuStrip = menu;
        _trayIcon.DoubleClick += (_, _) => Dispatcher.BeginInvoke(() => ShowMainWindowFromTray());
    }

    private Task<bool> VerifyProtectedActionAsync(string title, string reason)
    {
        if (!_configService.Config.EnableSelfProtection)
            return Task.FromResult(true);

        return PromptIdentityVerificationAsync(title, reason);
    }

    private async Task<bool> PromptIdentityVerificationAsync(string title, string reason)
    {
        if (_isPromptingAuth)
            return false;

        if (!_configService.HasPassword() && !_configService.Config.EnableWindowsHello)
            return true;

        _isPromptingAuth = true;
        try
        {
            IntPtr ownerHwnd = IsVisible ? new WindowInteropHelper(this).Handle : IntPtr.Zero;
            return await _guardService.PromptReusableUnlockAsync(title, reason, ownerHwnd);
        }
        finally
        {
            _isPromptingAuth = false;
        }
    }

    public async void ShowMainWindowFromTray(bool requireAuthOverride = false)
    {
        if (_guardService.PromptBusy)
        {
            _guardService.RaiseActivePrompt();
            return;
        }
        bool isHiddenOrMin = !IsVisible || WindowState == WindowState.Minimized;
        bool needAuth = isHiddenOrMin &&
            (_configService.Config.RequireAuthForSettings ||
             (requireAuthOverride && _configService.Config.RequireAuthOnStartup));

        if (needAuth)
        {
            if (!await PromptIdentityVerificationAsync("应用隐私锁主界面", "打开应用界面隐私锁需要验证身份"))
            {
                _auditLogService.Record(AuditLevel.Warn, "访问拦截", "尝试打开主设置界面但未通过身份验证");
                LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] 已阻止未授权访问主界面";
                return;
            }
        }

        Show();
        if (WindowState == WindowState.Minimized)
        {
            WindowState = WindowState.Normal;
        }
        IntPtr hwnd = new WindowInteropHelper(this).Handle;
        Win32.ForceForegroundWindow(hwnd);
        Activate();
    }

    private async void RequestAuthorizedShutdown()
    {
        if (_configService.Config.EnableSelfProtection)
        {
            if (!await PromptIdentityVerificationAsync("退出应用隐私锁", "完全退出程序并停止所有保护需要验证身份"))
            {
                _auditLogService.Record(AuditLevel.Warn, "退出拦截", "有人尝试从托盘完全退出程序但未通过身份验证");
                LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] 已拦截未授权的退出操作";
                return;
            }
        }

        _auditLogService.Record(AuditLevel.Info, "程序退出", "已通过身份验证正常退出应用隐私锁");
        ForceShutdownAuthorized();
    }

    private void ForceShutdownAuthorized()
    {
        GuardianIpc.NotifyAuthorizedExit(graceSeconds: 0);
        _watchdogService.StopWatchdogAuthorized();
        ProcessProtectionService.DisableDaclProtection();
        _forceExit = true;
        Close();
    }

    private void MainWindow_Closing(object? sender, CancelEventArgs e)
    {
        if (!_forceExit && (_configService.Config.MinimizeToTrayOnClose || _configService.Config.EnableSelfProtection))
        {
            e.Cancel = true;
            Hide();
            _trayIcon?.ShowBalloonTip(
                2000,
                "应用界面隐私锁仍在后台运行",
                _configService.Config.EnableSelfProtection
                    ? "已开启自我保护：如需退出请在托盘右键「完全退出」并验证身份。"
                    : "点击托盘图标可重新打开界面，右键可退出程序。",
                Forms.ToolTipIcon.Info);
            return;
        }

        if (_hwndSource != null)
        {
            Win32.UnregisterHotKey(_hwndSource.Handle, HOTKEY_LOCK_ALL_ID);
            _hwndSource.RemoveHook(WndProc);
        }

        if (_trayIcon != null)
        {
            _trayIcon.Visible = false;
            _trayIcon.Dispose();
            _trayIcon = null;
        }
        _trayActiveIcon?.Dispose();
        _trayPausedIcon?.Dispose();

        _guardService.Dispose();
        _watchdogService.Dispose();
        ProcessProtectionService.DisableDaclProtection();
        System.Windows.Application.Current.Shutdown();
    }

    private void OnAuditEntryAdded(AuditLogEntry entry)
    {
        bool onlyAlerts = OnlyAlertsCheckBox.IsChecked == true;
        if (onlyAlerts && entry.Level == AuditLevel.Info)
            return;

        _auditCollection.Insert(0, entry);
        if (_auditCollection.Count > 500)
        {
            _auditCollection.RemoveAt(_auditCollection.Count - 1);
        }
        AuditCountText.Text = $"共 {_auditCollection.Count} 条记录（最多保留最近 500 条）";
    }

    private void RefreshAuditLogs()
    {
        if (AuditLogListView == null) return;
        bool onlyAlerts = OnlyAlertsCheckBox.IsChecked == true;
        var list = _auditLogService.GetEntriesNewestFirst(onlyAlerts);
        _auditCollection.Clear();
        foreach (var item in list)
        {
            _auditCollection.Add(item);
        }
        AuditCountText.Text = $"共 {_auditCollection.Count} 条记录（最多保留最近 500 条）";
    }

    private void AuditFilterChanged(object sender, RoutedEventArgs e) => RefreshAuditLogs();

    private void RefreshAuditButton_Click(object sender, RoutedEventArgs e) => RefreshAuditLogs();

    private async void ClearAuditButton_Click(object sender, RoutedEventArgs e)
    {
        var confirm = System.Windows.MessageBox.Show(
            this,
            "确定要清空历史安全审计日志吗？",
            "清空安全日志",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);

        if (confirm != MessageBoxResult.Yes)
            return;

        if (!await PromptIdentityVerificationAsync("清空安全日志", "清空历史安全审计日志需要验证身份"))
            return;

        _auditLogService.ClearAll();
        RefreshAuditLogs();
    }

    private void AddRunningAppButton_Click(object sender, RoutedEventArgs e)
    {
        var picker = new AppPickerWindow(_catalogService) { Owner = this };
        if (picker.ShowDialog() == true)
        {
            int addedCount = 0;
            foreach (var selected in picker.SelectedApps)
            {
                if (AddProtectedApp(selected.DisplayName, selected.ProcessName, selected.ExecutablePath, showBlockWarning: true))
                {
                    addedCount++;
                }
            }

            if (addedCount > 0)
            {
                _configService.Save();
                RefreshUIState();
                EnsureAuthConfiguredHint();
                _guardService.EnforceCurrentWindows();
            }
        }
    }

    private void BrowseExeButton_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "选择要保护的软件可执行文件 (.exe)",
            Filter = "应用程序 (*.exe)|*.exe",
            Multiselect = true
        };

        if (dialog.ShowDialog(this) == true)
        {
            int addedCount = 0;
            foreach (string file in dialog.FileNames)
            {
                string procName = Path.GetFileNameWithoutExtension(file);
                string displayName = ProcessCatalogService.GetFriendlyName(file, procName);
                if (AddProtectedApp(displayName, procName, file, showBlockWarning: true))
                {
                    addedCount++;
                }
            }

            if (addedCount > 0)
            {
                _configService.Save();
                RefreshUIState();
                EnsureAuthConfiguredHint();
                _guardService.EnforceCurrentWindows();
            }
        }
    }

    private bool AddProtectedApp(string displayName, string processName, string exePath, bool showBlockWarning = false)
    {
        if (string.IsNullOrWhiteSpace(processName) || CriticalSystemProcesses.Contains(processName))
        {
            if (showBlockWarning)
            {
                System.Windows.MessageBox.Show(
                    this,
                    $"为防止误锁系统桌面或核心组件，不允许添加「{processName}.exe」到受保护列表。",
                    "安全防呆提示",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
            }
            return false;
        }

        var newItem = new ProtectedAppItem
        {
            DisplayName = string.IsNullOrWhiteSpace(displayName) ? processName : displayName,
            ProcessName = processName,
            ExecutablePath = exePath,
            IsEnabled = true,
            IsUnlocked = false
        };

        bool exists = _appsCollection.Any(a =>
            string.Equals(a.NormalizedKey, newItem.NormalizedKey, StringComparison.OrdinalIgnoreCase) ||
            ((string.IsNullOrWhiteSpace(a.ExecutablePath) || string.IsNullOrWhiteSpace(newItem.ExecutablePath)) &&
             string.Equals(a.ProcessName, newItem.ProcessName, StringComparison.OrdinalIgnoreCase)));

        if (exists)
            return false;

        _configService.Config.ProtectedApps.Add(newItem);
        _appsCollection.Add(newItem);
        _auditLogService.Record(AuditLevel.Info, "保护列表", $"已添加受保护应用：{newItem.DisplayName} ({newItem.ProcessName}.exe)");
        LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] 已添加受保护应用：{newItem.DisplayName} ({newItem.ProcessName}.exe)";
        return true;
    }

    private void EnsureAuthConfiguredHint()
    {
        if (!_configService.Config.EnableWindowsHello && !_configService.HasPassword())
        {
            System.Windows.MessageBox.Show(
                this,
                "您尚未启用 Windows Hello 且未设置独立密码，请先前往「锁定与验证」设置独立密码以确保可以解锁。",
                "安全提示",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }
    }

    private void LockAllButton_Click(object sender, RoutedEventArgs e)
    {
        ExecuteBossKeyLock("手动触发：已锁定全部受保护应用");
    }

    private void ExecuteBossKeyLock(string reason)
    {
        _guardService.LockAllApps(reason);
        _webGuardService.LockAllWebRules();
        _ = _storageVaultService.RehideTemporarilyRevealedAsync("一键老板键");

        if (_configService.Config.BossKeyMinimizeOtherWindows)
        {
            IntPtr selfHwnd = new WindowInteropHelper(this).Handle;
            Win32.MinimizeAllOtherTopLevelWindows(selfHwnd);
        }

        if (_configService.Config.BossKeyMuteAudio)
        {
            AudioMuteService.TryMuteDefaultPlaybackDevice();
        }
    }

    private async void ToggleProtectionButton_Click(object sender, RoutedEventArgs e)
    {
        if (_configService.Config.ProtectionEnabled &&
            !await VerifyProtectedActionAsync("暂停全局保护", "暂停所有应用的隐私保护需要验证身份"))
        {
            _auditLogService.Record(AuditLevel.Warn, "安全拦截", "尝试暂停全局保护但未通过身份验证");
            LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] 已取消暂停保护";
            return;
        }

        _configService.Config.ProtectionEnabled = !_configService.Config.ProtectionEnabled;
        _configService.Save();
        bool nowEnabled = _configService.Config.ProtectionEnabled;
        _ = Task.Run(() =>
        {
            if (nowEnabled) GuardianIpc.NotifyResumeGuard();
            else GuardianIpc.NotifyPauseGuard();
        });
        _auditLogService.Record(
            AuditLevel.Info,
            "保护状态",
            nowEnabled ? "已恢复全局隐私保护" : "已暂停全局隐私保护");
        _guardService.RefreshProtectionMode();
        _webGuardService.SyncHardBlockPoliciesAsync();
        RefreshUIState();
    }

    private async void AppEnabledCheckBox_Click(object sender, RoutedEventArgs e)
    {
        if (sender is System.Windows.Controls.CheckBox cb && cb.DataContext is ProtectedAppItem app)
        {
            if (!app.IsEnabled && !await VerifyProtectedActionAsync($"停用「{app.DisplayName}」保护", $"关闭对「{app.DisplayName}」的锁定保护需要验证身份"))
            {
                app.IsEnabled = true;
                _auditLogService.Record(AuditLevel.Warn, "安全拦截", $"尝试停用「{app.DisplayName}」保护但未通过身份验证");
                LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] 已取消停用 {app.DisplayName} 保护";
                return;
            }
        }

        _configService.Save();
        _guardService.RefreshProtectionMode();
    }

    private async void EditAppPolicyButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button { Tag: ProtectedAppItem app })
            return;

        if (!await VerifyProtectedActionAsync($"编辑「{app.DisplayName}」策略", $"修改「{app.DisplayName}」的独立锁定设置需要验证身份"))
            return;

        var dialog = new AppPolicyWindow(app) { Owner = this };
        if (dialog.ShowDialog() == true)
        {
            app.CustomLockMode = dialog.SelectedLockMode;
            app.CustomAutoRelockSeconds = dialog.SelectedAutoRelockSeconds;
            app.CustomRelockOnMinimize = dialog.SelectedRelockOnMinimize;
            app.CustomSchedule = dialog.SelectedCustomSchedule;
            app.NotifyPolicyChanged();

            _configService.Save();
            _guardService.RefreshProtectionMode();
            _auditLogService.Record(AuditLevel.Info, "单应用策略", $"已更新「{app.DisplayName}」锁定策略：{app.PolicySummaryText}");
            LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] 已更新「{app.DisplayName}」策略：{app.PolicySummaryText}";
        }
    }

    private void LockSingleAppButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is System.Windows.Controls.Button { Tag: ProtectedAppItem app })
        {
            app.IsEnabled = true;
            _configService.Save();
            _guardService.LockApp(app);
        }
    }

    private async void RemoveAppButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is System.Windows.Controls.Button { Tag: ProtectedAppItem app })
        {
            if (!await VerifyProtectedActionAsync($"移除「{app.DisplayName}」", $"从保护列表移除「{app.DisplayName}」需要验证身份"))
            {
                _auditLogService.Record(AuditLevel.Warn, "安全拦截", $"尝试移除「{app.DisplayName}」但未通过身份验证");
                LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] 已取消移除 {app.DisplayName}";
                return;
            }

            app.IsEnabled = false;
            _guardService.RefreshProtectionMode();
            _configService.Config.ProtectedApps.Remove(app);
            _appsCollection.Remove(app);
            _configService.Save();
            RefreshUIState();
            _auditLogService.Record(AuditLevel.Info, "保护列表", $"已移除受保护应用：{app.DisplayName}");
            LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] 已移除受保护应用：{app.DisplayName}";
        }
    }

    private void LockModeRadio_Changed(object sender, RoutedEventArgs e)
    {
        if (_isInitializing) return;

        _configService.Config.LockMode = MinimizeModeRadio.IsChecked == true
            ? LockMode.MinimizeIntercept
            : LockMode.BlurOverlay;
        _configService.Save();
        _guardService.RefreshProtectionMode();
    }

    private async void SettingCheckBox_Changed(object sender, RoutedEventArgs e)
    {
        if (_isInitializing) return;

        // Prevent disabling the ONLY remaining authentication method
        if (sender == EnableHelloCheckBox &&
            EnableHelloCheckBox.IsChecked != true &&
            !_configService.HasPassword())
        {
            EnableHelloCheckBox.IsChecked = true;
            System.Windows.MessageBox.Show(
                this,
                "至少需要保留一种解锁方式。请先设置独立密码，再关闭 Windows Hello。",
                "安全提示",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        if (sender == MinimizeToTrayCheckBox &&
            MinimizeToTrayCheckBox.IsChecked != true &&
            _configService.Config.EnableSelfProtection)
        {
            MinimizeToTrayCheckBox.IsChecked = true;
            System.Windows.MessageBox.Show(
                this,
                "自我保护开启期间，关闭主窗口将强制隐藏到系统托盘。如需直接关闭，请先关闭自我保护。",
                "自我保护",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            return;
        }

        // Require auth when weakening core relock protections while self-protection is ON
        if (sender == RelockMinimizeCheckBox && RelockMinimizeCheckBox.IsChecked != true &&
            !await VerifyProtectedActionAsync("关闭隐藏重锁", "关闭「最小化/隐藏托盘后自动重锁」需要验证身份"))
        {
            RelockMinimizeCheckBox.IsChecked = true;
            return;
        }

        if (sender == RelockSessionCheckBox && RelockSessionCheckBox.IsChecked != true &&
            !await VerifyProtectedActionAsync("关闭锁屏联动", "关闭「系统锁屏 (Win+L) 自动锁定」需要验证身份"))
        {
            RelockSessionCheckBox.IsChecked = true;
            return;
        }

        _configService.Config.EnableWindowsHello = EnableHelloCheckBox.IsChecked == true;
        _configService.Config.AutoTriggerWindowsHello = AutoHelloCheckBox.IsChecked == true;
        _configService.Config.RelockOnMinimize = RelockMinimizeCheckBox.IsChecked == true;
        _configService.Config.RelockOnSessionLock = RelockSessionCheckBox.IsChecked == true;
        _configService.Config.MinimizeToTrayOnClose = MinimizeToTrayCheckBox.IsChecked == true;
        _configService.Config.BossKeyMinimizeOtherWindows = BossKeyMinimizeCheckBox.IsChecked == true;
        _configService.Config.BossKeyMuteAudio = BossKeyMuteCheckBox.IsChecked == true;
        _configService.Save();
    }

    private async void StartWithWindowsCheckBox_Click(object sender, RoutedEventArgs e)
    {
        if (_isInitializing) return;

        bool turningOn = StartWithWindowsCheckBox.IsChecked == true;
        if (!turningOn && !await VerifyProtectedActionAsync("关闭开机自启", "取消开机自动启动需要验证身份"))
        {
            StartWithWindowsCheckBox.IsChecked = true;
            return;
        }

        if (AutoStartService.SetEnabled(turningOn, out string msg))
        {
            _configService.Config.StartWithWindows = turningOn;
            _configService.Save();
            _auditLogService.Record(AuditLevel.Info, "开机自启", msg);
            LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] {msg}";
        }
        else
        {
            StartWithWindowsCheckBox.IsChecked = !turningOn;
            System.Windows.MessageBox.Show(this, msg, "开机自启", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private async void EnableSelfProtectCheckBox_Click(object sender, RoutedEventArgs e)
    {
        if (_isInitializing) return;

        bool turningOn = EnableSelfProtectCheckBox.IsChecked == true;
        if (turningOn)
        {
            if (!_configService.HasPassword())
            {
                var res = System.Windows.MessageBox.Show(
                    this,
                    "开启自我保护前，必须先设置一个独立备用密码（防止 Windows Hello 异常时无法退出程序）。是否现在设置？",
                    "设置独立密码",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Information);

                if (res != MessageBoxResult.Yes)
                {
                    EnableSelfProtectCheckBox.IsChecked = false;
                    return;
                }

                var pwdWindow = new SetPasswordWindow(_configService, _auditLogService) { Owner = this };
                if (pwdWindow.ShowDialog() != true || !_configService.HasPassword())
                {
                    EnableSelfProtectCheckBox.IsChecked = false;
                    return;
                }
                if (!_configService.HasRecoveryKey())
                {
                    string key = _configService.GenerateAndStoreRecoveryKey();
                    _auditLogService.Record(AuditLevel.Info, "安全配置", "开启自我保护设密后已自动生成应急恢复密钥");
                    new RecoveryKeyWindow(key) { Owner = this }.ShowDialog();
                }
                UpdatePasswordButtonLabel();
            }

            _configService.Config.EnableSelfProtection = true;
            _configService.Config.MinimizeToTrayOnClose = true;
            _configService.Config.RequireAuthForSettings = true;
            MinimizeToTrayCheckBox.IsChecked = true;
            RequireAuthSettingsCheckBox.IsChecked = true;
            _configService.Save();

            if (_configService.Config.EnableProcessDaclHardening)
            {
                ProcessProtectionService.EnableDaclProtection(out _);
            }
            if (_configService.Config.EnableWatchdogGuard && !GuardianIpc.IsServiceAlive())
            {
                _watchdogService.SetEnabled(true, _configService.Config.EnableProcessDaclHardening);
            }
            _ = Task.Run(GuardianIpc.NotifyResumeGuard);

            UpdateSelfProtectSubControls();
            _auditLogService.Record(AuditLevel.Info, "自我保护", "已开启软件自我保护（操作全链路鉴权 + 看门狗）");
            LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] 自我保护已开启（低误报默认模式）：右键退出/暂停/移除均需验证";
        }
        else
        {
            if (!await PromptIdentityVerificationAsync("关闭自我保护", "关闭软件自我保护功能需要验证身份"))
            {
                EnableSelfProtectCheckBox.IsChecked = true;
                _auditLogService.Record(AuditLevel.Warn, "安全拦截", "尝试关闭自我保护但未通过身份验证");
                LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] 已取消关闭自我保护";
                return;
            }

            _configService.Config.EnableSelfProtection = false;
            _configService.Save();

            _watchdogService.StopWatchdogAuthorized();
            ProcessProtectionService.DisableDaclProtection();
            _ = Task.Run(GuardianIpc.NotifyPauseGuard);

            UpdateSelfProtectSubControls();
            _auditLogService.Record(AuditLevel.Warn, "自我保护", "已通过身份验证关闭软件自我保护");
            LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] 自我保护已关闭";
        }
    }

    private async void EnableDaclHardeningCheckBox_Click(object sender, RoutedEventArgs e)
    {
        if (_isInitializing) return;

        bool turningOn = EnableDaclHardeningCheckBox.IsChecked == true;
        if (!turningOn && !await VerifyProtectedActionAsync("关闭进程 DACL 防结束", "取消高级进程防结束保护需要验证身份"))
        {
            EnableDaclHardeningCheckBox.IsChecked = true;
            return;
        }

        if (turningOn)
        {
            var confirm = System.Windows.MessageBox.Show(
                this,
                "「进程 DACL 防结束」会拒绝外部程序终止本进程，防强杀能力更强，但部分杀毒软件（如 360/火绒）可能对未签名程序的此行为弹提醒。\n确定启用吗？",
                "高级防护提示",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);

            if (confirm != MessageBoxResult.Yes)
            {
                EnableDaclHardeningCheckBox.IsChecked = false;
                return;
            }
        }

        _configService.Config.EnableProcessDaclHardening = turningOn;
        _configService.Save();

        if (_configService.Config.EnableSelfProtection)
        {
            if (turningOn)
            {
                ProcessProtectionService.EnableDaclProtection(out string msg);
                LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] {msg}";
            }
            else
            {
                ProcessProtectionService.DisableDaclProtection();
                LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] 已关闭进程 DACL 防结束";
            }

            if (_configService.Config.EnableWatchdogGuard)
            {
                _watchdogService.SetEnabled(true, turningOn);
            }
        }

        _auditLogService.Record(AuditLevel.Info, "高级防护", turningOn ? "已手动启用进程 DACL 防结束" : "已关闭进程 DACL 防结束");
    }

    private async void WatchdogCheckBox_Click(object sender, RoutedEventArgs e)
    {
        if (_isInitializing) return;

        bool turningOn = EnableWatchdogCheckBox.IsChecked == true;
        if (!turningOn && !await VerifyProtectedActionAsync("关闭双进程守护", "关闭看门狗守护进程需要验证身份"))
        {
            EnableWatchdogCheckBox.IsChecked = true;
            return;
        }

        _configService.Config.EnableWatchdogGuard = turningOn;
        _configService.Save();

        if (_configService.Config.EnableSelfProtection)
        {
            _watchdogService.SetEnabled(turningOn, _configService.Config.EnableProcessDaclHardening);
        }

        _auditLogService.Record(AuditLevel.Info, "看门狗守护", turningOn ? "已启用双进程看门狗" : "已停用双进程看门狗");
        LogStatusText.Text = turningOn
            ? $"[{DateTime.Now:HH:mm:ss}] 双进程看门狗守护已启用"
            : $"[{DateTime.Now:HH:mm:ss}] 双进程看门狗守护已停用";
    }

    private async void RequireAuthStartupCheckBox_Click(object sender, RoutedEventArgs e)
    {
        if (_isInitializing) return;

        bool turningOn = RequireAuthStartupCheckBox.IsChecked == true;
        if (!turningOn && !await PromptIdentityVerificationAsync("关闭启动验证", "取消启动本程序时的密码验证需要验证身份"))
        {
            RequireAuthStartupCheckBox.IsChecked = true;
            return;
        }

        _configService.Config.RequireAuthOnStartup = turningOn;
        _configService.Save();
        _auditLogService.Record(AuditLevel.Warn, "安全配置", turningOn ? "已开启启动验证" : "已关闭启动验证");
    }

    private async void RequireAuthSettingsCheckBox_Click(object sender, RoutedEventArgs e)
    {
        if (_isInitializing) return;

        bool turningOn = RequireAuthSettingsCheckBox.IsChecked == true;
        if (!turningOn && !await VerifyProtectedActionAsync("关闭主界面验证", "取消打开主界面时的身份验证需要验证身份"))
        {
            RequireAuthSettingsCheckBox.IsChecked = true;
            return;
        }

        _configService.Config.RequireAuthForSettings = turningOn;
        _configService.Save();
    }

    private async void ProtectTaskMgrCheckBox_Click(object sender, RoutedEventArgs e)
    {
        if (_isInitializing) return;

        bool turningOn = ProtectTaskMgrCheckBox.IsChecked == true;
        if (!turningOn && !await VerifyProtectedActionAsync("关闭任务管理器保护", "取消任务管理器锁定保护需要验证身份"))
        {
            ProtectTaskMgrCheckBox.IsChecked = true;
            return;
        }

        if (turningOn && !ProcessProtectionService.IsElevated())
        {
            System.Windows.MessageBox.Show(
                this,
                "已勾选「锁定任务管理器」，但 Windows 任务管理器默认以管理员权限运行。\n请点击下方「以管理员身份重启」按钮，以获得拦截任务管理器窗口的权限。",
                "权限提示",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }

        _configService.Config.ProtectTaskManager = turningOn;
        _configService.Save();
        _guardService.RefreshProtectionMode();
    }

    private async void ElevateButton_Click(object sender, RoutedEventArgs e)
    {
        if ((_configService.Config.EnableSelfProtection || _configService.Config.RequireAuthOnStartup) &&
            !await PromptIdentityVerificationAsync("以管理员身份重启", "切换管理员权限重启程序需要验证身份"))
        {
            return;
        }

        string? exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
            return;

        try
        {
            GuardianIpc.NotifyAuthorizedExit(graceSeconds: 15);
            _watchdogService.StopWatchdogAuthorized();
            ProcessProtectionService.DisableDaclProtection();
            // The bounded restart grace already covers UAC. A separate pause can outlive cancellation.
            string token = _configService.CreateOneTimeRestartToken();
            Process.Start(new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = $"{App.RestartTokenArg} {token}",
                UseShellExecute = true,
                Verb = "runas"
            });

            _forceExit = true;
            Close();
        }
        catch (Win32Exception)
        {
            if (_configService.Config.EnableSelfProtection)
            {
                if (_configService.Config.EnableProcessDaclHardening)
                {
                    ProcessProtectionService.EnableDaclProtection(out _);
                }
                if (_configService.Config.EnableWatchdogGuard)
                {
                    _watchdogService.SetEnabled(true, _configService.Config.EnableProcessDaclHardening);
                }
            }
            if (_configService.Config.ProtectionEnabled) _ = Task.Run(GuardianIpc.NotifyResumeGuard);
            LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] 已取消管理员权限提升";
        }
    }

    private async void AutoRelockCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_isInitializing) return;

        if (AutoRelockCombo.SelectedItem is ComboBoxItem item &&
            int.TryParse(item.Tag?.ToString(), out int seconds))
        {
            if (seconds == 0 && _configService.Config.AutoRelockSeconds > 0 &&
                !await VerifyProtectedActionAsync("关闭超时自动重锁", "将全局超时重锁改为「不按时间重锁」需要验证身份"))
            {
                _isInitializing = true;
                SelectRelockComboValue(_configService.Config.AutoRelockSeconds);
                _isInitializing = false;
                return;
            }

            _configService.Config.AutoRelockSeconds = seconds;
            _configService.Save();
        }
    }

    private void PasswordButton_Click(object sender, RoutedEventArgs e)
    {
        bool hadRecovery = _configService.HasRecoveryKey();
        var pwdWindow = new SetPasswordWindow(_configService, _auditLogService) { Owner = this };
        if (pwdWindow.ShowDialog() == true)
        {
            if (!hadRecovery)
            {
                string key = _configService.GenerateAndStoreRecoveryKey();
                _auditLogService.Record(AuditLevel.Info, "安全配置", "设置密码后已自动生成应急恢复密钥");
                new RecoveryKeyWindow(key) { Owner = this }.ShowDialog();
            }
            UpdatePasswordButtonLabel();
            LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] 独立解锁密码已更新";
        }
    }

    private async void RecoveryKeyButton_Click(object sender, RoutedEventArgs e)
    {
        if (!_configService.HasPassword())
        {
            System.Windows.MessageBox.Show(
                this,
                "请先设置独立解锁密码，再生成应急恢复密钥。",
                "应急恢复密钥",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            return;
        }

        if (!await PromptIdentityVerificationAsync("生成应急恢复密钥", "生成或重置应急恢复密钥需要验证身份"))
            return;

        string key = _configService.GenerateAndStoreRecoveryKey();
        UpdatePasswordButtonLabel();
        _auditLogService.Record(AuditLevel.Warn, "安全配置", "已生成新的应急恢复密钥（旧恢复密钥自动失效）");
        new RecoveryKeyWindow(key) { Owner = this }.ShowDialog();
        LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] 已生成新的应急恢复密钥";
    }

    private void HotkeyRecorderBox_GotFocus(object sender, RoutedEventArgs e)
    {
        // Temporarily unregister current hotkey so pressing it while recording doesn't lock everything
        if (_hwndSource != null)
        {
            Win32.UnregisterHotKey(_hwndSource.Handle, HOTKEY_LOCK_ALL_ID);
        }
        HotkeyRecorderBox.Text = "请按下组合键...";
    }

    private void HotkeyRecorderBox_LostFocus(object sender, RoutedEventArgs e)
    {
        RegisterConfiguredHotkey(showFailureLog: false);
        UpdateHotkeyDisplayUI();
    }

    private void HotkeyRecorderBox_PreviewKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        e.Handled = true;
        Key key = e.Key == Key.System ? e.SystemKey : e.Key;

        if (key == Key.Escape)
        {
            Keyboard.ClearFocus();
            RegisterConfiguredHotkey(showFailureLog: false);
            UpdateHotkeyDisplayUI();
            return;
        }

        // Ignore pure modifier presses until a main key is pressed
        if (key is Key.LeftCtrl or Key.RightCtrl or Key.LeftAlt or Key.RightAlt
            or Key.LeftShift or Key.RightShift or Key.LWin or Key.RWin)
        {
            return;
        }

        ModifierKeys mods = Keyboard.Modifiers;
        if (mods == ModifierKeys.None)
        {
            LogStatusText.Text = "提示：全局快捷键必须包含 Ctrl、Alt 或 Shift 修饰键";
            return;
        }

        if (IsDangerousSystemShortcut(mods, key))
        {
            LogStatusText.Text = "提示：该组合键与系统常用快捷键冲突（如复制/粘贴/关闭窗口），请加按第二个修饰键或换一个按键";
            return;
        }

        uint win32Mods = 0;
        var labelParts = new List<string>();
        if (mods.HasFlag(ModifierKeys.Control)) { win32Mods |= Win32.MOD_CONTROL; labelParts.Add("Ctrl"); }
        if (mods.HasFlag(ModifierKeys.Alt)) { win32Mods |= Win32.MOD_ALT; labelParts.Add("Alt"); }
        if (mods.HasFlag(ModifierKeys.Shift)) { win32Mods |= Win32.MOD_SHIFT; labelParts.Add("Shift"); }
        if (mods.HasFlag(ModifierKeys.Windows)) { win32Mods |= Win32.MOD_WIN; labelParts.Add("Win"); }

        int vkInt = KeyInterop.VirtualKeyFromKey(key);
        if (vkInt <= 0)
            return;

        labelParts.Add(FormatKeyDisplayName(key));
        string newDisplay = string.Join(" + ", labelParts);

        uint oldMods = _configService.Config.LockHotkeyModifiers;
        uint oldVk = _configService.Config.LockHotkeyVirtualKey;
        string oldDisplay = _configService.Config.LockHotkeyDisplay;

        _configService.Config.LockHotkeyModifiers = win32Mods;
        _configService.Config.LockHotkeyVirtualKey = (uint)vkInt;
        _configService.Config.LockHotkeyDisplay = newDisplay;

        if (RegisterConfiguredHotkey(showFailureLog: false))
        {
            _configService.Save();
            Keyboard.ClearFocus();
            UpdateHotkeyDisplayUI();
            _auditLogService.Record(AuditLevel.Info, "快捷键设置", $"全局一键锁屏快捷键已修改为 {newDisplay}");
            LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] 全局一键锁屏快捷键已更新为 {newDisplay}";
        }
        else
        {
            _configService.Config.LockHotkeyModifiers = oldMods;
            _configService.Config.LockHotkeyVirtualKey = oldVk;
            _configService.Config.LockHotkeyDisplay = oldDisplay;
            RegisterConfiguredHotkey(showFailureLog: false);
            LogStatusText.Text = $"快捷键 {newDisplay} 已被其他程序占用，请换一个组合键";
        }
    }

    private static bool IsDangerousSystemShortcut(ModifierKeys mods, Key key)
    {
        if (mods == ModifierKeys.Control && key is Key.C or Key.V or Key.X or Key.A or Key.Z or Key.Y or Key.S or Key.W or Key.F or Key.R or Key.T or Key.N or Key.Tab or Key.Enter or Key.Space)
            return true;

        if (mods == ModifierKeys.Alt && key is Key.F4 or Key.Tab or Key.Space or Key.Enter)
            return true;

        if (mods == ModifierKeys.Shift && key is Key.Tab or Key.Enter or Key.Space)
            return true;

        return false;
    }

    private static string FormatKeyDisplayName(Key key)
    {
        string name = key.ToString();
        if (name.Length == 2 && name[0] == 'D' && char.IsDigit(name[1]))
            return name[1].ToString();

        return key switch
        {
            Key.OemMinus => "-",
            Key.OemPlus => "=",
            Key.OemOpenBrackets => "[",
            Key.OemCloseBrackets => "]",
            Key.OemPipe => "\\",
            Key.OemSemicolon => ";",
            Key.OemQuotes => "'",
            Key.OemComma => ",",
            Key.OemPeriod => ".",
            Key.OemQuestion => "/",
            Key.OemTilde => "`",
            _ => name
        };
    }

    private void ResetHotkeyButton_Click(object sender, RoutedEventArgs e)
    {
        _configService.Config.LockHotkeyModifiers = Win32.MOD_CONTROL | Win32.MOD_ALT;
        _configService.Config.LockHotkeyVirtualKey = Win32.VK_L;
        _configService.Config.LockHotkeyDisplay = "Ctrl + Alt + L";
        _configService.Save();
        RegisterConfiguredHotkey(showFailureLog: true);
        UpdateHotkeyDisplayUI();
        LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] 已恢复默认快捷键 Ctrl + Alt + L";
    }

    private async void TestHelloButton_Click(object sender, RoutedEventArgs e)
    {
        IntPtr hwnd = new WindowInteropHelper(this).Handle;
        var res = await _helloService.VerifyAsync(hwnd, "测试 Windows Hello 身份验证");
        System.Windows.MessageBox.Show(
            this,
            res.Success ? "Windows Hello 验证成功！" : $"验证未通过：{res.Message}",
            "Windows Hello 测试",
            MessageBoxButton.OK,
            res.Success ? MessageBoxImage.Information : MessageBoxImage.Warning);
    }

    // ==================== Web Guard (Engine A + Engine B) ====================

    private void RefreshWebAndScheduleUI()
    {
        if (WebEmptyStatePanel == null || WebSummaryBadgeText == null)
            return;

        WebEmptyStatePanel.Visibility = _webRulesCollection.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        int privacyCount = _webRulesCollection.Count(r => r.IsEnabled && r.Mode == WebRuleMode.PrivacyLock);
        int blockCount = _webRulesCollection.Count(r => r.IsEnabled && (r.Mode == WebRuleMode.HardBlock || r.Mode == WebRuleMode.DirectIntercept));
        int alertCount = _webRulesCollection.Count(r => r.IsEnabled && r.Mode == WebRuleMode.MonitorAlertOnly);
        WebSummaryBadgeText.Text = _webRulesCollection.Count == 0
            ? "共 0 条规则"
            : $"共 {_webRulesCollection.Count} 条 · 隐私锁 {privacyCount} · 屏蔽/重定向 {blockCount}" + (alertCount > 0 ? $" · 监控 {alertCount}" : string.Empty);

        foreach (var r in _webRulesCollection)
        {
            r.NotifyStatusChanged();
        }

        bool canHardPolicy = GuardianIpc.IsServiceAlive() || ProcessProtectionService.IsElevated();
        if (!_configService.Config.WebGuardEnabled)
        {
            WebPolicyStatusText.Text = "网页守卫已暂停";
            WebPolicyStatusText.SetResourceReference(TextBlock.ForegroundProperty, "TextSecondary");
        }
        else if (canHardPolicy)
        {
            WebPolicyStatusText.Text = "双引擎就绪（UIA + 官方底层策略）";
            WebPolicyStatusText.SetResourceReference(TextBlock.ForegroundProperty, "SuccessFg");
        }
        else
        {
            WebPolicyStatusText.Text = "UIA 引擎运行中（安装 SYSTEM 服务可激活底层硬屏蔽）";
            WebPolicyStatusText.SetResourceReference(TextBlock.ForegroundProperty, "WarnFg");
        }

        UpdateScheduleBadgeUI();
    }

    private async void WebSettingCheckBox_Changed(object sender, RoutedEventArgs e)
    {
        if (_isInitializing)
            return;

        bool turningOffGuard = sender == WebGuardEnabledCheckBox && WebGuardEnabledCheckBox.IsChecked != true;
        if (turningOffGuard &&
            !await VerifyProtectedActionAsync("暂停网页守卫", "关闭网页隐私锁与屏蔽规则需要验证身份"))
        {
            _isInitializing = true;
            WebGuardEnabledCheckBox.IsChecked = true;
            _isInitializing = false;
            return;
        }

        _configService.Config.WebGuardEnabled = WebGuardEnabledCheckBox.IsChecked == true;
        _configService.Config.HideSensitiveTabTitles = HideSensitiveTabTitlesCheckBox.IsChecked == true;
        _configService.Config.EnableWebVisitAuditLog = EnableWebAuditCheckBox.IsChecked == true;
        _configService.Config.UseHostsFallbackForHardBlock = UseHostsFallbackCheckBox.IsChecked == true;
        _configService.Save();
        _webGuardService.SyncHardBlockPoliciesAsync();
        RefreshWebAndScheduleUI();

        _auditLogService.Record(AuditLevel.Info, "网页守卫",
            $"已更新网页守卫配置：总开关={(_configService.Config.WebGuardEnabled ? "开" : "关")}，隐藏后台标签={(_configService.Config.HideSensitiveTabTitles ? "开" : "关")}，访问日志={(_configService.Config.EnableWebVisitAuditLog ? "开" : "关")}，hosts兜底={(_configService.Config.UseHostsFallbackForHardBlock ? "开" : "关")}");
    }

    private void AddOpenWebTabButton_Click(object sender, RoutedEventArgs e)
    {
        var picker = new OpenTabPickerWindow { Owner = this };
        if (picker.ShowDialog() == true && picker.CreatedRules.Count > 0)
        {
            int added = 0;
            foreach (var rule in picker.CreatedRules)
            {
                var existing = _configService.Config.WebRules.FirstOrDefault(r =>
                    string.Equals(r.Pattern.Trim(), rule.Pattern.Trim(), StringComparison.OrdinalIgnoreCase));
                if (existing != null)
                {
                    if (picker.SourceTitlesByRuleId.TryGetValue(rule.Id, out string? existingTitle))
                    {
                        _webGuardService.PreLearnTabTitle(existing.Id, existingTitle);
                    }
                    continue;
                }

                _configService.Config.WebRules.Add(rule);
                _webRulesCollection.Add(rule);
                if (picker.SourceTitlesByRuleId.TryGetValue(rule.Id, out string? tabTitle))
                {
                    _webGuardService.PreLearnTabTitle(rule.Id, tabTitle);
                }
                added++;
            }

            if (added > 0)
            {
                _configService.Save();
                _webGuardService.SyncHardBlockPoliciesAsync();
                RefreshWebAndScheduleUI();
                _auditLogService.Record(AuditLevel.Info, "网页守卫", $"已从当前已打开浏览器网页批量加入 {added} 条规则");
                LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] 已将 {added} 个已打开网页加入网页守卫";
            }
            else
            {
                LogStatusText.Text = "所选网页规则已存在于网页守卫列表中";
            }
        }
    }

    private void OpenExtensionFolderButton_Click(object sender, RoutedEventArgs e)
    {
        string? candidate = FindExtensionDirectory();
        if (!string.IsNullOrWhiteSpace(candidate) && Directory.Exists(candidate))
        {
            Process.Start(new ProcessStartInfo { FileName = "explorer.exe", Arguments = $"\"{candidate}\"", UseShellExecute = true });
            System.Windows.MessageBox.Show(
                this,
                "已打开配套扩展文件夹（browser-extension）。\n\n安装方法（约 10 秒）：\n1. 在 Chrome 打开 chrome://extensions/（Edge 打开 edge://extensions/）；\n2. 开启「开发者模式」；\n3. 点击「加载已解压的扩展程序」，选择刚打开的 browser-extension 文件夹；\n4. 建议在扩展详情中勾选「在无痕模式下启用」。",
                "配套浏览器扩展（方案 2）",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            return;
        }

        var ans = System.Windows.MessageBox.Show(
            this,
            "当前为单文件便携运行模式，本地同目录未包含 browser-extension 扩展文件夹。\n\n是否前往 GitHub 仓库查看并下载配套 Chrome / Edge 扩展？",
            "配套浏览器扩展",
            MessageBoxButton.YesNo,
            MessageBoxImage.Information);
        if (ans == MessageBoxResult.Yes)
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = "https://github.com/tyejuan/AppPrivacyLock/tree/main/browser-extension",
                UseShellExecute = true
            });
        }
    }

    private static string? FindExtensionDirectory()
    {
        string? exeDir = Path.GetDirectoryName(Environment.ProcessPath);
        var candidates = new List<string>();
        if (!string.IsNullOrWhiteSpace(exeDir))
        {
            candidates.Add(Path.Combine(exeDir, "browser-extension"));
            candidates.Add(Path.GetFullPath(Path.Combine(exeDir, "..", "..", "browser-extension")));
            candidates.Add(Path.GetFullPath(Path.Combine(exeDir, "..", "..", "..", "browser-extension")));
        }
        candidates.Add(Path.Combine(AppContext.BaseDirectory, "browser-extension"));
        return candidates.FirstOrDefault(Directory.Exists);
    }

    private void AddWebRuleButton_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new WebRuleWindow { Owner = this };
        if (dialog.ShowDialog() == true)
        {
            var rule = dialog.ResultRule;
            _configService.Config.WebRules.Add(rule);
            _webRulesCollection.Add(rule);
            _configService.Save();
            _webGuardService.SyncHardBlockPoliciesAsync();
            RefreshWebAndScheduleUI();
            _auditLogService.Record(AuditLevel.Info, "网页守卫", $"已添加{rule.ModeBadgeText}规则：{rule.Name} ({rule.Pattern})");
            LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] 已添加网页规则：{rule.Name}";
        }
    }

    private async void EditWebRuleButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button { Tag: WebGuardRule rule })
            return;

        if (!await VerifyProtectedActionAsync($"编辑网站规则「{rule.Name}」", "修改网页监控或屏蔽规则需要验证身份"))
            return;

        var dialog = new WebRuleWindow(rule) { Owner = this };
        if (dialog.ShowDialog() == true)
        {
            var updated = dialog.ResultRule;
            rule.Name = updated.Name;
            rule.Pattern = updated.Pattern;
            rule.Mode = updated.Mode;
            rule.InterceptAction = updated.InterceptAction;
            rule.RedirectUrl = updated.RedirectUrl;
            rule.UnlockDurationSeconds = updated.UnlockDurationSeconds;
            rule.RelockOnTabLeave = updated.RelockOnTabLeave;
            rule.CustomSchedule = updated.CustomSchedule;
            rule.NotifyStatusChanged();

            int idx = _webRulesCollection.IndexOf(rule);
            if (idx >= 0)
            {
                _webRulesCollection.RemoveAt(idx);
                _webRulesCollection.Insert(idx, rule);
            }

            _configService.Save();
            _webGuardService.SyncHardBlockPoliciesAsync();
            RefreshWebAndScheduleUI();
            _auditLogService.Record(AuditLevel.Info, "网页守卫", $"已更新网页规则：{rule.Name} ({rule.Pattern})");
        }
    }

    private async void WebRuleEnabledCheckBox_Click(object sender, RoutedEventArgs e)
    {
        if (sender is System.Windows.Controls.CheckBox cb && cb.DataContext is WebGuardRule rule)
        {
            if (!rule.IsEnabled &&
                !await VerifyProtectedActionAsync($"停用网站规则「{rule.Name}」", "停用网页保护或屏蔽规则需要验证身份"))
            {
                rule.IsEnabled = true;
                return;
            }
        }

        _configService.Save();
        _webGuardService.SyncHardBlockPoliciesAsync();
        RefreshWebAndScheduleUI();
    }

    private async void TempAllowWebRuleButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button { Tag: WebGuardRule rule })
            return;

        if (!await PromptIdentityVerificationAsync($"临时放行「{rule.Name}」", $"临时解除对「{rule.Pattern}」的底层硬屏蔽（10 分钟）需要验证身份"))
            return;

        rule.TempAllowUntilUtcTicks = DateTime.UtcNow.AddMinutes(10).Ticks;
        _configService.Save();
        _webGuardService.SyncHardBlockPoliciesAsync();
        RefreshWebAndScheduleUI();
        _auditLogService.Record(AuditLevel.Warn, "网页屏蔽", $"已通过验证临时放行「{rule.Name}」({rule.Pattern}) 10 分钟");
        LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] 已临时放行 {rule.Name} 10 分钟（浏览器策略约 1-3 秒内生效）";
    }

    private async void RemoveWebRuleButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button { Tag: WebGuardRule rule })
            return;

        if (!await VerifyProtectedActionAsync($"删除网站规则「{rule.Name}」", "删除网页保护或屏蔽规则需要验证身份"))
            return;

        _configService.Config.WebRules.Remove(rule);
        _webRulesCollection.Remove(rule);
        _configService.Save();
        _webGuardService.SyncHardBlockPoliciesAsync();
        RefreshWebAndScheduleUI();
        _auditLogService.Record(AuditLevel.Warn, "网页守卫", $"已删除网页规则：{rule.Name} ({rule.Pattern})");
    }

    // ==================== Window Title Keyword Lock ====================

    private void AddTitleLockRuleButton_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new TitleLockRuleWindow { Owner = this };
        if (dialog.ShowDialog() == true)
        {
            var rule = dialog.ResultRule;
            _configService.Config.TitleLockRules.Add(rule);
            _titleRulesCollection.Add(rule);
            _configService.Save();
            _guardService.RefreshProtectionMode();
            RefreshUIState();
            _auditLogService.Record(AuditLevel.Info, "标题锁", $"已添加窗口标题关键词锁：{rule.SummaryText}");
            LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] 已添加窗口标题锁：{rule.Name}";
        }
    }

    private async void EditTitleLockRuleButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button { Tag: TitleLockRule rule })
            return;

        if (!await VerifyProtectedActionAsync($"编辑标题锁「{rule.Name}」", "修改窗口标题关键词锁规则需要验证身份"))
            return;

        var dialog = new TitleLockRuleWindow(rule) { Owner = this };
        if (dialog.ShowDialog() == true)
        {
            var updated = dialog.ResultRule;
            rule.Name = updated.Name;
            rule.TitleKeyword = updated.TitleKeyword;
            rule.ProcessFilter = updated.ProcessFilter;
            rule.LockMode = updated.LockMode;
            rule.AutoRelockSeconds = updated.AutoRelockSeconds;
            rule.IsEnabled = updated.IsEnabled;

            int idx = _titleRulesCollection.IndexOf(rule);
            if (idx >= 0)
            {
                _titleRulesCollection.RemoveAt(idx);
                _titleRulesCollection.Insert(idx, rule);
            }

            _configService.Save();
            _guardService.RefreshProtectionMode();
            RefreshUIState();
            _auditLogService.Record(AuditLevel.Info, "标题锁", $"已更新窗口标题锁：{rule.SummaryText}");
        }
    }

    private async void TitleRuleEnabledCheckBox_Click(object sender, RoutedEventArgs e)
    {
        if (sender is System.Windows.Controls.CheckBox cb && cb.DataContext is TitleLockRule rule)
        {
            if (!rule.IsEnabled &&
                !await VerifyProtectedActionAsync($"停用标题锁「{rule.Name}」", "停用窗口标题关键词锁需要验证身份"))
            {
                rule.IsEnabled = true;
                return;
            }
        }

        _configService.Save();
        _guardService.RefreshProtectionMode();
        RefreshUIState();
    }

    private async void RemoveTitleLockRuleButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button { Tag: TitleLockRule rule })
            return;

        if (!await VerifyProtectedActionAsync($"删除标题锁「{rule.Name}」", "移除窗口标题关键词锁需要验证身份"))
            return;

        _configService.Config.TitleLockRules.Remove(rule);
        _titleRulesCollection.Remove(rule);
        _configService.Save();
        _guardService.RefreshProtectionMode();
        RefreshUIState();
        _auditLogService.Record(AuditLevel.Warn, "标题锁", $"已移除窗口标题锁：{rule.Name}（关键词：{rule.TitleKeyword}）");
    }

    // ==================== Global Schedule (Time Window) ====================

    private void InitializeScheduleCombos()
    {
        for (int h = 0; h < 24; h++)
        {
            string s = h.ToString("D2");
            ScheduleStartHourCombo.Items.Add(s);
            ScheduleEndHourCombo.Items.Add(s);
        }
        foreach (int m in new[] { 0, 15, 30, 45 })
        {
            string s = m.ToString("D2");
            ScheduleStartMinCombo.Items.Add(s);
            ScheduleEndMinCombo.Items.Add(s);
        }
    }

    private void LoadScheduleToUI()
    {
        var sched = _configService.Config.GlobalSchedule ??= new ScheduleConfig();
        EnableScheduleCheckBox.IsChecked = sched.Enabled;
        DayMonCheck.IsChecked = sched.IsDayEnabled(DayOfWeek.Monday);
        DayTueCheck.IsChecked = sched.IsDayEnabled(DayOfWeek.Tuesday);
        DayWedCheck.IsChecked = sched.IsDayEnabled(DayOfWeek.Wednesday);
        DayThuCheck.IsChecked = sched.IsDayEnabled(DayOfWeek.Thursday);
        DayFriCheck.IsChecked = sched.IsDayEnabled(DayOfWeek.Friday);
        DaySatCheck.IsChecked = sched.IsDayEnabled(DayOfWeek.Saturday);
        DaySunCheck.IsChecked = sched.IsDayEnabled(DayOfWeek.Sunday);

        ScheduleStartHourCombo.SelectedIndex = Math.Clamp(sched.StartMinutes / 60, 0, 23);
        ScheduleStartMinCombo.SelectedIndex = Math.Clamp((sched.StartMinutes % 60) / 15, 0, 3);
        ScheduleEndHourCombo.SelectedIndex = Math.Clamp(sched.EndMinutes / 60, 0, 23);
        ScheduleEndMinCombo.SelectedIndex = Math.Clamp((sched.EndMinutes % 60) / 15, 0, 3);
        UpdateScheduleBadgeUI();
    }

    private void UpdateScheduleBadgeUI()
    {
        if (ScheduleStatusText == null || ScheduleDetailPanel == null)
            return;

        var sched = _configService.Config.GlobalSchedule ??= new ScheduleConfig();
        ScheduleDetailPanel.IsEnabled = sched.Enabled;
        ScheduleDetailPanel.Opacity = sched.Enabled ? 1.0 : 0.45;

        if (!sched.Enabled)
        {
            ScheduleStatusText.Text = "全天候生效";
            ScheduleStatusText.SetResourceReference(TextBlock.ForegroundProperty, "TextSecondary");
        }
        else if (sched.IsActiveAt(DateTime.Now))
        {
            ScheduleStatusText.Text = $"守护时段内（{sched.SummaryText}）";
            ScheduleStatusText.SetResourceReference(TextBlock.ForegroundProperty, "SuccessFg");
        }
        else
        {
            ScheduleStatusText.Text = $"休眠时段（{sched.SummaryText}）";
            ScheduleStatusText.SetResourceReference(TextBlock.ForegroundProperty, "WarnFg");
        }
    }

    private async void ScheduleSetting_Changed(object sender, RoutedEventArgs e)
    {
        if (_isInitializing)
            return;

        if (!await VerifyProtectedActionAsync("修改定时守护日程", "修改自动守护时间段需要验证身份"))
        {
            _isInitializing = true;
            LoadScheduleToUI();
            _isInitializing = false;
            return;
        }

        ApplyScheduleFromUI();
    }

    private async void ScheduleCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_isInitializing || !IsLoaded)
            return;

        if (!await VerifyProtectedActionAsync("修改定时守护时间", "修改自动守护时间段需要验证身份"))
        {
            _isInitializing = true;
            LoadScheduleToUI();
            _isInitializing = false;
            return;
        }

        ApplyScheduleFromUI();
    }

    private void ApplyScheduleFromUI()
    {
        var sched = _configService.Config.GlobalSchedule ??= new ScheduleConfig();
        sched.Enabled = EnableScheduleCheckBox.IsChecked == true;
        sched.SetDayEnabled(DayOfWeek.Monday, DayMonCheck.IsChecked == true);
        sched.SetDayEnabled(DayOfWeek.Tuesday, DayTueCheck.IsChecked == true);
        sched.SetDayEnabled(DayOfWeek.Wednesday, DayWedCheck.IsChecked == true);
        sched.SetDayEnabled(DayOfWeek.Thursday, DayThuCheck.IsChecked == true);
        sched.SetDayEnabled(DayOfWeek.Friday, DayFriCheck.IsChecked == true);
        sched.SetDayEnabled(DayOfWeek.Saturday, DaySatCheck.IsChecked == true);
        sched.SetDayEnabled(DayOfWeek.Sunday, DaySunCheck.IsChecked == true);

        int sh = Math.Max(0, ScheduleStartHourCombo.SelectedIndex);
        int sm = Math.Max(0, ScheduleStartMinCombo.SelectedIndex) * 15;
        int eh = Math.Max(0, ScheduleEndHourCombo.SelectedIndex);
        int em = Math.Max(0, ScheduleEndMinCombo.SelectedIndex) * 15;
        sched.StartMinutes = sh * 60 + sm;
        sched.EndMinutes = eh * 60 + em;

        _configService.Save();
        _guardService.RefreshProtectionMode();
        _webGuardService.SyncHardBlockPoliciesAsync();
        RefreshUIState();
        _auditLogService.Record(AuditLevel.Info, "定时日程", $"定时守护日程已更新：{sched.SummaryText}");
    }

    // ==================== Encrypted Config Export / Import (.aplk) ====================

    private async void ExportBackupButton_Click(object sender, RoutedEventArgs e)
    {
        if (!await PromptIdentityVerificationAsync("导出加密配置", "导出受保护软件列表与网站规则需要验证身份"))
            return;

        var passDialog = new PassphrasePromptWindow(
            "设置备份加密口令",
            "导出文件使用 AES-256-GCM 独立口令加密，可安全迁移到另一台电脑。",
            requireConfirmation: true)
        { Owner = this };

        if (passDialog.ShowDialog() != true)
            return;

        var sfd = new Microsoft.Win32.SaveFileDialog
        {
            Title = "导出加密配置备份",
            Filter = "AppPrivacyLock 加密备份 (*.aplk)|*.aplk",
            FileName = $"AppPrivacyLock-Backup-{DateTime.Now:yyyyMMdd}.aplk"
        };

        if (sfd.ShowDialog(this) != true)
            return;

        try
        {
            ConfigBackupCrypto.ExportToFile(sfd.FileName, _configService.Config, passDialog.Passphrase);
            _auditLogService.Record(AuditLevel.Info, "配置迁移", $"已导出加密配置备份至 {Path.GetFileName(sfd.FileName)}");
            System.Windows.MessageBox.Show(this, $"配置已安全加密导出至：\n{sfd.FileName}", "导出成功", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(this, $"导出失败：{ex.Message}", "导出错误", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private async void ImportBackupButton_Click(object sender, RoutedEventArgs e)
    {
        if (!await PromptIdentityVerificationAsync("导入加密配置", "导入外部备份配置会合并/覆盖当前规则，需要验证身份"))
            return;

        var ofd = new Microsoft.Win32.OpenFileDialog
        {
            Title = "选择加密配置备份文件",
            Filter = "AppPrivacyLock 加密备份 (*.aplk)|*.aplk|所有文件 (*.*)|*.*"
        };

        if (ofd.ShowDialog(this) != true)
            return;

        var passDialog = new PassphrasePromptWindow(
            "输入备份解密口令",
            "请输入导出该备份文件时设置的独立加密口令（不会覆盖本机当前解锁密码）。",
            requireConfirmation: false)
        { Owner = this };

        if (passDialog.ShowDialog() != true)
            return;

        try
        {
            var payload = ConfigBackupCrypto.ImportFromFile(ofd.FileName, passDialog.Passphrase);
            var previous = _configService.Config;
            var cfg = previous.CopyForImport();
            cfg.LockMode = payload.LockMode;
            cfg.AutoRelockSeconds = payload.AutoRelockSeconds;
            cfg.RelockOnMinimize = payload.RelockOnMinimize;
            cfg.RelockOnSessionLock = payload.RelockOnSessionLock;
            cfg.MinimizeToTrayOnClose = payload.MinimizeToTrayOnClose;
            cfg.BossKeyMinimizeOtherWindows = payload.BossKeyMinimizeOtherWindows;
            cfg.BossKeyMuteAudio = payload.BossKeyMuteAudio;
            cfg.WebGuardEnabled = payload.WebGuardEnabled;
            cfg.HideSensitiveTabTitles = payload.HideSensitiveTabTitles;
            cfg.EnableWebVisitAuditLog = payload.EnableWebVisitAuditLog;
            cfg.UseHostsFallbackForHardBlock = payload.UseHostsFallbackForHardBlock;
            cfg.GlobalSchedule = payload.GlobalSchedule ?? new ScheduleConfig();

            cfg.ProtectedApps = payload.ProtectedApps;
            cfg.WebRules = payload.WebRules;
            cfg.TitleLockRules = payload.TitleLockRules;
            if (!Enum.IsDefined(cfg.LockMode) || cfg.AutoRelockSeconds < 0 ||
                cfg.ProtectedApps == null || cfg.WebRules == null || cfg.TitleLockRules == null ||
                cfg.ProtectedApps.Any(a => a == null || string.IsNullOrWhiteSpace(a.ProcessName) ||
                    (a.CustomLockMode is { } mode && !Enum.IsDefined(mode))) ||
                cfg.WebRules.Any(w => w == null || string.IsNullOrWhiteSpace(w.Pattern) ||
                    !Enum.IsDefined(w.Mode) || !Enum.IsDefined(w.InterceptAction)) ||
                cfg.TitleLockRules.Any(t => t == null || string.IsNullOrWhiteSpace(t.TitleKeyword) || !Enum.IsDefined(t.LockMode)))
                throw new InvalidOperationException("备份中的应用或规则无效。");
            var ids = cfg.WebRules.Select(w => w.Id).Concat(cfg.TitleLockRules.Select(t => t.Id)).ToArray();
            if (ids.Any(string.IsNullOrWhiteSpace) || ids.Distinct(StringComparer.OrdinalIgnoreCase).Count() != ids.Length)
                throw new InvalidOperationException("备份中存在重复或空白规则 ID。");
            foreach (var app in cfg.ProtectedApps)
            {
                app.IsUnlocked = false;
                app.UpdateStatusText();
            }
            foreach (var rule in cfg.WebRules) rule.TempAllowUntilUtcTicks = 0;

            void RefreshImportedSettings(AppConfig current)
            {
                _appsCollection.Clear();
                foreach (var app in current.ProtectedApps) _appsCollection.Add(app);
                _webRulesCollection.Clear();
                foreach (var rule in current.WebRules) _webRulesCollection.Add(rule);
                _titleRulesCollection.Clear();
                foreach (var rule in current.TitleLockRules) _titleRulesCollection.Add(rule);
                _isInitializing = true;
                try { LoadSettingsToUI(); }
                finally { _isInitializing = false; }
                _guardService.RefreshProtectionMode();
                _guardService.LockAllApps("配置更新，重新锁定应用");
                _webGuardService.ResetAfterImport();
                RefreshUIState();
            }

            _configService.ReplaceConfig(cfg);
            try { RefreshImportedSettings(cfg); }
            catch
            {
                _configService.ReplaceConfig(previous);
                RefreshImportedSettings(previous);
                throw;
            }

            _auditLogService.Record(AuditLevel.Warn, "配置迁移",
                $"已导入加密配置：{cfg.ProtectedApps.Count} 个受保护应用、{cfg.WebRules.Count} 条网站规则、{cfg.TitleLockRules.Count} 条标题锁");
            System.Windows.MessageBox.Show(
                this,
                $"配置导入成功！\n• 受保护应用：{cfg.ProtectedApps.Count} 个\n• 网站守卫规则：{cfg.WebRules.Count} 条\n• 窗口标题锁：{cfg.TitleLockRules.Count} 条\n（本机解锁密码与恢复密钥保持不变）",
                "导入成功",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            System.Windows.MessageBox.Show(this, $"导入失败：{ex.Message}", "导入错误", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    // ==================== GitHub Release Update Check ====================

    private async void CheckUpdateButton_Click(object sender, RoutedEventArgs e)
    {
        CheckUpdateButton.IsEnabled = false;
        CheckUpdateButtonLabel.Text = "正在检查...";
        try
        {
            var res = await UpdateCheckService.CheckLatestAsync();
            if (!res.Success)
            {
                System.Windows.MessageBox.Show(this, $"检查更新失败：{res.ErrorMessage}", "检查更新", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            if (res.HasUpdate)
            {
                var answer = System.Windows.MessageBox.Show(
                    this,
                    $"发现新版本 v{res.LatestVersion}（当前版本 v{res.CurrentVersion}）！\n\n更新说明摘要：\n{res.Summary}\n\n是否立即在浏览器中打开 GitHub Release 页面下载？",
                    "发现新版本",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Information);

                if (answer == MessageBoxResult.Yes)
                {
                    Process.Start(new ProcessStartInfo { FileName = res.ReleaseUrl, UseShellExecute = true });
                }
            }
            else
            {
                System.Windows.MessageBox.Show(
                    this,
                    $"当前已是最新版本（v{res.CurrentVersion}）。",
                    "检查更新",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
            }
        }
        finally
        {
            CheckUpdateButton.IsEnabled = true;
            CheckUpdateButtonLabel.Text = "检查 GitHub 新版本";
        }
    }

    // ==================== Deep Folder & Drive Hiding (Storage Vault) ====================

    private void RefreshStorageUI()
    {
        if (StorageSummaryBadgeText == null || HiddenFoldersEmptyText == null || HiddenDrivesEmptyText == null)
            return;

        bool canOperate = _storageVaultService.CanOperatePrivilegedVault(out string privHint);
        StoragePrivilegeStatusText.Text = privHint;
        StoragePrivilegeStatusText.SetResourceReference(
            TextBlock.ForegroundProperty,
            canOperate ? "SuccessFg" : "WarnFg");

        var drives = _storageVaultService.DiscoverAndMergeLocalDrives();
        _hiddenDrivesCollection.Clear();
        foreach (var d in drives)
            _hiddenDrivesCollection.Add(d);

        HiddenFoldersEmptyText.Visibility = _hiddenFoldersCollection.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        HiddenDrivesEmptyText.Visibility = _hiddenDrivesCollection.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        int hiddenFolders = _hiddenFoldersCollection.Count(f => f.IsHidden);
        int hiddenDrives = _hiddenDrivesCollection.Count(d => d.IsHidden);
        StorageSummaryBadgeText.Text = $"{hiddenFolders} 文件夹 · {hiddenDrives} 驱动器已隐藏";
    }

    private async void AddHiddenFolderButton_Click(object sender, RoutedEventArgs e)
    {
        if (!_storageVaultService.CanOperatePrivilegedVault(out string hint))
        {
            System.Windows.MessageBox.Show(this, hint, "权限提示", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        using var dialog = new Forms.FolderBrowserDialog
        {
            Description = "选择要深度隐藏的本地 NTFS 文件夹（隐藏后即使开启显示受保护的系统文件也完全不可见）",
            UseDescriptionForTitle = true,
            ShowNewFolderButton = false
        };
        if (dialog.ShowDialog() != Forms.DialogResult.OK || string.IsNullOrWhiteSpace(dialog.SelectedPath))
            return;

        string selectedPath = Path.GetFullPath(dialog.SelectedPath).TrimEnd('\\');
        if (StorageVaultService.IsUnsafeFolderPath(selectedPath, out string unsafeReason))
        {
            System.Windows.MessageBox.Show(this, unsafeReason, "安全防呆提示", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (_configService.Config.HiddenFolders.Any(f =>
                string.Equals(f.OriginalPath.TrimEnd('\\'), selectedPath, StringComparison.OrdinalIgnoreCase)))
        {
            System.Windows.MessageBox.Show(this, "该文件夹已在隐藏列表中。", "提示", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var item = new HiddenFolderItem
        {
            DisplayName = Path.GetFileName(selectedPath),
            OriginalPath = selectedPath,
            VolumeRoot = Path.GetPathRoot(selectedPath) ?? string.Empty,
            IsHidden = false,
            AutoRehideOnLockOrBossKey = true
        };

        _configService.Config.HiddenFolders.Add(item);
        _hiddenFoldersCollection.Add(item);
        _configService.Save();

        var (ok, msg) = await _storageVaultService.HideFolderAsync(item);
        if (!ok)
        {
            _configService.Config.HiddenFolders.Remove(item);
            _hiddenFoldersCollection.Remove(item);
            _configService.Save();
            System.Windows.MessageBox.Show(this, msg, "隐藏文件夹失败", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        RefreshStorageUI();
    }

    private async void ToggleHiddenFolderButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button { Tag: HiddenFolderItem item } btn)
            return;

        btn.IsEnabled = false;
        try
        {
            if (item.IsHidden)
            {
                if (!await PromptIdentityVerificationAsync($"显示文件夹「{item.DisplayName}」", $"恢复显示深度隐藏的文件夹「{item.DisplayName}」需要验证身份"))
                    return;

                var (ok, msg, restoredPath) = await _storageVaultService.ShowFolderAsync(item);
                if (!ok)
                {
                    System.Windows.MessageBox.Show(this, msg, "恢复显示失败", MessageBoxButton.OK, MessageBoxImage.Warning);
                }
                else
                {
                    LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] {msg}";
                    if (!string.Equals(restoredPath, item.OriginalPath, StringComparison.OrdinalIgnoreCase))
                    {
                        System.Windows.MessageBox.Show(this, msg, "安全避让提示", MessageBoxButton.OK, MessageBoxImage.Information);
                    }
                }
            }
            else
            {
                var (ok, msg) = await _storageVaultService.HideFolderAsync(item);
                if (!ok)
                {
                    System.Windows.MessageBox.Show(this, msg, "隐藏文件夹失败", MessageBoxButton.OK, MessageBoxImage.Warning);
                }
            }
        }
        finally
        {
            btn.IsEnabled = true;
            RefreshStorageUI();
        }
    }

    private void OpenRevealedFolderButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button { Tag: HiddenFolderItem item } || item.IsHidden)
            return;
        if (!Directory.Exists(item.OriginalPath))
        {
            System.Windows.MessageBox.Show(this, $"目录不存在：{item.OriginalPath}", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        try
        {
            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{item.OriginalPath}\"") { UseShellExecute = true });
        }
        catch { }
    }

    private async void RemoveHiddenFolderButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button { Tag: HiddenFolderItem item })
            return;

        if (!await PromptIdentityVerificationAsync($"移除隐藏文件夹「{item.DisplayName}」", $"取消对「{item.DisplayName}」的隐藏托管需要验证身份"))
            return;

        if (item.IsHidden)
        {
            var (ok, msg, _) = await _storageVaultService.ShowFolderAsync(item);
            if (!ok)
            {
                System.Windows.MessageBox.Show(this, $"无法先恢复该文件夹，已中止移除：{msg}", "移除中止", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
        }

        _configService.Config.HiddenFolders.Remove(item);
        _hiddenFoldersCollection.Remove(item);
        _configService.Save();
        _auditLogService.Record(AuditLevel.Info, "文件隐身", $"已移除隐藏文件夹托管：{item.DisplayName}");
        RefreshStorageUI();
    }

    private void RefreshDrivesButton_Click(object sender, RoutedEventArgs e)
    {
        RefreshStorageUI();
        LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] 已刷新本机本地驱动器列表";
    }

    private async void RehideAllStorageButton_Click(object sender, RoutedEventArgs e)
    {
        var (hidden, skipped) = await _storageVaultService.RehideTemporarilyRevealedAsync("手动一键重隐");
        RefreshStorageUI();
        if (skipped > 0)
        {
            System.Windows.MessageBox.Show(
                this,
                $"已重新隐藏 {hidden} 项；有 {skipped} 项因文件/程序正被占用而安全跳过，请关闭占用后重试。",
                "重新隐藏完成",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
        else if (hidden == 0)
        {
            LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] 当前没有处于临时显示状态且开启联动的文件/驱动器";
        }
    }

    private void SwitchDriveModeButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button { Tag: HiddenDriveItem item } || item.IsHidden)
            return;

        item.HideMode = item.HideMode == DriveHideMode.UnmountVolume
            ? DriveHideMode.ExplorerPolicy
            : DriveHideMode.UnmountVolume;

        EnsureDriveTrackedInConfig(item);
        _configService.Save();
    }

    private async void ToggleHiddenDriveButton_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not System.Windows.Controls.Button { Tag: HiddenDriveItem item } btn)
            return;

        if (!_storageVaultService.CanOperatePrivilegedVault(out string hint))
        {
            System.Windows.MessageBox.Show(this, hint, "权限提示", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        btn.IsEnabled = false;
        try
        {
            EnsureDriveTrackedInConfig(item);

            if (item.IsHidden)
            {
                if (!await PromptIdentityVerificationAsync($"恢复驱动器 {item.DriveLetter}:\\", $"恢复显示已隐藏的驱动器 {item.DriveLetter}:\\ 需要验证身份"))
                    return;

                var (ok, msg) = await _storageVaultService.ShowDriveAsync(item);
                if (!ok)
                {
                    System.Windows.MessageBox.Show(this, msg, "恢复驱动器失败", MessageBoxButton.OK, MessageBoxImage.Warning);
                }
                else
                {
                    LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] {msg}";
                }
            }
            else
            {
                if (item.HideMode == DriveHideMode.UnmountVolume)
                {
                    var confirm = System.Windows.MessageBox.Show(
                        this,
                        $"即将彻底卸载盘符 {item.DriveLetter}:\\（{item.VolumeLabel}）以实现全系统深度隐身。\n\n" +
                        "• 隐藏期间，该盘内文件与程序将暂时不可访问（不动任何数据）；\n" +
                        "• 验证 Windows Hello / 密码后可 0.05 秒瞬间恢复原盘符。\n\n" +
                        "如希望盘内软件继续运行，请先点「彻底卸载盘符」切换为「视图隐藏(保留后台)」。\n是否立即隐藏？",
                        $"深度隐藏驱动器 {item.DriveLetter}:\\",
                        MessageBoxButton.YesNo,
                        MessageBoxImage.Question);
                    if (confirm != MessageBoxResult.Yes) return;
                }

                var (ok, msg) = await _storageVaultService.HideDriveAsync(item);
                if (!ok)
                {
                    System.Windows.MessageBox.Show(this, msg, "隐藏驱动器失败", MessageBoxButton.OK, MessageBoxImage.Warning);
                }
                else
                {
                    LogStatusText.Text = $"[{DateTime.Now:HH:mm:ss}] {msg}";
                }
            }
        }
        finally
        {
            btn.IsEnabled = true;
            RefreshStorageUI();
        }
    }

    private void StorageAutoRehideCheck_Click(object sender, RoutedEventArgs e)
    {
        if (sender is System.Windows.Controls.CheckBox { DataContext: HiddenDriveItem drive })
            EnsureDriveTrackedInConfig(drive);
        _configService.Save();
    }

    private void EnsureDriveTrackedInConfig(HiddenDriveItem item)
    {
        if (!_configService.Config.HiddenDrives.Contains(item))
        {
            _configService.Config.HiddenDrives.Add(item);
        }
    }
}
