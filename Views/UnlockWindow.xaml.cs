using System.ComponentModel;
using System.Windows;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Threading;
using AppPrivacyLock.Native;
using AppPrivacyLock.Services;
using Forms = System.Windows.Forms;

namespace AppPrivacyLock.Views;

public partial class UnlockWindow : Window
{
    private readonly ConfigService _configService;
    private readonly WindowsHelloService _helloService;
    private readonly AuditLogService? _auditLogService;
    private readonly DispatcherTimer _lockoutTimer;
    private readonly bool _reusableMode;

    private string _targetTitle = string.Empty;
    private string _reasonMessage = string.Empty;
    private bool _isVerifyingHello;
    private bool _isClosed;
    private bool _allowActualClose;
    private bool _helloChecked;
    private bool _helloHardwareAvailable;
    private int _sessionId;
    private TaskCompletionSource<bool>? _pendingTcs;

    public bool IsAuthenticated { get; private set; }

    /// <summary>
    /// 常规一次性弹窗构造函数（用于启动拦截、卸载/升级维护与设置界面模态弹窗）
    /// </summary>
    public UnlockWindow(
        ConfigService configService,
        WindowsHelloService helloService,
        string targetTitle,
        string reasonMessage,
        AuditLogService? auditLogService = null)
        : this(configService, helloService, auditLogService, reusableMode: false)
    {
        ApplyPromptContent(targetTitle, reasonMessage);
    }

    /// <summary>
    /// 热预热可复用构造函数（方案 B 极简单行 Spotlight 浮条，毫秒级无动画瞬间弹出）
    /// </summary>
    public UnlockWindow(
        ConfigService configService,
        WindowsHelloService helloService,
        AuditLogService? auditLogService,
        bool reusableMode)
    {
        InitializeComponent();
        _configService = configService;
        _helloService = helloService;
        _auditLogService = auditLogService;
        _reusableMode = reusableMode;

        _lockoutTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _lockoutTimer.Tick += (_, _) => UpdateLockoutState();

        SourceInitialized += (_, _) => ApplyNativeZeroAnimationStyle();
        Loaded += UnlockWindow_Loaded;
        Closing += UnlockWindow_Closing;
        Closed += (_, _) =>
        {
            _isClosed = true;
            _lockoutTimer.Stop();
            _pendingTcs?.TrySetResult(false);
        };
        KeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape)
            {
                if (RecoveryPanel.Visibility == Visibility.Visible)
                {
                    BackToPasswordButton_Click(this, new RoutedEventArgs());
                }
                else
                {
                    CompleteSession(false);
                }
            }
        };
    }

    private void ApplyNativeZeroAnimationStyle()
    {
        IntPtr hwnd = new WindowInteropHelper(this).Handle;
        Win32.SetTransitionsDisabled(hwnd, true);
        Win32.EnableDarkTitleBar(hwnd);
        Win32.EnableNativeRoundedBorder(hwnd);
        if (_reusableMode)
        {
            const int WS_EX_APPWINDOW = 0x00040000;
            int style = Win32.GetWindowLong(hwnd, Win32.GWL_EXSTYLE);
            Win32.SetWindowLong(hwnd, Win32.GWL_EXSTYLE, (style | WS_EX_APPWINDOW) & ~Win32.WS_EX_TOOLWINDOW);
        }
    }

    public void PreWarm()
    {
        if (!_reusableMode || _isClosed)
            return;

        WindowStartupLocation = WindowStartupLocation.Manual;
        Left = -32000;
        Top = -32000;
        ShowActivated = false;
        Show();
        ApplyNativeZeroAnimationStyle();
        Hide();
        ShowActivated = true;

        _ = RefreshHelloAvailabilityAsync();
    }

    private async Task RefreshHelloAvailabilityAsync()
    {
        try
        {
            var (available, _) = await _helloService.CheckAvailabilityAsync();
            _helloHardwareAvailable = available;
            _helloChecked = true;
            if (!_isClosed && IsVisible)
            {
                UpdateHelloAndPasswordControlsVisibility();
            }
        }
        catch
        {
            _helloHardwareAvailable = false;
            _helloChecked = true;
        }
    }

    public Task<bool> PromptInstantAsync(string targetTitle, string reasonMessage, IntPtr targetHwnd = default)
    {
        _sessionId++;
        _pendingTcs?.TrySetResult(false);
        _pendingTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        IsAuthenticated = false;

        WindowState = WindowState.Normal;
        ShowInTaskbar = true;
        ApplyPromptContent(targetTitle, reasonMessage);
        UpdateLayout();
        CenterOnRelevantMonitor(targetHwnd);

        Show();
        IntPtr hwnd = new WindowInteropHelper(this).Handle;
        Win32.SetTransitionsDisabled(hwnd, true);
        RaisePrompt(hwnd);
        Win32.ForceForegroundWindow(hwnd);
        Activate();
        Focus();

        UpdateLockoutState();
        if (RecoveryPanel.Visibility == Visibility.Visible)
            RecoveryKeyInput.Focus();
        else if (_configService.HasPassword() && PasswordInput.IsEnabled)
        {
            PasswordInput.Focus();
            Keyboard.Focus(PasswordInput);
        }

        if (_configService.Config.EnableWindowsHello && _configService.Config.AutoTriggerWindowsHello)
        {
            _ = TryAutoHelloIfAvailableAsync(_sessionId);
        }

        return _pendingTcs.Task;
    }

    private static void RaisePrompt(IntPtr hwnd)
    {
        Win32.SetWindowPos(hwnd, Win32.HWND_TOPMOST, 0, 0, 0, 0,
            Win32.SWP_NOMOVE | Win32.SWP_NOSIZE | Win32.SWP_NOACTIVATE);
    }

    internal void DismissForTargetChange()
    {
        if (_reusableMode && IsVisible) CompleteSession(false);
    }

    public void BringExistingToFront()
    {
        if (_isClosed || !IsVisible || !IsEnabled || _isVerifyingHello)
            return;

        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        IntPtr hwnd = new WindowInteropHelper(this).Handle;
        RaisePrompt(hwnd);
        Win32.ForceForegroundWindow(hwnd);
        Activate();
        Focus();
        if (RecoveryPanel.Visibility == Visibility.Visible)
            RecoveryKeyInput.Focus();
        else if (_configService.HasPassword() && PasswordInput.IsEnabled)
        {
            PasswordInput.Focus();
            Keyboard.Focus(PasswordInput);
        }
    }

    public void ForceCloseReusable()
    {
        _allowActualClose = true;
        _pendingTcs?.TrySetResult(false);
        if (!_isClosed)
        {
            try { Close(); } catch { }
        }
    }

    private void ApplyPromptContent(string targetTitle, string reasonMessage)
    {
        _targetTitle = targetTitle;
        _reasonMessage = reasonMessage;

        PasswordInput.Clear();
        PasswordPlaceholder.Visibility = Visibility.Visible;
        RecoveryKeyInput.Clear();
        RecoveryPanel.Visibility = Visibility.Collapsed;
        HideError();

        UpdateHelloAndPasswordControlsVisibility();
    }

    private void UpdateHelloAndPasswordControlsVisibility()
    {
        bool enableHelloSetting = _configService.Config.EnableWindowsHello;
        bool hasPassword = _configService.HasPassword();

        // Hide Windows Hello button cleanly when hardware is confirmed unavailable AND a password is set
        bool showHello = enableHelloSetting && (!_helloChecked || _helloHardwareAvailable || !hasPassword);

        if (hasPassword)
        {
            PasswordInputContainer.Visibility = Visibility.Visible;
            UnlockPasswordButton.Visibility = Visibility.Visible;
            HelloFullButton.Visibility = Visibility.Collapsed;

            HelloButton.Visibility = showHello ? Visibility.Visible : Visibility.Collapsed;
            LockBadge.Visibility = showHello ? Visibility.Collapsed : Visibility.Visible;
            FooterHintText.Text = showHello
                ? "点左侧指纹刷 Windows Hello · Esc 取消"
                : "输入密码按回车解锁 · Esc 取消";
        }
        else if (showHello)
        {
            PasswordInputContainer.Visibility = Visibility.Collapsed;
            UnlockPasswordButton.Visibility = Visibility.Collapsed;
            HelloButton.Visibility = Visibility.Collapsed;
            LockBadge.Visibility = Visibility.Visible;
            HelloFullButton.Visibility = Visibility.Visible;
            FooterHintText.Text = "按 Esc 取消";
        }
        else
        {
            PasswordInputContainer.Visibility = Visibility.Collapsed;
            UnlockPasswordButton.Visibility = Visibility.Collapsed;
            HelloButton.Visibility = Visibility.Collapsed;
            LockBadge.Visibility = Visibility.Visible;
            HelloFullButton.Visibility = Visibility.Collapsed;
            FooterHintText.Text = "按 Esc 取消";
            ShowError("尚未配置独立密码且未启用 Windows Hello，请在主界面设置密码。");
        }

        ForgotPasswordButton.Visibility = (hasPassword && _configService.HasRecoveryKey())
            ? Visibility.Visible
            : Visibility.Collapsed;
    }

    private void PasswordInput_PasswordChanged(object sender, RoutedEventArgs e)
    {
        PasswordPlaceholder.Visibility = string.IsNullOrEmpty(PasswordInput.Password)
            ? Visibility.Visible
            : Visibility.Collapsed;
    }

    private void CenterOnRelevantMonitor(IntPtr targetHwnd)
    {
        try
        {
            Forms.Screen screen = (targetHwnd != IntPtr.Zero && Win32.IsWindow(targetHwnd))
                ? Forms.Screen.FromHandle(targetHwnd)
                : Forms.Screen.FromPoint(Forms.Cursor.Position);

            var workPx = screen.WorkingArea;
            var source = PresentationSource.FromVisual(this);
            Matrix toDip = source?.CompositionTarget?.TransformFromDevice ?? Matrix.Identity;

            System.Windows.Point topLeft = toDip.Transform(new System.Windows.Point(workPx.Left, workPx.Top));
            System.Windows.Point bottomRight = toDip.Transform(new System.Windows.Point(workPx.Right, workPx.Bottom));

            double areaW = bottomRight.X - topLeft.X;
            double areaH = bottomRight.Y - topLeft.Y;
            double w = ActualWidth > 0 ? ActualWidth : Width;
            double h = ActualHeight > 0 ? ActualHeight : 96;

            Left = topLeft.X + (areaW - w) / 2.0;
            Top = topLeft.Y + (areaH - h) / 2.0;
        }
        catch
        {
            Rect area = SystemParameters.WorkArea;
            double w = ActualWidth > 0 ? ActualWidth : Width;
            double h = ActualHeight > 0 ? ActualHeight : 96;
            Left = area.Left + (area.Width - w) / 2.0;
            Top = area.Top + (area.Height - h) / 2.0;
        }
    }

    private async void UnlockWindow_Loaded(object sender, RoutedEventArgs e)
    {
        if (_reusableMode)
            return;

        if (!_helloChecked)
        {
            await RefreshHelloAvailabilityAsync();
        }

        UpdateLayout();
        CenterOnRelevantMonitor(IntPtr.Zero);
        IntPtr hwnd = new WindowInteropHelper(this).Handle;
        Win32.ForceForegroundWindow(hwnd);
        Activate();
        Focus();
        UpdateLockoutState();

        if (RecoveryPanel.Visibility == Visibility.Visible)
            RecoveryKeyInput.Focus();
        else if (_configService.HasPassword() && PasswordInput.IsEnabled)
        {
            PasswordInput.Focus();
            Keyboard.Focus(PasswordInput);
        }

        if (_configService.Config.EnableWindowsHello && _configService.Config.AutoTriggerWindowsHello)
        {
            _sessionId++;
            await TryAutoHelloIfAvailableAsync(_sessionId);
        }
    }

    private async Task TryAutoHelloIfAvailableAsync(int sessionSnapshot)
    {
        if (!_helloChecked)
        {
            await RefreshHelloAvailabilityAsync();
        }

        if (_isClosed || !IsVisible || sessionSnapshot != _sessionId)
            return;

        // Only auto-trigger Windows Hello if the PC actually has a Hello verification device configured
        if (!_helloHardwareAvailable)
        {
            UpdateHelloAndPasswordControlsVisibility();
            return;
        }

        await TryWindowsHelloAsync(sessionSnapshot, isManualClick: false);
    }

    private void UnlockWindow_Closing(object? sender, CancelEventArgs e)
    {
        if (_reusableMode && !_allowActualClose)
        {
            e.Cancel = true;
            CompleteSession(false);
        }
    }

    private void CompleteSession(bool authenticated)
    {
        IsAuthenticated = authenticated;
        _sessionId++;
        _lockoutTimer.Stop();

        if (_reusableMode)
        {
            Hide();
            _pendingTcs?.TrySetResult(authenticated);
        }
        else if (!_isClosed)
        {
            try { DialogResult = authenticated; } catch { }
            Close();
        }
    }

    private void UpdateLockoutState()
    {
        int remaining = _configService.GetRemainingLockoutSeconds();
        if (remaining > 0)
        {
            PasswordInput.IsEnabled = false;
            UnlockPasswordButton.IsEnabled = false;
            RecoveryKeyInput.IsEnabled = false;
            VerifyRecoveryButton.IsEnabled = false;
            ShowError($"验证连续错误过多，请等待 {remaining} 秒后重试");
            if (!_lockoutTimer.IsEnabled)
            {
                _lockoutTimer.Start();
            }
        }
        else
        {
            if (_lockoutTimer.IsEnabled)
            {
                _lockoutTimer.Stop();
                HideError();
            }
            PasswordInput.IsEnabled = true;
            UnlockPasswordButton.IsEnabled = true;
            RecoveryKeyInput.IsEnabled = true;
            VerifyRecoveryButton.IsEnabled = true;
        }
    }

    private async void HelloButton_Click(object sender, RoutedEventArgs e)
    {
        await TryWindowsHelloAsync(_sessionId, isManualClick: true);
    }

    private async Task TryWindowsHelloAsync(int sessionSnapshot, bool isManualClick)
    {
        if (_isVerifyingHello)
            return;

        _isVerifyingHello = true;
        HelloButton.IsEnabled = false;
        HelloFullButton.IsEnabled = false;

        try
        {
            if (_isClosed || sessionSnapshot != _sessionId)
                return;

            Activate();
            IntPtr hwnd = new WindowInteropHelper(this).Handle;
            var result = await _helloService.VerifyAsync(hwnd, _reasonMessage);

            if (_isClosed || !IsLoaded || !IsVisible || sessionSnapshot != _sessionId)
                return;

            if (result.Success)
            {
                _configService.ResetPasswordFailures();
                _auditLogService?.Record(AuditLevel.Info, "身份验证", $"通过 Windows Hello 解锁「{_targetTitle}」");
                CompleteSession(true);
                return;
            }

            if (isManualClick && _configService.GetRemainingLockoutSeconds() <= 0)
            {
                ShowError(result.Message);
            }

            if (_configService.HasPassword() && PasswordInput.IsEnabled)
            {
                PasswordInput.Focus();
            }
        }
        finally
        {
            _isVerifyingHello = false;
            if (!_isClosed)
            {
                HelloButton.IsEnabled = true;
                HelloFullButton.IsEnabled = true;
            }
        }
    }

    private void UnlockPasswordButton_Click(object sender, RoutedEventArgs e)
    {
        TryPasswordUnlock();
    }

    private void PasswordInput_KeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            TryPasswordUnlock();
        }
    }

    private void TryPasswordUnlock()
    {
        int remaining = _configService.GetRemainingLockoutSeconds();
        if (remaining > 0)
        {
            UpdateLockoutState();
            return;
        }

        if (!_configService.HasPassword())
        {
            ShowError("尚未设置独立密码，请使用 Windows Hello 解锁。");
            return;
        }

        if (_configService.VerifyPassword(PasswordInput.Password))
        {
            _configService.ResetPasswordFailures();
            _auditLogService?.Record(AuditLevel.Info, "身份验证", $"通过独立密码解锁「{_targetTitle}」");
            CompleteSession(true);
        }
        else
        {
            int lockoutSec = _configService.RecordPasswordFailure();
            int fails = _configService.Config.FailedPasswordAttempts;

            PasswordInput.Clear();

            if (lockoutSec > 0)
            {
                _auditLogService?.Record(
                    AuditLevel.Alert,
                    "防暴破告警",
                    $"解锁「{_targetTitle}」连续输错密码 {fails} 次，已触发 {lockoutSec} 秒冷却锁定");
                UpdateLockoutState();
            }
            else
            {
                _auditLogService?.Record(
                    AuditLevel.Warn,
                    "密码错误",
                    $"尝试解锁「{_targetTitle}」时输入了错误密码（当前连续失败 {fails} 次）");
                int leftBeforeLock = Math.Max(0, 5 - fails);
                ShowError(leftBeforeLock > 0
                    ? $"密码错误（再错 {leftBeforeLock} 次将触发冷却）"
                    : "密码错误，请重新输入");
                PasswordInput.Focus();
            }
        }
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        CompleteSession(false);
    }

    private void ForgotPasswordButton_Click(object sender, RoutedEventArgs e)
    {
        if (_configService.IsReadOnlyMode)
        {
            ShowError("请先在主程序使用恢复密钥重置密码，再进行维护。");
            return;
        }
        ForgotPasswordButton.Visibility = Visibility.Collapsed;
        RecoveryPanel.Visibility = Visibility.Visible;
        UpdateLayout();
        CenterOnRelevantMonitor(IntPtr.Zero);
        RecoveryKeyInput.Clear();
        RecoveryKeyInput.Focus();
    }

    private void BackToPasswordButton_Click(object sender, RoutedEventArgs e)
    {
        RecoveryPanel.Visibility = Visibility.Collapsed;
        ForgotPasswordButton.Visibility = _configService.HasRecoveryKey() ? Visibility.Visible : Visibility.Collapsed;
        HideError();
        UpdateLayout();
        CenterOnRelevantMonitor(IntPtr.Zero);
        if (PasswordInput.IsEnabled) PasswordInput.Focus();
    }

    private void RecoveryKeyInput_KeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            VerifyRecoveryKeyAndReset();
        }
    }

    private void VerifyRecoveryButton_Click(object sender, RoutedEventArgs e)
    {
        VerifyRecoveryKeyAndReset();
    }

    private void VerifyRecoveryKeyAndReset()
    {
        if (_configService.IsReadOnlyMode) return;
        int remaining = _configService.GetRemainingLockoutSeconds();
        if (remaining > 0)
        {
            UpdateLockoutState();
            return;
        }

        if (!_configService.VerifyRecoveryKey(RecoveryKeyInput.Text))
        {
            int lockoutSec = _configService.RecordPasswordFailure();
            RecoveryKeyInput.Clear();
            _auditLogService?.Record(AuditLevel.Alert, "恢复密钥失败", $"解锁「{_targetTitle}」时输入了错误的应急恢复密钥");
            if (lockoutSec > 0)
            {
                UpdateLockoutState();
            }
            else
            {
                ShowError("应急恢复密钥不正确，请核对后重试");
                RecoveryKeyInput.Focus();
            }
            return;
        }

        _configService.ResetPasswordFailures();

        var resetWindow = new SetPasswordWindow(_configService, _auditLogService, skipOldPasswordVerification: true)
        {
            Owner = this,
            Topmost = true
        };
        if (resetWindow.ShowDialog() == true)
        {
            string nextKey = _configService.GenerateAndStoreRecoveryKey();
            _auditLogService?.Record(AuditLevel.Alert, "应急密码重置", "已通过应急恢复密钥重置独立密码并轮换新恢复密钥");
            var keyWindow = new RecoveryKeyWindow(nextKey) { Owner = this, Topmost = true };
            keyWindow.ShowDialog();
            CompleteSession(true);
        }
    }

    private void ShowError(string message)
    {
        StatusMessageText.Text = message;
        StatusMessageText.Visibility = Visibility.Visible;
    }

    private void HideError()
    {
        StatusMessageText.Text = string.Empty;
        StatusMessageText.Visibility = Visibility.Collapsed;
    }
}
