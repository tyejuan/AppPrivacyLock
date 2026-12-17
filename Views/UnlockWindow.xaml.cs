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
    private int _sessionId;
    private TaskCompletionSource<bool>? _pendingTcs;

    public bool IsAuthenticated { get; private set; }

    /// <summary>
    /// 常规一次性弹窗构造函数（用于启动拦截和设置界面模态弹窗）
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
    /// 热预热可复用构造函数（常驻内存，切换目标时毫秒级无动画瞬间弹出）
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
    }

    /// <summary>
    /// 后台静默预热窗口句柄、WPF 布局和图形资源，避免首次拦截时出现任何加载延迟。
    /// </summary>
    public void PreWarm()
    {
        if (!_reusableMode || _isClosed)
            return;

        WindowStartupLocation = WindowStartupLocation.Manual;
        Left = -32000;
        Top = -32000;
        ShowActivated = false;
        ShowInTaskbar = false;
        Show();
        ApplyNativeZeroAnimationStyle();
        Hide();
        ShowActivated = true;
        ShowInTaskbar = true;
    }

    /// <summary>
    /// 无动画瞬间弹出并等待身份验证结果（自动在目标窗口或当前鼠标所在显示器居中并抢占键盘焦点）。
    /// </summary>
    public Task<bool> PromptInstantAsync(string targetTitle, string reasonMessage, IntPtr targetHwnd = default)
    {
        _sessionId++;
        _pendingTcs?.TrySetResult(false);
        _pendingTcs = new TaskCompletionSource<bool>();
        IsAuthenticated = false;

        ApplyPromptContent(targetTitle, reasonMessage);
        UpdateLayout();
        CenterOnRelevantMonitor(targetHwnd);

        Show();
        IntPtr hwnd = new WindowInteropHelper(this).Handle;
        Win32.SetTransitionsDisabled(hwnd, true);
        Win32.ForceForegroundWindow(hwnd);
        Activate();
        Focus();

        UpdateLockoutState();
        if (_configService.HasPassword() && PasswordInput.IsEnabled)
        {
            PasswordInput.Focus();
            Keyboard.Focus(PasswordInput);
        }

        if (_configService.Config.EnableWindowsHello && _configService.Config.AutoTriggerWindowsHello)
        {
            _ = TryWindowsHelloAsync(_sessionId);
        }

        return _pendingTcs.Task;
    }

    public void BringExistingToFront()
    {
        if (_isClosed || !IsVisible)
            return;

        IntPtr hwnd = new WindowInteropHelper(this).Handle;
        Win32.ForceForegroundWindow(hwnd);
        Activate();
        Focus();
        if (_configService.HasPassword() && PasswordInput.IsEnabled)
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

        TitleText.Text = $"{targetTitle} 已锁定";
        SubtitleText.Text = reasonMessage;
        PasswordInput.Clear();
        RecoveryKeyInput.Clear();
        RecoveryPanel.Visibility = Visibility.Collapsed;
        HideError();

        bool enableHello = _configService.Config.EnableWindowsHello;
        bool hasPassword = _configService.HasPassword();

        HelloButton.Visibility = enableHello ? Visibility.Visible : Visibility.Collapsed;
        PasswordDivider.Visibility = (enableHello && hasPassword) ? Visibility.Visible : Visibility.Collapsed;
        PasswordInput.Visibility = hasPassword ? Visibility.Visible : Visibility.Collapsed;
        UnlockPasswordButton.Visibility = hasPassword ? Visibility.Visible : Visibility.Collapsed;
        ForgotPasswordButton.Visibility = (hasPassword && _configService.HasRecoveryKey())
            ? Visibility.Visible
            : Visibility.Collapsed;

        if (!enableHello && !hasPassword)
        {
            ShowError("尚未配置独立密码且未启用 Windows Hello，请在主界面设置密码。");
        }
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
            double h = ActualHeight > 0 ? ActualHeight : 300;

            Left = topLeft.X + (areaW - w) / 2.0;
            Top = topLeft.Y + (areaH - h) / 2.0;
        }
        catch
        {
            Rect area = SystemParameters.WorkArea;
            double w = ActualWidth > 0 ? ActualWidth : Width;
            double h = ActualHeight > 0 ? ActualHeight : 300;
            Left = area.Left + (area.Width - w) / 2.0;
            Top = area.Top + (area.Height - h) / 2.0;
        }
    }

    private async void UnlockWindow_Loaded(object sender, RoutedEventArgs e)
    {
        if (_reusableMode)
            return;

        CenterOnRelevantMonitor(IntPtr.Zero);
        IntPtr hwnd = new WindowInteropHelper(this).Handle;
        Win32.ForceForegroundWindow(hwnd);
        Activate();
        Focus();
        UpdateLockoutState();

        if (_configService.HasPassword() && PasswordInput.IsEnabled)
        {
            PasswordInput.Focus();
            Keyboard.Focus(PasswordInput);
        }

        if (_configService.Config.EnableWindowsHello && _configService.Config.AutoTriggerWindowsHello)
        {
            _sessionId++;
            await TryWindowsHelloAsync(_sessionId);
        }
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
            ShowError($"验证连续错误过多，防暴破冷却中：请等待 {remaining} 秒（或改用 Windows Hello 解锁）");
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
        await TryWindowsHelloAsync(_sessionId);
    }

    private async Task TryWindowsHelloAsync(int sessionSnapshot)
    {
        if (_isVerifyingHello)
            return;

        _isVerifyingHello = true;
        HelloButton.IsEnabled = false;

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

            if (_configService.GetRemainingLockoutSeconds() <= 0)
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
                    ? $"密码错误，请重新输入（再错 {leftBeforeLock} 次将触发防暴破冷却）。"
                    : "密码错误，请重新输入。");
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
                ShowError("应急恢复密钥不正确，请核对后重试。");
                RecoveryKeyInput.Focus();
            }
            return;
        }

        _configService.ResetPasswordFailures();

        // In maintenance/read-only mode (--verify-uninstall / --verify-upgrade), config.dat is locked by the running tray app.
        // Authorize directly without pretending to overwrite the password file.
        if (_configService.IsReadOnlyMode)
        {
            System.Windows.MessageBox.Show(
                this,
                "应急恢复密钥验证通过！本次维护操作已授权放行。\n（如需重置独立密码，请在主程序界面中操作。）",
                "验证通过",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            CompleteSession(true);
            return;
        }

        var resetWindow = new SetPasswordWindow(_configService, _auditLogService, skipOldPasswordVerification: true)
        {
            Owner = this,
            Topmost = true
        };
        if (resetWindow.ShowDialog() == true)
        {
            // Rotate recovery key immediately after use so old key cannot be reused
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
