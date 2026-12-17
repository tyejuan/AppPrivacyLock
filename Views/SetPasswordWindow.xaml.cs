using System.Windows;
using System.Windows.Input;
using System.Windows.Interop;
using AppPrivacyLock.Native;
using AppPrivacyLock.Services;

namespace AppPrivacyLock.Views;

public partial class SetPasswordWindow : Window
{
    private readonly ConfigService _configService;
    private readonly AuditLogService? _auditLogService;
    private readonly bool _requireOldPassword;

    public SetPasswordWindow(
        ConfigService configService,
        AuditLogService? auditLogService = null,
        bool skipOldPasswordVerification = false)
    {
        InitializeComponent();
        _configService = configService;
        _auditLogService = auditLogService;
        _requireOldPassword = !skipOldPasswordVerification && _configService.HasPassword();

        SourceInitialized += (_, _) => Win32.EnableDarkTitleBar(new WindowInteropHelper(this).Handle);
        OldPasswordPanel.Visibility = _requireOldPassword ? Visibility.Visible : Visibility.Collapsed;
        HeaderText.Text = skipOldPasswordVerification
            ? "通过恢复密钥重置密码"
            : (_requireOldPassword ? "修改独立解锁密码" : "设置独立解锁密码");

        Loaded += (_, _) =>
        {
            if (_requireOldPassword)
            {
                OldPasswordBox.Focus();
            }
            else
            {
                NewPasswordBox.Focus();
            }
        };

        OldPasswordBox.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter) NewPasswordBox.Focus();
        };
        NewPasswordBox.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter) ConfirmPasswordBox.Focus();
        };
        ConfirmPasswordBox.KeyDown += (_, e) =>
        {
            if (e.Key == Key.Enter) SaveButton_Click(this, new RoutedEventArgs());
        };
        KeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape)
            {
                DialogResult = false;
                Close();
            }
        };
    }

    private void SaveButton_Click(object sender, RoutedEventArgs e)
    {
        ErrorText.Visibility = Visibility.Collapsed;

        if (_requireOldPassword)
        {
            int lockoutSec = _configService.GetRemainingLockoutSeconds();
            if (lockoutSec > 0)
            {
                ShowError($"密码连续错误过多，防暴破冷却中：请等待 {lockoutSec} 秒后再试。");
                return;
            }

            if (!_configService.VerifyPassword(OldPasswordBox.Password))
            {
                int triggered = _configService.RecordPasswordFailure();
                int fails = _configService.Config.FailedPasswordAttempts;
                OldPasswordBox.Clear();
                OldPasswordBox.Focus();

                if (triggered > 0)
                {
                    _auditLogService?.Record(
                        AuditLevel.Alert,
                        "防暴破告警",
                        $"修改密码时连续输错当前密码 {fails} 次，已触发 {triggered} 秒冷却");
                    ShowError($"当前密码连续输错过多，已触发防暴破冷却 {triggered} 秒。");
                }
                else
                {
                    _auditLogService?.Record(
                        AuditLevel.Warn,
                        "密码错误",
                        $"修改密码时输入了错误的当前密码（当前连续失败 {fails} 次）");
                    ShowError("当前密码不正确。");
                }
                return;
            }
        }

        string newPwd = NewPasswordBox.Password;
        if (newPwd.Length < 4)
        {
            ShowError("新密码长度不能少于 4 位。");
            NewPasswordBox.Focus();
            return;
        }

        if (newPwd != ConfirmPasswordBox.Password)
        {
            ShowError("两次输入的新密码不一致。");
            ConfirmPasswordBox.Clear();
            ConfirmPasswordBox.Focus();
            return;
        }

        _configService.SetPassword(newPwd);
        _auditLogService?.Record(AuditLevel.Info, "安全配置", _requireOldPassword ? "已成功修改独立解锁密码" : "已设置/重置独立解锁密码");
        DialogResult = true;
        Close();
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }

    private void ShowError(string msg)
    {
        ErrorText.Text = msg;
        ErrorText.Visibility = Visibility.Visible;
    }
}
