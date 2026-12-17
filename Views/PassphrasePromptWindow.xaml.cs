using System.Windows;
using System.Windows.Input;
using System.Windows.Interop;
using AppPrivacyLock.Native;

namespace AppPrivacyLock.Views;

public partial class PassphrasePromptWindow : Window
{
    private readonly bool _requireConfirmation;
    public string Passphrase { get; private set; } = string.Empty;

    public PassphrasePromptWindow(string title, string subtitle, bool requireConfirmation)
    {
        InitializeComponent();
        _requireConfirmation = requireConfirmation;

        Title = title;
        TitleText.Text = title;
        SubtitleText.Text = subtitle;
        ConfirmPanel.Visibility = requireConfirmation ? Visibility.Visible : Visibility.Collapsed;

        SourceInitialized += (_, _) =>
        {
            IntPtr hwnd = new WindowInteropHelper(this).Handle;
            Win32.EnableDarkTitleBar(hwnd);
        };
        Loaded += (_, _) => PassBox.Focus();
    }

    private void Input_KeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            TryAccept();
        }
    }

    private void ConfirmButton_Click(object sender, RoutedEventArgs e)
    {
        TryAccept();
    }

    private void TryAccept()
    {
        string pass = PassBox.Password;
        if (string.IsNullOrWhiteSpace(pass) || (_requireConfirmation && pass.Length < 4))
        {
            ErrorText.Text = _requireConfirmation ? "加密口令至少需要 4 位字符。" : "请输入加密口令。";
            ErrorText.Visibility = Visibility.Visible;
            return;
        }

        if (_requireConfirmation && pass != ConfirmBox.Password)
        {
            ErrorText.Text = "两次输入的口令不一致，请重新输入。";
            ErrorText.Visibility = Visibility.Visible;
            return;
        }

        Passphrase = pass;
        DialogResult = true;
        Close();
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
