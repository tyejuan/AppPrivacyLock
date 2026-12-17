using System.Windows;
using System.Windows.Interop;
using AppPrivacyLock.Native;

namespace AppPrivacyLock.Views;

public partial class RecoveryKeyWindow : Window
{
    private readonly string _recoveryKey;

    public RecoveryKeyWindow(string recoveryKey)
    {
        InitializeComponent();
        _recoveryKey = recoveryKey;
        RecoveryKeyBox.Text = recoveryKey;
        SourceInitialized += (_, _) => Win32.EnableDarkTitleBar(new WindowInteropHelper(this).Handle);
    }

    private void CopyButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            System.Windows.Clipboard.SetText(_recoveryKey);
            CopyButton.Content = "已复制到剪贴板";
        }
        catch
        {
            CopyButton.Content = "复制失败，请手动选中复制";
        }
    }

    private void DoneButton_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = true;
        Close();
    }
}
