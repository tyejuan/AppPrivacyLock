using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using AppPrivacyLock.Models;
using AppPrivacyLock.Native;

namespace AppPrivacyLock.Views;

public partial class TitleLockRuleWindow : Window
{
    public TitleLockRule ResultRule { get; private set; }

    public TitleLockRuleWindow(TitleLockRule? existing = null)
    {
        InitializeComponent();
        SourceInitialized += (_, _) =>
        {
            IntPtr hwnd = new WindowInteropHelper(this).Handle;
            Win32.EnableDarkTitleBar(hwnd);
        };

        ResultRule = existing != null
            ? new TitleLockRule
            {
                Id = existing.Id,
                Name = existing.Name,
                TitleKeyword = existing.TitleKeyword,
                ProcessFilter = existing.ProcessFilter,
                LockMode = existing.LockMode,
                AutoRelockSeconds = existing.AutoRelockSeconds,
                IsEnabled = existing.IsEnabled
            }
            : new TitleLockRule();

        NameBox.Text = ResultRule.Name;
        KeywordBox.Text = ResultRule.TitleKeyword;
        ProcessFilterBox.Text = ResultRule.ProcessFilter;
        ModeCombo.SelectedIndex = ResultRule.LockMode == LockMode.MinimizeIntercept ? 1 : 0;

        TimeoutCombo.SelectedIndex = 2;
        foreach (ComboBoxItem item in TimeoutCombo.Items)
        {
            if (int.TryParse(item.Tag?.ToString(), out int v) && v == ResultRule.AutoRelockSeconds)
            {
                TimeoutCombo.SelectedItem = item;
                break;
            }
        }
    }

    private void SaveButton_Click(object sender, RoutedEventArgs e)
    {
        string keyword = KeywordBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(keyword))
        {
            ErrorText.Text = "请输入需要匹配的窗口标题关键词。";
            ErrorText.Visibility = Visibility.Visible;
            KeywordBox.Focus();
            return;
        }

        string proc = ProcessFilterBox.Text.Trim();
        if (proc.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            proc = proc[..^4];
        }

        ResultRule.Name = string.IsNullOrWhiteSpace(NameBox.Text) ? keyword : NameBox.Text.Trim();
        ResultRule.TitleKeyword = keyword;
        ResultRule.ProcessFilter = proc;
        ResultRule.LockMode = (ModeCombo.SelectedItem is ComboBoxItem m && m.Tag?.ToString() == "0")
            ? LockMode.MinimizeIntercept
            : LockMode.BlurOverlay;

        if (TimeoutCombo.SelectedItem is ComboBoxItem t && int.TryParse(t.Tag?.ToString(), out int sec))
        {
            ResultRule.AutoRelockSeconds = sec;
        }

        DialogResult = true;
        Close();
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
