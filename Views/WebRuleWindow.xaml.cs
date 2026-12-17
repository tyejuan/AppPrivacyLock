using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using AppPrivacyLock.Models;
using AppPrivacyLock.Native;

namespace AppPrivacyLock.Views;

public partial class WebRuleWindow : Window
{
    public WebGuardRule ResultRule { get; private set; }

    public WebRuleWindow(WebGuardRule? existing = null)
    {
        InitializeComponent();
        SourceInitialized += (_, _) =>
        {
            IntPtr hwnd = new WindowInteropHelper(this).Handle;
            Win32.EnableDarkTitleBar(hwnd);
        };

        ResultRule = existing != null
            ? new WebGuardRule
            {
                Id = existing.Id,
                Name = existing.Name,
                Pattern = existing.Pattern,
                Mode = existing.Mode,
                AutoCloseTabOnCancel = existing.AutoCloseTabOnCancel,
                UnlockDurationSeconds = existing.UnlockDurationSeconds,
                IsEnabled = existing.IsEnabled,
                TempAllowUntilUtcTicks = existing.TempAllowUntilUtcTicks
            }
            : new WebGuardRule();

        if (existing != null)
        {
            HeaderTitleText.Text = "编辑网页守卫规则";
            NameBox.Text = existing.Name;
            PatternBox.Text = existing.Pattern;
            PrivacyLockRadio.IsChecked = existing.Mode == WebRuleMode.PrivacyLock;
            HardBlockRadio.IsChecked = existing.Mode == WebRuleMode.HardBlock;
            AutoCloseTabCheckBox.IsChecked = existing.AutoCloseTabOnCancel;
            SelectDuration(existing.UnlockDurationSeconds);
        }
        else
        {
            SelectDuration(300);
        }

        UpdatePrivacyOptionsVisibility();
    }

    private void SelectDuration(int seconds)
    {
        foreach (ComboBoxItem item in UnlockDurationCombo.Items)
        {
            if (int.TryParse(item.Tag?.ToString(), out int v) && v == seconds)
            {
                UnlockDurationCombo.SelectedItem = item;
                return;
            }
        }
        UnlockDurationCombo.SelectedIndex = 2; // 5 min default
    }

    private void ModeRadio_Changed(object sender, RoutedEventArgs e)
    {
        UpdatePrivacyOptionsVisibility();
    }

    private void UpdatePrivacyOptionsVisibility()
    {
        if (PrivacyOptionsPanel == null)
            return;
        PrivacyOptionsPanel.Visibility = PrivacyLockRadio.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
    }

    private void SaveButton_Click(object sender, RoutedEventArgs e)
    {
        string pattern = PatternBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(pattern))
        {
            ErrorText.Text = "请输入需要保护或屏蔽的域名、网址片段或标题关键词。";
            ErrorText.Visibility = Visibility.Visible;
            PatternBox.Focus();
            return;
        }

        string name = NameBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(name))
        {
            name = pattern;
        }

        int duration = 300;
        if (UnlockDurationCombo.SelectedItem is ComboBoxItem item &&
            int.TryParse(item.Tag?.ToString(), out int parsed))
        {
            duration = parsed;
        }

        ResultRule.Name = name;
        ResultRule.Pattern = pattern;
        ResultRule.Mode = HardBlockRadio.IsChecked == true ? WebRuleMode.HardBlock : WebRuleMode.PrivacyLock;
        ResultRule.AutoCloseTabOnCancel = AutoCloseTabCheckBox.IsChecked == true;
        ResultRule.UnlockDurationSeconds = duration;

        DialogResult = true;
        Close();
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
