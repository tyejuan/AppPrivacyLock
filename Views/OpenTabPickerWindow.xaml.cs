using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using AppPrivacyLock.Models;
using AppPrivacyLock.Native;
using AppPrivacyLock.Services;

namespace AppPrivacyLock.Views;

public partial class OpenTabPickerWindow : Window
{
    private List<OpenBrowserTabInfo> _allTabs = new();
    public List<WebGuardRule> CreatedRules { get; } = new();
    public Dictionary<string, string> SourceTitlesByRuleId { get; } = new(StringComparer.OrdinalIgnoreCase);

    public OpenTabPickerWindow()
    {
        InitializeComponent();
        SourceInitialized += (_, _) => Win32.EnableDarkTitleBar(new WindowInteropHelper(this).Handle);
        Loaded += async (_, _) => await LoadOpenTabsAsync();
    }

    private async Task LoadOpenTabsAsync()
    {
        TabsListView.Visibility = Visibility.Collapsed;
        StatusHintText.Visibility = Visibility.Visible;
        StatusHintText.Text = "正在扫描已打开的浏览器标签页...";

        _allTabs = await WebGuardService.EnumerateOpenBrowserTabsAsync();
        ApplyFilter();
    }

    private void ApplyFilter()
    {
        string q = SearchBox.Text.Trim();
        var filtered = string.IsNullOrWhiteSpace(q)
            ? _allTabs
            : _allTabs.Where(t =>
                t.Title.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                t.Url.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                t.SuggestedPattern.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                t.BrowserDisplayName.Contains(q, StringComparison.OrdinalIgnoreCase)).ToList();

        TabsListView.ItemsSource = filtered;
        if (filtered.Count == 0)
        {
            TabsListView.Visibility = Visibility.Collapsed;
            StatusHintText.Visibility = Visibility.Visible;
            StatusHintText.Text = _allTabs.Count == 0
                ? "未检测到已打开的浏览器网页。\n请先在 Chrome / Edge / Firefox 中打开需要保护的网页，再点击右上角「刷新」。"
                : "没有匹配当前搜索关键词的已打开网页。";
        }
        else
        {
            StatusHintText.Visibility = Visibility.Collapsed;
            TabsListView.Visibility = Visibility.Visible;
        }
    }

    private async void RefreshButton_Click(object sender, RoutedEventArgs e)
    {
        await LoadOpenTabsAsync();
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        ApplyFilter();
    }

    private void AddSelectedButton_Click(object sender, RoutedEventArgs e)
    {
        var selected = _allTabs.Where(t => t.IsSelected).ToList();
        if (selected.Count == 0)
        {
            if (TabsListView.SelectedItem is OpenBrowserTabInfo single)
            {
                selected.Add(single);
            }
        }

        if (selected.Count == 0)
        {
            System.Windows.MessageBox.Show(this, "请先勾选至少一个已打开的网页。", "提示", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        string? modeTag = (ModeCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString();
        WebRuleMode mode = modeTag switch
        {
            "direct" => WebRuleMode.DirectIntercept,
            "hard" => WebRuleMode.HardBlock,
            "monitor" => WebRuleMode.MonitorAlertOnly,
            _ => WebRuleMode.PrivacyLock
        };

        bool relockOnLeave = RelockOnLeaveCheckBox.IsChecked == true;
        CreatedRules.Clear();
        SourceTitlesByRuleId.Clear();

        foreach (var tab in selected)
        {
            if (string.IsNullOrWhiteSpace(tab.SuggestedPattern))
                continue;

            var rule = new WebGuardRule
            {
                Name = tab.SuggestedName,
                Pattern = tab.SuggestedPattern,
                Mode = mode,
                InterceptAction = mode == WebRuleMode.DirectIntercept
                    ? WebInterceptAction.RedirectToUrl
                    : WebInterceptAction.CloseTab,
                RedirectUrl = "about:blank",
                UnlockDurationSeconds = 300,
                RelockOnTabLeave = relockOnLeave,
                IsEnabled = true
            };
            CreatedRules.Add(rule);
            if (!string.IsNullOrWhiteSpace(tab.Title))
            {
                SourceTitlesByRuleId[rule.Id] = tab.Title;
            }
        }

        DialogResult = CreatedRules.Count > 0;
        Close();
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
