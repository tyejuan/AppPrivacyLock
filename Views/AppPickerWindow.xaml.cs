using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using AppPrivacyLock.Models;
using AppPrivacyLock.Native;
using AppPrivacyLock.Services;

namespace AppPrivacyLock.Views;

public partial class AppPickerWindow : Window
{
    private readonly ProcessCatalogService _catalogService;
    private List<RunningAppInfo> _allApps = new();

    public List<RunningAppInfo> SelectedApps { get; } = new();

    public AppPickerWindow(ProcessCatalogService catalogService)
    {
        InitializeComponent();
        _catalogService = catalogService;
        SourceInitialized += (_, _) => Win32.EnableDarkTitleBar(new WindowInteropHelper(this).Handle);
        Loaded += (_, _) => LoadApps();
    }

    private void LoadApps()
    {
        _allApps = _catalogService.GetRunningVisibleApps();
        ApplyFilter();
    }

    private void ApplyFilter()
    {
        string keyword = SearchBox.Text.Trim();
        if (string.IsNullOrEmpty(keyword))
        {
            AppsListBox.ItemsSource = _allApps;
            return;
        }

        AppsListBox.ItemsSource = _allApps
            .Where(a =>
                a.DisplayName.Contains(keyword, StringComparison.OrdinalIgnoreCase) ||
                a.ProcessName.Contains(keyword, StringComparison.OrdinalIgnoreCase) ||
                a.WindowTitle.Contains(keyword, StringComparison.OrdinalIgnoreCase))
            .ToList();
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e) => ApplyFilter();

    private void RefreshButton_Click(object sender, RoutedEventArgs e) => LoadApps();

    private void AppsListBox_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        ConfirmSelection();
    }

    private void AddSelectedButton_Click(object sender, RoutedEventArgs e)
    {
        ConfirmSelection();
    }

    private void ConfirmSelection()
    {
        SelectedApps.Clear();
        foreach (var item in AppsListBox.SelectedItems)
        {
            if (item is RunningAppInfo info)
            {
                SelectedApps.Add(info);
            }
        }

        if (SelectedApps.Count == 0)
        {
            System.Windows.MessageBox.Show(this, "请至少选择一个应用。", "提示", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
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
