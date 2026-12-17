using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using AppPrivacyLock.Models;
using AppPrivacyLock.Native;

namespace AppPrivacyLock.Views;

public partial class AppPolicyWindow : Window
{
    private readonly ProtectedAppItem _appItem;

    public LockMode? SelectedLockMode { get; private set; }
    public int? SelectedAutoRelockSeconds { get; private set; }
    public bool? SelectedRelockOnMinimize { get; private set; }

    public AppPolicyWindow(ProtectedAppItem appItem)
    {
        InitializeComponent();
        _appItem = appItem;

        SourceInitialized += (_, _) => Win32.EnableDarkTitleBar(new WindowInteropHelper(this).Handle);

        AppNameText.Text = appItem.DisplayName;
        ProcessNameText.Text = $"{appItem.ProcessName}.exe";
        InitialLetterText.Text = appItem.InitialLetter;
        AppIconImage.Source = appItem.AppIcon;

        LoadCurrentPolicy();

        KeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape)
            {
                DialogResult = false;
                Close();
            }
        };
    }

    private void LoadCurrentPolicy()
    {
        string modeTag = _appItem.CustomLockMode switch
        {
            LockMode.MinimizeIntercept => "minimize",
            LockMode.BlurOverlay => "overlay",
            _ => "follow"
        };
        SelectByTag(LockModeCombo, modeTag);

        string timeoutTag = _appItem.CustomAutoRelockSeconds.HasValue
            ? _appItem.CustomAutoRelockSeconds.Value.ToString()
            : "follow";
        SelectByTag(RelockTimeoutCombo, timeoutTag);

        string minTag = _appItem.CustomRelockOnMinimize switch
        {
            true => "true",
            false => "false",
            _ => "follow"
        };
        SelectByTag(RelockMinimizeCombo, minTag);
    }

    private static void SelectByTag(System.Windows.Controls.ComboBox combo, string tag)
    {
        foreach (ComboBoxItem item in combo.Items)
        {
            if (string.Equals(item.Tag?.ToString(), tag, StringComparison.OrdinalIgnoreCase))
            {
                combo.SelectedItem = item;
                return;
            }
        }
        combo.SelectedIndex = 0;
    }

    private void ResetGlobalButton_Click(object sender, RoutedEventArgs e)
    {
        LockModeCombo.SelectedIndex = 0;
        RelockTimeoutCombo.SelectedIndex = 0;
        RelockMinimizeCombo.SelectedIndex = 0;
    }

    private void SaveButton_Click(object sender, RoutedEventArgs e)
    {
        string? modeTag = (LockModeCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString();
        SelectedLockMode = modeTag switch
        {
            "minimize" => LockMode.MinimizeIntercept,
            "overlay" => LockMode.BlurOverlay,
            _ => null
        };

        string? timeoutTag = (RelockTimeoutCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString();
        SelectedAutoRelockSeconds = int.TryParse(timeoutTag, out int sec) ? sec : null;

        string? minTag = (RelockMinimizeCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString();
        SelectedRelockOnMinimize = minTag switch
        {
            "true" => true,
            "false" => false,
            _ => null
        };

        DialogResult = true;
        Close();
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
