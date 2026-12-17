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
    public ScheduleConfig? SelectedCustomSchedule { get; private set; }

    public AppPolicyWindow(ProtectedAppItem appItem)
    {
        InitializeComponent();
        _appItem = appItem;

        SourceInitialized += (_, _) => Win32.EnableDarkTitleBar(new WindowInteropHelper(this).Handle);

        for (int h = 0; h < 24; h++)
        {
            string s = h.ToString("D2");
            StartHourCombo.Items.Add(s);
            EndHourCombo.Items.Add(s);
        }
        foreach (int m in new[] { 0, 15, 30, 45 })
        {
            string s = m.ToString("D2");
            StartMinCombo.Items.Add(s);
            EndMinCombo.Items.Add(s);
        }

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

        var sched = _appItem.CustomSchedule ?? new ScheduleConfig();
        AppScheduleCheckBox.IsChecked = sched.Enabled;
        AppSchedulePanel.Visibility = sched.Enabled ? Visibility.Visible : Visibility.Collapsed;
        DayMonCheck.IsChecked = sched.IsDayEnabled(DayOfWeek.Monday);
        DayTueCheck.IsChecked = sched.IsDayEnabled(DayOfWeek.Tuesday);
        DayWedCheck.IsChecked = sched.IsDayEnabled(DayOfWeek.Wednesday);
        DayThuCheck.IsChecked = sched.IsDayEnabled(DayOfWeek.Thursday);
        DayFriCheck.IsChecked = sched.IsDayEnabled(DayOfWeek.Friday);
        DaySatCheck.IsChecked = sched.IsDayEnabled(DayOfWeek.Saturday);
        DaySunCheck.IsChecked = sched.IsDayEnabled(DayOfWeek.Sunday);
        StartHourCombo.SelectedIndex = Math.Clamp(sched.StartMinutes / 60, 0, 23);
        StartMinCombo.SelectedIndex = Math.Clamp((sched.StartMinutes % 60) / 15, 0, 3);
        EndHourCombo.SelectedIndex = Math.Clamp(sched.EndMinutes / 60, 0, 23);
        EndMinCombo.SelectedIndex = Math.Clamp((sched.EndMinutes % 60) / 15, 0, 3);
    }

    private void AppScheduleCheckBox_Click(object sender, RoutedEventArgs e)
    {
        AppSchedulePanel.Visibility = AppScheduleCheckBox.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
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
        AppScheduleCheckBox.IsChecked = false;
        AppSchedulePanel.Visibility = Visibility.Collapsed;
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

        if (AppScheduleCheckBox.IsChecked == true)
        {
            var s = new ScheduleConfig
            {
                Enabled = true,
                StartMinutes = Math.Max(0, StartHourCombo.SelectedIndex) * 60 + Math.Max(0, StartMinCombo.SelectedIndex) * 15,
                EndMinutes = Math.Max(0, EndHourCombo.SelectedIndex) * 60 + Math.Max(0, EndMinCombo.SelectedIndex) * 15
            };
            s.SetDayEnabled(DayOfWeek.Monday, DayMonCheck.IsChecked == true);
            s.SetDayEnabled(DayOfWeek.Tuesday, DayTueCheck.IsChecked == true);
            s.SetDayEnabled(DayOfWeek.Wednesday, DayWedCheck.IsChecked == true);
            s.SetDayEnabled(DayOfWeek.Thursday, DayThuCheck.IsChecked == true);
            s.SetDayEnabled(DayOfWeek.Friday, DayFriCheck.IsChecked == true);
            s.SetDayEnabled(DayOfWeek.Saturday, DaySatCheck.IsChecked == true);
            s.SetDayEnabled(DayOfWeek.Sunday, DaySunCheck.IsChecked == true);
            SelectedCustomSchedule = s;
        }
        else
        {
            SelectedCustomSchedule = null;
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
