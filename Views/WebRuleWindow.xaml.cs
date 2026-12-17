using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using AppPrivacyLock.Models;
using AppPrivacyLock.Native;
using AppPrivacyLock.Services;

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

        InitScheduleCombos();

        ResultRule = existing != null
            ? new WebGuardRule
            {
                Id = existing.Id,
                Name = existing.Name,
                Pattern = existing.Pattern,
                Mode = existing.Mode,
                InterceptAction = existing.InterceptAction,
                RedirectUrl = existing.RedirectUrl,
                UnlockDurationSeconds = existing.UnlockDurationSeconds,
                RelockOnTabLeave = existing.RelockOnTabLeave,
                IsEnabled = existing.IsEnabled,
                TempAllowUntilUtcTicks = existing.TempAllowUntilUtcTicks,
                CustomSchedule = existing.CustomSchedule != null
                    ? new ScheduleConfig
                    {
                        Enabled = existing.CustomSchedule.Enabled,
                        DaysOfWeekMask = existing.CustomSchedule.DaysOfWeekMask,
                        StartMinutes = existing.CustomSchedule.StartMinutes,
                        EndMinutes = existing.CustomSchedule.EndMinutes
                    }
                    : null
            }
            : new WebGuardRule();

        if (existing != null)
        {
            HeaderTitleText.Text = "编辑网页守卫规则";
            NameBox.Text = existing.Name;
            PatternBox.Text = existing.Pattern;
            PrivacyLockRadio.IsChecked = existing.Mode == WebRuleMode.PrivacyLock;
            DirectInterceptRadio.IsChecked = existing.Mode == WebRuleMode.DirectIntercept;
            HardBlockRadio.IsChecked = existing.Mode == WebRuleMode.HardBlock;
            MonitorOnlyRadio.IsChecked = existing.Mode == WebRuleMode.MonitorAlertOnly;
            RedirectUrlBox.Text = string.IsNullOrWhiteSpace(existing.RedirectUrl) ? "about:blank" : existing.RedirectUrl;
            RelockOnTabLeaveCheckBox.IsChecked = existing.RelockOnTabLeave;
            SelectAction(existing.InterceptAction);
            SelectDuration(existing.UnlockDurationSeconds);
            LoadSchedule(existing.CustomSchedule);
        }
        else
        {
            SelectAction(WebInterceptAction.CloseTab);
            SelectDuration(300);
            LoadSchedule(null);
        }

        UpdatePanelVisibility();
    }

    private void InitScheduleCombos()
    {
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
    }

    private void LoadSchedule(ScheduleConfig? sched)
    {
        var s = sched ?? new ScheduleConfig();
        CustomScheduleCheckBox.IsChecked = s.Enabled;
        CustomSchedulePanel.Visibility = s.Enabled ? Visibility.Visible : Visibility.Collapsed;
        DayMonCheck.IsChecked = s.IsDayEnabled(DayOfWeek.Monday);
        DayTueCheck.IsChecked = s.IsDayEnabled(DayOfWeek.Tuesday);
        DayWedCheck.IsChecked = s.IsDayEnabled(DayOfWeek.Wednesday);
        DayThuCheck.IsChecked = s.IsDayEnabled(DayOfWeek.Thursday);
        DayFriCheck.IsChecked = s.IsDayEnabled(DayOfWeek.Friday);
        DaySatCheck.IsChecked = s.IsDayEnabled(DayOfWeek.Saturday);
        DaySunCheck.IsChecked = s.IsDayEnabled(DayOfWeek.Sunday);
        StartHourCombo.SelectedIndex = Math.Clamp(s.StartMinutes / 60, 0, 23);
        StartMinCombo.SelectedIndex = Math.Clamp((s.StartMinutes % 60) / 15, 0, 3);
        EndHourCombo.SelectedIndex = Math.Clamp(s.EndMinutes / 60, 0, 23);
        EndMinCombo.SelectedIndex = Math.Clamp((s.EndMinutes % 60) / 15, 0, 3);
    }

    private void SelectAction(WebInterceptAction action)
    {
        string tag = action switch
        {
            WebInterceptAction.RedirectToUrl => "redirect",
            WebInterceptAction.KeepOverlay => "overlay",
            _ => "close"
        };
        foreach (ComboBoxItem item in InterceptActionCombo.Items)
        {
            if (item.Tag?.ToString() == tag)
            {
                InterceptActionCombo.SelectedItem = item;
                return;
            }
        }
        InterceptActionCombo.SelectedIndex = 1;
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
        UnlockDurationCombo.SelectedIndex = 2;
    }

    private void ModeRadio_Changed(object sender, RoutedEventArgs e)
    {
        UpdatePanelVisibility();
    }

    private void InterceptActionCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        UpdatePanelVisibility();
    }

    private void CustomScheduleCheckBox_Click(object sender, RoutedEventArgs e)
    {
        CustomSchedulePanel.Visibility = CustomScheduleCheckBox.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
    }

    private void UpdatePanelVisibility()
    {
        if (ActionCardPanel == null || PrivacySubOptionsPanel == null || RedirectUrlPanel == null)
            return;

        bool isPrivacy = PrivacyLockRadio.IsChecked == true;
        bool isDirect = DirectInterceptRadio.IsChecked == true;

        ActionCardPanel.Visibility = (isPrivacy || isDirect) ? Visibility.Visible : Visibility.Collapsed;
        PrivacySubOptionsPanel.Visibility = isPrivacy ? Visibility.Visible : Visibility.Collapsed;
        ActionLabelText.Text = isDirect ? "命中回车访问时执行动作" : "取消验证后执行动作";

        bool isRedirect = (InterceptActionCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString() == "redirect";
        RedirectUrlPanel.Visibility = (isPrivacy || isDirect) && isRedirect ? Visibility.Visible : Visibility.Collapsed;
    }

    private void SaveButton_Click(object sender, RoutedEventArgs e)
    {
        string pattern = PatternBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(pattern))
        {
            ShowError("请输入需要保护、拦截或监控的域名、网址片段或标题关键词。");
            PatternBox.Focus();
            return;
        }

        WebRuleMode mode = WebRuleMode.PrivacyLock;
        if (DirectInterceptRadio.IsChecked == true) mode = WebRuleMode.DirectIntercept;
        else if (HardBlockRadio.IsChecked == true) mode = WebRuleMode.HardBlock;
        else if (MonitorOnlyRadio.IsChecked == true) mode = WebRuleMode.MonitorAlertOnly;

        string? actionTag = (InterceptActionCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString();
        WebInterceptAction action = actionTag switch
        {
            "redirect" => WebInterceptAction.RedirectToUrl,
            "overlay" => WebInterceptAction.KeepOverlay,
            _ => WebInterceptAction.CloseTab
        };

        string redirectUrl = RedirectUrlBox.Text.Trim();
        if ((mode == WebRuleMode.PrivacyLock || mode == WebRuleMode.DirectIntercept) &&
            action == WebInterceptAction.RedirectToUrl)
        {
            if (string.IsNullOrWhiteSpace(redirectUrl))
            {
                redirectUrl = "about:blank";
            }
            else if (WebGuardService.DoesRedirectConflictWithPattern(redirectUrl, pattern))
            {
                ShowError("重定向目标网址不能再次命中本规则的匹配关键词，否则会引发死循环。请更换其他目标网址。");
                RedirectUrlBox.Focus();
                return;
            }
            redirectUrl = Win32.NormalizeRedirectUrl(redirectUrl);
        }

        int duration = 300;
        if (UnlockDurationCombo.SelectedItem is ComboBoxItem item &&
            int.TryParse(item.Tag?.ToString(), out int parsed))
        {
            duration = parsed;
        }

        ScheduleConfig? customSched = null;
        if (CustomScheduleCheckBox.IsChecked == true)
        {
            customSched = new ScheduleConfig
            {
                Enabled = true,
                StartMinutes = Math.Max(0, StartHourCombo.SelectedIndex) * 60 + Math.Max(0, StartMinCombo.SelectedIndex) * 15,
                EndMinutes = Math.Max(0, EndHourCombo.SelectedIndex) * 60 + Math.Max(0, EndMinCombo.SelectedIndex) * 15
            };
            customSched.SetDayEnabled(DayOfWeek.Monday, DayMonCheck.IsChecked == true);
            customSched.SetDayEnabled(DayOfWeek.Tuesday, DayTueCheck.IsChecked == true);
            customSched.SetDayEnabled(DayOfWeek.Wednesday, DayWedCheck.IsChecked == true);
            customSched.SetDayEnabled(DayOfWeek.Thursday, DayThuCheck.IsChecked == true);
            customSched.SetDayEnabled(DayOfWeek.Friday, DayFriCheck.IsChecked == true);
            customSched.SetDayEnabled(DayOfWeek.Saturday, DaySatCheck.IsChecked == true);
            customSched.SetDayEnabled(DayOfWeek.Sunday, DaySunCheck.IsChecked == true);
        }

        ResultRule.Name = string.IsNullOrWhiteSpace(NameBox.Text) ? pattern : NameBox.Text.Trim();
        ResultRule.Pattern = pattern;
        ResultRule.Mode = mode;
        ResultRule.InterceptAction = action;
        ResultRule.RedirectUrl = string.IsNullOrWhiteSpace(redirectUrl) ? "about:blank" : redirectUrl;
        ResultRule.UnlockDurationSeconds = duration;
        ResultRule.RelockOnTabLeave = RelockOnTabLeaveCheckBox.IsChecked == true;
        ResultRule.CustomSchedule = customSched;

        DialogResult = true;
        Close();
    }

    private void ShowError(string msg)
    {
        ErrorText.Text = msg;
        ErrorText.Visibility = Visibility.Visible;
    }

    private void CancelButton_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
