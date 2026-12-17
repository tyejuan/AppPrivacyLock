using System.ComponentModel;
using System.Windows;
using System.Windows.Interop;
using AppPrivacyLock.Models;
using AppPrivacyLock.Native;

namespace AppPrivacyLock.Views;

public partial class LockOverlayWindow : Window
{
    private readonly bool _reusableMode;
    private bool _allowActualClose;
    private IntPtr _selfHwnd;

    public IntPtr TargetHwnd { get; private set; }
    public ProtectedAppItem AppItem { get; private set; }

    public event Action<ProtectedAppItem, IntPtr>? UnlockRequested;
    public event Action<IntPtr>? MinimizeRequested;

    public LockOverlayWindow(IntPtr targetHwnd, ProtectedAppItem appItem, bool reusableMode = false)
    {
        InitializeComponent();
        _reusableMode = reusableMode;
        TargetHwnd = targetHwnd;
        AppItem = appItem;
        UpdateTitleText(appItem);

        SourceInitialized += (_, _) =>
        {
            _selfHwnd = new WindowInteropHelper(this).Handle;
            Win32.SetTransitionsDisabled(_selfHwnd, true);
            Win32.EnableNativeRoundedBorder(_selfHwnd, 0x00453226);
        };

        Closing += (_, e) =>
        {
            if (_reusableMode && !_allowActualClose)
            {
                e.Cancel = true;
                Hide();
            }
        };
    }

    /// <summary>
    /// 后台预热句柄与 WPF 渲染管线，切到敏感网页时 2ms 内瞬间显现，消除新建窗口的 120-180ms 延时。
    /// </summary>
    public void PreWarm()
    {
        if (!_reusableMode)
            return;

        WindowStartupLocation = WindowStartupLocation.Manual;
        Left = -32000;
        Top = -32000;
        Width = 320;
        Height = 200;
        ShowActivated = false;
        Show();
        Hide();
    }

    public void UpdateTarget(IntPtr targetHwnd, ProtectedAppItem appItem)
    {
        TargetHwnd = targetHwnd;
        AppItem = appItem;
        UpdateTitleText(appItem);
    }

    public void SetCenterCardVisible(bool visible)
    {
        CenterCardPanel.Visibility = visible ? Visibility.Visible : Visibility.Hidden;
    }

    public void ForceCloseReusable()
    {
        _allowActualClose = true;
        try { Close(); } catch { }
    }

    private void UpdateTitleText(ProtectedAppItem appItem)
    {
        // Intentionally minimal: do not display target app/website name on privacy overlay
    }

    internal void SyncPosition(Win32.RECT rect, bool bringAboveTarget, bool forceTopMost = false)
    {
        if (!IsLoaded)
            return;

        if (_selfHwnd == IntPtr.Zero)
        {
            _selfHwnd = new WindowInteropHelper(this).Handle;
        }

        if (_selfHwnd == IntPtr.Zero)
            return;

        bool targetIsTopMost = TargetHwnd != IntPtr.Zero &&
            (Win32.GetWindowLong(TargetHwnd, Win32.GWL_EXSTYLE) & 0x00000008) != 0;
        IntPtr insertAfter = (forceTopMost || targetIsTopMost) ? Win32.HWND_TOPMOST : Win32.HWND_TOP;

        if (!forceTopMost && !bringAboveTarget && TargetHwnd != IntPtr.Zero)
        {
            IntPtr prev = Win32.GetWindow(TargetHwnd, Win32.GW_HWNDPREV);
            if (prev != IntPtr.Zero && prev != _selfHwnd)
            {
                insertAfter = prev;
            }
        }

        if (!forceTopMost && !targetIsTopMost)
        {
            // Ensure temporary curtain topmost flag is cleared when returning to normal overlay state
            int ex = Win32.GetWindowLong(_selfHwnd, Win32.GWL_EXSTYLE);
            if ((ex & 0x00000008) != 0)
            {
                Win32.SetWindowPos(_selfHwnd, Win32.HWND_NOTOPMOST, 0, 0, 0, 0,
                    Win32.SWP_NOMOVE | Win32.SWP_NOSIZE | Win32.SWP_NOACTIVATE);
            }
        }

        Win32.SetWindowPos(
            _selfHwnd,
            insertAfter,
            rect.Left,
            rect.Top,
            Math.Max(120, rect.Width),
            Math.Max(100, rect.Height),
            Win32.SWP_NOACTIVATE | Win32.SWP_SHOWWINDOW);
    }

    private void UnlockButton_Click(object sender, RoutedEventArgs e)
    {
        UnlockRequested?.Invoke(AppItem, TargetHwnd);
    }

    private void MinimizeTargetButton_Click(object sender, RoutedEventArgs e)
    {
        MinimizeRequested?.Invoke(TargetHwnd);
    }
}
