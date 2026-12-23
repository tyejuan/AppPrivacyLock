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

    internal void SetUnlockActionLabel(string label) => UnlockActionLabel.Text = label;

    internal void SetRecoveryMessage(string? message)
    {
        RecoveryStatusText.Text = message;
        RecoveryStatusText.Visibility = message == null ? Visibility.Collapsed : Visibility.Visible;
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

    internal bool SyncPosition(Win32.RECT rect, bool forceTopMost = false)
    {
        if (!IsVisible)
            return false;

        if (_selfHwnd == IntPtr.Zero)
        {
            _selfHwnd = new WindowInteropHelper(this).Handle;
        }

        if (_selfHwnd == IntPtr.Zero)
            return false;

        int targetW = Math.Max(120, rect.Width);
        int targetH = Math.Max(100, rect.Height);
        bool targetIsTopMost = TargetHwnd != IntPtr.Zero &&
            (Win32.GetWindowLong(TargetHwnd, Win32.GWL_EXSTYLE) & 0x00000008) != 0;

        uint dpi = TargetHwnd != IntPtr.Zero ? Win32.GetDpiForWindow(TargetHwnd) : 96;
        double scale = (dpi == 0 ? 96 : dpi) / 96.0;
        double logicalW = Math.Ceiling(targetW / scale);
        double logicalH = Math.Ceiling(targetH / scale);
        if (Math.Abs(Width - logicalW) > 0.5 || Math.Abs(Height - logicalH) > 0.5)
        {
            Width = logicalW;
            Height = logicalH;
            UpdateLayout();
        }

        bool wantTopMost = forceTopMost || targetIsTopMost;
        bool selfIsTopMost = (Win32.GetWindowLong(_selfHwnd, Win32.GWL_EXSTYLE) & 0x00000008) != 0;

        // When dropping from temporary HWND_TOPMOST curtain back to normal relative Z-order,
        // explicitly clear WS_EX_TOPMOST first because passing a non-topmost HWND to SetWindowPos
        // on a topmost window does not reliably demote it on Windows.
        if (!wantTopMost && selfIsTopMost)
        {
            Win32.SetWindowPos(
                _selfHwnd,
                Win32.HWND_NOTOPMOST,
                0,
                0,
                0,
                0,
                Win32.SWP_NOMOVE | Win32.SWP_NOSIZE | Win32.SWP_NOACTIVATE);
        }

        // hWndInsertAfter is the window that precedes the cover in Z order.
        var previous = TargetHwnd != IntPtr.Zero ? Win32.GetWindow(TargetHwnd, Win32.GW_HWNDPREV) : IntPtr.Zero;
        if (previous == _selfHwnd) previous = Win32.GetWindow(previous, Win32.GW_HWNDPREV);
        bool previousIsTopMost = previous != IntPtr.Zero &&
            (Win32.GetWindowLong(previous, Win32.GWL_EXSTYLE) & 8) != 0;
        IntPtr insertAfter = wantTopMost ? Win32.HWND_TOPMOST :
            previous == IntPtr.Zero || previousIsTopMost ? Win32.HWND_NOTOPMOST : previous;

        const uint flags = Win32.SWP_NOACTIVATE | Win32.SWP_SHOWWINDOW;
        bool positioned = Win32.SetWindowPos(_selfHwnd, insertAfter, rect.Left, rect.Top, targetW, targetH, flags);

        // Fallback if 'previous' was an elevated/UIPI/transient window or failed to keep us above target
        if ((!positioned || !IsAboveTarget()) && !wantTopMost && insertAfter != Win32.HWND_NOTOPMOST)
        {
            positioned = Win32.SetWindowPos(_selfHwnd, Win32.HWND_NOTOPMOST, rect.Left, rect.Top, targetW, targetH, flags);
        }
        if ((!positioned || !IsAboveTarget()) && !wantTopMost)
        {
            positioned = Win32.SetWindowPos(_selfHwnd, Win32.HWND_TOPMOST, rect.Left, rect.Top, targetW, targetH, flags);
        }

        if (!positioned || !Win32.IsWindowVisible(_selfHwnd) || !IsAboveTarget() ||
            !Win32.GetWindowRect(_selfHwnd, out var actual))
            return false;

        // Allow +/-2px tolerance for fractional Per-Monitor DPI rounding (125%/150%/175%)
        const int dpiTolerancePx = 2;
        return actual.Left <= rect.Left + dpiTolerancePx &&
            actual.Top <= rect.Top + dpiTolerancePx &&
            actual.Right >= rect.Right - dpiTolerancePx &&
            actual.Bottom >= rect.Bottom - dpiTolerancePx;
    }

    private bool IsAboveTarget()
    {
        var window = Win32.GetWindow(TargetHwnd, Win32.GW_HWNDPREV);
        for (int i = 0; i < 1024 && window != IntPtr.Zero; i++)
        {
            if (window == _selfHwnd) return true;
            window = Win32.GetWindow(window, Win32.GW_HWNDPREV);
        }
        return false;
    }

    private void UnlockButton_Click(object sender, RoutedEventArgs e)
    {
        UnlockRequested?.Invoke(AppItem, TargetHwnd);
    }

    private void MinimizeTargetButton_Click(object sender, RoutedEventArgs e)
    {
        MinimizeRequested?.Invoke(TargetHwnd);
    }

    internal event Action<IntPtr>? CloseTabRequested;

    internal void SetCloseTabVisible(bool visible) =>
        CloseTabButton.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;

    private void CloseTabButton_Click(object sender, RoutedEventArgs e) => CloseTabRequested?.Invoke(TargetHwnd);
}
