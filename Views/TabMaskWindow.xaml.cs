using System.Windows;
using System.Windows.Interop;
using AppPrivacyLock.Native;

namespace AppPrivacyLock.Views;

/// <summary>
/// 免插件后台敏感标签页标题遮罩条（方案 1）：
/// - 必须同时启用 AllowsTransparency="True" + WS_EX_LAYERED + WS_EX_TRANSPARENT + WM_NCHITTEST(HTTRANSPARENT)
///   才能在 Windows DWM 下实现 100% 鼠标穿透（点击标签可直接切换，圆角外无黑边）；
/// - 使用相对目标浏览器窗口的 Z 序（非全系统 HWND_TOPMOST），绝不压盖右键菜单、扩展弹窗与 Alt+Tab。
/// </summary>
public partial class TabMaskWindow : Window
{
    private const int WM_NCHITTEST = 0x0084;
    private static readonly IntPtr HTTRANSPARENT = new(-1);

    private IntPtr _selfHwnd;
    private HwndSource? _hwndSource;
    private bool _allowClose;

    public TabMaskWindow()
    {
        InitializeComponent();
        SourceInitialized += (_, _) => ApplyClickThroughStyles();
        Closing += (_, e) =>
        {
            if (!_allowClose)
            {
                e.Cancel = true;
                Hide();
            }
        };
    }

    public void PreWarm()
    {
        WindowStartupLocation = WindowStartupLocation.Manual;
        Left = -32000;
        Top = -32000;
        Width = 120;
        Height = 26;
        ShowActivated = false;
        Show();
        ApplyClickThroughStyles();
        Hide();
    }

    private void ApplyClickThroughStyles()
    {
        _selfHwnd = new WindowInteropHelper(this).Handle;
        if (_selfHwnd == IntPtr.Zero)
            return;

        int ex = Win32.GetWindowLong(_selfHwnd, Win32.GWL_EXSTYLE);
        Win32.SetWindowLong(
            _selfHwnd,
            Win32.GWL_EXSTYLE,
            ex | Win32.WS_EX_LAYERED | Win32.WS_EX_TRANSPARENT | Win32.WS_EX_NOACTIVATE | Win32.WS_EX_TOOLWINDOW);
        Win32.SetTransitionsDisabled(_selfHwnd, true);

        if (_hwndSource == null)
        {
            _hwndSource = HwndSource.FromHwnd(_selfHwnd);
            _hwndSource?.AddHook(WndProc);
        }
    }

    private static IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg == WM_NCHITTEST)
        {
            handled = true;
            return HTTRANSPARENT;
        }
        return IntPtr.Zero;
    }

    public void ShowAtPixelRect(IntPtr targetBrowserHwnd, int leftPx, int topPx, int widthPx, int heightPx)
    {
        int safeW = Math.Max(36, widthPx);
        int safeH = Math.Max(20, heightPx);

        // Sync WPF logical DIP size so Border/content matches exact physical rect across all DPIs
        var source = PresentationSource.FromVisual(this);
        if (source?.CompositionTarget != null)
        {
            var m = source.CompositionTarget.TransformFromDevice;
            var tl = m.Transform(new System.Windows.Point(leftPx, topPx));
            var br = m.Transform(new System.Windows.Point(leftPx + safeW, topPx + safeH));
            Left = tl.X;
            Top = tl.Y;
            Width = Math.Max(30, br.X - tl.X);
            Height = Math.Max(18, br.Y - tl.Y);
        }

        if (!IsVisible)
        {
            Show();
        }
        if (_selfHwnd == IntPtr.Zero)
        {
            ApplyClickThroughStyles();
        }
        if (_selfHwnd == IntPtr.Zero)
            return;

        // Place strictly right above targetBrowserHwnd (NOT global HWND_TOPMOST) so browser menus/popups stay above mask
        bool targetIsTopMost = targetBrowserHwnd != IntPtr.Zero &&
            (Win32.GetWindowLong(targetBrowserHwnd, Win32.GWL_EXSTYLE) & 0x00000008) != 0;

        IntPtr insertAfter = targetIsTopMost ? Win32.HWND_TOPMOST : Win32.HWND_TOP;
        if (!targetIsTopMost && targetBrowserHwnd != IntPtr.Zero)
        {
            IntPtr prev = Win32.GetWindow(targetBrowserHwnd, Win32.GW_HWNDPREV);
            if (prev != IntPtr.Zero && prev != _selfHwnd)
            {
                // Avoid placing behind another sibling TabMaskWindow or browser popup if prev is valid
                insertAfter = prev;
            }
        }

        Win32.SetWindowPos(
            _selfHwnd,
            insertAfter,
            leftPx,
            topPx,
            safeW,
            safeH,
            Win32.SWP_NOACTIVATE | Win32.SWP_SHOWWINDOW);
    }

    public void ForceClose()
    {
        _allowClose = true;
        _hwndSource?.RemoveHook(WndProc);
        _hwndSource = null;
        try { Close(); } catch { }
    }
}
