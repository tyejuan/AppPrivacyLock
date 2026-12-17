using System.Windows;
using System.Windows.Interop;
using AppPrivacyLock.Native;

namespace AppPrivacyLock.Views;

/// <summary>
/// 免插件后台敏感标签页标题遮罩条（方案 1）：
/// - 设置 WS_EX_TRANSPARENT | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW 实现 100% 鼠标穿透与零焦点抢占；
/// - 精准贴合覆盖浏览器标签栏中敏感后台 TabItem 的标题文字区域，点击仍可正常切回该标签并触发解锁。
/// </summary>
public partial class TabMaskWindow : Window
{
    private IntPtr _selfHwnd;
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
            ex | Win32.WS_EX_TRANSPARENT | Win32.WS_EX_NOACTIVATE | Win32.WS_EX_TOOLWINDOW);
        Win32.SetTransitionsDisabled(_selfHwnd, true);
    }

    public void ShowAtPixelRect(int leftPx, int topPx, int widthPx, int heightPx)
    {
        int safeW = Math.Max(36, widthPx);
        int safeH = Math.Max(20, heightPx);

        // Sync WPF logical DIP size so Border/content never stays clamped to PreWarm's initial 26-DIP height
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

        Win32.SetWindowPos(
            _selfHwnd,
            Win32.HWND_TOPMOST,
            leftPx,
            topPx,
            safeW,
            safeH,
            Win32.SWP_NOACTIVATE | Win32.SWP_SHOWWINDOW);
    }

    public void ForceClose()
    {
        _allowClose = true;
        try { Close(); } catch { }
    }
}
