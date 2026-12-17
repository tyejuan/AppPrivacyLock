using System.Windows;
using System.Windows.Interop;
using AppPrivacyLock.Models;
using AppPrivacyLock.Native;

namespace AppPrivacyLock.Views;

public partial class LockOverlayWindow : Window
{
    public IntPtr TargetHwnd { get; }
    public ProtectedAppItem AppItem { get; }

    public event Action<ProtectedAppItem, IntPtr>? UnlockRequested;
    public event Action<IntPtr>? MinimizeRequested;

    private IntPtr _selfHwnd;

    public LockOverlayWindow(IntPtr targetHwnd, ProtectedAppItem appItem)
    {
        InitializeComponent();
        TargetHwnd = targetHwnd;
        AppItem = appItem;
        AppTitleText.Text = string.IsNullOrWhiteSpace(appItem.DisplayName)
            ? appItem.ProcessName
            : appItem.DisplayName;

        SourceInitialized += (_, _) =>
        {
            _selfHwnd = new WindowInteropHelper(this).Handle;
            Win32.SetTransitionsDisabled(_selfHwnd, true);
            Win32.EnableNativeRoundedBorder(_selfHwnd, 0x00453226);
        };
    }

    internal void SyncPosition(Win32.RECT rect, bool bringAboveTarget)
    {
        if (!IsLoaded)
            return;

        if (_selfHwnd == IntPtr.Zero)
        {
            _selfHwnd = new WindowInteropHelper(this).Handle;
        }

        if (_selfHwnd == IntPtr.Zero)
            return;

        bool targetIsTopMost = (Win32.GetWindowLong(TargetHwnd, Win32.GWL_EXSTYLE) & 0x00000008) != 0;
        IntPtr insertAfter = targetIsTopMost ? Win32.HWND_TOPMOST : Win32.HWND_TOP;

        if (!bringAboveTarget)
        {
            IntPtr prev = Win32.GetWindow(TargetHwnd, Win32.GW_HWNDPREV);
            if (prev != IntPtr.Zero && prev != _selfHwnd)
            {
                insertAfter = prev;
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
