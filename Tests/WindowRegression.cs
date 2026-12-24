using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Threading;
using AppPrivacyLock.Models;
using AppPrivacyLock.Native;
using AppPrivacyLock.Services;
using AppPrivacyLock.Views;

internal static class WindowRegression
{
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateWindowEx(int exStyle, string className, string title, uint style,
        int x, int y, int width, int height, IntPtr parent, IntPtr menu, IntPtr instance, IntPtr param);

    [DllImport("user32.dll")]
    private static extern bool DestroyWindow(IntPtr hwnd);

    internal static void Run()
    {
        var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
        foreach (var file in new[] { "Icons", "Theme" })
            app.Resources.MergedDictionaries.Add(new ResourceDictionary
            {
                Source = new Uri($"/AppPrivacyLock;component/Resources/{file}.xaml", UriKind.Relative)
            });

        // A fresh config runs the system appearance branch before the first window opens.
        AppAppearance.Apply(new AppConfig());

        // Isolated fixture: no access to installed credentials, registry, logs, hooks or service.
        var config = (ConfigService)RuntimeHelpers.GetUninitializedObject(typeof(ConfigService));
        typeof(ConfigService).GetProperty(nameof(ConfigService.Config))!.SetValue(config, new AppConfig
        {
            EnableWindowsHello = false, PasswordHash = "fixture", PasswordSalt = "fixture"
        });
        var target = new Window { Title = "AppPrivacyLock test", Width = 600, Height = 360, ShowActivated = false };
        var overlay = new LockOverlayWindow(IntPtr.Zero, new ProtectedAppItem(), true);
        var prompt = new UnlockWindow(config, new WindowsHelloService(), null, true);
        static IntPtr Handle(Window w) => new WindowInteropHelper(w).Handle;
        static void Pump() => Dispatcher.CurrentDispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle);
        static bool Above(Window upper, Window lower)
        {
            var hwnd = Handle(lower);
            for (int i = 0; i < 500 && hwnd != IntPtr.Zero; i++)
            {
                hwnd = Win32.GetWindow(hwnd, Win32.GW_HWNDPREV);
                if (hwnd == Handle(upper)) return true;
            }
            return false;
        }
        try
        {
            target.Show();
            var hwnd = Handle(target);
            int restoreAttempts = 0;
            var retryingLocks = new WindowInputLocks(WindowRecovery.WebInput, (window, owner) =>
                ++restoreAttempts > 1 && WindowRecovery.RestoreInput(window, owner));
            if (!retryingLocks.Acquire(hwnd) || retryingLocks.Release(hwnd) ||
                !retryingLocks.Contains(hwnd) || Win32.IsWindowEnabled(hwnd))
                throw new Exception("The first restore failure must keep the input lock tracked");
            retryingLocks.RetryPending();
            if (restoreAttempts != 2 || retryingLocks.Contains(hwnd) || !Win32.IsWindowEnabled(hwnd))
                throw new Exception("The retry did not restore and release the window");

            if (!WindowRecovery.TryDisableInput(hwnd, WindowRecovery.AppInput) ||
                !WindowRecovery.TryDisableInput(hwnd, WindowRecovery.WebInput))
                throw new Exception("Could not acquire both input guards");
            WindowRecovery.RestoreInput(hwnd, WindowRecovery.AppInput);
            if (Win32.IsWindowEnabled(hwnd)) throw new Exception("Web guard lost input ownership");
            var native = CreateWindowEx(0, "STATIC", "AppPrivacyLock recovery fixture", 0x80000000,
                0, 0, 200, 140, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
            if (native == IntPtr.Zero) throw new Exception("Could not create recovery fixture");
            try
            {
                if (!WindowRecovery.SaveLayer(native, false, 0, 255, Win32.LWA_ALPHA))
                    throw new Exception("Could not record the original layer");
                Win32.SetWindowLong(native, Win32.GWL_EXSTYLE, Win32.WS_EX_LAYERED);
                if (!Win32.SetLayeredWindowAttributes(native, 0, 0, Win32.LWA_ALPHA))
                    throw new Exception($"Could not initialize stale transparency: {Marshal.GetLastWin32Error()}");
                WindowRecovery.RecoverWindow(hwnd);
                WindowRecovery.RecoverWindow(native);
                if (!Win32.IsIconic(hwnd) || !Win32.IsWindowEnabled(hwnd) ||
                    (Win32.GetWindowLong(native, Win32.GWL_EXSTYLE) & Win32.WS_EX_LAYERED) != 0)
                    throw new Exception("Could not restore a window after simulated guard exit");
            }
            finally { DestroyWindow(native); }
            target.WindowState = WindowState.Normal;
            Pump();
            prompt.PreWarm();
            overlay.PreWarm();
            var skinCanvases = new HashSet<Color>();
            foreach (var skin in Enum.GetValues<AppearanceSkin>())
            {
                foreach (var mode in new[] { AppearanceMode.Light, AppearanceMode.Dark })
                {
                    AppAppearance.Apply(new AppConfig { AppearanceSkin = skin, AppearanceMode = mode });
                    Pump();
                    skinCanvases.Add(((SolidColorBrush)overlay.Background).Color);
                    if (!Equals(prompt.Background, app.FindResource("BgSurface")))
                        throw new Exception("Unlock prompt did not update its surface");
                }
            }
            if (skinCanvases.Count != 6) throw new Exception("An open WPF cover did not adopt all six appearance palettes");
            overlay.SetUnlockActionLabel("重新检查网页");
            overlay.SetRecoveryMessage("正在检查当前网页…");
            var recoveryButton = (System.Windows.Controls.Button)overlay.FindName("UnlockButton");
            var actionLabel = (System.Windows.Controls.TextBlock)overlay.FindName("UnlockActionLabel");
            var statusLabel = (System.Windows.Controls.TextBlock)overlay.FindName("RecoveryStatusText");
            IntPtr attemptedTarget = IntPtr.Zero;
            overlay.UnlockRequested += (_, window) => attemptedTarget = window;
            overlay.UpdateTarget(hwnd, new ProtectedAppItem());
            recoveryButton.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Button.ClickEvent));
            if (actionLabel.Text != "重新检查网页" || statusLabel.Visibility != Visibility.Visible || attemptedTarget != hwnd)
                throw new Exception("Recovery overlay did not preserve its action, status or covered window");
            overlay.SetRecoveryMessage(null);
            for (int i = 0; i < 3; ++i)
            {
                target.WindowState = WindowState.Minimized;
                Pump();
                target.WindowState = WindowState.Normal;
                Pump();
                overlay.Show();
                if (!Win32.TryGetAccurateWindowRect(hwnd, out var rect) || !overlay.SyncPosition(rect))
                    throw new Exception("Initial cover missing");
                prompt.Owner = overlay;
                var result = prompt.PromptInstantAsync("test", "test", hwnd);
                Pump();
                var popup = new Window { Width = 100, Height = 100, Topmost = true, ShowInTaskbar = false };
                popup.Show();
                popup.Close();
                prompt.BringExistingToFront();
                target.Left += 10;
                Pump();
                bool hasBounds = Win32.TryGetAccurateWindowRect(hwnd, out rect);
                bool cover = hasBounds && overlay.SyncPosition(rect) &&
                    Win32.TryGetAccurateWindowRect(Handle(overlay), out var overlayBounds) &&
                    overlayBounds.Left <= rect.Left && overlayBounds.Top <= rect.Top &&
                    overlayBounds.Right >= rect.Right && overlayBounds.Bottom >= rect.Bottom;
                bool coverAbove = Above(overlay, target);
                bool promptAbove = Above(prompt, overlay);
                bool taskbar = prompt.ShowInTaskbar;
                bool visible = Win32.IsWindowVisible(Handle(prompt));
                bool promptTopmost = (Win32.GetWindowLong(Handle(prompt), Win32.GWL_EXSTYLE) & 8) != 0;
                bool promptOwned = Win32.GetWindow(Handle(prompt), 4) == Handle(overlay);
                if (!cover || !coverAbove || (!promptAbove && !promptTopmost) || !promptOwned || !taskbar || !visible)
                {
                    Win32.GetWindowRect(hwnd, out var targetRect);
                    Win32.GetWindowRect(Handle(overlay), out var overlayRect);
                    var prior = Win32.GetWindow(hwnd, 3);
                    throw new Exception($"Invalid cover or prompt order. bounds={hasBounds}, cover={cover}, coverAbove={coverAbove}, promptAbove={promptAbove}, promptTopmost={promptTopmost}, promptOwned={promptOwned}, taskbar={taskbar}, visible={visible}, target={targetRect.Left},{targetRect.Top},{targetRect.Right},{targetRect.Bottom}, overlay={overlayRect.Left},{overlayRect.Top},{overlayRect.Right},{overlayRect.Bottom}, prev={prior}");
                }
                prompt.DismissForTargetChange();
                if (!result.IsCompletedSuccessfully || result.Result) throw new Exception("Stale prompt");
                prompt.Owner = null;
                overlay.Hide();
            }

            VerifyMainWindowInitialization(config);
        }
        finally
        {
            prompt.ForceCloseReusable();
            overlay.ForceCloseReusable();
            target.Close();
            app.Shutdown();
        }
    }

    private static void VerifyMainWindowInitialization(ConfigService config)
    {
        var directory = System.IO.Directory.CreateTempSubdirectory("aplk-startup-");
        try
        {
            using var audit = new AuditLogService(directory.FullName, externalAppendOnly: true);
            using var watchdog = new WatchdogService();
            var hello = new WindowsHelloService();
            using var guard = new AppGuardService(config, hello, audit, Dispatcher.CurrentDispatcher);
            using var webGuard = new WebGuardService(config, guard, audit, Dispatcher.CurrentDispatcher);
            using var storageVault = new StorageVaultService(config, audit, Dispatcher.CurrentDispatcher);
            config.Config.ProtectionEnabled = false;
            config.Config.MinimizeToTrayOnClose = false;
            config.Config.ProtectTaskManager = false;
            var main = new MainWindow(config, hello, new ProcessCatalogService(), guard, webGuard, storageVault, watchdog, audit);
            try
            {
                main.ApplyTemplate();
                var mode = (System.Windows.Controls.ComboBox)main.FindName("AppearanceModeCombo");
                var skin = (System.Windows.Controls.ComboBox)main.FindName("AppearanceSkinCombo");
                if (mode.SelectedIndex != 0 || skin.SelectedIndex != 0 || main.Background == null)
                    throw new Exception("Main window did not initialize with system appearance and the default skin");
            }
            finally { main.Close(); }
        }
        finally { directory.Delete(); }
    }
}
