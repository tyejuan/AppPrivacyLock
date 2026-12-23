using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using AppPrivacyLock.Native;

namespace AppPrivacyLock.Services;

// Window properties follow the HWND lifetime. They survive a guard process
// crash, but disappear when the target window is destroyed.
internal static class WindowRecovery
{
    internal const string AppInput = "AppPrivacyLock.AppInput.v1";
    internal const string WebInput = "AppPrivacyLock.WebInput.v1";
    private const string Layer = "AppPrivacyLock.Layer.v1";
    private const string Preview = "AppPrivacyLock.Preview.v1";
    private static readonly int[] PreviewAttributes =
    [
        Win32.DWMWA_FORCE_ICONIC_REPRESENTATION,
        Win32.DWMWA_DISALLOW_PEEK,
        Win32.DWMWA_EXCLUDED_FROM_PEEK
    ];

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool SetProp(IntPtr hwnd, string name, IntPtr value);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr GetProp(IntPtr hwnd, string name);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr RemoveProp(IntPtr hwnd, string name);

    internal static bool TryDisableInput(IntPtr hwnd, string owner)
    {
        if (!Win32.IsWindow(hwnd)) return false;
        if (!Win32.IsWindowEnabled(hwnd) && !HasInputMarker(hwnd)) return true;
        if (!SetProp(hwnd, owner, new IntPtr(1))) return false;
        Win32.EnableWindow(hwnd, false);
        if (!Win32.IsWindowEnabled(hwnd)) return true;
        RemoveProp(hwnd, owner);
        return false;
    }

    private static bool HasInputMarker(IntPtr hwnd) =>
        GetProp(hwnd, AppInput) != IntPtr.Zero || GetProp(hwnd, WebInput) != IntPtr.Zero;

    internal static bool ProtectTaskbarPreview(IntPtr hwnd)
    {
        if (GetProp(hwnd, Preview) == IntPtr.Zero)
        {
            int original = 1 << PreviewAttributes.Length;
            for (int i = 0; i < PreviewAttributes.Length; i++)
            {
                if (Win32.DwmGetWindowAttribute(hwnd, PreviewAttributes[i], out int value, sizeof(int)) == 0 && value != 0)
                    original |= 1 << i;
            }
            if (!SetProp(hwnd, Preview, new IntPtr(original))) return false;
        }

        bool applied = true;
        foreach (int attribute in PreviewAttributes)
        {
            int enabled = 1;
            applied &= Win32.DwmSetWindowAttribute(hwnd, attribute, ref enabled, sizeof(int)) == 0;
        }
        Win32.DwmInvalidateIconicBitmaps(hwnd);
        return applied;
    }

    internal static void RestoreTaskbarPreview(IntPtr hwnd)
    {
        int original = GetProp(hwnd, Preview).ToInt32();
        if (original == 0) return;
        bool restored = true;
        for (int i = 0; i < PreviewAttributes.Length; i++)
        {
            int value = (original >> i) & 1;
            restored &= Win32.DwmSetWindowAttribute(hwnd, PreviewAttributes[i], ref value, sizeof(int)) == 0;
        }
        Win32.DwmInvalidateIconicBitmaps(hwnd);
        if (restored) RemoveProp(hwnd, Preview);
    }

    internal static bool RestoreInput(IntPtr hwnd, string owner)
    {
        string other = owner == AppInput ? WebInput : AppInput;
        if (GetProp(hwnd, owner) == IntPtr.Zero) return true;
        if (GetProp(hwnd, other) == IntPtr.Zero)
        {
            Win32.EnableWindow(hwnd, true);
            if (!Win32.IsWindowEnabled(hwnd) && Win32.IsWindow(hwnd)) return false;
        }
        RemoveProp(hwnd, owner);
        return GetProp(hwnd, owner) == IntPtr.Zero;
    }

    internal static bool SaveLayer(IntPtr hwnd, bool layered, uint key, byte alpha, uint flags)
    {
        if (IntPtr.Size != 8) return false;
        long value = (1L << 44) | ((layered ? 1L : 0L) << 43) |
            (((long)flags & 3) << 40) | ((long)alpha << 32) | key;
        return SetProp(hwnd, Layer, new IntPtr(value));
    }

    internal static void RestoreLayer(IntPtr hwnd)
    {
        long value = GetProp(hwnd, Layer).ToInt64();
        if (value == 0) return;
        int style = Win32.GetWindowLong(hwnd, Win32.GWL_EXSTYLE);
        if ((style & Win32.WS_EX_LAYERED) != 0)
        {
            if ((value & (1L << 43)) != 0)
            {
                if (!Win32.SetLayeredWindowAttributes(hwnd, (uint)value, (byte)(value >> 32),
                    (uint)((value >> 40) & 3))) return;
            }
            else
            {
                Win32.SetLayeredWindowAttributes(hwnd, 0, 255, Win32.LWA_ALPHA);
                Win32.SetWindowLong(hwnd, Win32.GWL_EXSTYLE, style & ~Win32.WS_EX_LAYERED);
                if ((Win32.GetWindowLong(hwnd, Win32.GWL_EXSTYLE) & Win32.WS_EX_LAYERED) != 0) return;
                Win32.RedrawWindow(hwnd, IntPtr.Zero, IntPtr.Zero,
                    Win32.RDW_ERASE | Win32.RDW_INVALIDATE | Win32.RDW_FRAME | Win32.RDW_ALLCHILDREN);
            }
        }
        Win32.SetTransitionsDisabled(hwnd, false);
        RemoveProp(hwnd, Layer);
    }

    internal static void RecoverAfterRestart()
    {
        Win32.EnumWindows((hwnd, _) =>
        {
            RecoverWindow(hwnd);
            return true;
        }, IntPtr.Zero);
    }

    internal static void RecoverWindow(IntPtr hwnd)
    {
        bool hasLock = HasInputMarker(hwnd) || GetProp(hwnd, Layer) != IntPtr.Zero;
        if (hasLock && Win32.IsWindowVisible(hwnd) && !Win32.IsIconic(hwnd))
        {
            // Minimize before undoing visual protection on the old window.
            if (Win32.GetWindowThreadProcessId(hwnd, out _) == Win32.GetCurrentThreadId())
                Win32.ShowWindow(hwnd, Win32.SW_MINIMIZE);
            else if (Win32.ShowWindowAsync(hwnd, Win32.SW_MINIMIZE))
                SpinWait.SpinUntil(() => !Win32.IsWindowVisible(hwnd) || Win32.IsIconic(hwnd), 200);

            if (Win32.IsWindowVisible(hwnd) && !Win32.IsIconic(hwnd))
            {
                Diagnostics.Report("未能恢复上次退出遗留的窗口状态");
                return;
            }
        }
        if (hasLock)
        {
            RestoreInput(hwnd, AppInput);
            RestoreInput(hwnd, WebInput);
            RestoreLayer(hwnd);
        }
        RestoreTaskbarPreview(hwnd);
    }
}

// A window remains tracked until Windows confirms that our input lock was released.
internal sealed class WindowInputLocks(string owner, Func<IntPtr, string, bool>? restore = null)
{
    // True means the window is covered, false means a restore needs retrying.
    private readonly ConcurrentDictionary<IntPtr, bool> _windows = new();
    private readonly Func<IntPtr, string, bool> _restore = restore ?? WindowRecovery.RestoreInput;

    internal bool Contains(IntPtr hwnd) => _windows.ContainsKey(hwnd);

    internal bool Acquire(IntPtr hwnd)
    {
        if (_windows.TryGetValue(hwnd, out bool held) && held &&
            Win32.IsWindow(hwnd) && !Win32.IsWindowEnabled(hwnd)) return true;
        if (!WindowRecovery.TryDisableInput(hwnd, owner)) return false;
        _windows[hwnd] = true;
        return true;
    }

    internal bool Release(IntPtr hwnd)
    {
        if (!_windows.ContainsKey(hwnd)) return true;
        if (!_restore(hwnd, owner))
        {
            _windows[hwnd] = false;
            return false;
        }
        Forget(hwnd);
        return true;
    }

    internal void Forget(IntPtr hwnd) => _windows.TryRemove(hwnd, out _);

    internal void RetryPending()
    {
        foreach (var (window, held) in _windows.ToArray())
            if (!held) Release(window);
    }

    internal void ReleaseAll()
    {
        foreach (IntPtr window in _windows.Keys) Release(window);
        RetryPending();
    }
}
