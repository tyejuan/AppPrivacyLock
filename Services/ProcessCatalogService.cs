using System.Diagnostics;
using System.IO;
using AppPrivacyLock.Models;
using AppPrivacyLock.Native;

namespace AppPrivacyLock.Services;

public class ProcessCatalogService
{
    private static readonly HashSet<string> IgnoredProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "AppPrivacyLock",
        "ApplicationFrameHost",
        "TextInputHost",
        "SearchHost",
        "StartMenuExperienceHost",
        "ShellExperienceHost",
        "LockApp",
        "SystemSettings",
        "explorer"
    };

    public List<RunningAppInfo> GetRunningVisibleApps()
    {
        int currentPid = Environment.ProcessId;
        var map = new Dictionary<string, RunningAppInfo>(StringComparer.OrdinalIgnoreCase);

        Win32.EnumWindows((hwnd, _) =>
        {
            if (!Win32.IsStandardTopLevelWindow(hwnd))
                return true;

            string title = Win32.GetWindowTitle(hwnd);
            if (string.IsNullOrWhiteSpace(title))
                return true;

            Win32.GetWindowThreadProcessId(hwnd, out uint pid);
            if (pid == 0 || pid == currentPid)
                return true;

            string processName = string.Empty;
            string? exePath = Win32.TryGetProcessPath(pid);

            if (!string.IsNullOrWhiteSpace(exePath))
            {
                processName = Path.GetFileNameWithoutExtension(exePath);
            }
            else
            {
                try
                {
                    using var proc = Process.GetProcessById((int)pid);
                    processName = proc.ProcessName;
                }
                catch
                {
                    return true;
                }
            }

            if (string.IsNullOrWhiteSpace(processName) || IgnoredProcesses.Contains(processName))
                return true;

            string key = !string.IsNullOrWhiteSpace(exePath) ? exePath : processName;
            if (!map.ContainsKey(key))
            {
                string displayName = GetFriendlyName(exePath, processName);
                map[key] = new RunningAppInfo
                {
                    DisplayName = displayName,
                    ProcessName = processName,
                    ExecutablePath = exePath ?? string.Empty,
                    WindowTitle = title,
                    ProcessId = (int)pid,
                    WindowHandle = hwnd
                };
            }

            return true;
        }, IntPtr.Zero);

        return map.Values
            .OrderBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static string GetFriendlyName(string? exePath, string fallbackProcessName)
    {
        if (!string.IsNullOrWhiteSpace(exePath) && File.Exists(exePath))
        {
            try
            {
                var info = FileVersionInfo.GetVersionInfo(exePath);
                if (!string.IsNullOrWhiteSpace(info.FileDescription))
                    return info.FileDescription.Trim();
                if (!string.IsNullOrWhiteSpace(info.ProductName))
                    return info.ProductName.Trim();
            }
            catch
            {
                // Ignore version info errors
            }
        }
        return fallbackProcessName;
    }
}
