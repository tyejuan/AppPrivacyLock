using System.Diagnostics;
using System.IO;
using Microsoft.Win32;

namespace AppPrivacyLock.Services;

/// <summary>
/// 开机静默后台自启动服务（--minimized）：
/// - 普通权限模式：写入标准 HKCU\...\Run 注册表项
/// - 管理员权限模式：创建 Windows 登录计划任务（/RL HIGHEST），实现开机高权限静默自启免弹 UAC
/// - 自动校验并同步安装路径变更，避免移动目录或升级后开机仍拉起旧路径
/// </summary>
public static class AutoStartService
{
    private const string RunSubKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string RunValueName = "AppPrivacyLock";
    private const string ScheduledTaskName = "AppPrivacyLock_AutoStart";

    public static bool IsEnabled()
    {
        return HasRegistryRunEntry(out _) || HasScheduledTask(out _);
    }

    /// <summary>
    /// 启动时校验当前开机自启状态；若已开启但路径指向旧目录、或已提权但仍停留在普通注册表项，则自动修正为当前路径。
    /// </summary>
    public static (bool IsEnabled, string? SyncMessage) VerifyAndSyncCurrentPath()
    {
        bool hasReg = HasRegistryRunEntry(out string? regCmd);
        bool hasTask = HasScheduledTask(out string? taskXml);

        if (!hasReg && !hasTask)
        {
            return (false, null);
        }

        string? currentExe = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(currentExe) || !File.Exists(currentExe))
        {
            return (true, null);
        }

        bool isElevated = ProcessProtectionService.IsElevated();
        bool regMatchesCurrent = hasReg && regCmd != null &&
            regCmd.Contains(currentExe, StringComparison.OrdinalIgnoreCase);
        bool taskMatchesCurrent = hasTask && taskXml != null &&
            taskXml.Contains(currentExe, StringComparison.OrdinalIgnoreCase);

        bool needsResync = false;
        if (isElevated)
        {
            // When elevated, prefer scheduled task pointing to currentExe (and remove stale Run entry)
            if (!taskMatchesCurrent || hasReg)
            {
                needsResync = true;
            }
        }
        else
        {
            // Standard mode: if only a Run entry exists and its path is stale, update it
            if (hasReg && !regMatchesCurrent && !hasTask)
            {
                needsResync = true;
            }
        }

        if (needsResync)
        {
            if (SetEnabled(true, out string msg))
            {
                return (true, $"已自动同步开机自启路径至当前程序：{msg}");
            }
        }

        return (true, null);
    }

    public static bool SetEnabled(bool enable, out string message)
    {
        string? exePath = Environment.ProcessPath;
        if (enable && (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath)))
        {
            message = "无法定位当前程序路径，设置开机自启失败";
            return false;
        }

        if (!enable)
        {
            RemoveRegistryRunEntry();
            RemoveScheduledTask();
            message = "已关闭开机自动启动";
            return true;
        }

        if (ProcessProtectionService.IsElevated())
        {
            RemoveRegistryRunEntry();
            if (CreateElevatedScheduledTask(exePath!, out string taskErr))
            {
                message = "已启用开机高权限静默自启动（计划任务模式，开机免 UAC）";
                return true;
            }

            if (SetRegistryRunEntry(exePath!, out string regErr))
            {
                message = $"计划任务创建失败（{taskErr}），已回退为普通用户开机自启";
                return true;
            }

            message = $"启用开机自启失败：{regErr}";
            return false;
        }
        else
        {
            RemoveScheduledTask();
            if (SetRegistryRunEntry(exePath!, out string regErr))
            {
                message = "已启用开机静默后台自启动（登录时自动缩入托盘并锁定受保护软件）";
                return true;
            }

            message = $"启用开机自启失败：{regErr}";
            return false;
        }
    }

    private static bool HasRegistryRunEntry(out string? command)
    {
        command = null;
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunSubKey, writable: false);
            if (key?.GetValue(RunValueName) is string val && !string.IsNullOrWhiteSpace(val))
            {
                command = val;
                return true;
            }
            return false;
        }
        catch
        {
            return false;
        }
    }

    private static bool SetRegistryRunEntry(string exePath, out string error)
    {
        try
        {
            using var key = Registry.CurrentUser.CreateSubKey(RunSubKey, writable: true);
            key?.SetValue(RunValueName, $"\"{exePath}\" {WatchdogService.MinimizedArg}", RegistryValueKind.String);
            error = string.Empty;
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    private static void RemoveRegistryRunEntry()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunSubKey, writable: true);
            key?.DeleteValue(RunValueName, throwOnMissingValue: false);
        }
        catch
        {
            // Ignore
        }
    }

    private static bool HasScheduledTask(out string? taskXml)
    {
        taskXml = null;
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "schtasks.exe",
                Arguments = $"/Query /TN \"{ScheduledTaskName}\" /XML",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var proc = Process.Start(psi);
            if (proc == null) return false;
            string output = proc.StandardOutput.ReadToEnd();
            proc.WaitForExit(2500);
            if (proc.ExitCode == 0)
            {
                taskXml = output;
                return true;
            }
            return false;
        }
        catch
        {
            return false;
        }
    }

    private static bool CreateElevatedScheduledTask(string exePath, out string error)
    {
        try
        {
            string tr = $"\\\"{exePath}\\\" {WatchdogService.MinimizedArg}";
            var psi = new ProcessStartInfo
            {
                FileName = "schtasks.exe",
                Arguments = $"/Create /TN \"{ScheduledTaskName}\" /TR \"{tr}\" /SC ONLOGON /RL HIGHEST /F",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var proc = Process.Start(psi);
            if (proc == null)
            {
                error = "无法启动 schtasks";
                return false;
            }
            string stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit(4000);
            if (proc.ExitCode == 0)
            {
                error = string.Empty;
                return true;
            }
            error = string.IsNullOrWhiteSpace(stderr) ? $"退出码 {proc.ExitCode}" : stderr.Trim();
            return false;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    private static void RemoveScheduledTask()
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "schtasks.exe",
                Arguments = $"/Delete /TN \"{ScheduledTaskName}\" /F",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var proc = Process.Start(psi);
            proc?.WaitForExit(3000);
        }
        catch
        {
            // Ignore
        }
    }
}
