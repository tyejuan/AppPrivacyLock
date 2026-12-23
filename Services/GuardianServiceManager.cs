using System.Diagnostics;
using System.IO;

namespace AppPrivacyLock.Services;

public enum GuardianServiceState
{
    NotInstalled = 0,
    Stopped = 1,
    Running = 2,
    RunningDifferentPath = 3
}

/// <summary>
/// 管理 AppPrivacyLockSvc (SYSTEM 守护服务) 的状态查询、安装、路径校验与卸载。
/// </summary>
public static class GuardianServiceManager
{
    public const string InstallServiceArg = "--install-service";
    public const string UninstallServiceArg = "--uninstall-service";

    public static GuardianServiceState GetStatus()
    {
        if (GuardianIpc.IsServiceAlive())
            return GuardianServiceState.Running;

        var (exitCode, stdout, _) = RunSc($"query \"{SystemGuardianService.ServiceName}\"");
        if (exitCode != 0)
            return GuardianServiceState.NotInstalled;

        if (stdout.Contains("RUNNING", StringComparison.OrdinalIgnoreCase))
        {
            // Running, but IPC didn't recognize our binary path -> service points to a different/older directory
            string? currentExe = Environment.ProcessPath;
            var (qcCode, qcOut, _) = RunSc($"qc \"{SystemGuardianService.ServiceName}\"");
            if (qcCode == 0 && !string.IsNullOrWhiteSpace(currentExe) &&
                !qcOut.Contains(currentExe, StringComparison.OrdinalIgnoreCase))
            {
                return GuardianServiceState.RunningDifferentPath;
            }
            return GuardianServiceState.Running;
        }

        return GuardianServiceState.Stopped;
    }

    public static bool InstallAndStart(out string message)
    {
        string? exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
        {
            message = "无法获取当前可执行文件路径";
            return false;
        }

        if (!ProcessProtectionService.IsElevated())
        {
            return RunElevatedSelfCommand(InstallServiceArg, out message);
        }

        string binPath = $"\\\"{exePath}\\\" {SystemGuardianService.ServiceArg}";
        var (queryCode, _, _) = RunSc($"query \"{SystemGuardianService.ServiceName}\"");

        if (queryCode == 0)
        {
            // Service already exists: stop and update in-place via `sc config` to avoid SCM Error 1072 (marked for deletion)
            RunSc($"stop \"{SystemGuardianService.ServiceName}\"");
            WaitForServiceStopped(timeoutMs: 4000);

            var (cfgCode, cfgOut, cfgErr) = RunSc(
                $"config \"{SystemGuardianService.ServiceName}\" binPath= \"{binPath}\" start= auto obj= LocalSystem DisplayName= \"AppPrivacyLock Guardian Service\"");

            if (cfgCode != 0)
            {
                message = $"更新 SYSTEM 服务配置失败：{(string.IsNullOrWhiteSpace(cfgErr) ? cfgOut : cfgErr).Trim()}";
                return false;
            }
        }
        else
        {
            var (createCode, createOut, createErr) = RunSc(
                $"create \"{SystemGuardianService.ServiceName}\" binPath= \"{binPath}\" start= auto obj= LocalSystem DisplayName= \"AppPrivacyLock Guardian Service\"");

            if (createCode != 0)
            {
                message = $"创建 SYSTEM 服务失败：{(string.IsNullOrWhiteSpace(createErr) ? createOut : createErr).Trim()}";
                return false;
            }
        }

        RunSc($"description \"{SystemGuardianService.ServiceName}\" \"Protects AppPrivacyLock against unauthorized termination and backs up encrypted settings in ProgramData.\"");
        RunSc($"failure \"{SystemGuardianService.ServiceName}\" reset= 0 actions= restart/1000/restart/1000/restart/1000");

        var (startCode, startOut, startErr) = RunSc($"start \"{SystemGuardianService.ServiceName}\"");
        if (startCode != 0 && !startOut.Contains("1056", StringComparison.Ordinal))
        {
            message = $"服务已注册但启动失败：{(string.IsNullOrWhiteSpace(startErr) ? startOut : startErr).Trim()}";
            return false;
        }

        message = "SYSTEM 守护服务已安装并启动成功（开机自动运行、防普通用户强杀、免驱动签名）";
        return true;
    }

    public static bool StopAndUninstall(out string message, string? serviceUninstallToken = null)
    {
        if (!ProcessProtectionService.IsElevated())
        {
            string tokenArg = string.IsNullOrWhiteSpace(serviceUninstallToken)
                ? UninstallServiceArg
                : $"{UninstallServiceArg} \"{serviceUninstallToken}\"";
            return RunElevatedSelfCommand(tokenArg, out message);
        }

        GuardianIpc.NotifyAuthorizedExit(0);
        RunSc($"stop \"{SystemGuardianService.ServiceName}\"");
        if (!WaitForServiceStopped(timeoutMs: 4000))
        {
            message = "SYSTEM 守护服务未停止，已中止卸载。";
            return false;
        }

        var (delCode, delOut, delErr) = RunSc($"delete \"{SystemGuardianService.ServiceName}\"");
        if (delCode != 0 && !delOut.Contains("1060", StringComparison.Ordinal))
        {
            message = $"卸载 SYSTEM 服务失败：{(string.IsNullOrWhiteSpace(delErr) ? delOut : delErr).Trim()}";
            return false;
        }

        try { Microsoft.Win32.Registry.LocalMachine.DeleteSubKeyTree(SystemGuardianService.DesktopPolicyCacheKey, false); }
        catch (Exception error)
        {
            Diagnostics.ReportCritical("清理守护桌面策略缓存失败", error);
            message = "SYSTEM 守护服务已卸载，但未能清理桌面策略缓存。";
            return false;
        }
        if (!WebPolicyService.ApplyPayloadDirect(new(), out string policyError))
        {
            message = $"SYSTEM 守护服务已卸载，但清理网页策略失败：{policyError}";
            return false;
        }
        message = "SYSTEM 守护服务已停止并彻底卸载";
        return true;
    }

    private static bool WaitForServiceStopped(int timeoutMs)
    {
        var sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < timeoutMs)
        {
            var (code, stdout, _) = RunSc($"query \"{SystemGuardianService.ServiceName}\"");
            if (code == 1060 || (code == 0 && stdout.Contains("STOPPED", StringComparison.OrdinalIgnoreCase)))
                return true;
            Thread.Sleep(250);
        }
        return false;
    }

    private static bool RunElevatedSelfCommand(string arg, out string message)
    {
        string? exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
        {
            message = "无法定位程序路径";
            return false;
        }

        try
        {
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = arg,
                UseShellExecute = true,
                Verb = "runas"
            });

            if (proc == null)
            {
                message = "无法启动管理员权限辅助进程";
                return false;
            }

            proc.WaitForExit(15000);
            if (proc.ExitCode == 0)
            {
                message = arg == InstallServiceArg
                    ? "SYSTEM 守护服务已安装并启动成功"
                    : "SYSTEM 守护服务已停止并卸载";
                return true;
            }

            message = $"管理员操作返回错误码 {proc.ExitCode}";
            return false;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            message = "已取消管理员 UAC 授权";
            return false;
        }
        catch (Exception ex)
        {
            message = $"操作失败：{ex.Message}";
            return false;
        }
    }

    private static (int ExitCode, string StdOut, string StdErr) RunSc(string arguments)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "sc.exe",
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var proc = Process.Start(psi);
            if (proc == null)
                return (-1, string.Empty, "无法启动 sc.exe");

            // Read stderr asynchronously to prevent stdout/stderr buffer deadlock
            Task<string> stderrTask = proc.StandardError.ReadToEndAsync();
            string stdout = proc.StandardOutput.ReadToEnd();
            proc.WaitForExit(5000);
            string stderr = stderrTask.Wait(1000) ? stderrTask.Result : string.Empty;
            return (proc.ExitCode, stdout, stderr);
        }
        catch (Exception ex)
        {
            return (-1, string.Empty, ex.Message);
        }
    }
}
