using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using AppPrivacyLock.Native;

namespace AppPrivacyLock.Services;

/// <summary>
/// Windows NT Service 守护引擎（运行于 Session 0 / NT AUTHORITY\SYSTEM）：
/// 1. 持续监控当前活跃用户桌面会话中的 AppPrivacyLock.exe，若未经授权被强杀则跨会话重新拉起（CreateProcessAsUserW）
/// 2. 监听命名管道 IPC，仅信任来自同一 AppPrivacyLock.exe 路径的授权退出/暂停/恢复指令
/// 3. 在 C:\ProgramData\AppPrivacyLock\ 为当前用户托管第三份 DPAPI 加密配置备份（普通用户无删改权限）
/// </summary>
public static class SystemGuardianService
{
    public const string ServiceName = "AppPrivacyLockSvc";
    public const string ServiceArg = "--service";

    private static readonly string ProgramDataBackupDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "AppPrivacyLock");

    private static readonly object StateLock = new();
    private static IntPtr _statusHandle;
    private static ServiceNative.SERVICE_STATUS _serviceStatus;
    private static ServiceNative.HandlerExCallback? _handlerDelegate;
    private static CancellationTokenSource? _stopCts;

    private static bool _pausedByAuth;
    private static uint? _authorizedExitSessionId;
    private static DateTime _restartGraceUntilUtc = DateTime.MinValue;
    private static DateTime _lastLaunchAttemptUtc = DateTime.MinValue;

    public static int RunAsWindowsService()
    {
        var table = new ServiceNative.SERVICE_TABLE_ENTRY[]
        {
            new() { lpServiceName = ServiceName, lpServiceProc = ServiceMain },
            new() { lpServiceName = null, lpServiceProc = null }
        };

        bool ok = ServiceNative.StartServiceCtrlDispatcherW(table);
        return ok ? 0 : Marshal.GetLastWin32Error();
    }

    private static void ServiceMain(uint argc, IntPtr argv)
    {
        _handlerDelegate = ServiceControlHandler;
        _statusHandle = ServiceNative.RegisterServiceCtrlHandlerExW(ServiceName, _handlerDelegate, IntPtr.Zero);
        if (_statusHandle == IntPtr.Zero)
            return;

        _serviceStatus = new ServiceNative.SERVICE_STATUS
        {
            dwServiceType = ServiceNative.SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState = ServiceNative.SERVICE_START_PENDING,
            dwControlsAccepted = 0,
            dwWin32ExitCode = 0,
            dwCheckPoint = 1,
            dwWaitHint = 3000
        };
        ServiceNative.SetServiceStatus(_statusHandle, ref _serviceStatus);

        try
        {
            Directory.CreateDirectory(ProgramDataBackupDir);
        }
        catch
        {
            // Ignore
        }

        _stopCts = new CancellationTokenSource();
        var token = _stopCts.Token;

        _serviceStatus.dwCurrentState = ServiceNative.SERVICE_RUNNING;
        _serviceStatus.dwControlsAccepted =
            ServiceNative.SERVICE_ACCEPT_STOP |
            ServiceNative.SERVICE_ACCEPT_SHUTDOWN |
            ServiceNative.SERVICE_ACCEPT_SESSIONCHANGE;
        _serviceStatus.dwCheckPoint = 0;
        _serviceStatus.dwWaitHint = 0;
        ServiceNative.SetServiceStatus(_statusHandle, ref _serviceStatus);

        Task ipcTask = Task.Run(() => RunNamedPipeServerLoop(token), token);
        Task guardTask = Task.Run(() => RunDesktopGuardianLoop(token), token);

        try
        {
            Task.WaitAll(new[] { ipcTask, guardTask }, token);
        }
        catch (OperationCanceledException)
        {
            // Expected on stop/shutdown
        }
        catch
        {
            // Ignore shutdown exceptions
        }

        _serviceStatus.dwCurrentState = ServiceNative.SERVICE_STOPPED;
        _serviceStatus.dwControlsAccepted = 0;
        ServiceNative.SetServiceStatus(_statusHandle, ref _serviceStatus);
    }

    private static uint ServiceControlHandler(uint dwControl, uint dwEventType, IntPtr lpEventData, IntPtr lpContext)
    {
        switch (dwControl)
        {
            case ServiceNative.SERVICE_CONTROL_STOP:
            case ServiceNative.SERVICE_CONTROL_SHUTDOWN:
                _serviceStatus.dwCurrentState = ServiceNative.SERVICE_STOP_PENDING;
                _serviceStatus.dwWaitHint = 2000;
                ServiceNative.SetServiceStatus(_statusHandle, ref _serviceStatus);
                _stopCts?.Cancel();
                return 0;

            case ServiceNative.SERVICE_CONTROL_SESSIONCHANGE:
                if (dwEventType is ServiceNative.WTS_SESSION_LOGON
                    or ServiceNative.WTS_CONSOLE_CONNECT
                    or ServiceNative.WTS_SESSION_UNLOCK)
                {
                    lock (StateLock)
                    {
                        // Fresh user logon/unlock resets prior authorized-exit latch so boot/logon always guards
                        if (dwEventType == ServiceNative.WTS_SESSION_LOGON)
                        {
                            _authorizedExitSessionId = null;
                            _pausedByAuth = false;
                        }
                    }
                }
                return 0;

            case ServiceNative.SERVICE_CONTROL_INTERROGATE:
                ServiceNative.SetServiceStatus(_statusHandle, ref _serviceStatus);
                return 0;

            default:
                return 0;
        }
    }

    private static void RunDesktopGuardianLoop(CancellationToken token)
    {
        // Brief initial grace period after service start so interactive installer launch finishes cleanly first
        DateTime initialGraceUntilUtc = DateTime.UtcNow.AddSeconds(4);

        while (!token.IsCancellationRequested)
        {
            try
            {
                Thread.Sleep(900);
                if (token.IsCancellationRequested)
                    break;

                if (DateTime.UtcNow < initialGraceUntilUtc)
                    continue;

                uint activeSession = ServiceNative.WTSGetActiveConsoleSessionId();
                if (activeSession == 0 || activeSession == 0xFFFFFFFF)
                    continue;

                bool shouldGuard;
                lock (StateLock)
                {
                    bool inGrace = DateTime.UtcNow < _restartGraceUntilUtc;
                    bool exitedThisSession = _authorizedExitSessionId == activeSession;
                    bool tooSoon = (DateTime.UtcNow - _lastLaunchAttemptUtc).TotalSeconds < 2.0;
                    shouldGuard = !_pausedByAuth && !exitedThisSession && !inGrace && !tooSoon;
                }

                if (!shouldGuard)
                    continue;

                if (!IsDesktopAppRunningInSession((int)activeSession))
                {
                    lock (StateLock)
                    {
                        _lastLaunchAttemptUtc = DateTime.UtcNow;
                    }
                    TryLaunchDesktopAppInSession(activeSession);
                }
            }
            catch
            {
                // Keep service resilient
            }
        }
    }

    private static bool IsDesktopAppRunningInSession(int sessionId)
    {
        int selfPid = Environment.ProcessId;
        try
        {
            var procs = Process.GetProcessesByName("AppPrivacyLock");
            try
            {
                foreach (var p in procs)
                {
                    if (p.Id != selfPid && p.SessionId == sessionId)
                        return true;
                }
                return false;
            }
            finally
            {
                foreach (var p in procs)
                {
                    p.Dispose();
                }
            }
        }
        catch
        {
            return true; // Err on side of not spam-spawning if process enumeration transiently fails
        }
    }

    private static void TryLaunchDesktopAppInSession(uint sessionId)
    {
        string? exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
            return;

        IntPtr hUserToken = IntPtr.Zero;
        IntPtr hPrimaryToken = IntPtr.Zero;
        IntPtr lpEnv = IntPtr.Zero;
        ServiceNative.PROCESS_INFORMATION pi = default;

        try
        {
            if (!ServiceNative.WTSQueryUserToken(sessionId, out hUserToken) || hUserToken == IntPtr.Zero)
                return;

            var sa = new ServiceNative.SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf<ServiceNative.SECURITY_ATTRIBUTES>() };
            if (!ServiceNative.DuplicateTokenEx(
                hUserToken,
                ServiceNative.MAXIMUM_ALLOWED,
                ref sa,
                ServiceNative.SecurityIdentification,
                ServiceNative.TokenPrimary,
                out hPrimaryToken) || hPrimaryToken == IntPtr.Zero)
            {
                return;
            }

            ServiceNative.CreateEnvironmentBlock(out lpEnv, hPrimaryToken, false);

            var si = new ServiceNative.STARTUPINFO
            {
                cb = Marshal.SizeOf<ServiceNative.STARTUPINFO>(),
                lpDesktop = @"winsta0\default"
            };

            string cmdLine = $"\"{exePath}\" {WatchdogService.MinimizedArg}";
            string? workDir = Path.GetDirectoryName(exePath);
            uint creationFlags = ServiceNative.NORMAL_PRIORITY_CLASS |
                                 (lpEnv != IntPtr.Zero ? ServiceNative.CREATE_UNICODE_ENVIRONMENT : 0);

            ServiceNative.CreateProcessAsUserW(
                hPrimaryToken,
                exePath,
                cmdLine,
                ref sa,
                ref sa,
                false,
                creationFlags,
                lpEnv,
                workDir,
                ref si,
                out pi);
        }
        catch
        {
            // Ignore transient session-not-ready errors
        }
        finally
        {
            if (pi.hThread != IntPtr.Zero) Win32.CloseHandle(pi.hThread);
            if (pi.hProcess != IntPtr.Zero) Win32.CloseHandle(pi.hProcess);
            if (lpEnv != IntPtr.Zero) ServiceNative.DestroyEnvironmentBlock(lpEnv);
            if (hPrimaryToken != IntPtr.Zero) Win32.CloseHandle(hPrimaryToken);
            if (hUserToken != IntPtr.Zero) Win32.CloseHandle(hUserToken);
        }
    }

    private static async Task RunNamedPipeServerLoop(CancellationToken token)
    {
        var pipeSecurity = new PipeSecurity();
        pipeSecurity.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        pipeSecurity.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            PipeAccessRights.ReadWrite,
            AccessControlType.Allow));

        while (!token.IsCancellationRequested)
        {
            NamedPipeServerStream? server = null;
            try
            {
                server = NamedPipeServerStreamAcl.Create(
                    GuardianIpc.PipeName,
                    PipeDirection.InOut,
                    maxNumberOfServerInstances: 4,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    inBufferSize: 65536,
                    outBufferSize: 65536,
                    pipeSecurity);

                await server.WaitForConnectionAsync(token);
                var connectedPipe = server;
                server = null;

                _ = Task.Run(() => HandlePipeClient(connectedPipe), token);
            }
            catch (OperationCanceledException)
            {
                server?.Dispose();
                break;
            }
            catch
            {
                server?.Dispose();
                await Task.Delay(200, token);
            }
        }
    }

    private static void HandlePipeClient(NamedPipeServerStream pipe)
    {
        using (pipe)
        {
            try
            {
                using var reader = new StreamReader(pipe, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, bufferSize: 4096, leaveOpen: true);
                using var writer = new StreamWriter(pipe, Encoding.UTF8, bufferSize: 4096, leaveOpen: true) { AutoFlush = true };

                string? line = reader.ReadLine();
                if (string.IsNullOrWhiteSpace(line))
                    return;

                // Authenticate caller executable: ONLY our own AppPrivacyLock.exe binary is trusted!
                if (!IsCallerTrustedBinary(pipe, out uint clientSessionId))
                {
                    writer.WriteLine("ERR|UNAUTHORIZED_CALLER");
                    return;
                }

                string response = ProcessAuthorizedCommand(line, clientSessionId);
                writer.WriteLine(response);
            }
            catch
            {
                // Ignore broken pipe
            }
        }
    }

    private static bool IsCallerTrustedBinary(NamedPipeServerStream pipe, out uint clientSessionId)
    {
        clientSessionId = 0;
        try
        {
            IntPtr hPipe = pipe.SafePipeHandle.DangerousGetHandle();
            if (!ServiceNative.GetNamedPipeClientProcessId(hPipe, out uint clientPid) || clientPid == 0)
                return false;

            string? callerPath = Win32.TryGetProcessPath(clientPid);
            string? selfPath = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(callerPath) || string.IsNullOrWhiteSpace(selfPath))
                return false;

            if (!string.Equals(callerPath, selfPath, StringComparison.OrdinalIgnoreCase))
                return false;

            using var proc = Process.GetProcessById((int)clientPid);
            clientSessionId = (uint)proc.SessionId;
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static string ProcessAuthorizedCommand(string line, uint clientSessionId)
    {
        if (line == "PING")
            return "PONG|RUNNING";

        if (line == "RESUME_GUARD")
        {
            lock (StateLock)
            {
                _pausedByAuth = false;
                _authorizedExitSessionId = null;
                _restartGraceUntilUtc = DateTime.MinValue;
            }
            return "OK";
        }

        if (line == "PAUSE_GUARD")
        {
            lock (StateLock)
            {
                _pausedByAuth = true;
            }
            return "OK";
        }

        if (line.StartsWith("ALLOW_EXIT|", StringComparison.Ordinal))
        {
            int graceSec = 0;
            int.TryParse(line["ALLOW_EXIT|".Length..], out graceSec);

            lock (StateLock)
            {
                if (graceSec > 0)
                {
                    _restartGraceUntilUtc = DateTime.UtcNow.AddSeconds(Math.Min(graceSec, 60));
                }
                else
                {
                    _authorizedExitSessionId = clientSessionId;
                }
            }
            return "OK";
        }

        if (line.StartsWith("SYNC_BACKUP|", StringComparison.Ordinal))
        {
            string[] parts = line.Split('|', 3);
            if (parts.Length == 3 && !string.IsNullOrWhiteSpace(parts[1]) && !string.IsNullOrWhiteSpace(parts[2]))
            {
                try
                {
                    byte[] data = Convert.FromBase64String(parts[2]);
                    string path = GetBackupFilePath(parts[1]);
                    Directory.CreateDirectory(ProgramDataBackupDir);
                    File.WriteAllBytes(path, data);
                    return "OK";
                }
                catch
                {
                    return "ERR|BACKUP_WRITE_FAILED";
                }
            }
            return "ERR|INVALID_ARGS";
        }

        if (line.StartsWith("GET_BACKUP|", StringComparison.Ordinal))
        {
            string sid = line["GET_BACKUP|".Length..];
            try
            {
                string path = GetBackupFilePath(sid);
                if (File.Exists(path))
                {
                    byte[] data = File.ReadAllBytes(path);
                    return "BACKUP|" + Convert.ToBase64String(data);
                }
            }
            catch
            {
                // Ignore
            }
            return "NONE";
        }

        return "ERR|UNKNOWN_CMD";
    }

    private static string GetBackupFilePath(string rawSid)
    {
        var sb = new StringBuilder();
        foreach (char c in rawSid)
        {
            if (char.IsLetterOrDigit(c) || c == '-' || c == '_')
                sb.Append(c);
        }
        string safeSid = sb.Length > 0 ? sb.ToString() : "default";
        return Path.Combine(ProgramDataBackupDir, $"config_{safeSid}.bak");
    }
}
