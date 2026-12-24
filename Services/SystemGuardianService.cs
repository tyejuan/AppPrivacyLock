using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading;
using AppPrivacyLock.Native;
using Microsoft.Win32;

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
    private static readonly object BackupLock = new();
    private static readonly object DesktopPolicyLock = new();
    internal const string DesktopPolicyCacheKey = @"Software\AppPrivacyLock\DesktopPolicyCache";
    private const string DesktopPolicyCacheValue = "Sessions";
    private static bool _desktopPolicyPending;
    private static bool _desktopPolicyRead;
    private const int MaxPipeLineChars = 512 * 1024;
    private static IntPtr _statusHandle;
    private static ServiceNative.SERVICE_STATUS _serviceStatus;
    private static ServiceNative.HandlerExCallback? _handlerDelegate;
    private static CancellationTokenSource? _stopCts;

    private sealed class DesktopGuardState
    {
        internal bool Paused;
        internal bool AuthorizedExit;
        internal long GraceUntil;
        internal long LastLaunchAttempt;
    }

    private static readonly Dictionary<uint, DesktopGuardState> DesktopStates = new();

    // Call only while holding StateLock.
    private static DesktopGuardState GetDesktopState(uint session)
    {
        if (!DesktopStates.TryGetValue(session, out var state))
            DesktopStates.Add(session, state = new DesktopGuardState());
        return state;
    }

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
                if (lpEventData != IntPtr.Zero &&
                    (dwEventType is ServiceNative.WTS_SESSION_LOGON or ServiceNative.WTS_SESSION_LOGOFF))
                {
                    lock (StateLock)
                    {
                        // WTSSESSION_NOTIFICATION contains its size followed by the session ID.
                        uint session = unchecked((uint)Marshal.ReadInt32(lpEventData, sizeof(uint)));
                        DesktopStates.Remove(session);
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
        long initialGraceUntilTicks = Environment.TickCount64 + 4000;

        while (!token.IsCancellationRequested)
        {
            try
            {
                Thread.Sleep(900);
                if (token.IsCancellationRequested)
                    break;

                long nowTicks = Environment.TickCount64;
                if (nowTicks < initialGraceUntilTicks)
                    continue;

                RefreshDesktopPolicies();
                foreach (uint activeSession in GetActiveDesktopSessions())
                {
                    if (IsDesktopAppRunningInSession((int)activeSession)) continue;
                    lock (StateLock)
                    {
                        var state = GetDesktopState(activeSession);
                        if (state.Paused || state.AuthorizedExit || nowTicks < state.GraceUntil ||
                            nowTicks - state.LastLaunchAttempt < 2000) continue;
                        state.LastLaunchAttempt = nowTicks;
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

    internal static List<uint> GetActiveDesktopSessions() => GetDesktopSessions(activeOnly: true) ?? [];

    internal static List<uint>? GetDesktopSessions(bool activeOnly)
    {
        var active = new List<uint>();
        if (!ServiceNative.WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out var buffer, out int count))
            return null;
        try
        {
            int size = Marshal.SizeOf<ServiceNative.WTS_SESSION_INFO>();
            for (int index = 0; index < count; index++)
            {
                var session = Marshal.PtrToStructure<ServiceNative.WTS_SESSION_INFO>(IntPtr.Add(buffer, index * size));
                if (session.SessionId == 0 || session.State != ServiceNative.WTSActive &&
                    (activeOnly || session.State != ServiceNative.WTSDisconnected)) continue;
                if (!ServiceNative.WTSQuerySessionInformationW(IntPtr.Zero, session.SessionId, ServiceNative.WTSUserName,
                    out var name, out _)) continue;
                try
                {
                    if (!string.IsNullOrWhiteSpace(Marshal.PtrToStringUni(name)))
                        active.Add(session.SessionId);
                }
                finally { ServiceNative.WTSFreeMemory(name); }
            }
        }
        finally { ServiceNative.WTSFreeMemory(buffer); }
        return active;
    }

    private static bool IsDesktopAppRunningInSession(int sessionId)
    {
        int selfPid = Environment.ProcessId;
        string? selfPath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(selfPath))
            return true;

        string procName = Path.GetFileNameWithoutExtension(selfPath);
        try
        {
            var procs = Process.GetProcessesByName(procName);
            try
            {
                foreach (var p in procs)
                {
                    if (p.Id == selfPid || p.SessionId != sessionId)
                        continue;

                    // Verify exact executable image path so a renamed dummy binary cannot spoof liveness
                    string? path = Win32.TryGetProcessPath((uint)p.Id);
                    if (!string.IsNullOrWhiteSpace(path) &&
                        string.Equals(path, selfPath, StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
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

                _ = HandlePipeClientAsync(connectedPipe, token);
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

    private static async Task HandlePipeClientAsync(NamedPipeServerStream pipe, CancellationToken stopping)
    {
        using (pipe)
        {
            try
            {
                using var reader = new StreamReader(pipe, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, bufferSize: 4096, leaveOpen: true);
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stopping);
                deadline.CancelAfter(TimeSpan.FromSeconds(3));

                // Authenticate caller executable: ONLY our own AppPrivacyLock.exe binary is trusted!
                if (!IsCallerTrustedBinary(pipe, out uint clientSessionId))
                {
                    return;
                }

                string? line = await ReadBoundedLineAsync(reader, MaxPipeLineChars, deadline.Token);
                if (string.IsNullOrWhiteSpace(line)) return;

                // Derive authentic caller SID via server-side pipe impersonation (never trust client-supplied SID)
                SecurityIdentifier? callerSid = TryGetImpersonatedClientSid(pipe);

                string response = ProcessAuthorizedCommand(line, clientSessionId, callerSid);
                await pipe.WriteAsync(Encoding.UTF8.GetBytes(response + "\n"), deadline.Token);
            }
            catch
            {
                // Ignore broken pipe
            }
        }
    }

    private static async Task<string?> ReadBoundedLineAsync(StreamReader reader, int maxChars, CancellationToken token)
    {
        var sb = new StringBuilder();
        var buffer = new char[4096];
        while (true)
        {
            int read = await reader.ReadAsync(buffer.AsMemory(), token);
            if (read == 0) return null;
            int newline = Array.IndexOf(buffer, '\n', 0, read);
            int length = newline < 0 ? read : newline;
            if (length > maxChars - sb.Length) return null;
            sb.Append(buffer, 0, length);
            if (newline >= 0) return sb.ToString().TrimEnd('\r');
        }
    }

    private static SecurityIdentifier? TryGetImpersonatedClientSid(NamedPipeServerStream pipe)
    {
        SecurityIdentifier? sid = null;
        try
        {
            pipe.RunAsClient(() =>
            {
                using var identity = WindowsIdentity.GetCurrent(ifImpersonating: true);
                sid = identity?.User;
            });
        }
        catch (Exception error) { Diagnostics.ReportCritical("守护服务无法确认客户端身份", error); }
        return sid;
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

    private static string ProcessAuthorizedCommand(string line, uint clientSessionId, SecurityIdentifier? callerSid)
    {
        if (line == "PING")
            return "PONG|RUNNING";

        if (line == "RESUME_GUARD")
        {
            lock (StateLock)
            {
                var state = GetDesktopState(clientSessionId);
                state.Paused = false;
                state.AuthorizedExit = false;
                state.GraceUntil = 0;
            }
            return "OK";
        }

        if (line == "PAUSE_GUARD")
        {
            lock (StateLock)
            {
                GetDesktopState(clientSessionId).Paused = true;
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
                    GetDesktopState(clientSessionId).GraceUntil = Environment.TickCount64 + Math.Min(graceSec, 120) * 1000L;
                }
                else
                {
                    GetDesktopState(clientSessionId).AuthorizedExit = true;
                }
            }
            return "OK";
        }

        if (line.StartsWith("SYNC_BACKUP|", StringComparison.Ordinal) ||
            line == "GET_BACKUP" || line.StartsWith("GET_BACKUP|", StringComparison.Ordinal))
            return ProcessBackupCommand(line, callerSid);

        if (line.StartsWith("SYNC_WEB_POLICY|", StringComparison.Ordinal))
        {
            if (callerSid == null) return "ERR|IDENTITY_REQUIRED";
            try
            {
                string json = Encoding.UTF8.GetString(Convert.FromBase64String(line["SYNC_WEB_POLICY|".Length..]));
                var payload = JsonSerializer.Deserialize<WebPolicyService.WebPolicyPayload>(json);
                if (payload?.Patterns == null || payload.Patterns.Any(pattern => pattern == null))
                    return "ERR|INVALID_ARGS";
                return UpdateDesktopPolicies(clientSessionId, payload) ? "OK" : "ERR|POLICY_APPLY_FAILED";
            }
            catch (Exception error)
            {
                Diagnostics.ReportCritical("守护服务网页策略请求失败", error);
                return "ERR|POLICY_APPLY_FAILED";
            }
        }

        if (line.StartsWith("VAULT_", StringComparison.Ordinal))
            return ProcessVaultCommand(line, callerSid);

        return "ERR|UNKNOWN_CMD";
    }

    private static string ProcessVaultCommand(string line, SecurityIdentifier? callerSid)
    {
        if (callerSid == null) return "ERR|IDENTITY_REQUIRED";

        static string Fail(string message) =>
            "ERR_B64|" + Convert.ToBase64String(Encoding.UTF8.GetBytes(message));

        try
        {
            string[] parts = line.Split('|');
            switch (parts[0])
            {
                case "VAULT_HIDE_FOLDER" when parts.Length == 3:
                {
                    string path = Encoding.UTF8.GetString(Convert.FromBase64String(parts[1]));
                    return StorageVaultService.HideFolderDirect(path, parts[2], out string err)
                        ? "OK"
                        : Fail(err);
                }
                case "VAULT_SHOW_FOLDER" when parts.Length == 3:
                {
                    string path = Encoding.UTF8.GetString(Convert.FromBase64String(parts[1]));
                    return StorageVaultService.ShowFolderDirect(path, parts[2], out string restored, out string err)
                        ? "OK|" + Convert.ToBase64String(Encoding.UTF8.GetBytes(restored))
                        : Fail(err);
                }
                case "VAULT_HIDE_DRIVE" when parts.Length == 3 && parts[1].Length == 1:
                {
                    string guid = Encoding.UTF8.GetString(Convert.FromBase64String(parts[2]));
                    return StorageVaultService.HideDriveDirect(parts[1][0], guid, out string err)
                        ? "OK"
                        : Fail(err);
                }
                case "VAULT_SHOW_DRIVE" when parts.Length == 3 && parts[1].Length == 1:
                {
                    string guid = Encoding.UTF8.GetString(Convert.FromBase64String(parts[2]));
                    return StorageVaultService.ShowDriveDirect(parts[1][0], guid, out string err)
                        ? "OK"
                        : Fail(err);
                }
                case "VAULT_SYNC_NODRIVES" when parts.Length == 2 && uint.TryParse(parts[1], out uint mask):
                {
                    return StorageVaultService.ApplyExplorerNoDrivesDirect(mask, out string err)
                        ? "OK"
                        : Fail(err);
                }
                default:
                    return "ERR|INVALID_ARGS";
            }
        }
        catch (Exception ex)
        {
            Diagnostics.ReportCritical("守护服务存储隔离命令异常", ex);
            return Fail($"存储操作异常：{ex.Message}");
        }
    }

    private static void RefreshDesktopPolicies()
    {
        try { UpdateDesktopPolicies(null, null); }
        catch (Exception error) { Diagnostics.Report("守护服务网页策略恢复失败", error); }
    }

    private static bool UpdateDesktopPolicies(uint? session, WebPolicyService.WebPolicyPayload? payload)
    {
        lock (DesktopPolicyLock)
        {
            var current = GetDesktopSessions(activeOnly: false);
            if (current == null) return false;
            if (session is { } id && !current.Contains(id)) return false;
            // Ensure the parent key HKLM\Software\AppPrivacyLock is created as non-volatile first!
            // Otherwise creating a volatile descendant when the parent does not yet exist creates the parent
            // itself as volatile, causing WebPolicyState (non-volatile) to fail with Win32 error 1021.
            using var parentKey = Registry.LocalMachine.CreateSubKey(@"Software\AppPrivacyLock", writable: true);
            if (parentKey == null) return false;
            var acl = new RegistrySecurity();
            acl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (var account in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
                acl.AddAccessRule(new RegistryAccessRule(new SecurityIdentifier(account, null),
                    RegistryRights.FullControl, AccessControlType.Allow));
            using var cache = parentKey.CreateSubKey("DesktopPolicyCache",
                RegistryKeyPermissionCheck.ReadWriteSubTree, RegistryOptions.Volatile, acl);
            if (cache == null) return false;
            string? saved = cache.GetValue(DesktopPolicyCacheValue) as string;
            var policies = saved != null
                ? JsonSerializer.Deserialize<Dictionary<uint, WebPolicyService.WebPolicyPayload>>(saved) ?? new()
                : new Dictionary<uint, WebPolicyService.WebPolicyPayload>();
            if (!_desktopPolicyRead)
            {
                _desktopPolicyRead = true;
                _desktopPolicyPending = saved != null;
            }
            bool changed = false;
            foreach (uint stale in policies.Keys.Where(id => !current.Contains(id)).ToArray())
                changed |= policies.Remove(stale);
            if (session is { } updated && payload != null)
            {
                policies[updated] = payload;
                changed = true;
            }
            if (changed)
            {
                cache.SetValue(DesktopPolicyCacheValue, JsonSerializer.Serialize(policies), RegistryValueKind.String);
                _desktopPolicyPending = true;
            }
            if (!_desktopPolicyPending) return true;

            var merged = WebPolicyService.MergeDesktopPolicies(policies.Values);
            if (!WebPolicyService.ApplyPayloadDirect(merged, out _)) return false;
            _desktopPolicyPending = false;
            return true;
        }
    }

    internal static string ProcessBackupCommand(string line, SecurityIdentifier? callerSid)
    {
        if (callerSid == null)
        {
            Diagnostics.ReportCritical("守护备份拒绝未经确认的客户端身份");
            return "ERR|IDENTITY_REQUIRED";
        }

        lock (BackupLock)
        {
            try
            {
                EnsureSecureBackupDirectory();
                string path = Path.Combine(ProgramDataBackupDir, $"config_{callerSid.Value}.bak");
                if (File.Exists(path)) ValidateBackupFile(path);
                if (!line.StartsWith("SYNC_BACKUP|", StringComparison.Ordinal))
                {
                    if (!File.Exists(path)) return "NONE";
                    byte[] data = File.ReadAllBytes(path);
                    return "BACKUP|" + Convert.ToBase64String(data);
                }

                string content = line["SYNC_BACKUP|".Length..];
                int separator = content.IndexOf('|');
                if (separator >= 0) content = content[(separator + 1)..];
                byte[] updated = Convert.FromBase64String(content);
                if (updated.Length == 0) return "ERR|INVALID_ARGS";
                if (updated.Length > 384 * 1024) return "ERR|PAYLOAD_TOO_LARGE";

                string temporary = Path.Combine(ProgramDataBackupDir, $".backup-{Guid.NewGuid():N}.tmp");
                try
                {
                    using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        stream.Write(updated);
                        stream.Flush(flushToDisk: true);
                    }
                    File.Move(temporary, path, overwrite: true);
                }
                finally
                {
                    try { File.Delete(temporary); }
                    catch (Exception error) { Diagnostics.ReportCritical("清理守护备份临时文件失败", error); }
                }
                return "OK";
            }
            catch (Exception error)
            {
                Diagnostics.ReportCritical("守护备份读写失败", error);
                return "ERR|BACKUP_UNAVAILABLE";
            }
        }
    }

    private static void EnsureSecureBackupDirectory()
    {
        var directory = new DirectoryInfo(ProgramDataBackupDir);
        var security = new DirectorySecurity();
        SetBackupPermissions(security, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit);
        if (!directory.Exists) directory.Create(security);
        if ((directory.Attributes & FileAttributes.ReparsePoint) != 0 ||
            !HasTrustedBackupOwner(directory.GetAccessControl(AccessControlSections.Owner)))
            throw new UnauthorizedAccessException("守护备份目录无法确认归属");
        directory.SetAccessControl(security);
    }

    private static void ValidateBackupFile(string path)
    {
        var file = new FileInfo(path);
        if ((file.Attributes & FileAttributes.ReparsePoint) != 0 ||
            !HasTrustedBackupOwner(file.GetAccessControl(AccessControlSections.Owner)))
            throw new UnauthorizedAccessException("守护备份文件无法确认归属");
        var security = new FileSecurity();
        SetBackupPermissions(security, InheritanceFlags.None);
        file.SetAccessControl(security);
    }

    private static bool HasTrustedBackupOwner(FileSystemSecurity security) =>
        security.GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier owner &&
        (owner.IsWellKnown(WellKnownSidType.LocalSystemSid) || owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid));

    private static void SetBackupPermissions(FileSystemSecurity security, InheritanceFlags inheritance)
    {
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var user in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(user, null),
                FileSystemRights.FullControl, inheritance, PropagationFlags.None, AccessControlType.Allow));
    }
}
