using System.Diagnostics;
using System.IO;
using System.Threading;

namespace AppPrivacyLock.Services;

/// <summary>
/// 双进程互保看门狗服务：
/// - 主进程启动隐藏看门狗子进程 (--watchdog <mainPid> <uniqueAuthExitEventName>)
/// - 每次重启看门狗均生成唯一事件名，避免旧子进程句柄未释放时产生竞态
/// - 若主进程未经过授权退出信号而被强杀，看门狗在 ~200ms 内立即重新拉起主进程并进入后台锁定状态
/// </summary>
public class WatchdogService : IDisposable
{
    public const string WatchdogArg = "--watchdog";
    public const string MinimizedArg = "--minimized";
    public const string HardenDaclArg = "--harden-dacl";

    private readonly object _syncLock = new();
    private readonly int _mainPid;
    private string _authExitEventName = string.Empty;
    private EventWaitHandle? _authExitEvent;
    private Process? _watchdogProcess;
    private CancellationTokenSource? _monitorCts;
    private bool _enabled;
    private bool _hardenDacl;
    private bool _authorizedShutdown;
    private bool _disposed;

    public event Action<string>? StatusLogged;

    public WatchdogService()
    {
        _mainPid = Environment.ProcessId;
    }

    public void SetEnabled(bool enabled, bool hardenDacl = false)
    {
        lock (_syncLock)
        {
            if (_disposed)
                return;

            if (enabled == _enabled && hardenDacl == _hardenDacl)
                return;

            _hardenDacl = hardenDacl;
            if (enabled)
            {
                if (_enabled)
                {
                    StopWatchdogAuthorizedLocked();
                }
                _enabled = true;
                StartWatchdogLocked();
            }
            else
            {
                _enabled = false;
                StopWatchdogAuthorizedLocked();
            }
        }
    }

    private void StartWatchdogLocked()
    {
        _authorizedShutdown = false;
        _authExitEvent?.Dispose();
        // Unique per-generation event name eliminates race if an older watchdog is still tearing down
        _authExitEventName = $"Local\\AppPrivacyLock_AuthExit_{_mainPid}_{Guid.NewGuid():N}";
        _authExitEvent = new EventWaitHandle(false, EventResetMode.ManualReset, _authExitEventName);

        _monitorCts?.Cancel();
        _monitorCts?.Dispose();
        _monitorCts = new CancellationTokenSource();
        var token = _monitorCts.Token;

        SpawnWatchdogProcessLocked();

        _ = Task.Run(async () =>
        {
            while (!token.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(600, token);

                    bool needRespawn = false;
                    lock (_syncLock)
                    {
                        if (_disposed || !_enabled || _authorizedShutdown || token.IsCancellationRequested)
                            break;

                        bool exited;
                        try
                        {
                            exited = _watchdogProcess == null || _watchdogProcess.HasExited;
                        }
                        catch
                        {
                            exited = true;
                        }

                        if (exited)
                        {
                            needRespawn = true;
                            SpawnWatchdogProcessLocked();
                        }
                    }

                    if (needRespawn)
                    {
                        StatusLogged?.Invoke($"[{DateTime.Now:HH:mm:ss}] 检测到守护进程异常终止，正在自动重建守护...");
                    }
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch
                {
                    // Keep monitor loop alive
                }
            }
        }, token);
    }

    private void SpawnWatchdogProcessLocked()
    {
        string? exePath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath))
            return;

        try
        {
            _watchdogProcess?.Dispose();
            _watchdogProcess = null;

            string daclFlag = _hardenDacl ? $" {HardenDaclArg}" : string.Empty;
            var psi = new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = $"{WatchdogArg} {_mainPid} \"{_authExitEventName}\"{daclFlag}",
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden
            };
            _watchdogProcess = Process.Start(psi);
        }
        catch (Exception ex)
        {
            StatusLogged?.Invoke($"[{DateTime.Now:HH:mm:ss}] 启动双进程守护失败：{ex.Message}");
        }
    }

    /// <summary>
    /// 经过密码 / Windows Hello 授权的合法退出、关闭自我保护或系统关机时调用，通知看门狗和平退出。
    /// </summary>
    public void StopWatchdogAuthorized()
    {
        lock (_syncLock)
        {
            StopWatchdogAuthorizedLocked();
        }
    }

    private void StopWatchdogAuthorizedLocked()
    {
        _authorizedShutdown = true;
        _enabled = false;
        _monitorCts?.Cancel();

        try
        {
            _authExitEvent?.Set();
        }
        catch
        {
            // Ignore
        }

        try
        {
            if (_watchdogProcess != null && !_watchdogProcess.HasExited)
            {
                _watchdogProcess.WaitForExit(1000);
            }
        }
        catch
        {
            // Ignore
        }
        finally
        {
            _watchdogProcess?.Dispose();
            _watchdogProcess = null;
        }
    }

    /// <summary>
    /// 看门狗子进程入口（无窗口、极低内存占用）
    /// </summary>
    public static int RunWatchdogLoop(int parentPid, string exitEventName, bool hardenDacl = false)
    {
        if (hardenDacl)
        {
            ProcessProtectionService.EnableDaclProtection(out _);
        }

        EventWaitHandle? exitEvent = null;
        try
        {
            exitEvent = EventWaitHandle.OpenExisting(exitEventName);
        }
        catch
        {
            // If parent already exited before watchdog opened the event, fall through to check process
        }

        Process? parentProcess = null;
        try
        {
            parentProcess = Process.GetProcessById(parentPid);
        }
        catch
        {
            parentProcess = null;
        }

        while (true)
        {
            if (exitEvent != null && exitEvent.WaitOne(200))
            {
                exitEvent.Dispose();
                parentProcess?.Dispose();
                return 0;
            }

            if (exitEvent == null)
            {
                Thread.Sleep(200);
            }

            bool parentGone;
            try
            {
                parentGone = parentProcess == null || parentProcess.HasExited;
            }
            catch
            {
                parentGone = true;
            }

            if (parentGone)
            {
                if (exitEvent != null && exitEvent.WaitOne(0))
                {
                    exitEvent.Dispose();
                    parentProcess?.Dispose();
                    return 0;
                }

                string? exePath = Environment.ProcessPath;
                if (!string.IsNullOrWhiteSpace(exePath) && File.Exists(exePath))
                {
                    try
                    {
                        Process.Start(new ProcessStartInfo
                        {
                            FileName = exePath,
                            Arguments = MinimizedArg,
                            UseShellExecute = false
                        });
                    }
                    catch
                    {
                        // Ignore relaunch failure
                    }
                }

                exitEvent?.Dispose();
                parentProcess?.Dispose();
                return 0;
            }
        }
    }

    public void Dispose()
    {
        lock (_syncLock)
        {
            if (_disposed)
                return;
            _disposed = true;
            StopWatchdogAuthorizedLocked();
            _authExitEvent?.Dispose();
            _authExitEvent = null;
            _monitorCts?.Dispose();
            _monitorCts = null;
        }
    }
}
