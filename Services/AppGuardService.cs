using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Threading;
using AppPrivacyLock.Models;
using AppPrivacyLock.Native;
using AppPrivacyLock.Views;
using Microsoft.Win32;

namespace AppPrivacyLock.Services;

public class AppGuardService : IDisposable
{
    private readonly ConfigService _configService;
    private readonly WindowsHelloService _helloService;
    private readonly AuditLogService _auditLogService;
    private readonly Dispatcher _dispatcher;

    private readonly List<IntPtr> _hooks = new();
    private Win32.WinEventDelegate? _winEventDelegate;

    private int _lockEpoch;
    private readonly HashSet<IntPtr> _hiddenMainWindows = new();
    private sealed record SavedLayerState(uint Pid, ProtectedAppItem Owner, uint ColorKey, uint Flags);

    private readonly Dictionary<uint, (string ProcessName, string? ExePath, long CachedAtTicks)> _processCache = new();
    private const long ProcessCacheTtlMs = 10_000;
    private readonly Dictionary<string, long> _unlockedAtTicks = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, long> _lastForegroundAtTicks = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<IntPtr, LockOverlayWindow> _overlays = new();
    private readonly WindowInputLocks _disabledWindows = new(WindowRecovery.AppInput);
    private readonly Dictionary<IntPtr, SavedLayerState> _cloakedWindows = new();
    private readonly Dictionary<string, ProtectedAppItem> _titleRuleVirtualItems = new(StringComparer.OrdinalIgnoreCase);
    private string _lastEffectiveScheduleSignature = string.Empty;

    private readonly DispatcherTimer _maintenanceTimer;
    private readonly DispatcherTimer _overlaySyncTimer;

    private static readonly HashSet<string> TaskManagerProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Taskmgr",
        "procexp",
        "procexp64",
        "ProcessHacker",
        "SystemInformer"
    };

    private readonly ProtectedAppItem _taskManagerGuardItem = new()
    {
        Id = "__builtin_taskmgr__",
        DisplayName = "任务管理器 / 进程工具",
        ProcessName = "Taskmgr",
        IsEnabled = true,
        IsUnlocked = false
    };

    private string? _activePromptAppKey;
    private string? _lastCooldownAppKey;
    private long _lastAppPromptEndedAtTicks;
    private UnlockWindow? _reusableUnlockWindow;
    private bool _isDisposed;

    public event Action<string>? StatusLogged;
    public event Action? LockStatesChanged;
    public event Action? SessionLocked;
    public event Action<IntPtr, uint>? WindowActivityObserved;

    public AppGuardService(
        ConfigService configService,
        WindowsHelloService helloService,
        AuditLogService auditLogService,
        Dispatcher dispatcher)
    {
        _configService = configService;
        _helloService = helloService;
        _auditLogService = auditLogService;
        _dispatcher = dispatcher;

        _maintenanceTimer = new DispatcherTimer(DispatcherPriority.Background, _dispatcher)
        {
            Interval = TimeSpan.FromSeconds(2)
        };
        _maintenanceTimer.Tick += MaintenanceTimer_Tick;

        _overlaySyncTimer = new DispatcherTimer(DispatcherPriority.Render, _dispatcher)
        {
            Interval = TimeSpan.FromMilliseconds(350)
        };
        _overlaySyncTimer.Tick += OverlaySyncTimer_Tick;
    }

    public void Start()
    {
        if (_hooks.Count > 0)
            return;

        _winEventDelegate = OnWinEvent;
        uint flags = Win32.WINEVENT_OUTOFCONTEXT | Win32.WINEVENT_SKIPOWNPROCESS;

        AddHook(Win32.EVENT_SYSTEM_FOREGROUND, Win32.EVENT_SYSTEM_FOREGROUND, flags);
        AddHook(Win32.EVENT_SYSTEM_MINIMIZESTART, Win32.EVENT_SYSTEM_MINIMIZEEND, flags);
        AddHook(Win32.EVENT_OBJECT_CREATE, Win32.EVENT_OBJECT_HIDE, flags);
        AddHook(Win32.EVENT_OBJECT_LOCATIONCHANGE, Win32.EVENT_OBJECT_NAMECHANGE, flags);

        SystemEvents.SessionSwitch += SystemEvents_SessionSwitch;

        _maintenanceTimer.Start();
        _overlaySyncTimer.Start();
        _lastEffectiveScheduleSignature = ComputeEffectiveScheduleSignature(DateTime.Now);

        // Pre-warm reusable UnlockWindow so popping up takes < 2ms with zero loading animation
        InitializeUnlockWindow();

        Log("窗口隐私守卫已启动（Win32 事件钩子 · 零闪屏秒弹模式）");
        EnforceCurrentWindows();
    }

    internal void InitializeUnlockWindow()
    {
        _reusableUnlockWindow = new UnlockWindow(_configService, _helloService, _auditLogService, reusableMode: true);
        _reusableUnlockWindow.PreWarm();
    }

    private void AddHook(uint minEvent, uint maxEvent, uint flags)
    {
        IntPtr hook = Win32.SetWinEventHook(minEvent, maxEvent, IntPtr.Zero, _winEventDelegate!, 0, 0, flags);
        if (hook != IntPtr.Zero)
        {
            _hooks.Add(hook);
        }
    }

    public bool IsGuardEffectivelyActiveNow()
    {
        if (!_configService.Config.ProtectionEnabled)
            return false;

        DateTime now = DateTime.Now;
        var sched = _configService.Config.GlobalSchedule;
        if (sched == null || sched.IsActiveAt(now))
            return true;

        // Even if GlobalSchedule is sleeping, any app with an active CustomSchedule keeps guard active
        return _configService.Config.ProtectedApps.Any(a =>
            a.IsEnabled && a.CustomSchedule is { Enabled: true } && a.CustomSchedule.IsActiveAt(now));
    }

    public bool IsAppEffectivelyActiveNow(ProtectedAppItem app, DateTime? localNow = null)
    {
        if (!_configService.Config.ProtectionEnabled || !app.IsEnabled)
            return false;

        DateTime now = localNow ?? DateTime.Now;
        if (app.CustomSchedule is { Enabled: true })
            return app.CustomSchedule.IsActiveAt(now);

        var global = _configService.Config.GlobalSchedule;
        return global == null || global.IsActiveAt(now);
    }

    private string ComputeEffectiveScheduleSignature(DateTime localNow)
    {
        if (!_configService.Config.ProtectionEnabled)
            return "OFF";

        var activeKeys = _configService.Config.ProtectedApps
            .Where(a => IsAppEffectivelyActiveNow(a, localNow))
            .Select(a => a.Id)
            .OrderBy(id => id, StringComparer.Ordinal)
            .ToList();

        bool globalActive = _configService.Config.GlobalSchedule == null || _configService.Config.GlobalSchedule.IsActiveAt(localNow);
        return $"{globalActive}|{string.Join(",", activeKeys)}";
    }

    public void LockAllApps(string reason = "手动锁定全部应用")
    {
        _lockEpoch++;
        _unlockedAtTicks.Clear();
        _lastForegroundAtTicks.Clear();

        foreach (var app in _configService.Config.ProtectedApps)
        {
            app.IsUnlocked = false;
        }
        foreach (var item in _titleRuleVirtualItems.Values)
        {
            item.IsUnlocked = false;
        }
        _taskManagerGuardItem.IsUnlocked = false;

        LockStatesChanged?.Invoke();
        Log(reason);

        if (IsGuardEffectivelyActiveNow())
        {
            EnforceCurrentWindows();
        }
    }

    public void LockApp(ProtectedAppItem app, string? reason = null)
    {
        string key = app.NormalizedKey;
        _unlockedAtTicks.Remove(key);
        _lastForegroundAtTicks.Remove(key);
        app.IsUnlocked = false;

        LockStatesChanged?.Invoke();
        Log(reason ?? $"已锁定 {app.DisplayName}");

        if (IsGuardEffectivelyActiveNow() && app.IsEnabled)
        {
            EnforceAppWindows(app, promptIfForeground: false);
        }
    }

    private LockMode GetEffectiveLockMode(ProtectedAppItem app) =>
        app.CustomLockMode ?? _configService.Config.LockMode;

    private int GetEffectiveAutoRelockSeconds(ProtectedAppItem app) =>
        app.CustomAutoRelockSeconds ?? _configService.Config.AutoRelockSeconds;

    private bool GetEffectiveRelockOnMinimize(ProtectedAppItem app) =>
        app.CustomRelockOnMinimize ?? _configService.Config.RelockOnMinimize;

    public void RefreshProtectionMode()
    {
        SyncTitleRuleVirtualItems();
        ReconcileWindowOwners();

        if (!IsGuardEffectivelyActiveNow())
        {
            ClearAllOverlaysAndRestoreInput();
            UncloakAllWindows(includeRecoverySweep: true);
            Log(_configService.Config.ProtectionEnabled
                ? "当前处于非定时守护时段，已自动放行窗口"
                : "全局隐私保护已暂停");
            return;
        }

        // Reconcile per-app effective mode and per-app custom schedule cleanly
        DateTime localNow = DateTime.Now;
        foreach (var app in _configService.Config.ProtectedApps)
        {
            if (!IsAppEffectivelyActiveNow(app, localNow))
            {
                RemoveOverlaysForApp(app);
                UncloakWindowsForApp(app);
            }
            else if (GetEffectiveLockMode(app) == LockMode.MinimizeIntercept)
            {
                RemoveOverlaysForApp(app);
            }
            else
            {
                UncloakWindowsForApp(app);
            }
        }

        if (!_configService.Config.ProtectTaskManager)
        {
            RemoveOverlaysForApp(_taskManagerGuardItem);
            UncloakWindowsForApp(_taskManagerGuardItem);
        }
        else if (GetEffectiveLockMode(_taskManagerGuardItem) == LockMode.MinimizeIntercept)
        {
            RemoveOverlaysForApp(_taskManagerGuardItem);
        }
        else
        {
            UncloakWindowsForApp(_taskManagerGuardItem);
        }

        Log($"保护策略已刷新（全局默认：{_configService.Config.LockMode switch { LockMode.MinimizeIntercept => "最小化拦截", _ => "实时遮罩覆盖" }}）");
        EnforceCurrentWindows();
    }

    public void EnforceCurrentWindows()
    {
        if (!IsGuardEffectivelyActiveNow())
            return;

        SyncTitleRuleVirtualItems();
        DateTime localNow = DateTime.Now;

        foreach (var app in _configService.Config.ProtectedApps.Where(a => IsAppEffectivelyActiveNow(a, localNow) && !a.IsUnlocked))
        {
            EnforceAppWindows(app, promptIfForeground: false);
        }

        bool globalActive = _configService.Config.GlobalSchedule == null || _configService.Config.GlobalSchedule.IsActiveAt(localNow);
        if (globalActive)
        {
            foreach (var titleItem in _titleRuleVirtualItems.Values.Where(a => a.IsEnabled && !a.IsUnlocked))
            {
                EnforceAppWindows(titleItem, promptIfForeground: false);
            }

            if (_configService.Config.ProtectTaskManager && !_taskManagerGuardItem.IsUnlocked)
            {
                EnforceAppWindows(_taskManagerGuardItem, promptIfForeground: false);
            }
        }
    }

    private void EnforceAppWindows(ProtectedAppItem app, bool promptIfForeground)
    {
        IntPtr fg = Win32.GetForegroundWindow();
        LockMode mode = GetEffectiveLockMode(app);

        if (mode == LockMode.MinimizeIntercept)
        {
            // Include SW_HIDE system-tray windows so pre-cloaking Alpha=0 eliminates flash when clicking tray icons!
            var allWindows = GetWindowsForApp(app, includeHidden: true);
            foreach (IntPtr hwnd in allWindows)
            {
                CloakWindowTransparent(hwnd);
                if (Win32.IsWindowVisible(hwnd) && !Win32.IsIconic(hwnd))
                {
                    Win32.ShowWindowAsync(hwnd, Win32.SW_MINIMIZE);
                    if (promptIfForeground && hwnd == fg)
                    {
                        RequestUnlockForApp(app, hwnd);
                    }
                }
            }
        }
        else
        {
            var visibleWindows = GetWindowsForApp(app, includeHidden: false);
            foreach (IntPtr hwnd in visibleWindows)
            {
                if (Win32.IsIconic(hwnd))
                    continue;
                EnsureOverlayForWindow(app, hwnd);
            }
        }
    }

    private void OnWinEvent(
        IntPtr hWinEventHook,
        uint eventType,
        IntPtr hwnd,
        int idObject,
        int idChild,
        uint dwEventThread,
        uint dwmsEventTime)
    {
        if (_isDisposed || hwnd == IntPtr.Zero || idObject != Win32.OBJID_WINDOW)
            return;

        if (eventType is Win32.EVENT_SYSTEM_FOREGROUND
            or Win32.EVENT_OBJECT_SHOW
            or Win32.EVENT_OBJECT_NAMECHANGE
            or Win32.EVENT_OBJECT_LOCATIONCHANGE
            or Win32.EVENT_SYSTEM_MINIMIZESTART
            or Win32.EVENT_SYSTEM_MINIMIZEEND
            or Win32.EVENT_OBJECT_HIDE
            or Win32.EVENT_OBJECT_DESTROY)
        {
            WindowActivityObserved?.Invoke(hwnd, eventType);
        }

        if (eventType == Win32.EVENT_OBJECT_DESTROY || eventType == Win32.EVENT_OBJECT_HIDE)
        {
            RemoveOverlay(hwnd);
            if (eventType == Win32.EVENT_OBJECT_DESTROY)
            {
                _cloakedWindows.Remove(hwnd);
                _hiddenMainWindows.Remove(hwnd);
            }
            else if (IsGuardEffectivelyActiveNow() && Win32.IsTopLevelAppWindow(hwnd, includeHidden: true))
            {
                // Pre-cloak hidden system-tray windows immediately when they hide so clicking the tray icon never flashes!
                var hiddenApp = FindMatchingProtectedApp(hwnd);
                if (hiddenApp != null &&
                    IsAppEffectivelyActiveNow(hiddenApp) &&
                    GetEffectiveLockMode(hiddenApp) == LockMode.MinimizeIntercept)
                {
                    if (!hiddenApp.IsUnlocked)
                    {
                        CloakWindowTransparent(hwnd);
                    }
                    else if (GetEffectiveRelockOnMinimize(hiddenApp))
                    {
                        long nowTicks = Environment.TickCount64;
                        long unlockedTick = _unlockedAtTicks.GetValueOrDefault(hiddenApp.NormalizedKey, 0);
                        if (nowTicks - unlockedTick >= 3000 && GetVisibleWindowsForApp(hiddenApp).Count == 0)
                        {
                            CloakWindowTransparent(hwnd);
                            LockApp(hiddenApp, $"{hiddenApp.DisplayName} 已隐入系统托盘，自动重新上锁");
                        }
                    }
                }
            }
            return;
        }

        if (!IsGuardEffectivelyActiveNow())
            return;

        // Early zero-flash cloak on newly created top-level windows of locked apps BEFORE their first paint
        if (eventType == Win32.EVENT_OBJECT_CREATE)
        {
            int style = Win32.GetWindowLong(hwnd, Win32.GWL_STYLE);
            int exStyle = Win32.GetWindowLong(hwnd, Win32.GWL_EXSTYLE);
            if ((style & Win32.WS_CHILD) == 0 && (exStyle & Win32.WS_EX_TOOLWINDOW) == 0)
            {
                var createdApp = FindMatchingProtectedApp(hwnd);
                if (createdApp != null &&
                    IsAppEffectivelyActiveNow(createdApp) &&
                    !createdApp.IsUnlocked &&
                    GetEffectiveLockMode(createdApp) == LockMode.MinimizeIntercept)
                {
                    CloakWindowTransparent(hwnd);
                    _hiddenMainWindows.Remove(hwnd);
                }
            }
            return;
        }

        if (eventType == Win32.EVENT_OBJECT_LOCATIONCHANGE)
        {
            if (_overlays.TryGetValue(hwnd, out var existingOverlay))
            {
                if (Win32.IsIconic(hwnd) || !Win32.IsWindowVisible(hwnd))
                {
                    existingOverlay.Hide();
                }
                else if (Win32.TryGetAccurateWindowRect(hwnd, out var rect))
                {
                    if (!existingOverlay.IsVisible) existingOverlay.Show();
                    if (!existingOverlay.SyncPosition(rect)) MinimizeWithoutOverlay(hwnd);
                }
            }
            return;
        }

        if (eventType == Win32.EVENT_OBJECT_NAMECHANGE && (_cloakedWindows.ContainsKey(hwnd) || _overlays.ContainsKey(hwnd)))
            ReconcileWindowOwners();
        var matchedApp = FindMatchingProtectedApp(hwnd);
        if (matchedApp == null || !IsAppEffectivelyActiveNow(matchedApp))
            return;

        if (eventType == Win32.EVENT_SYSTEM_MINIMIZESTART)
        {
            if (_overlays.TryGetValue(hwnd, out var overlay))
            {
                overlay.Hide();
            }
            return;
        }

        // Foreground, Show, Title Change, or Restore from Minimize
        if (eventType is Win32.EVENT_SYSTEM_FOREGROUND
            or Win32.EVENT_SYSTEM_MINIMIZEEND
            or Win32.EVENT_OBJECT_SHOW
            or Win32.EVENT_OBJECT_NAMECHANGE)
        {
            if (!Win32.IsStandardTopLevelWindow(hwnd) || Win32.IsIconic(hwnd))
                return;

            string key = matchedApp.NormalizedKey;
            if (matchedApp.IsUnlocked)
            {
                _lastForegroundAtTicks[key] = Environment.TickCount64;
                return;
            }

            if (GetEffectiveLockMode(matchedApp) == LockMode.MinimizeIntercept)
            {
                bool wasForeground = Win32.GetForegroundWindow() == hwnd;
                bool restoredFromTray = _hiddenMainWindows.Remove(hwnd) &&
                    Win32.GetSystemIdleTime().TotalMilliseconds < 1200 &&
                    (Win32.GetWindowLong(hwnd, Win32.GWL_EXSTYLE) & Win32.WS_EX_NOACTIVATE) == 0;
                CloakWindowTransparent(hwnd);
                Win32.ShowWindowAsync(hwnd, Win32.SW_MINIMIZE);
                if (eventType is Win32.EVENT_SYSTEM_FOREGROUND or Win32.EVENT_SYSTEM_MINIMIZEEND ||
                    restoredFromTray || (eventType == Win32.EVENT_OBJECT_SHOW && wasForeground))
                {
                    RequestUnlockForApp(matchedApp, hwnd);
                }
            }
            else
            {
                EnsureOverlayForWindow(matchedApp, hwnd);
            }
        }
    }

    /// <summary>
    /// 供主界面复用的热预热零动画验证弹窗（统一全软件无动画手感，且与窗口拦截互斥防冲突）。
    /// </summary>
    internal bool PromptBusy => _activePromptAppKey != null;

    internal void RaiseActivePrompt() => _reusableUnlockWindow?.BringExistingToFront();

    internal void DismissWebPrompt(LockOverlayWindow overlay)
    {
        if (_reusableUnlockWindow?.Owner == overlay) _reusableUnlockWindow.DismissForTargetChange();
    }

    public async Task<bool> PromptReusableUnlockAsync(string targetTitle, string reasonMessage,
        IntPtr targetHwnd = default, LockOverlayWindow? overlay = null)
    {
        if (_activePromptAppKey != null)
            return false;

        _activePromptAppKey = "__ui_action__";
        try
        {
            if (_reusableUnlockWindow != null)
            {
                var prompt = _reusableUnlockWindow;
                if (overlay != null) prompt.Owner = overlay;
                try { return await prompt.PromptInstantAsync(targetTitle, reasonMessage, targetHwnd); }
                finally { if (overlay != null && !_isDisposed) prompt.Owner = null; }
            }

            var fallback = new UnlockWindow(_configService, _helloService, targetTitle, reasonMessage, _auditLogService);
            return fallback.ShowDialog() == true && fallback.IsAuthenticated;
        }
        finally
        {
            _activePromptAppKey = null;
        }
    }

    private void RequestUnlockForApp(ProtectedAppItem app, IntPtr targetHwnd)
    {
        string key = app.NormalizedKey;
        if (_activePromptAppKey != null)
        {
            // If unlock dialog is already open but buried behind another window, bring it back to foreground
            _dispatcher.BeginInvoke(() => _reusableUnlockWindow?.BringExistingToFront());
            return;
        }
        if (string.Equals(_lastCooldownAppKey, key, StringComparison.OrdinalIgnoreCase) &&
            Environment.TickCount64 - _lastAppPromptEndedAtTicks < 250)
        {
            return;
        }

        int epoch = _lockEpoch;
        _activePromptAppKey = key;
        Log($"已拦截 {app.DisplayName}，等待身份验证...");

        _dispatcher.BeginInvoke(DispatcherPriority.Send, async () =>
        {
            _overlays.TryGetValue(targetHwnd, out var activeOverlay);
            try
            {
                if (_isDisposed || epoch != _lockEpoch ||
                    !ReferenceEquals(FindMatchingProtectedApp(targetHwnd), app)) return;
                activeOverlay?.SetCenterCardVisible(false);
                bool authenticated;
                if (_reusableUnlockWindow != null)
                {
                    var prompt = _reusableUnlockWindow;
                    if (activeOverlay is { IsVisible: true }) prompt.Owner = activeOverlay;
                    try
                    {
                        authenticated = await prompt.PromptInstantAsync(app.DisplayName,
                            $"访问「{app.DisplayName}」需要验证身份", targetHwnd);
                    }
                    finally
                    {
                        if (!_isDisposed && prompt.Owner == activeOverlay) prompt.Owner = null;
                    }
                }
                else
                {
                    var unlockWindow = new UnlockWindow(
                        _configService,
                        _helloService,
                        app.DisplayName,
                        $"访问「{app.DisplayName}」需要验证身份",
                        _auditLogService);
                    authenticated = unlockWindow.ShowDialog() == true && unlockWindow.IsAuthenticated;
                }

                if (authenticated && epoch == _lockEpoch && ReferenceEquals(FindMatchingProtectedApp(targetHwnd), app))
                {
                    UnlockApp(app, targetHwnd);
                }
                else
                {
                    activeOverlay?.SetCenterCardVisible(true);
                    Log($"已取消解锁 {app.DisplayName}，保持锁定状态");
                }
            }
            catch (Exception error)
            {
                Diagnostics.ReportCritical("应用解锁界面异常", error);
                if (!_isDisposed)
                {
                    _reusableUnlockWindow?.DismissForTargetChange();
                    activeOverlay?.SetCenterCardVisible(true);
                    Log("解锁界面未能打开，窗口保持锁定，可再次验证。");
                }
            }
            finally
            {
                _lastCooldownAppKey = key;
                _lastAppPromptEndedAtTicks = Environment.TickCount64;
                _activePromptAppKey = null;
            }
        });
    }

    private void UnlockApp(ProtectedAppItem app, IntPtr targetHwnd)
    {
        string key = app.NormalizedKey;
        long nowTicks = Environment.TickCount64;
        app.IsUnlocked = true;
        _unlockedAtTicks[key] = nowTicks;
        _lastForegroundAtTicks[key] = nowTicks;

        RemoveOverlaysForApp(app);
        UncloakWindowsForApp(app);
        if (targetHwnd != IntPtr.Zero)
        {
            UncloakWindowTransparent(targetHwnd);
            EnsureWindowNotStuckInvisible(targetHwnd);
        }

        LockStatesChanged?.Invoke();
        Log($"已解锁 {app.DisplayName}");

        if (targetHwnd != IntPtr.Zero && Win32.IsWindow(targetHwnd))
        {
            if (Win32.IsIconic(targetHwnd))
            {
                Win32.ShowWindow(targetHwnd, Win32.SW_RESTORE);
            }
            Win32.BringWindowToTop(targetHwnd);
            Win32.SetForegroundWindow(targetHwnd);
        }
    }

    /// <summary>
    /// 将目标窗口在 DWM 合成层设为 Alpha = 0（100% 透明隐形），彻底消除点击任务栏或切回时的闪屏。
    /// </summary>
    private bool CloakWindowTransparent(IntPtr hwnd)
    {
        if (hwnd == IntPtr.Zero || !Win32.IsWindow(hwnd))
            return false;

        Win32.GetWindowThreadProcessId(hwnd, out uint pid);
        if (_cloakedWindows.TryGetValue(hwnd, out var saved))
        {
            if (saved.Pid == pid && (Win32.GetWindowLong(hwnd, Win32.GWL_EXSTYLE) & Win32.WS_EX_LAYERED) != 0)
            {
                TrackHiddenMainWindow(hwnd);
                if (Win32.GetLayeredWindowAttributes(hwnd, out _, out byte current, out uint flagsNow)
                    && current == 0 && (flagsNow & Win32.LWA_ALPHA) != 0)
                    return true;
                return Win32.SetLayeredWindowAttributes(hwnd, saved.ColorKey, 0, saved.Flags | Win32.LWA_ALPHA);
            }
            _cloakedWindows.Remove(hwnd);
        }
        var owner = FindMatchingProtectedApp(hwnd);
        if (owner == null) return false;
        TrackHiddenMainWindow(hwnd);

        int exStyle = Win32.GetWindowLong(hwnd, Win32.GWL_EXSTYLE);
        bool hadLayered = (exStyle & Win32.WS_EX_LAYERED) != 0;

        if (hadLayered)
        {
            // If window already uses per-pixel UpdateLayeredWindow, GetLayeredWindowAttributes returns false; skip safely
            if (!Win32.GetLayeredWindowAttributes(hwnd, out uint crKey, out byte alpha, out uint flags))
                return false;

            byte safeAlpha = alpha == 0 ? (byte)255 : alpha;
            if (!WindowRecovery.SaveLayer(hwnd, true, crKey, safeAlpha, flags)) return false;
            if (!Win32.SetLayeredWindowAttributes(hwnd, crKey, 0, flags | Win32.LWA_ALPHA))
            {
                WindowRecovery.RestoreLayer(hwnd);
                return false;
            }

            _cloakedWindows[hwnd] = new SavedLayerState(pid, owner, crKey, flags);
            Win32.SetTransitionsDisabled(hwnd, true);
            return true;
        }
        else
        {
            if (!WindowRecovery.SaveLayer(hwnd, false, 0, 255, Win32.LWA_ALPHA)) return false;
            Win32.SetWindowLong(hwnd, Win32.GWL_EXSTYLE, exStyle | Win32.WS_EX_LAYERED);
            if (!Win32.SetLayeredWindowAttributes(hwnd, 0, 0, Win32.LWA_ALPHA))
            {
                // Revert if target rejected layered attribute (e.g., UIPI elevated window)
                WindowRecovery.RestoreLayer(hwnd);
                return false;
            }

            _cloakedWindows[hwnd] = new SavedLayerState(pid, owner, 0, Win32.LWA_ALPHA);
            Win32.SetTransitionsDisabled(hwnd, true);
            return true;
        }
    }

    private void TrackHiddenMainWindow(IntPtr hwnd)
    {
        // Owned popups, tool windows and non-activating notifications are not tray restores.
        if (!Win32.IsWindowVisible(hwnd) && Win32.GetWindow(hwnd, 4 /* GW_OWNER */) == IntPtr.Zero &&
            (Win32.GetWindowLong(hwnd, Win32.GWL_EXSTYLE) & Win32.WS_EX_NOACTIVATE) == 0 &&
            Win32.IsTopLevelAppWindow(hwnd, includeHidden: true))
            _hiddenMainWindows.Add(hwnd);
    }

    private void UncloakWindowTransparent(IntPtr hwnd)
    {
        _hiddenMainWindows.Remove(hwnd);
        if (!_cloakedWindows.Remove(hwnd, out var saved))
            return;

        if (!Win32.IsWindow(hwnd))
            return;

        Win32.GetWindowThreadProcessId(hwnd, out uint pid);
        if (pid != saved.Pid) return;
        WindowRecovery.RestoreLayer(hwnd);
    }

    /// <summary>
    /// 崩溃/重启自愈兜底：即使旧进程曾意外退出导致窗口残留 Alpha=0，解锁或退出时也会自动恢复可见性。
    /// </summary>
    private static void EnsureWindowNotStuckInvisible(IntPtr hwnd)
    {
        if (hwnd == IntPtr.Zero || !Win32.IsWindow(hwnd))
            return;

        int exStyle = Win32.GetWindowLong(hwnd, Win32.GWL_EXSTYLE);
        if ((exStyle & Win32.WS_EX_LAYERED) != 0 &&
            Win32.GetLayeredWindowAttributes(hwnd, out _, out byte alpha, out _) &&
            alpha == 0)
        {
            Win32.SetLayeredWindowAttributes(hwnd, 0, 255, Win32.LWA_ALPHA);
            Win32.SetWindowLong(hwnd, Win32.GWL_EXSTYLE, exStyle & ~Win32.WS_EX_LAYERED);
            Win32.RedrawWindow(
                hwnd,
                IntPtr.Zero,
                IntPtr.Zero,
                Win32.RDW_ERASE | Win32.RDW_INVALIDATE | Win32.RDW_FRAME | Win32.RDW_ALLCHILDREN);
        }
    }

    private void UncloakWindowsForApp(ProtectedAppItem app)
    {
        foreach (IntPtr hwnd in GetWindowsForApp(app, includeHidden: true))
        {
            UncloakWindowTransparent(hwnd);
            EnsureWindowNotStuckInvisible(hwnd);
        }

        foreach (IntPtr hwnd in _cloakedWindows.Keys.ToList())
        {
            if (!Win32.IsWindow(hwnd))
            {
                _cloakedWindows.Remove(hwnd);
                continue;
            }
            if (ReferenceEquals(_cloakedWindows[hwnd].Owner, app))
                UncloakWindowTransparent(hwnd);
        }
    }

    private void ReconcileWindowOwners()
    {
        foreach (var (hwnd, state) in _cloakedWindows.ToArray())
        {
            Win32.GetWindowThreadProcessId(hwnd, out uint pid);
            if (pid != state.Pid || !Win32.IsWindow(hwnd) || !ReferenceEquals(FindMatchingProtectedApp(hwnd), state.Owner) ||
                !IsAppEffectivelyActiveNow(state.Owner) || state.Owner.IsUnlocked ||
                GetEffectiveLockMode(state.Owner) != LockMode.MinimizeIntercept)
                UncloakWindowTransparent(hwnd);
        }
        foreach (var (hwnd, overlay) in _overlays.ToArray())
            if (!ReferenceEquals(FindMatchingProtectedApp(hwnd), overlay.AppItem))
                RemoveOverlay(hwnd);
    }

    private void UncloakAllWindows(bool includeRecoverySweep)
    {
        foreach (IntPtr hwnd in _cloakedWindows.Keys.ToList())
        {
            UncloakWindowTransparent(hwnd);
        }
        _cloakedWindows.Clear();

        if (includeRecoverySweep)
        {
            foreach (var app in _configService.Config.ProtectedApps)
            {
                foreach (IntPtr hwnd in GetWindowsForApp(app, includeHidden: true))
                {
                    EnsureWindowNotStuckInvisible(hwnd);
                }
            }
            foreach (IntPtr hwnd in GetWindowsForApp(_taskManagerGuardItem, includeHidden: true))
            {
                EnsureWindowNotStuckInvisible(hwnd);
            }
        }
    }

    private void EnsureOverlayForWindow(ProtectedAppItem app, IntPtr hwnd)
    {
        if (!Win32.TryGetAccurateWindowRect(hwnd, out var rect))
            return;

        if (!_overlays.TryGetValue(hwnd, out var overlay))
        {
            overlay = new LockOverlayWindow(hwnd, app);
            overlay.UnlockRequested += (item, target) => RequestUnlockForApp(item, target);
            overlay.PreviewMouseLeftButtonDown += (_, _) =>
            {
                if (_activePromptAppKey == app.NormalizedKey) RaiseActivePrompt();
            };
            overlay.MinimizeRequested += target =>
            {
                if (Win32.IsWindow(target))
                {
                    Win32.ShowWindow(target, Win32.SW_MINIMIZE);
                    _disabledWindows.Release(target);
                }
                if (_overlays.TryGetValue(target, out var ov))
                {
                    ov.Hide();
                }
            };

            _overlays[hwnd] = overlay;
            overlay.Show();
        }
        else if (!overlay.IsVisible)
        {
            overlay.Show();
        }

        if (!overlay.SyncPosition(rect))
        {
            MinimizeWithoutOverlay(hwnd);
            return;
        }
        if (!_disabledWindows.Acquire(hwnd))
        {
            MinimizeWithoutOverlay(hwnd);
        }
    }

    private void MinimizeWithoutOverlay(IntPtr hwnd)
    {
        Win32.ShowWindowAsync(hwnd, Win32.SW_MINIMIZE);
        RemoveOverlay(hwnd);
    }

    private void RemoveOverlay(IntPtr hwnd)
    {
        if (_overlays.Remove(hwnd, out var overlay))
        {
            try { overlay.Close(); } catch { }
        }

        _disabledWindows.Release(hwnd);
    }

    private void RemoveOverlaysForApp(ProtectedAppItem app)
    {
        var toRemove = _overlays
            .Where(kv => string.Equals(kv.Value.AppItem.NormalizedKey, app.NormalizedKey, StringComparison.OrdinalIgnoreCase))
            .Select(kv => kv.Key)
            .ToList();

        foreach (IntPtr hwnd in toRemove)
        {
            RemoveOverlay(hwnd);
        }
    }

    private void ClearAllOverlaysAndRestoreInput()
    {
        foreach (var overlay in _overlays.Values.ToList())
        {
            try { overlay.Close(); } catch { }
        }
        _overlays.Clear();

        _disabledWindows.ReleaseAll();
    }

    private void OverlaySyncTimer_Tick(object? sender, EventArgs e)
    {
        _disabledWindows.RetryPending();
        if (_isDisposed || !IsGuardEffectivelyActiveNow())
            return;

        // Collect all currently locked apps whose effective mode is BlurOverlay
        DateTime localNow = DateTime.Now;
        var overlayApps = _configService.Config.ProtectedApps
            .Where(a => IsAppEffectivelyActiveNow(a, localNow) && !a.IsUnlocked && GetEffectiveLockMode(a) == LockMode.BlurOverlay)
            .ToList();

        bool globalActive = _configService.Config.GlobalSchedule == null || _configService.Config.GlobalSchedule.IsActiveAt(localNow);
        if (globalActive)
        {
            overlayApps.AddRange(_titleRuleVirtualItems.Values
                .Where(a => a.IsEnabled && !a.IsUnlocked && GetEffectiveLockMode(a) == LockMode.BlurOverlay));

            if (_configService.Config.ProtectTaskManager &&
                !_taskManagerGuardItem.IsUnlocked &&
                GetEffectiveLockMode(_taskManagerGuardItem) == LockMode.BlurOverlay)
            {
                overlayApps.Add(_taskManagerGuardItem);
            }
        }

        if (_overlays.Count == 0 && overlayApps.Count == 0)
            return;

        // Clean up dead windows, unlocked apps, or apps switched to MinimizeIntercept
        foreach (var kv in _overlays.ToList())
        {
            IntPtr hwnd = kv.Key;
            var overlay = kv.Value;

            if (!Win32.IsWindow(hwnd) ||
                !IsAppEffectivelyActiveNow(overlay.AppItem, localNow) ||
                overlay.AppItem.IsUnlocked ||
                GetEffectiveLockMode(overlay.AppItem) != LockMode.BlurOverlay)
            {
                RemoveOverlay(hwnd);
                continue;
            }

            if (Win32.IsIconic(hwnd) || !Win32.IsWindowVisible(hwnd))
            {
                if (overlay.IsVisible) overlay.Hide();
                continue;
            }

            if (Win32.TryGetAccurateWindowRect(hwnd, out var rect))
            {
                if (!overlay.IsVisible) overlay.Show();
                if (!overlay.SyncPosition(rect)) MinimizeWithoutOverlay(hwnd);
            }
        }

        // Catch any newly opened visible windows of BlurOverlay locked apps
        foreach (var app in overlayApps)
        {
            foreach (IntPtr hwnd in GetVisibleWindowsForApp(app))
            {
                if (!Win32.IsIconic(hwnd) && !_overlays.ContainsKey(hwnd))
                {
                    EnsureOverlayForWindow(app, hwnd);
                }
            }
        }
    }

    private void MaintenanceTimer_Tick(object? sender, EventArgs e)
    {
        if (_isDisposed)
            return;

        ReconcileWindowOwners();
        _hiddenMainWindows.RemoveWhere(h => !Win32.IsWindow(h));

        // Detect GlobalSchedule or Per-App CustomSchedule transitions
        DateTime localNow = DateTime.Now;
        string schedSig = ComputeEffectiveScheduleSignature(localNow);
        if (!string.Equals(schedSig, _lastEffectiveScheduleSignature, StringComparison.Ordinal))
        {
            _lastEffectiveScheduleSignature = schedSig;
            RefreshProtectionMode();
            LockStatesChanged?.Invoke();
            return;
        }

        if (!IsGuardEffectivelyActiveNow())
            return;

        SyncTitleRuleVirtualItems();

        long nowTicks = Environment.TickCount64;
        IntPtr fg = Win32.GetForegroundWindow();
        var fgApp = fg != IntPtr.Zero ? FindMatchingProtectedApp(fg) : null;
        if (fgApp != null && fgApp.IsUnlocked)
        {
            _lastForegroundAtTicks[fgApp.NormalizedKey] = nowTicks;
        }

        TimeSpan systemIdle = Win32.GetSystemIdleTime();

        // Periodically pre-cloak any hidden system-tray windows of currently locked MinimizeIntercept apps
        // (catches apps launched silently minimized to tray before user ever clicks their tray icon)
        foreach (var lockedApp in _configService.Config.ProtectedApps
            .Where(a => IsAppEffectivelyActiveNow(a, localNow) && !a.IsUnlocked && GetEffectiveLockMode(a) == LockMode.MinimizeIntercept))
        {
            foreach (IntPtr hwnd in GetWindowsForApp(lockedApp, includeHidden: true))
            {
                if (!CloakWindowTransparent(hwnd) && Win32.IsWindowVisible(hwnd) && !Win32.IsIconic(hwnd))
                {
                    Diagnostics.Report("窗口隐身失败，已请求最小化");
                    Win32.ShowWindowAsync(hwnd, Win32.SW_MINIMIZE);
                }
            }
        }

        var unlockedApps = _configService.Config.ProtectedApps
            .Where(a => a.IsEnabled && a.IsUnlocked)
            .ToList();

        unlockedApps.AddRange(_titleRuleVirtualItems.Values.Where(a => a.IsEnabled && a.IsUnlocked));

        if (_configService.Config.ProtectTaskManager && _taskManagerGuardItem.IsUnlocked)
        {
            unlockedApps.Add(_taskManagerGuardItem);
        }

        foreach (var app in unlockedApps)
        {
            string key = app.NormalizedKey;
            long unlockedTick = _unlockedAtTicks.GetValueOrDefault(key, nowTicks);

            // Give a 3-second monotonic grace window after unlocking so restoring doesn't re-trigger relock
            if (nowTicks - unlockedTick < 3000)
                continue;

            // 1. Relock on minimize or hide-to-tray (per-app override or global default)
            if (GetEffectiveRelockOnMinimize(app))
            {
                var windows = GetVisibleWindowsForApp(app);
                if (windows.Count == 0)
                {
                    LockApp(app, $"{app.DisplayName} 窗口已隐藏/关闭，自动重新上锁");
                    continue;
                }
                if (windows.All(Win32.IsIconic))
                {
                    LockApp(app, $"{app.DisplayName} 已最小化，自动重新上锁");
                    continue;
                }
            }

            // 2. Relock after timeout (monotonic clock immune to system time adjustments)
            int relockSeconds = GetEffectiveAutoRelockSeconds(app);
            if (relockSeconds > 0)
            {
                long lastActiveTick = _lastForegroundAtTicks.GetValueOrDefault(key, unlockedTick);
                bool awayTooLong = (nowTicks - lastActiveTick) >= relockSeconds * 1000L;
                bool idleTooLong = systemIdle.TotalSeconds >= relockSeconds;

                if (awayTooLong || idleTooLong)
                {
                    LockApp(app, $"{app.DisplayName} 超时未操作，已自动重新上锁");
                }
            }
        }
    }

    private void SyncTitleRuleVirtualItems()
    {
        var activeIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rule in _configService.Config.TitleLockRules)
        {
            if (string.IsNullOrWhiteSpace(rule.TitleKeyword))
                continue;

            activeIds.Add(rule.Id);
            if (!_titleRuleVirtualItems.TryGetValue(rule.Id, out var item))
            {
                item = new ProtectedAppItem
                {
                    Id = $"__title_{rule.Id}",
                    ProcessName = $"__title_{rule.Id}"
                };
                _titleRuleVirtualItems[rule.Id] = item;
            }

            item.DisplayName = string.IsNullOrWhiteSpace(rule.Name)
                ? $"标题锁：{rule.TitleKeyword}"
                : $"标题锁：{rule.Name}";
            item.IsEnabled = rule.IsEnabled;
            item.CustomLockMode = rule.LockMode;
            item.CustomAutoRelockSeconds = rule.AutoRelockSeconds;
        }

        foreach (string removedId in _titleRuleVirtualItems.Keys.Where(id => !activeIds.Contains(id)).ToList())
        {
            var removed = _titleRuleVirtualItems[removedId];
            RemoveOverlaysForApp(removed);
            UncloakWindowsForApp(removed);
            _titleRuleVirtualItems.Remove(removedId);
        }
    }

    private void SystemEvents_SessionSwitch(object sender, SessionSwitchEventArgs e)
    {
        if (e.Reason == SessionSwitchReason.SessionLock && _configService.Config.RelockOnSessionLock)
        {
            _dispatcher.BeginInvoke(() =>
            {
                LockAllApps("检测到系统锁屏 (Win+L)，已自动锁定全部受保护应用");
                SessionLocked?.Invoke();
            });
        }
    }

    private ProtectedAppItem? FindMatchingProtectedApp(IntPtr hwnd)
    {
        Win32.GetWindowThreadProcessId(hwnd, out uint pid);
        if (pid == 0 || pid == Environment.ProcessId)
            return null;

        long nowTicks = Environment.TickCount64;
        if (!_processCache.TryGetValue(pid, out var info) || (nowTicks - info.CachedAtTicks) > ProcessCacheTtlMs)
        {
            string? exePath = Win32.TryGetProcessPath(pid);
            string procName = !string.IsNullOrWhiteSpace(exePath)
                ? Path.GetFileNameWithoutExtension(exePath)
                : TryGetProcessName(pid);

            if (string.IsNullOrWhiteSpace(procName))
                return null;

            info = (procName, exePath, nowTicks);
            if (_processCache.Count > 512)
                _processCache.Clear();
            _processCache[pid] = info;
        }

        foreach (var app in _configService.Config.ProtectedApps)
        {
            if (GuardDecisions.MatchesProcess(app, info.ProcessName, info.ExePath))
                return app;
        }

        // Match Window Title Keyword Lock rules (only if any active rules exist)
        if (_configService.Config.TitleLockRules.Count > 0)
        {
            string? title = null;
            foreach (var rule in _configService.Config.TitleLockRules)
            {
                if (!rule.IsEnabled || string.IsNullOrWhiteSpace(rule.TitleKeyword))
                    continue;

                if (!string.IsNullOrWhiteSpace(rule.ProcessFilter) &&
                    !string.Equals(rule.ProcessFilter.Trim(), info.ProcessName, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                title ??= Win32.GetWindowTitle(hwnd);
                if (!string.IsNullOrWhiteSpace(title) &&
                    title.Contains(rule.TitleKeyword.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    if (_titleRuleVirtualItems.TryGetValue(rule.Id, out var virtualItem))
                    {
                        return virtualItem;
                    }
                }
            }
        }

        if (_configService.Config.ProtectTaskManager &&
            TaskManagerProcessNames.Contains(info.ProcessName))
        {
            return _taskManagerGuardItem;
        }

        return null;
    }

    private List<IntPtr> GetVisibleWindowsForApp(ProtectedAppItem app) =>
        GetWindowsForApp(app, includeHidden: false);

    private List<IntPtr> GetWindowsForApp(ProtectedAppItem app, bool includeHidden)
    {
        var result = new List<IntPtr>();
        Win32.EnumWindows((hwnd, _) =>
        {
            if (!Win32.IsTopLevelAppWindow(hwnd, includeHidden))
                return true;

            var matched = FindMatchingProtectedApp(hwnd);
            if (matched != null && string.Equals(matched.NormalizedKey, app.NormalizedKey, StringComparison.OrdinalIgnoreCase))
            {
                result.Add(hwnd);
            }
            return true;
        }, IntPtr.Zero);
        return result;
    }

    private static string TryGetProcessName(uint pid)
    {
        try
        {
            using var proc = Process.GetProcessById((int)pid);
            return proc.ProcessName;
        }
        catch
        {
            return string.Empty;
        }
    }

    private void Log(string message)
    {
        StatusLogged?.Invoke($"[{DateTime.Now:HH:mm:ss}] {message}");
    }

    public void Dispose()
    {
        if (_isDisposed)
            return;
        _isDisposed = true;

        _maintenanceTimer.Stop();
        _overlaySyncTimer.Stop();
        SystemEvents.SessionSwitch -= SystemEvents_SessionSwitch;

        foreach (IntPtr hook in _hooks)
        {
            Win32.UnhookWinEvent(hook);
        }
        _hooks.Clear();

        _reusableUnlockWindow?.ForceCloseReusable();
        _reusableUnlockWindow = null;

        ClearAllOverlaysAndRestoreInput();
        UncloakAllWindows(includeRecoverySweep: true);
    }
}
