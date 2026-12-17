using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Windows.Automation;
using System.Windows.Threading;
using AppPrivacyLock.Models;
using AppPrivacyLock.Native;
using AppPrivacyLock.Views;

namespace AppPrivacyLock.Services;

/// <summary>
/// 引擎 A（UI Automation 网页隐私锁、直接重定向、纯监控告警与浏览审计）+ 引擎 B 定时策略协调器：
/// - 仅在地址栏失去编辑焦点（用户按回车访问、点书签/链接或切换至已加载标签页）时触发拦截，打字/自动补全期间绝不误弹；
/// - 支持四种规则模式：网页隐私锁 / 官方底层硬屏蔽 / 直接拦截（免弹窗立即重定向或关标签）/ 仅监控告警；
/// - 拦截动作支持：保持遮罩 / 关闭标签页 (Ctrl+W) / 重定向到自定义网址（原生 SendInput，不污染剪贴板，自带防死循环）；
/// - 支持「切走敏感标签页立刻重锁」与单规则独立定时日程。
/// </summary>
public class WebGuardService : IDisposable
{
    private static readonly HashSet<string> BrowserProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome",
        "msedge",
        "brave",
        "firefox",
        "opera",
        "vivaldi",
        "360chrome",
        "360se",
        "qqbrowser",
        "sogouexplorer",
        "arc",
        "waterfox",
        "librewolf",
        "centbrowser"
    };

    private readonly ConfigService _configService;
    private readonly AppGuardService _appGuardService;
    private readonly AuditLogService _auditLogService;
    private readonly Dispatcher _dispatcher;

    private readonly Dictionary<IntPtr, AutomationElement?> _addressBarCache = new();
    private readonly Dictionary<string, (long UnlockedAtTicks, long UntilTicks)> _unlockedRules = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<IntPtr, long> _redirectCooldownUntilTicks = new();
    private readonly Dictionary<string, long> _alertCooldownUntilTicks = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _lastMatchedUnlockedRuleIds = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<IntPtr, LockOverlayWindow> _webOverlays = new();
    private readonly HashSet<IntPtr> _disabledBrowserWindows = new();

    private CancellationTokenSource? _cts;
    private Thread? _workerThread;
    private bool _promptInFlight;
    private string? _lastLoggedVisitKey;
    private long _lastLoggedVisitTicks;
    private string _lastHardBlockSignature = string.Empty;
    private string _lastPolicyStatus = "未同步";
    private bool _disposed;

    public event Action<string>? StatusLogged;
    public event Action? RulesStateChanged;

    public string LastPolicyStatus => _lastPolicyStatus;

    public WebGuardService(
        ConfigService configService,
        AppGuardService appGuardService,
        AuditLogService auditLogService,
        Dispatcher dispatcher)
    {
        _configService = configService;
        _appGuardService = appGuardService;
        _auditLogService = auditLogService;
        _dispatcher = dispatcher;
    }

    public void Start()
    {
        if (_cts != null)
            return;

        _cts = new CancellationTokenSource();
        _lastHardBlockSignature = ComputeActiveHardBlockSignature();
        SyncHardBlockPoliciesAsync();

        var token = _cts.Token;
        _workerThread = new Thread(() => MonitorLoop(token))
        {
            IsBackground = true,
            Name = "AppPrivacyLock.WebGuardSTA"
        };
        _workerThread.SetApartmentState(ApartmentState.STA);
        _workerThread.Start();
    }

    public void LockAllWebRules(string reason = "已重新锁定全部网页隐私规则")
    {
        lock (_unlockedRules)
        {
            _unlockedRules.Clear();
        }
        _lastMatchedUnlockedRuleIds.Clear();
        Log(reason);
        RulesStateChanged?.Invoke();
    }

    public void SyncHardBlockPoliciesAsync()
    {
        _ = Task.Run(() =>
        {
            if (_disposed)
                return;

            bool ok = WebPolicyService.SyncPolicies(_configService.Config, out string msg);
            _lastPolicyStatus = msg;
            if (!string.IsNullOrWhiteSpace(msg))
            {
                Log($"[网页策略] {msg}");
            }
            if (ok)
            {
                RulesStateChanged?.Invoke();
            }
        });
    }

    public static bool IsRuleActiveBySchedule(AppConfig config, WebGuardRule rule, DateTime localNow)
    {
        if (!config.ProtectionEnabled || !config.WebGuardEnabled || !rule.IsEnabled)
            return false;

        if (rule.CustomSchedule is { Enabled: true })
            return rule.CustomSchedule.IsActiveAt(localNow);

        return config.GlobalSchedule == null || config.GlobalSchedule.IsActiveAt(localNow);
    }

    public static bool DoesRedirectConflictWithPattern(string redirectUrl, string rulePattern)
    {
        string normTarget = WebPolicyService.NormalizeForBrowserPolicy(redirectUrl);
        string normPattern = WebPolicyService.NormalizeForBrowserPolicy(rulePattern).TrimStart('*').TrimStart('.');
        if (string.IsNullOrWhiteSpace(normTarget) || string.IsNullOrWhiteSpace(normPattern))
            return false;

        return normTarget.Contains(normPattern, StringComparison.OrdinalIgnoreCase);
    }

    private void MonitorLoop(CancellationToken token)
    {
        long nextPolicyMaintenanceTicks = Environment.TickCount64 + 4000;
        long nextCachePruneTicks = Environment.TickCount64 + 15000;

        while (!token.IsCancellationRequested)
        {
            try
            {
                // Faster 160ms responsiveness for foreground browser navigation without noticeable CPU load
                Thread.Sleep(160);
                if (token.IsCancellationRequested)
                    break;

                long nowTicks = Environment.TickCount64;

                if (nowTicks >= nextPolicyMaintenanceTicks)
                {
                    nextPolicyMaintenanceTicks = nowTicks + 4000;
                    RunPolicyMaintenance();
                }

                if (nowTicks >= nextCachePruneTicks)
                {
                    nextCachePruneTicks = nowTicks + 15000;
                    foreach (IntPtr stale in _addressBarCache.Keys.Where(h => !Win32.IsWindow(h)).ToList())
                    {
                        _addressBarCache.Remove(stale);
                        _redirectCooldownUntilTicks.Remove(stale);
                    }
                }

                if (!_configService.Config.ProtectionEnabled || !_configService.Config.WebGuardEnabled)
                {
                    ProcessRelockOnTabLeave(currentMatchedRuleIds: null, nowTicks);
                    if (_webOverlays.Count > 0)
                    {
                        _dispatcher.BeginInvoke(ClearAllWebOverlays);
                    }
                    continue;
                }

                DateTime localNow = DateTime.Now;
                var activeRules = GetActiveEvaluationRules(localNow);
                bool auditVisits = _configService.Config.EnableWebVisitAuditLog;
                if (activeRules.Count == 0 && !auditVisits)
                {
                    ProcessRelockOnTabLeave(currentMatchedRuleIds: null, nowTicks);
                    if (_webOverlays.Count > 0)
                    {
                        _dispatcher.BeginInvoke(ClearAllWebOverlays);
                    }
                    continue;
                }

                IntPtr fgHwnd = Win32.GetForegroundWindow();
                if (fgHwnd == IntPtr.Zero || !Win32.IsStandardTopLevelWindow(fgHwnd) || Win32.IsIconic(fgHwnd))
                {
                    ProcessRelockOnTabLeave(currentMatchedRuleIds: null, nowTicks);
                    SyncExistingOverlayPositions(IntPtr.Zero);
                    continue;
                }

                if (!TryGetBrowserProcessName(fgHwnd, out string browserName))
                {
                    ProcessRelockOnTabLeave(currentMatchedRuleIds: null, nowTicks);
                    SyncExistingOverlayPositions(IntPtr.Zero);
                    continue;
                }

                // Skip re-evaluating right after a redirect so browser completes navigation cleanly
                if (_redirectCooldownUntilTicks.TryGetValue(fgHwnd, out long cooldownUntil) && nowTicks < cooldownUntil)
                {
                    continue;
                }

                var (url, addressBarHasFocus) = TryReadBrowserUrl(fgHwnd, browserName);

                // KEY UX FIX: Never intercept while the user is typing/autocompleting in the address bar!
                // Interception fires only after Enter is pressed (focus leaves address bar) or on tab/link navigation.
                if (addressBarHasFocus)
                {
                    continue;
                }

                string title = Win32.GetWindowTitle(fgHwnd);

                // Optional full web visit audit log
                if (auditVisits && (!string.IsNullOrWhiteSpace(url) || !string.IsNullOrWhiteSpace(title)))
                {
                    RecordVisitIfChanged(browserName, url, title, nowTicks);
                }

                var matchedRules = FindAllMatchingRules(activeRules, url, title);

                // 1. Handle MonitorAlertOnly rules silently (never block or show overlay)
                foreach (var alertRule in matchedRules.Where(r => r.Mode == WebRuleMode.MonitorAlertOnly))
                {
                    RecordMonitorAlertIfDue(alertRule, browserName, url, title, nowTicks);
                }

                // 2. Evaluate enforceable rules (PrivacyLock / DirectIntercept / HardBlock fallback)
                var enforceableMatches = matchedRules.Where(r => r.Mode != WebRuleMode.MonitorAlertOnly).ToList();
                var currentMatchedIds = new HashSet<string>(enforceableMatches.Select(r => r.Id), StringComparer.OrdinalIgnoreCase);
                ProcessRelockOnTabLeave(currentMatchedIds, nowTicks);

                WebGuardRule? matchedRule = enforceableMatches.FirstOrDefault();
                if (matchedRule == null)
                {
                    _dispatcher.BeginInvoke(() => RemoveWebOverlay(fgHwnd));
                    continue;
                }

                if (IsRuleTemporarilyUnlocked(matchedRule.Id, nowTicks))
                {
                    _lastMatchedUnlockedRuleIds.Add(matchedRule.Id);
                    _dispatcher.BeginInvoke(() => RemoveWebOverlay(fgHwnd));
                    continue;
                }

                string displayTarget = !string.IsNullOrWhiteSpace(url) ? url : title;

                if (matchedRule.Mode == WebRuleMode.DirectIntercept)
                {
                    _dispatcher.BeginInvoke(() => HandleDirectInterceptOnUi(fgHwnd, matchedRule, browserName, displayTarget));
                }
                else
                {
                    _dispatcher.BeginInvoke(() => HandleMatchedWebPageOnUi(fgHwnd, matchedRule, browserName, displayTarget));
                }
            }
            catch
            {
                // Keep background STA loop resilient
            }
        }
    }

    private void ProcessRelockOnTabLeave(HashSet<string>? currentMatchedRuleIds, long nowTicks)
    {
        if (_lastMatchedUnlockedRuleIds.Count == 0)
            return;

        foreach (string prevRuleId in _lastMatchedUnlockedRuleIds.ToList())
        {
            if (currentMatchedRuleIds != null && currentMatchedRuleIds.Contains(prevRuleId))
                continue;

            var rule = _configService.Config.WebRules.FirstOrDefault(r =>
                string.Equals(r.Id, prevRuleId, StringComparison.OrdinalIgnoreCase));

            bool shouldRelock = false;
            lock (_unlockedRules)
            {
                if (_unlockedRules.TryGetValue(prevRuleId, out var state))
                {
                    // Keep 2-second grace right after unlock so focus returning to browser doesn't trigger immediate relock
                    if (rule is { RelockOnTabLeave: true } && (nowTicks - state.UnlockedAtTicks) >= 2000)
                    {
                        _unlockedRules.Remove(prevRuleId);
                        shouldRelock = true;
                    }
                }
            }

            _lastMatchedUnlockedRuleIds.Remove(prevRuleId);

            if (shouldRelock && rule != null)
            {
                Log($"已离开敏感标签页，自动重锁网页规则：{rule.Name}");
                _auditLogService.Record(AuditLevel.Info, "网页隐私锁", $"已离开「{rule.Name}」({rule.Pattern}) 标签页，自动重新上锁");
            }
        }
    }

    private void RunPolicyMaintenance()
    {
        bool configChanged = false;
        long utcNowTicks = DateTime.UtcNow.Ticks;

        foreach (var rule in _configService.Config.WebRules)
        {
            if (rule.TempAllowUntilUtcTicks > 0 && utcNowTicks >= rule.TempAllowUntilUtcTicks)
            {
                rule.TempAllowUntilUtcTicks = 0;
                configChanged = true;
                _auditLogService.Record(AuditLevel.Info, "网页屏蔽", $"网站「{rule.Name}」({rule.Pattern}) 临时放行已到期，已自动恢复硬屏蔽");
            }
        }

        string sig = ComputeActiveHardBlockSignature();
        bool policyChanged = !string.Equals(sig, _lastHardBlockSignature, StringComparison.Ordinal);
        _lastHardBlockSignature = sig;

        if (configChanged)
        {
            _configService.Save();
        }

        if (configChanged || policyChanged)
        {
            SyncHardBlockPoliciesAsync();
            _dispatcher.BeginInvoke(() =>
            {
                foreach (var r in _configService.Config.WebRules) r.NotifyStatusChanged();
                RulesStateChanged?.Invoke();
            });
        }
    }

    private string ComputeActiveHardBlockSignature()
    {
        DateTime localNow = DateTime.Now;
        var activeIds = _configService.Config.WebRules
            .Where(r => r.Mode == WebRuleMode.HardBlock &&
                        !r.IsTemporarilyAllowed &&
                        IsRuleActiveBySchedule(_configService.Config, r, localNow))
            .Select(r => r.Id)
            .OrderBy(id => id, StringComparer.Ordinal);
        return string.Join(",", activeIds);
    }

    private List<WebGuardRule> GetActiveEvaluationRules(DateTime localNow)
    {
        return _configService.Config.WebRules
            .Where(r => !string.IsNullOrWhiteSpace(r.Pattern) &&
                        !r.IsTemporarilyAllowed &&
                        IsRuleActiveBySchedule(_configService.Config, r, localNow))
            .ToList();
    }

    private static List<WebGuardRule> FindAllMatchingRules(List<WebGuardRule> rules, string url, string title)
    {
        var matches = new List<WebGuardRule>();
        string normUrl = WebPolicyService.NormalizeForBrowserPolicy(url);

        foreach (var rule in rules)
        {
            string pattern = WebPolicyService.NormalizeForBrowserPolicy(rule.Pattern);
            string rawPattern = rule.Pattern.Trim();

            bool hit = false;
            if (!string.IsNullOrWhiteSpace(pattern) && !string.IsNullOrWhiteSpace(normUrl))
            {
                string cleanPat = pattern.TrimStart('*').TrimStart('.');
                if (normUrl.Contains(cleanPat, StringComparison.OrdinalIgnoreCase))
                    hit = true;
            }

            if (!hit && !string.IsNullOrWhiteSpace(rawPattern) && !string.IsNullOrWhiteSpace(title))
            {
                if (title.Contains(rawPattern, StringComparison.OrdinalIgnoreCase))
                    hit = true;
            }

            if (hit)
            {
                matches.Add(rule);
            }
        }
        return matches;
    }

    private bool IsRuleTemporarilyUnlocked(string ruleId, long nowTicks)
    {
        lock (_unlockedRules)
        {
            if (_unlockedRules.TryGetValue(ruleId, out var state))
            {
                if (nowTicks < state.UntilTicks)
                    return true;
                _unlockedRules.Remove(ruleId);
            }
            return false;
        }
    }

    private void HandleDirectInterceptOnUi(IntPtr browserHwnd, WebGuardRule rule, string browserName, string displayTarget)
    {
        if (_disposed || !Win32.IsWindow(browserHwnd))
            return;

        long nowTicks = Environment.TickCount64;
        if (_redirectCooldownUntilTicks.TryGetValue(browserHwnd, out long until) && nowTicks < until)
            return;

        _redirectCooldownUntilTicks[browserHwnd] = nowTicks + 1400;

        if (rule.InterceptAction == WebInterceptAction.KeepOverlay)
        {
            EnsureWebOverlay(browserHwnd, rule, displayTarget);
            _auditLogService.Record(AuditLevel.Warn, "网页拦截", $"已遮罩拦截「{rule.Name}」({browserName}: {Truncate(displayTarget, 80)})");
            Log($"已直接遮罩拦截：{rule.Name}");
            return;
        }

        RemoveWebOverlay(browserHwnd);
        ExecuteInterceptAction(browserHwnd, rule, browserName, displayTarget);
    }

    private async void HandleMatchedWebPageOnUi(IntPtr browserHwnd, WebGuardRule rule, string browserName, string displayTarget)
    {
        if (_disposed || !Win32.IsWindow(browserHwnd))
            return;

        EnsureWebOverlay(browserHwnd, rule, displayTarget);

        if (_promptInFlight)
            return;

        _promptInFlight = true;
        try
        {
            string title = rule.Mode == WebRuleMode.HardBlock
                ? $"已屏蔽网站：{rule.Name}"
                : $"网页隐私锁：{rule.Name}";
            string subtitle = rule.Mode == WebRuleMode.HardBlock
                ? $"规则「{rule.Pattern}」已禁止访问；验证身份可临时放行 10 分钟"
                : $"访问受保护网页「{rule.Pattern}」需要验证身份";

            bool ok = await _appGuardService.PromptReusableUnlockAsync(title, subtitle, browserHwnd);

            if (ok)
            {
                if (rule.Mode == WebRuleMode.HardBlock)
                {
                    rule.TempAllowUntilUtcTicks = DateTime.UtcNow.AddMinutes(10).Ticks;
                    _configService.Save();
                    SyncHardBlockPoliciesAsync();
                    RulesStateChanged?.Invoke();
                    _auditLogService.Record(AuditLevel.Warn, "网页屏蔽", $"已通过身份验证临时放行屏蔽网站「{rule.Name}」({rule.Pattern}) 10 分钟");
                }
                else
                {
                    long nowTicks = Environment.TickCount64;
                    int durationSec = Math.Max(30, rule.UnlockDurationSeconds);
                    lock (_unlockedRules)
                    {
                        _unlockedRules[rule.Id] = (nowTicks, nowTicks + durationSec * 1000L);
                    }
                    _lastMatchedUnlockedRuleIds.Add(rule.Id);
                    _auditLogService.Record(AuditLevel.Info, "网页隐私锁", $"已验证解锁受保护网页「{rule.Name}」({browserName}: {Truncate(displayTarget, 80)})");
                }

                RemoveWebOverlay(browserHwnd);
                Log($"已放行网页：{rule.Name}");
            }
            else
            {
                if (rule.Mode == WebRuleMode.HardBlock)
                {
                    RemoveWebOverlay(browserHwnd);
                    _redirectCooldownUntilTicks[browserHwnd] = Environment.TickCount64 + 1200;
                    Win32.SendCtrlWToWindow(browserHwnd);
                    _auditLogService.Record(AuditLevel.Warn, "网页拦截", $"拒绝访问硬屏蔽网站「{rule.Name}」({browserName}: {Truncate(displayTarget, 80)})，已关闭标签页");
                }
                else if (rule.InterceptAction == WebInterceptAction.KeepOverlay)
                {
                    _auditLogService.Record(AuditLevel.Warn, "网页拦截", $"取消解锁「{rule.Name}」({browserName}: {Truncate(displayTarget, 80)})，保持遮罩");
                    Log($"已保持网页遮罩：{rule.Name}");
                }
                else
                {
                    RemoveWebOverlay(browserHwnd);
                    _redirectCooldownUntilTicks[browserHwnd] = Environment.TickCount64 + 1400;
                    ExecuteInterceptAction(browserHwnd, rule, browserName, displayTarget);
                }
            }
        }
        finally
        {
            await Task.Delay(300);
            _promptInFlight = false;
        }
    }

    private void ExecuteInterceptAction(IntPtr browserHwnd, WebGuardRule rule, string browserName, string displayTarget)
    {
        if (rule.InterceptAction == WebInterceptAction.RedirectToUrl)
        {
            string safeTarget = DoesRedirectConflictWithPattern(rule.RedirectUrl, rule.Pattern)
                ? "about:blank"
                : Win32.NormalizeRedirectUrl(rule.RedirectUrl);

            Win32.NavigateBrowserToUrl(browserHwnd, safeTarget);
            _auditLogService.Record(AuditLevel.Warn, "网页重定向",
                $"已拦截「{rule.Name}」({browserName}: {Truncate(displayTarget, 70)}) 并重定向至 {safeTarget}");
            Log($"已将受限网页重定向至：{safeTarget}");
        }
        else
        {
            Win32.SendCtrlWToWindow(browserHwnd);
            _auditLogService.Record(AuditLevel.Warn, "网页拦截",
                $"已拦截「{rule.Name}」({browserName}: {Truncate(displayTarget, 70)}) 并关闭该标签页");
            Log($"已关闭受限标签页：{rule.Name}");
        }
    }

    private void EnsureWebOverlay(IntPtr browserHwnd, WebGuardRule rule, string displayTarget)
    {
        if (!Win32.TryGetAccurateWindowRect(browserHwnd, out var rect))
            return;

        if (!_webOverlays.TryGetValue(browserHwnd, out var overlay))
        {
            var virtualItem = new ProtectedAppItem
            {
                Id = $"__web_{rule.Id}",
                DisplayName = $"{rule.ModeBadgeText} · {(string.IsNullOrWhiteSpace(rule.Name) ? rule.Pattern : rule.Name)}",
                ProcessName = Truncate(displayTarget, 48)
            };

            overlay = new LockOverlayWindow(browserHwnd, virtualItem);
            overlay.UnlockRequested += (_, target) => HandleMatchedWebPageOnUi(target, rule, "browser", displayTarget);
            overlay.MinimizeRequested += target =>
            {
                if (Win32.IsWindow(target))
                {
                    Win32.EnableWindow(target, true);
                    _disabledBrowserWindows.Remove(target);
                    Win32.ShowWindow(target, Win32.SW_MINIMIZE);
                }
                if (_webOverlays.TryGetValue(target, out var ov))
                {
                    ov.Hide();
                }
            };

            _webOverlays[browserHwnd] = overlay;
            overlay.Show();
        }
        else if (!overlay.IsVisible)
        {
            overlay.Show();
        }

        if (_disabledBrowserWindows.Add(browserHwnd))
        {
            Win32.EnableWindow(browserHwnd, false);
        }

        overlay.SyncPosition(rect, bringAboveTarget: true);
    }

    private void RemoveWebOverlay(IntPtr browserHwnd)
    {
        if (_webOverlays.Remove(browserHwnd, out var overlay))
        {
            try { overlay.Close(); } catch { }
        }

        if (_disabledBrowserWindows.Remove(browserHwnd) && Win32.IsWindow(browserHwnd))
        {
            Win32.EnableWindow(browserHwnd, true);
        }
    }

    private void ClearAllWebOverlays()
    {
        foreach (IntPtr hwnd in _webOverlays.Keys.ToList())
        {
            RemoveWebOverlay(hwnd);
        }
    }

    private void SyncExistingOverlayPositions(IntPtr activeBrowserHwnd)
    {
        if (_webOverlays.Count == 0)
            return;

        _dispatcher.BeginInvoke(() =>
        {
            foreach (var kv in _webOverlays.ToList())
            {
                IntPtr hwnd = kv.Key;
                var ov = kv.Value;

                if (!Win32.IsWindow(hwnd))
                {
                    RemoveWebOverlay(hwnd);
                    continue;
                }

                if (Win32.IsIconic(hwnd) || !Win32.IsWindowVisible(hwnd))
                {
                    if (ov.IsVisible) ov.Hide();
                    continue;
                }

                if (Win32.TryGetAccurateWindowRect(hwnd, out var rect))
                {
                    if (!ov.IsVisible) ov.Show();
                    ov.SyncPosition(rect, bringAboveTarget: hwnd == activeBrowserHwnd);
                }
            }
        });
    }

    private static bool TryGetBrowserProcessName(IntPtr hwnd, out string browserName)
    {
        browserName = string.Empty;
        Win32.GetWindowThreadProcessId(hwnd, out uint pid);
        if (pid == 0 || pid == Environment.ProcessId)
            return false;

        string? exePath = Win32.TryGetProcessPath(pid);
        string name = !string.IsNullOrWhiteSpace(exePath)
            ? Path.GetFileNameWithoutExtension(exePath)
            : string.Empty;

        if (string.IsNullOrWhiteSpace(name))
        {
            try
            {
                using var p = Process.GetProcessById((int)pid);
                name = p.ProcessName;
            }
            catch
            {
                return false;
            }
        }

        if (BrowserProcessNames.Contains(name))
        {
            browserName = name;
            return true;
        }
        return false;
    }

    private (string Url, bool AddressBarHasFocus) TryReadBrowserUrl(IntPtr hwnd, string browserName)
    {
        try
        {
            if (_addressBarCache.TryGetValue(hwnd, out var cachedElem) && cachedElem != null)
            {
                bool hasFocus = cachedElem.Current.HasKeyboardFocus;
                if (cachedElem.TryGetCurrentPattern(ValuePattern.Pattern, out object? patObj) &&
                    patObj is ValuePattern vp)
                {
                    string val = vp.Current.Value ?? string.Empty;
                    if (!string.IsNullOrWhiteSpace(val) || hasFocus)
                        return (val, hasFocus);
                }
                _addressBarCache.Remove(hwnd);
            }

            AutomationElement? root = AutomationElement.FromHandle(hwnd);
            if (root == null)
                return (string.Empty, false);

            AutomationElement? addressBar = FindAddressBarElement(root, browserName);
            if (addressBar != null)
            {
                _addressBarCache[hwnd] = addressBar;
                bool hasFocus = addressBar.Current.HasKeyboardFocus;
                if (addressBar.TryGetCurrentPattern(ValuePattern.Pattern, out object? patObj) &&
                    patObj is ValuePattern vp)
                {
                    return (vp.Current.Value ?? string.Empty, hasFocus);
                }
                return (string.Empty, hasFocus);
            }
        }
        catch
        {
            _addressBarCache.Remove(hwnd);
        }

        return (string.Empty, false);
    }

    private static AutomationElement? FindAddressBarElement(AutomationElement root, string browserName)
    {
        if (browserName.Contains("firefox", StringComparison.OrdinalIgnoreCase) ||
            browserName.Contains("waterfox", StringComparison.OrdinalIgnoreCase) ||
            browserName.Contains("librewolf", StringComparison.OrdinalIgnoreCase))
        {
            var ffBar = root.FindFirst(
                TreeScope.Descendants,
                new AndCondition(
                    new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Edit),
                    new PropertyCondition(AutomationElement.AutomationIdProperty, "urlbar-input")));
            if (ffBar != null)
                return ffBar;
        }

        var edits = root.FindAll(
            TreeScope.Descendants,
            new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Edit));

        AutomationElement? fallbackCandidate = null;
        for (int i = 0; i < edits.Count; i++)
        {
            AutomationElement elem = edits[i];
            try
            {
                if (!elem.TryGetCurrentPattern(ValuePattern.Pattern, out object? patObj) ||
                    patObj is not ValuePattern vp)
                    continue;

                string name = elem.Current.Name ?? string.Empty;
                string accessKey = elem.Current.AccessKey ?? string.Empty;

                if (accessKey.Contains("Ctrl+L", StringComparison.OrdinalIgnoreCase) ||
                    name.Contains("地址", StringComparison.OrdinalIgnoreCase) ||
                    name.Contains("Address", StringComparison.OrdinalIgnoreCase) ||
                    name.Contains("search bar", StringComparison.OrdinalIgnoreCase) ||
                    name.Contains("URL", StringComparison.OrdinalIgnoreCase))
                {
                    return elem;
                }

                if (fallbackCandidate == null)
                {
                    string val = vp.Current.Value ?? string.Empty;
                    if (val.Contains("://", StringComparison.Ordinal) || val.Contains('.', StringComparison.Ordinal))
                    {
                        fallbackCandidate = elem;
                    }
                }
            }
            catch
            {
                // Skip unavailable UIA nodes
            }
        }

        return fallbackCandidate;
    }

    private void RecordMonitorAlertIfDue(WebGuardRule rule, string browserName, string url, string title, long nowTicks)
    {
        string key = $"{rule.Id}|{url}|{title}";
        if (_alertCooldownUntilTicks.TryGetValue(key, out long until) && nowTicks < until)
            return;

        _alertCooldownUntilTicks[key] = nowTicks + 30_000;
        if (_alertCooldownUntilTicks.Count > 256)
            _alertCooldownUntilTicks.Clear();

        string target = !string.IsNullOrWhiteSpace(url)
            ? $"{Truncate(title, 36)} ({Truncate(url, 80)})"
            : Truncate(title, 80);
        _auditLogService.Record(AuditLevel.Alert, "网页告警",
            $"命中纯监控规则「{rule.Name}」({rule.Pattern})：[{browserName}] {target}");
        Log($"网页告警命中：{rule.Name}");
    }

    private void RecordVisitIfChanged(string browserName, string url, string title, long nowTicks)
    {
        string visitKey = $"{browserName}|{url}|{title}";
        if (visitKey == _lastLoggedVisitKey && (nowTicks - _lastLoggedVisitTicks) < 10_000)
            return;

        _lastLoggedVisitKey = visitKey;
        _lastLoggedVisitTicks = nowTicks;

        string target = !string.IsNullOrWhiteSpace(url)
            ? $"{Truncate(title, 40)} ({Truncate(url, 90)})"
            : Truncate(title, 90);
        _auditLogService.Record(AuditLevel.Info, "网页监控", $"[{browserName}] {target}");
    }

    private static string Truncate(string text, int maxLen)
    {
        if (string.IsNullOrEmpty(text) || text.Length <= maxLen)
            return text;
        return text[..(maxLen - 1)] + "…";
    }

    private void Log(string message)
    {
        StatusLogged?.Invoke($"[{DateTime.Now:HH:mm:ss}] {message}");
    }

    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;

        _cts?.Cancel();
        try { _workerThread?.Join(800); } catch { }
        _cts?.Dispose();
        _cts = null;

        _dispatcher.BeginInvoke(ClearAllWebOverlays);
    }
}
