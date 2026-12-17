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
/// 引擎 A（UI Automation 网页隐私锁与浏览审计监控）+ 引擎 B 定时策略同步协调器：
/// - 独立后台 STA 线程轻量读取主流浏览器（Chrome/Edge/Firefox/Brave/360/QQ 等）前台标签页地址栏 URL 与标题；
/// - 支持无痕/InPrivate 窗口、无需安装任何浏览器扩展、不劫持系统代理或证书；
/// - 命中「网页隐私锁」规则时仅对该标签页叠加模糊遮罩并要求密码/Windows Hello 验证，取消可选自动关闭该标签页 (Ctrl+W)；
/// - 定时检测「强力屏蔽」临时放行倒计时到期与全局定时守护日程切换，自动同步浏览器底层策略。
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
    private readonly Dictionary<string, long> _unlockedRuleUntilTicks = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<IntPtr, LockOverlayWindow> _webOverlays = new();
    private readonly HashSet<IntPtr> _disabledBrowserWindows = new();

    private CancellationTokenSource? _cts;
    private Thread? _workerThread;
    private bool _promptInFlight;
    private string? _lastLoggedVisitKey;
    private long _lastLoggedVisitTicks;
    private bool _lastPolicyEffectiveActive;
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
        _lastPolicyEffectiveActive = IsWebGuardActiveNow();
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
        lock (_unlockedRuleUntilTicks)
        {
            _unlockedRuleUntilTicks.Clear();
        }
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

    private bool IsWebGuardActiveNow()
    {
        if (!_configService.Config.ProtectionEnabled || !_configService.Config.WebGuardEnabled)
            return false;

        var sched = _configService.Config.GlobalSchedule;
        return sched == null || sched.IsActiveAt(DateTime.Now);
    }

    private void MonitorLoop(CancellationToken token)
    {
        long nextPolicyMaintenanceTicks = Environment.TickCount64 + 5000;
        long nextCachePruneTicks = Environment.TickCount64 + 15000;

        while (!token.IsCancellationRequested)
        {
            try
            {
                Thread.Sleep(320);
                if (token.IsCancellationRequested)
                    break;

                long nowTicks = Environment.TickCount64;

                // Periodic maintenance: check expired temporary allow windows & schedule transitions
                if (nowTicks >= nextPolicyMaintenanceTicks)
                {
                    nextPolicyMaintenanceTicks = nowTicks + 4000;
                    RunPolicyMaintenance();
                }

                // Prune closed browser windows from UIA address bar cache
                if (nowTicks >= nextCachePruneTicks)
                {
                    nextCachePruneTicks = nowTicks + 15000;
                    foreach (IntPtr stale in _addressBarCache.Keys.Where(h => !Win32.IsWindow(h)).ToList())
                    {
                        _addressBarCache.Remove(stale);
                    }
                }

                bool activeNow = IsWebGuardActiveNow();
                if (!activeNow)
                {
                    if (_webOverlays.Count > 0)
                    {
                        _dispatcher.BeginInvoke(ClearAllWebOverlays);
                    }
                    continue;
                }

                // Skip UIA inspection if there are no active web rules and visit audit logging is disabled
                var activeRules = GetActiveEvaluationRules();
                bool auditVisits = _configService.Config.EnableWebVisitAuditLog;
                if (activeRules.Count == 0 && !auditVisits)
                {
                    if (_webOverlays.Count > 0)
                    {
                        _dispatcher.BeginInvoke(ClearAllWebOverlays);
                    }
                    continue;
                }

                IntPtr fgHwnd = Win32.GetForegroundWindow();
                if (fgHwnd == IntPtr.Zero || !Win32.IsStandardTopLevelWindow(fgHwnd) || Win32.IsIconic(fgHwnd))
                {
                    SyncExistingOverlayPositions(IntPtr.Zero);
                    continue;
                }

                if (!TryGetBrowserProcessName(fgHwnd, out string browserName))
                {
                    SyncExistingOverlayPositions(IntPtr.Zero);
                    continue;
                }

                string title = Win32.GetWindowTitle(fgHwnd);
                string url = TryReadBrowserUrl(fgHwnd, browserName);

                // Optional encrypted web visit audit log
                if (auditVisits && (!string.IsNullOrWhiteSpace(url) || !string.IsNullOrWhiteSpace(title)))
                {
                    RecordVisitIfChanged(browserName, url, title, nowTicks);
                }

                WebGuardRule? matchedRule = FindMatchingRule(activeRules, url, title);
                if (matchedRule == null)
                {
                    // Switched to a safe tab -> immediately remove web overlay on this browser window
                    _dispatcher.BeginInvoke(() => RemoveWebOverlay(fgHwnd));
                    continue;
                }

                if (IsRuleTemporarilyUnlocked(matchedRule.Id, nowTicks))
                {
                    _dispatcher.BeginInvoke(() => RemoveWebOverlay(fgHwnd));
                    continue;
                }

                // Matched a protected or fallback-blocked webpage!
                string displayUrl = !string.IsNullOrWhiteSpace(url) ? url : title;
                _dispatcher.BeginInvoke(() => HandleMatchedWebPageOnUi(fgHwnd, matchedRule, browserName, displayUrl));
            }
            catch
            {
                // Keep background STA loop resilient
            }
        }
    }

    private void RunPolicyMaintenance()
    {
        bool needsSync = false;
        long utcNowTicks = DateTime.UtcNow.Ticks;

        foreach (var rule in _configService.Config.WebRules)
        {
            if (rule.TempAllowUntilUtcTicks > 0 && utcNowTicks >= rule.TempAllowUntilUtcTicks)
            {
                rule.TempAllowUntilUtcTicks = 0;
                needsSync = true;
                _auditLogService.Record(AuditLevel.Info, "网页屏蔽", $"网站「{rule.Name}」({rule.Pattern}) 临时放行已到期，已自动恢复硬屏蔽");
            }
        }

        bool activeNow = IsWebGuardActiveNow();
        if (activeNow != _lastPolicyEffectiveActive)
        {
            _lastPolicyEffectiveActive = activeNow;
            needsSync = true;
        }

        if (needsSync)
        {
            _configService.Save();
            SyncHardBlockPoliciesAsync();
            _dispatcher.BeginInvoke(() =>
            {
                foreach (var r in _configService.Config.WebRules) r.NotifyStatusChanged();
                RulesStateChanged?.Invoke();
            });
        }
    }

    private List<WebGuardRule> GetActiveEvaluationRules()
    {
        // Engine A evaluates all enabled PrivacyLock rules, plus HardBlock rules as fallback when not temporarily allowed
        return _configService.Config.WebRules
            .Where(r => r.IsEnabled && !string.IsNullOrWhiteSpace(r.Pattern) && !r.IsTemporarilyAllowed)
            .ToList();
    }

    private static WebGuardRule? FindMatchingRule(List<WebGuardRule> rules, string url, string title)
    {
        string normUrl = WebPolicyService.NormalizeForBrowserPolicy(url);
        foreach (var rule in rules)
        {
            string pattern = WebPolicyService.NormalizeForBrowserPolicy(rule.Pattern);
            string rawPattern = rule.Pattern.Trim();

            if (!string.IsNullOrWhiteSpace(pattern) && !string.IsNullOrWhiteSpace(normUrl))
            {
                string cleanPat = pattern.TrimStart('*').TrimStart('.');
                if (normUrl.Contains(cleanPat, StringComparison.OrdinalIgnoreCase))
                    return rule;
            }

            if (!string.IsNullOrWhiteSpace(rawPattern) && !string.IsNullOrWhiteSpace(title))
            {
                if (title.Contains(rawPattern, StringComparison.OrdinalIgnoreCase))
                    return rule;
            }
        }
        return null;
    }

    private bool IsRuleTemporarilyUnlocked(string ruleId, long nowTicks)
    {
        lock (_unlockedRuleUntilTicks)
        {
            if (_unlockedRuleUntilTicks.TryGetValue(ruleId, out long until))
            {
                if (nowTicks < until)
                    return true;
                _unlockedRuleUntilTicks.Remove(ruleId);
            }
            return false;
        }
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
                    int durationSec = Math.Max(30, rule.UnlockDurationSeconds);
                    lock (_unlockedRuleUntilTicks)
                    {
                        _unlockedRuleUntilTicks[rule.Id] = Environment.TickCount64 + durationSec * 1000L;
                    }
                    _auditLogService.Record(AuditLevel.Info, "网页隐私锁", $"已验证解锁受保护网页「{rule.Name}」({browserName}: {Truncate(displayTarget, 80)})");
                }

                RemoveWebOverlay(browserHwnd);
                Log($"已放行网页：{rule.Name}");
            }
            else
            {
                _auditLogService.Record(AuditLevel.Warn, "网页拦截", $"拒绝访问受保护网页「{rule.Name}」({browserName}: {Truncate(displayTarget, 80)})");
                if (rule.AutoCloseTabOnCancel || rule.Mode == WebRuleMode.HardBlock)
                {
                    RemoveWebOverlay(browserHwnd);
                    Win32.SendCtrlWToWindow(browserHwnd);
                    Log($"已关闭受限标签页：{rule.Name}");
                }
                else
                {
                    Log($"已保持网页遮罩：{rule.Name}");
                }
            }
        }
        finally
        {
            await Task.Delay(350);
            _promptInFlight = false;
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

    private string TryReadBrowserUrl(IntPtr hwnd, string browserName)
    {
        try
        {
            if (_addressBarCache.TryGetValue(hwnd, out var cachedElem) && cachedElem != null)
            {
                if (cachedElem.TryGetCurrentPattern(ValuePattern.Pattern, out object? patObj) &&
                    patObj is ValuePattern vp)
                {
                    string val = vp.Current.Value ?? string.Empty;
                    if (!string.IsNullOrWhiteSpace(val))
                        return val;
                }
                // Cached element became stale or empty -> clear cache entry
                _addressBarCache.Remove(hwnd);
            }

            AutomationElement? root = AutomationElement.FromHandle(hwnd);
            if (root == null)
                return string.Empty;

            AutomationElement? addressBar = FindAddressBarElement(root, browserName);
            if (addressBar != null)
            {
                _addressBarCache[hwnd] = addressBar;
                if (addressBar.TryGetCurrentPattern(ValuePattern.Pattern, out object? patObj) &&
                    patObj is ValuePattern vp)
                {
                    return vp.Current.Value ?? string.Empty;
                }
            }
        }
        catch
        {
            _addressBarCache.Remove(hwnd);
        }

        return string.Empty;
    }

    private static AutomationElement? FindAddressBarElement(AutomationElement root, string browserName)
    {
        // Fast path for Firefox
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

        // Chromium / Edge / Brave / 360 / QQ / Vivaldi / Opera address bar discovery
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
