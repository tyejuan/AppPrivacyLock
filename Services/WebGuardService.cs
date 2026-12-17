using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Threading;
using AppPrivacyLock.Models;
using AppPrivacyLock.Native;
using AppPrivacyLock.Views;

namespace AppPrivacyLock.Services;

public sealed class OpenBrowserTabInfo
{
    public string BrowserDisplayName { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string Url { get; set; } = string.Empty;
    public string SuggestedName { get; set; } = string.Empty;
    public string SuggestedPattern { get; set; } = string.Empty;
    public bool IsActiveTab { get; set; }
    public bool IsSelected { get; set; }

    public string SubtitleText => !string.IsNullOrWhiteSpace(Url)
        ? $"{BrowserDisplayName} · 当前活动标签 · {Url}"
        : $"{BrowserDisplayName} · 后台标签页 · 建议按标题匹配「{SuggestedPattern}」";
}

/// <summary>
/// 引擎 A（UI Automation 网页隐私锁、直接重定向、纯监控告警、后台敏感标签标题遮罩、已打开网页抓取）+ 引擎 B 定时策略协调器：
/// - 由 WinEvent (EVENT_OBJECT_NAMECHANGE / EVENT_SYSTEM_FOREGROUND) 毫秒级即时唤醒，配合热预热复用遮罩窗体消除切标签延时；
/// - 仅在地址栏失去编辑焦点（用户按回车访问、点书签/链接或切换至已加载标签页）时触发拦截，打字/自动补全期间绝不误弹；
/// - 切到同浏览器其他标签页时 0ms 立刻触发「切走即重锁」；
/// - 方案 1 后台敏感标签遮罩：自动学习已命中域名的真实标签标题，用鼠标穿透小遮罩条精准盖住后台敏感标签文字。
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

    private static readonly string[] BrowserTitleSuffixes =
    {
        " - Google Chrome",
        " - Microsoft​ Edge",
        " - Microsoft Edge",
        " - 个人 - Microsoft​ Edge",
        " - 个人 - Microsoft Edge",
        " - Brave",
        " - Mozilla Firefox",
        " - Opera",
        " - Vivaldi",
        " - 360极速浏览器",
        " - 360安全浏览器",
        " - QQ浏览器",
        " - 音频正在播放",
        " - Audio playing"
    };

    private readonly ConfigService _configService;
    private readonly AppGuardService _appGuardService;
    private readonly AuditLogService _auditLogService;
    private readonly Dispatcher _dispatcher;

    private readonly AutoResetEvent _wakeEvent = new(false);
    private readonly Dictionary<IntPtr, AutomationElement?> _addressBarCache = new();
    private readonly Dictionary<string, (long UnlockedAtTicks, long UntilTicks)> _unlockedRules = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, HashSet<string>> _learnedTabTitlesByRule = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<IntPtr, long> _redirectCooldownUntilTicks = new();
    private readonly Dictionary<string, long> _alertCooldownUntilTicks = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _lastMatchedUnlockedRuleIds = new(StringComparer.OrdinalIgnoreCase);

    private LockOverlayWindow? _reusableWebOverlay;
    private IntPtr _overlayTargetHwnd;
    private WebGuardRule? _overlayActiveRule;
    private string _overlayDisplayTarget = string.Empty;
    private readonly HashSet<IntPtr> _disabledBrowserWindows = new();

    private readonly List<TabMaskWindow> _tabMaskPool = new();
    private const int MaxTabMasks = 8;

    private CancellationTokenSource? _cts;
    private Thread? _workerThread;
    private IntPtr _lastBrowserHwnd;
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

        // Pre-warm reusable overlay & initial tab mask pool on UI thread so activation takes ~2ms
        _dispatcher.BeginInvoke(() =>
        {
            if (_disposed) return;

            var placeholder = new ProtectedAppItem { Id = "__web_reusable__", DisplayName = "网页隐私锁" };
            _reusableWebOverlay = new LockOverlayWindow(IntPtr.Zero, placeholder, reusableMode: true);
            _reusableWebOverlay.UnlockRequested += (_, target) =>
            {
                if (_overlayActiveRule != null && target != IntPtr.Zero)
                {
                    HandleMatchedWebPageOnUi(target, _overlayActiveRule, "browser", _overlayDisplayTarget);
                }
            };
            _reusableWebOverlay.MinimizeRequested += target =>
            {
                if (Win32.IsWindow(target))
                {
                    Win32.EnableWindow(target, true);
                    _disabledBrowserWindows.Remove(target);
                    Win32.ShowWindow(target, Win32.SW_MINIMIZE);
                }
                HideWebOverlayOnUi();
            };
            _reusableWebOverlay.PreWarm();

            for (int i = 0; i < 3; i++)
            {
                var mask = new TabMaskWindow();
                mask.PreWarm();
                _tabMaskPool.Add(mask);
            }
        });

        _appGuardService.WindowActivityObserved += OnWindowActivityObserved;

        var token = _cts.Token;
        _workerThread = new Thread(() => MonitorLoop(token))
        {
            IsBackground = true,
            Name = "AppPrivacyLock.WebGuardSTA"
        };
        _workerThread.SetApartmentState(ApartmentState.STA);
        _workerThread.Start();
    }

    private void OnWindowActivityObserved(IntPtr hwnd, uint eventType)
    {
        if (_disposed)
            return;

        if (eventType is Win32.EVENT_SYSTEM_FOREGROUND
            or Win32.EVENT_OBJECT_NAMECHANGE
            or Win32.EVENT_SYSTEM_MINIMIZESTART)
        {
            // Instant <1ms wakeup on tab switches or foreground changes!
            _wakeEvent.Set();
        }
        else if (eventType == Win32.EVENT_OBJECT_LOCATIONCHANGE &&
                 (hwnd == _lastBrowserHwnd || hwnd == _overlayTargetHwnd))
        {
            _wakeEvent.Set();
        }
    }

    public void LockAllWebRules(string reason = "已重新锁定全部网页隐私规则")
    {
        lock (_unlockedRules)
        {
            _unlockedRules.Clear();
        }
        _lastMatchedUnlockedRuleIds.Clear();
        _wakeEvent.Set();
        Log(reason);
        RulesStateChanged?.Invoke();
    }

    public void SyncHardBlockPoliciesAsync()
    {
        _wakeEvent.Set();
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

    /// <summary>
    /// 扫描当前所有已打开浏览器窗口的活动网址与全部标签页，供「添加已打开网页」弹窗展示。
    /// </summary>
    public static Task<List<OpenBrowserTabInfo>> EnumerateOpenBrowserTabsAsync()
    {
        var tcs = new TaskCompletionSource<List<OpenBrowserTabInfo>>();
        var thread = new Thread(() =>
        {
            var results = new List<OpenBrowserTabInfo>();
            var seenKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            try
            {
                var browserWindows = new List<(IntPtr Hwnd, string ProcName)>();
                Win32.EnumWindows((hwnd, _) =>
                {
                    if (!Win32.IsStandardTopLevelWindow(hwnd))
                        return true;

                    if (TryGetBrowserProcessName(hwnd, out string procName))
                    {
                        browserWindows.Add((hwnd, procName));
                    }
                    return true;
                }, IntPtr.Zero);

                foreach (var (hwnd, procName) in browserWindows)
                {
                    string friendlyBrowser = GetFriendlyBrowserName(procName);
                    string winTitle = CleanBrowserTitle(Win32.GetWindowTitle(hwnd));

                    try
                    {
                        var root = AutomationElement.FromHandle(hwnd);
                        if (root == null)
                            continue;

                        // 1. Read active tab's exact URL via address bar
                        string activeUrl = string.Empty;
                        var addr = FindAddressBarElement(root, procName);
                        if (addr != null &&
                            addr.TryGetCurrentPattern(ValuePattern.Pattern, out object? vpObj) &&
                            vpObj is ValuePattern vp)
                        {
                            activeUrl = (vp.Current.Value ?? string.Empty).Trim();
                        }

                        if (!string.IsNullOrWhiteSpace(activeUrl) && !IsInternalNewTabUrl(activeUrl))
                        {
                            string host = ExtractHostOrPattern(activeUrl);
                            string key = $"URL|{host}";
                            if (!string.IsNullOrWhiteSpace(host) && seenKeys.Add(key))
                            {
                                results.Add(new OpenBrowserTabInfo
                                {
                                    BrowserDisplayName = friendlyBrowser,
                                    Title = string.IsNullOrWhiteSpace(winTitle) ? host : winTitle,
                                    Url = activeUrl,
                                    SuggestedName = MakeConciseName(winTitle, host),
                                    SuggestedPattern = host,
                                    IsActiveTab = true
                                });
                            }
                        }

                        // 2. Enumerate all open TabItem entries in the tab strip
                        var tabItems = root.FindAll(
                            TreeScope.Descendants,
                            new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.TabItem));

                        for (int i = 0; i < tabItems.Count; i++)
                        {
                            try
                            {
                                string rawName = tabItems[i].Current.Name ?? string.Empty;
                                string cleanTabTitle = CleanBrowserTitle(rawName);
                                if (string.IsNullOrWhiteSpace(cleanTabTitle) || IsNewTabTitle(cleanTabTitle))
                                    continue;

                                // Skip duplicating the active tab if we already added it with its exact domain
                                if (!string.IsNullOrWhiteSpace(winTitle) &&
                                    !string.IsNullOrWhiteSpace(activeUrl) &&
                                    string.Equals(cleanTabTitle, winTitle, StringComparison.OrdinalIgnoreCase))
                                {
                                    continue;
                                }

                                string keyword = ExtractConciseKeyword(cleanTabTitle);
                                string key = $"TITLE|{cleanTabTitle}";
                                if (seenKeys.Add(key))
                                {
                                    results.Add(new OpenBrowserTabInfo
                                    {
                                        BrowserDisplayName = friendlyBrowser,
                                        Title = cleanTabTitle,
                                        Url = string.Empty,
                                        SuggestedName = MakeConciseName(cleanTabTitle, keyword),
                                        SuggestedPattern = keyword,
                                        IsActiveTab = false
                                    });
                                }
                            }
                            catch
                            {
                                // Skip stale tab node
                            }
                        }
                    }
                    catch
                    {
                        // Fallback to window title if UIA fails for this window
                        if (!string.IsNullOrWhiteSpace(winTitle) && !IsNewTabTitle(winTitle))
                        {
                            string keyword = ExtractConciseKeyword(winTitle);
                            if (seenKeys.Add($"TITLE|{winTitle}"))
                            {
                                results.Add(new OpenBrowserTabInfo
                                {
                                    BrowserDisplayName = friendlyBrowser,
                                    Title = winTitle,
                                    SuggestedName = MakeConciseName(winTitle, keyword),
                                    SuggestedPattern = keyword,
                                    IsActiveTab = true
                                });
                            }
                        }
                    }
                }
            }
            catch
            {
                // Return whatever we gathered
            }

            tcs.TrySetResult(results);
        })
        {
            IsBackground = true,
            Name = "AppPrivacyLock.TabEnumeratorSTA"
        };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        return tcs.Task;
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
        long nextTabMaskScanTicks = 0;

        while (!token.IsCancellationRequested)
        {
            try
            {
                // Event-driven wakeup (<1ms on tab switch) with 140ms fallback heartbeat
                _wakeEvent.WaitOne(140);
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
                    ProcessRelockOnTabLeave(currentMatchedRuleIds: null, isSameBrowserTabSwitch: false, fgIsOwnProcess: false, nowTicks);
                    _dispatcher.BeginInvoke(() =>
                    {
                        HideWebOverlayOnUi();
                        HideAllTabMasksOnUi();
                    });
                    continue;
                }

                DateTime localNow = DateTime.Now;
                var activeRules = GetActiveEvaluationRules(localNow);
                bool auditVisits = _configService.Config.EnableWebVisitAuditLog;
                if (activeRules.Count == 0 && !auditVisits)
                {
                    ProcessRelockOnTabLeave(currentMatchedRuleIds: null, isSameBrowserTabSwitch: false, fgIsOwnProcess: false, nowTicks);
                    _dispatcher.BeginInvoke(() =>
                    {
                        HideWebOverlayOnUi();
                        HideAllTabMasksOnUi();
                    });
                    continue;
                }

                IntPtr fgHwnd = Win32.GetForegroundWindow();
                bool fgIsSelf = IsOwnProcessWindow(fgHwnd);

                if (fgHwnd == IntPtr.Zero || !Win32.IsStandardTopLevelWindow(fgHwnd) || Win32.IsIconic(fgHwnd))
                {
                    ProcessRelockOnTabLeave(currentMatchedRuleIds: null, isSameBrowserTabSwitch: false, fgIsOwnProcess: fgIsSelf, nowTicks);
                    _dispatcher.BeginInvoke(HideAllTabMasksOnUi);
                    SyncExistingOverlayPosition(IntPtr.Zero);
                    continue;
                }

                if (!TryGetBrowserProcessName(fgHwnd, out string browserName))
                {
                    ProcessRelockOnTabLeave(currentMatchedRuleIds: null, isSameBrowserTabSwitch: false, fgIsOwnProcess: fgIsSelf, nowTicks);
                    _dispatcher.BeginInvoke(HideAllTabMasksOnUi);
                    SyncExistingOverlayPosition(IntPtr.Zero);
                    continue;
                }

                bool sameBrowserAsBefore = fgHwnd == _lastBrowserHwnd;
                _lastBrowserHwnd = fgHwnd;

                if (_redirectCooldownUntilTicks.TryGetValue(fgHwnd, out long cooldownUntil) && nowTicks < cooldownUntil)
                {
                    continue;
                }

                var (url, addressBarHasFocus) = TryReadBrowserUrl(fgHwnd, browserName);

                // Never intercept while user is actively typing/autocompleting in the address bar!
                if (addressBarHasFocus)
                {
                    // Still keep background sensitive tab masks updated while user types in a new tab
                    if (_configService.Config.HideSensitiveTabTitles && nowTicks >= nextTabMaskScanTicks)
                    {
                        nextTabMaskScanTicks = nowTicks + 180;
                        UpdateBackgroundTabMasks(fgHwnd, activeRules, nowTicks);
                    }
                    continue;
                }

                string rawTitle = Win32.GetWindowTitle(fgHwnd);
                string cleanTitle = CleanBrowserTitle(rawTitle);

                if (auditVisits && (!string.IsNullOrWhiteSpace(url) || !string.IsNullOrWhiteSpace(cleanTitle)))
                {
                    RecordVisitIfChanged(browserName, url, cleanTitle, nowTicks);
                }

                var matchedRules = FindAllMatchingRules(activeRules, url, rawTitle);

                // Learn clean tab title for matched rules so background tab-strip masking works even for domain-only rules!
                if (!string.IsNullOrWhiteSpace(cleanTitle) && !IsNewTabTitle(cleanTitle))
                {
                    foreach (var r in matchedRules)
                    {
                        RememberLearnedTitle(r.Id, cleanTitle);
                    }
                }

                // 1. Silent MonitorAlertOnly rules
                foreach (var alertRule in matchedRules.Where(r => r.Mode == WebRuleMode.MonitorAlertOnly))
                {
                    RecordMonitorAlertIfDue(alertRule, browserName, url, cleanTitle, nowTicks);
                }

                // 2. Enforceable rules
                var enforceableMatches = matchedRules.Where(r => r.Mode != WebRuleMode.MonitorAlertOnly).ToList();
                var currentMatchedIds = new HashSet<string>(enforceableMatches.Select(r => r.Id), StringComparer.OrdinalIgnoreCase);

                // 0ms immediate relock when user switched to another tab inside the same browser!
                ProcessRelockOnTabLeave(currentMatchedIds, isSameBrowserTabSwitch: sameBrowserAsBefore, fgIsOwnProcess: false, nowTicks);

                WebGuardRule? matchedRule = enforceableMatches.FirstOrDefault();
                if (matchedRule == null)
                {
                    _dispatcher.BeginInvoke(DispatcherPriority.Send, HideWebOverlayOnUi);

                    // Update Solution 1 click-through masks over any background sensitive tabs
                    if (_configService.Config.HideSensitiveTabTitles && nowTicks >= nextTabMaskScanTicks)
                    {
                        nextTabMaskScanTicks = nowTicks + 160;
                        UpdateBackgroundTabMasks(fgHwnd, activeRules, nowTicks);
                    }
                    else if (!_configService.Config.HideSensitiveTabTitles)
                    {
                        _dispatcher.BeginInvoke(HideAllTabMasksOnUi);
                    }
                    continue;
                }

                if (IsRuleTemporarilyUnlocked(matchedRule.Id, nowTicks))
                {
                    _lastMatchedUnlockedRuleIds.Add(matchedRule.Id);
                    _dispatcher.BeginInvoke(DispatcherPriority.Send, HideWebOverlayOnUi);

                    if (_configService.Config.HideSensitiveTabTitles && nowTicks >= nextTabMaskScanTicks)
                    {
                        nextTabMaskScanTicks = nowTicks + 160;
                        UpdateBackgroundTabMasks(fgHwnd, activeRules, nowTicks);
                    }
                    continue;
                }

                // Matched a locked/blocked page -> hide small tab masks and instantaneously show pre-warmed full overlay
                _dispatcher.BeginInvoke(DispatcherPriority.Send, HideAllTabMasksOnUi);
                string displayTarget = !string.IsNullOrWhiteSpace(url) ? url : cleanTitle;

                if (matchedRule.Mode == WebRuleMode.DirectIntercept)
                {
                    _dispatcher.BeginInvoke(DispatcherPriority.Send, () => HandleDirectInterceptOnUi(fgHwnd, matchedRule, browserName, displayTarget));
                }
                else
                {
                    _dispatcher.BeginInvoke(DispatcherPriority.Send, () => HandleMatchedWebPageOnUi(fgHwnd, matchedRule, browserName, displayTarget));
                }
            }
            catch
            {
                // Keep STA monitor loop resilient
            }
        }
    }

    /// <summary>
    /// 方案 1：扫描当前前台浏览器的标签栏 TabItem，找出命中敏感规则（或命中已学习标题）的后台标签页，
    /// 用鼠标穿透小遮罩条精准盖住其标题文字。
    /// </summary>
    private void UpdateBackgroundTabMasks(IntPtr browserHwnd, List<WebGuardRule> activeRules, long nowTicks)
    {
        var maskRules = activeRules.Where(r => r.Mode != WebRuleMode.MonitorAlertOnly).ToList();
        if (maskRules.Count == 0 || _promptInFlight || _overlayTargetHwnd != IntPtr.Zero)
        {
            _dispatcher.BeginInvoke(HideAllTabMasksOnUi);
            return;
        }

        var rectsToMask = new List<(int Left, int Top, int Width, int Height)>();

        try
        {
            var root = AutomationElement.FromHandle(browserHwnd);
            if (root == null)
            {
                _dispatcher.BeginInvoke(HideAllTabMasksOnUi);
                return;
            }

            if (!Win32.TryGetAccurateWindowRect(browserHwnd, out var winRect))
            {
                _dispatcher.BeginInvoke(HideAllTabMasksOnUi);
                return;
            }

            var tabItems = root.FindAll(
                TreeScope.Descendants,
                new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.TabItem));

            for (int i = 0; i < tabItems.Count && rectsToMask.Count < MaxTabMasks; i++)
            {
                AutomationElement tab = tabItems[i];
                try
                {
                    if (tab.Current.IsOffscreen)
                        continue;

                    string rawName = tab.Current.Name ?? string.Empty;
                    if (string.IsNullOrWhiteSpace(rawName))
                        continue;

                    string cleanTabName = CleanBrowserTitle(rawName);
                    if (string.IsNullOrWhiteSpace(cleanTabName) || IsNewTabTitle(cleanTabName))
                        continue;

                    bool isSelected = false;
                    if (tab.TryGetCurrentPattern(SelectionItemPattern.Pattern, out object? selObj) &&
                        selObj is SelectionItemPattern selPat)
                    {
                        isSelected = selPat.Current.IsSelected;
                    }

                    WebGuardRule? hitRule = FindMatchingRuleForTabTitle(maskRules, cleanTabName);
                    if (hitRule == null)
                        continue;

                    // Do not mask the currently selected tab if the user just unlocked it
                    if (isSelected && IsRuleTemporarilyUnlocked(hitRule.Id, nowTicks))
                        continue;

                    Rect r = tab.Current.BoundingRectangle;
                    if (r.IsEmpty || r.Width < 36 || r.Height < 14)
                        continue;

                    // Scale margins proportionally to actual physical tab height (fixes 125%/150%/200% high-DPI screens!)
                    double dpiScale = Math.Clamp(r.Height / 36.0, 0.85, 3.0);
                    int padLeft = (int)Math.Round(5 * dpiScale);
                    int padTop = (int)Math.Round(2 * dpiScale);
                    int padBottom = (int)Math.Round(2 * dpiScale);
                    int padRight = r.Width > 76 * dpiScale
                        ? (int)Math.Round(26 * dpiScale)
                        : (int)Math.Round(5 * dpiScale);

                    int left = Math.Max(winRect.Left, (int)Math.Round(r.Left) + padLeft);
                    int top = Math.Max(winRect.Top, (int)Math.Round(r.Top) + padTop);
                    int right = Math.Min(winRect.Right, (int)Math.Round(r.Right) - padRight);
                    int bottom = Math.Min(winRect.Bottom, (int)Math.Round(r.Bottom) - padBottom);

                    int width = right - left;
                    int height = bottom - top;
                    if (width < 32 || height < 18)
                        continue;

                    rectsToMask.Add((left, top, width, height));
                }
                catch
                {
                    // Skip individual stale TabItem
                }
            }
        }
        catch
        {
            // Ignore transient UIA errors
        }

        _dispatcher.BeginInvoke(DispatcherPriority.Send, () => ApplyTabMasksOnUi(rectsToMask));
    }

    private void ApplyTabMasksOnUi(List<(int Left, int Top, int Width, int Height)> rects)
    {
        if (_disposed || rects.Count == 0 || _promptInFlight || _overlayTargetHwnd != IntPtr.Zero)
        {
            HideAllTabMasksOnUi();
            return;
        }

        while (_tabMaskPool.Count < rects.Count && _tabMaskPool.Count < MaxTabMasks)
        {
            var m = new TabMaskWindow();
            m.PreWarm();
            _tabMaskPool.Add(m);
        }

        for (int i = 0; i < _tabMaskPool.Count; i++)
        {
            if (i < rects.Count)
            {
                var (l, t, w, h) = rects[i];
                _tabMaskPool[i].ShowAtPixelRect(l, t, w, h);
            }
            else if (_tabMaskPool[i].IsVisible)
            {
                _tabMaskPool[i].Hide();
            }
        }
    }

    private void HideAllTabMasksOnUi()
    {
        for (int i = 0; i < _tabMaskPool.Count; i++)
        {
            if (_tabMaskPool[i].IsVisible)
            {
                _tabMaskPool[i].Hide();
            }
        }
    }

    private void RememberLearnedTitle(string ruleId, string cleanTitle)
    {
        lock (_learnedTabTitlesByRule)
        {
            if (!_learnedTabTitlesByRule.TryGetValue(ruleId, out var set))
            {
                set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                _learnedTabTitlesByRule[ruleId] = set;
            }
            if (set.Count > 8)
                set.Clear();
            set.Add(cleanTitle);
        }
    }

    private WebGuardRule? FindMatchingRuleForTabTitle(List<WebGuardRule> rules, string cleanTabTitle)
    {
        foreach (var rule in rules)
        {
            string rawPat = rule.Pattern.Trim();
            string cleanPat = WebPolicyService.NormalizeForBrowserPolicy(rawPat).TrimStart('*').TrimStart('.');

            if (!string.IsNullOrWhiteSpace(rawPat) &&
                cleanTabTitle.Contains(rawPat, StringComparison.OrdinalIgnoreCase))
            {
                return rule;
            }

            // Match domain base name (e.g. "bilibili" from "bilibili.com")
            if (!string.IsNullOrWhiteSpace(cleanPat) && cleanPat.Contains('.'))
            {
                string firstLabel = cleanPat.Split('.')[0];
                if (firstLabel.Length >= 4 && firstLabel != "www" && firstLabel != "mail" &&
                    cleanTabTitle.Contains(firstLabel, StringComparison.OrdinalIgnoreCase))
                {
                    return rule;
                }
            }

            // Match titles learned dynamically when user visited the domain!
            lock (_learnedTabTitlesByRule)
            {
                if (_learnedTabTitlesByRule.TryGetValue(rule.Id, out var learned))
                {
                    foreach (string lt in learned)
                    {
                        if (string.Equals(cleanTabTitle, lt, StringComparison.OrdinalIgnoreCase) ||
                            cleanTabTitle.Contains(lt, StringComparison.OrdinalIgnoreCase) ||
                            lt.Contains(cleanTabTitle, StringComparison.OrdinalIgnoreCase))
                        {
                            return rule;
                        }
                    }
                }
            }
        }
        return null;
    }

    private void ProcessRelockOnTabLeave(HashSet<string>? currentMatchedRuleIds, bool isSameBrowserTabSwitch, bool fgIsOwnProcess, long nowTicks)
    {
        if (_lastMatchedUnlockedRuleIds.Count == 0)
            return;

        // Do not relock during the brief millisecond focus transition when our own UnlockWindow closes
        if (fgIsOwnProcess)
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
                    // 0ms instant relock when switching to another tab inside the same browser;
                    // brief 600ms focus-settle grace only when leaving browser to another app
                    long requiredGraceMs = isSameBrowserTabSwitch ? 0 : 600;
                    if (rule is { RelockOnTabLeave: true } && (nowTicks - state.UnlockedAtTicks) >= requiredGraceMs)
                    {
                        _unlockedRules.Remove(prevRuleId);
                        shouldRelock = true;
                    }
                }
            }

            _lastMatchedUnlockedRuleIds.Remove(prevRuleId);

            if (shouldRelock && rule != null)
            {
                Log($"已离开敏感标签页，立即重锁网页规则：{rule.Name}");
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
            ShowReusableWebOverlayOnUi(browserHwnd, rule, displayTarget);
            _auditLogService.Record(AuditLevel.Warn, "网页拦截", $"已遮罩拦截「{rule.Name}」({browserName}: {Truncate(displayTarget, 80)})");
            Log($"已直接遮罩拦截：{rule.Name}");
            return;
        }

        HideWebOverlayOnUi();
        ExecuteInterceptAction(browserHwnd, rule, browserName, displayTarget);
    }

    private async void HandleMatchedWebPageOnUi(IntPtr browserHwnd, WebGuardRule rule, string browserName, string displayTarget)
    {
        if (_disposed || !Win32.IsWindow(browserHwnd))
            return;

        ShowReusableWebOverlayOnUi(browserHwnd, rule, displayTarget);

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

                HideWebOverlayOnUi();
                Win32.ForceForegroundWindow(browserHwnd);
                Log($"已放行网页：{rule.Name}");
            }
            else
            {
                if (rule.Mode == WebRuleMode.HardBlock)
                {
                    HideWebOverlayOnUi();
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
                    HideWebOverlayOnUi();
                    _redirectCooldownUntilTicks[browserHwnd] = Environment.TickCount64 + 1400;
                    ExecuteInterceptAction(browserHwnd, rule, browserName, displayTarget);
                }
            }
        }
        finally
        {
            await Task.Delay(180);
            _promptInFlight = false;
            _wakeEvent.Set();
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

    private void ShowReusableWebOverlayOnUi(IntPtr browserHwnd, WebGuardRule rule, string displayTarget)
    {
        if (_reusableWebOverlay == null || !Win32.TryGetAccurateWindowRect(browserHwnd, out var rect))
            return;

        if (_overlayTargetHwnd != IntPtr.Zero && _overlayTargetHwnd != browserHwnd)
        {
            RestoreBrowserInput(_overlayTargetHwnd);
        }

        _overlayTargetHwnd = browserHwnd;
        _overlayActiveRule = rule;
        _overlayDisplayTarget = displayTarget;

        var virtualItem = new ProtectedAppItem
        {
            Id = $"__web_{rule.Id}",
            DisplayName = $"{rule.ModeBadgeText} · {(string.IsNullOrWhiteSpace(rule.Name) ? rule.Pattern : rule.Name)}",
            ProcessName = Truncate(displayTarget, 48)
        };

        _reusableWebOverlay.UpdateTarget(browserHwnd, virtualItem);
        if (!_reusableWebOverlay.IsVisible)
        {
            _reusableWebOverlay.Show();
        }

        if (_disabledBrowserWindows.Add(browserHwnd))
        {
            Win32.EnableWindow(browserHwnd, false);
        }

        _reusableWebOverlay.SyncPosition(rect, bringAboveTarget: true);
    }

    private void HideWebOverlayOnUi()
    {
        if (_reusableWebOverlay != null && _reusableWebOverlay.IsVisible)
        {
            _reusableWebOverlay.Hide();
        }

        if (_overlayTargetHwnd != IntPtr.Zero)
        {
            RestoreBrowserInput(_overlayTargetHwnd);
            _overlayTargetHwnd = IntPtr.Zero;
        }
        _overlayActiveRule = null;
    }

    private void RestoreBrowserInput(IntPtr browserHwnd)
    {
        if (_disabledBrowserWindows.Remove(browserHwnd) && Win32.IsWindow(browserHwnd))
        {
            Win32.EnableWindow(browserHwnd, true);
        }
    }

    private void SyncExistingOverlayPosition(IntPtr activeBrowserHwnd)
    {
        if (_overlayTargetHwnd == IntPtr.Zero)
            return;

        _dispatcher.BeginInvoke(() =>
        {
            if (_overlayTargetHwnd == IntPtr.Zero || _reusableWebOverlay == null)
                return;

            if (!Win32.IsWindow(_overlayTargetHwnd))
            {
                HideWebOverlayOnUi();
                return;
            }

            if (Win32.IsIconic(_overlayTargetHwnd) || !Win32.IsWindowVisible(_overlayTargetHwnd))
            {
                if (_reusableWebOverlay.IsVisible) _reusableWebOverlay.Hide();
                return;
            }

            if (Win32.TryGetAccurateWindowRect(_overlayTargetHwnd, out var rect))
            {
                if (!_reusableWebOverlay.IsVisible) _reusableWebOverlay.Show();
                _reusableWebOverlay.SyncPosition(rect, bringAboveTarget: _overlayTargetHwnd == activeBrowserHwnd);
            }
        });
    }

    private static bool IsOwnProcessWindow(IntPtr hwnd)
    {
        if (hwnd == IntPtr.Zero)
            return false;
        Win32.GetWindowThreadProcessId(hwnd, out uint pid);
        return pid == Environment.ProcessId;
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

    private static string GetFriendlyBrowserName(string procName) => procName.ToLowerInvariant() switch
    {
        "chrome" => "Chrome",
        "msedge" => "Edge",
        "firefox" => "Firefox",
        "brave" => "Brave",
        "opera" => "Opera",
        "vivaldi" => "Vivaldi",
        "360chrome" => "360极速浏览器",
        "360se" => "360安全浏览器",
        "qqbrowser" => "QQ浏览器",
        "arc" => "Arc",
        _ => procName
    };

    private static string CleanBrowserTitle(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return string.Empty;

        string s = raw.Trim();
        // Strip Chrome/Edge memory usage / tab status suffixes like " - 内存使用量：85 MB"
        int memIdx = s.IndexOf(" - 内存使用量", StringComparison.Ordinal);
        if (memIdx > 0) s = s[..memIdx];
        int memEnIdx = s.IndexOf(" - Memory usage", StringComparison.OrdinalIgnoreCase);
        if (memEnIdx > 0) s = s[..memEnIdx];

        foreach (string suffix in BrowserTitleSuffixes)
        {
            if (s.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
            {
                s = s[..^suffix.Length].Trim();
            }
        }
        return s.Trim();
    }

    private static bool IsNewTabTitle(string title) =>
        title.Equals("新标签页", StringComparison.OrdinalIgnoreCase) ||
        title.Equals("New Tab", StringComparison.OrdinalIgnoreCase) ||
        title.Equals("起始页", StringComparison.OrdinalIgnoreCase) ||
        title.Equals("Start Page", StringComparison.OrdinalIgnoreCase) ||
        title.Equals("无痕式", StringComparison.OrdinalIgnoreCase) ||
        title.Equals("InPrivate", StringComparison.OrdinalIgnoreCase);

    private static bool IsInternalNewTabUrl(string url)
    {
        string lower = url.Trim().ToLowerInvariant();
        return lower.StartsWith("chrome://newtab", StringComparison.Ordinal) ||
               lower.StartsWith("edge://newtab", StringComparison.Ordinal) ||
               lower.StartsWith("about:newtab", StringComparison.Ordinal) ||
               lower.StartsWith("about:blank", StringComparison.Ordinal);
    }

    private static string ExtractHostOrPattern(string rawUrl)
    {
        string normalized = Win32.NormalizeRedirectUrl(rawUrl);
        if (Uri.TryCreate(normalized, UriKind.Absolute, out var uri) && !string.IsNullOrWhiteSpace(uri.Host))
        {
            string host = uri.Host.ToLowerInvariant();
            if (host.StartsWith("www.", StringComparison.Ordinal))
                host = host[4..];
            return host;
        }
        return WebPolicyService.NormalizeForBrowserPolicy(rawUrl);
    }

    private static string ExtractConciseKeyword(string cleanTitle)
    {
        // Prefer concise brand/page segment before common separators when title is long
        if (cleanTitle.Length <= 24)
            return cleanTitle;

        string[] seps = { " - ", " _ ", " | ", " — " };
        foreach (string sep in seps)
        {
            int idx = cleanTitle.LastIndexOf(sep, StringComparison.Ordinal);
            if (idx > 0 && cleanTitle.Length - (idx + sep.Length) >= 2 && cleanTitle.Length - (idx + sep.Length) <= 22)
            {
                return cleanTitle[(idx + sep.Length)..].Trim();
            }
        }
        return cleanTitle[..24].Trim();
    }

    private static string MakeConciseName(string title, string fallback)
    {
        string src = string.IsNullOrWhiteSpace(title) ? fallback : title;
        return src.Length > 26 ? src[..25] + "…" : src;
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

        _appGuardService.WindowActivityObserved -= OnWindowActivityObserved;
        _cts?.Cancel();
        _wakeEvent.Set();
        try { _workerThread?.Join(800); } catch { }
        _cts?.Dispose();
        _cts = null;
        _wakeEvent.Dispose();

        _dispatcher.BeginInvoke(() =>
        {
            HideWebOverlayOnUi();
            _reusableWebOverlay?.ForceCloseReusable();
            _reusableWebOverlay = null;

            foreach (var mask in _tabMaskPool)
            {
                mask.ForceClose();
            }
            _tabMaskPool.Clear();

            foreach (IntPtr hwnd in _disabledBrowserWindows.ToList())
            {
                if (Win32.IsWindow(hwnd))
                    Win32.EnableWindow(hwnd, true);
            }
            _disabledBrowserWindows.Clear();
        });
    }
}
