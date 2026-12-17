using System.Collections.Concurrent;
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
/// - 区分「域名/路径规则」与「关键词规则」：域名规则严格校验 URL Host/Path，绝不因搜索引擎 ?q= 误伤普通网页；
/// - 打字输入新网址时绝不误弹；但停留在已加载的受保护网页上点击地址栏无法逃避超时重锁；
/// - 拖动浏览器窗口时先瞬时隐藏遮罩条，停稳后立刻重新贴合（零残影），且 Z 序不压盖右键菜单与弹窗。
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

    private readonly object _stateLock = new();
    private readonly AutoResetEvent _wakeEvent = new(false);
    private readonly Dictionary<IntPtr, AutomationElement?> _addressBarCache = new();
    private readonly Dictionary<string, (long UnlockedAtTicks, long UntilTicks)> _unlockedRules = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, HashSet<string>> _learnedTabTitlesByRule = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _lastMatchedUnlockedRuleIds = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<IntPtr, long> _redirectCooldownUntilTicks = new();
    private readonly ConcurrentDictionary<string, long> _alertCooldownUntilTicks = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<IntPtr, (string Url, string CleanTitle)> _lastCommittedPageByHwnd = new();
    private readonly ConcurrentDictionary<IntPtr, (string Title, int Streak)> _cancelStreakByHwnd = new();

    private LockOverlayWindow? _reusableWebOverlay;
    private IntPtr _overlayTargetHwnd;
    private WebGuardRule? _overlayActiveRule;
    private string _overlayDisplayTarget = string.Empty;
    private readonly HashSet<IntPtr> _disabledBrowserWindows = new();

    private readonly List<TabMaskWindow> _tabMaskPool = new();
    private const int MaxTabMasks = 8;

    private CancellationTokenSource? _cts;
    private Thread? _workerThread;
    private long _lastBrowserHwndLong;
    private long _tabMaskFreezeUntilTicks;
    private volatile bool _promptInFlight;
    private volatile bool _curtainTransitionInFlight;
    private string? _lastLoggedVisitKey;
    private long _lastLoggedVisitTicks;
    private string _lastHardBlockSignature = string.Empty;
    private string _lastPolicyStatus = "未同步";
    private volatile bool _disposed;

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

    /// <summary>
    /// 供「添加已打开网页」等场景预注入标签标题，无需先切进去一次即可立刻遮住后台敏感标签标题。
    /// </summary>
    public void PreLearnTabTitle(string ruleId, string tabTitle)
    {
        string clean = CleanBrowserTitle(tabTitle);
        if (!string.IsNullOrWhiteSpace(ruleId) && !string.IsNullOrWhiteSpace(clean) && !IsNewTabTitle(clean))
        {
            RememberLearnedTitle(ruleId, clean);
            _wakeEvent.Set();
        }
    }

    private void OnWindowActivityObserved(IntPtr hwnd, uint eventType)
    {
        if (_disposed)
            return;

        if (eventType is Win32.EVENT_SYSTEM_FOREGROUND
            or Win32.EVENT_OBJECT_NAMECHANGE
            or Win32.EVENT_SYSTEM_MINIMIZESTART)
        {
            _wakeEvent.Set();
        }
        else if (eventType == Win32.EVENT_OBJECT_LOCATIONCHANGE)
        {
            IntPtr lastBrowser = new IntPtr(Interlocked.Read(ref _lastBrowserHwndLong));
            if (hwnd == lastBrowser || hwnd == _overlayTargetHwnd)
            {
                // Hide floating tab masks instantaneously during window drag/resize to eliminate lag ghosting,
                // then re-snap cleanly 90ms after movement stops.
                Interlocked.Exchange(ref _tabMaskFreezeUntilTicks, Environment.TickCount64 + 90);
                _dispatcher.BeginInvoke(DispatcherPriority.Send, HideAllTabMasksOnUi);
                _wakeEvent.Set();
            }
        }
    }

    public void LockAllWebRules(string reason = "已重新锁定全部网页隐私规则")
    {
        lock (_stateLock)
        {
            _unlockedRules.Clear();
            _lastMatchedUnlockedRuleIds.Clear();
        }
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
                // Return gathered results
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

        if (IsDomainOrPathPattern(rulePattern))
        {
            return MatchesDomainOrPathUrl(redirectUrl, rulePattern);
        }

        return normTarget.Contains(normPattern, StringComparison.OrdinalIgnoreCase);
    }

    private List<WebGuardRule> GetRulesSnapshotSafe()
    {
        // Defensive copy tolerant of concurrent UI list modifications
        for (int attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                return _configService.Config.WebRules.ToList();
            }
            catch (InvalidOperationException)
            {
                Thread.Sleep(5);
            }
            catch (ArgumentException)
            {
                Thread.Sleep(5);
            }
        }
        return new List<WebGuardRule>();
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
                        _redirectCooldownUntilTicks.TryRemove(stale, out _);
                        _lastCommittedPageByHwnd.TryRemove(stale, out _);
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

                IntPtr prevBrowser = new IntPtr(Interlocked.Exchange(ref _lastBrowserHwndLong, fgHwnd.ToInt64()));
                bool sameBrowserAsBefore = fgHwnd == prevBrowser;

                if (_curtainTransitionInFlight)
                {
                    // Curtain is currently covering a cancel-close or redirect transition; never lift it prematurely!
                    continue;
                }

                if (_redirectCooldownUntilTicks.TryGetValue(fgHwnd, out long cooldownUntil) && nowTicks < cooldownUntil)
                {
                    continue;
                }

                // Fast-path (<0.1ms): check window title against keyword rules & exact learned titles BEFORE UIA call
                // so switching from a normal tab to a previously-seen sensitive tab drops the dark curtain in <3ms
                // without ever false-flashing on Google/Baidu search result pages!
                string fastRawTitle = Win32.GetWindowTitle(fgHwnd);
                string fastCleanTitle = CleanBrowserTitle(fastRawTitle);
                if (!string.IsNullOrWhiteSpace(fastCleanTitle) && !IsNewTabTitle(fastCleanTitle))
                {
                    var fastHit = FindFastTitlePreDropRule(
                        activeRules.Where(r => r.Mode != WebRuleMode.MonitorAlertOnly).ToList(),
                        fastCleanTitle);
                    if (fastHit != null && !IsRuleTemporarilyUnlocked(fastHit.Id, nowTicks))
                    {
                        _dispatcher.BeginInvoke(DispatcherPriority.Send, () =>
                        {
                            if (!_disposed && !_curtainTransitionInFlight)
                            {
                                HideAllTabMasksOnUi();
                                ShowReusableWebOverlayOnUi(fgHwnd, fastHit, fastCleanTitle, keepCurtainTopMost: true);
                            }
                        });
                    }
                }

                var (rawAddressUrl, addressBarHasFocus) = TryReadBrowserUrl(fgHwnd, browserName);
                string rawTitle = Win32.GetWindowTitle(fgHwnd);
                string cleanTitle = CleanBrowserTitle(rawTitle);

                string evalUrl = rawAddressUrl;
                string evalTitle = rawTitle;

                if (addressBarHasFocus)
                {
                    // Distinguish "actively typing a new URL draft" vs "sitting on an already-loaded sensitive page and clicking address bar"
                    if (_lastCommittedPageByHwnd.TryGetValue(fgHwnd, out var committed) &&
                        !string.IsNullOrWhiteSpace(committed.Url) &&
                        AreSameCommittedUrl(rawAddressUrl, committed.Url))
                    {
                        // User merely clicked the address bar of an already loaded page -> still enforce relock!
                        evalUrl = committed.Url;
                        evalTitle = committed.CleanTitle;
                    }
                    else
                    {
                        // User is genuinely typing/autocompleting a new URL -> never pop unlock dialog before Enter!
                        MaybeUpdateBackgroundTabMasks(fgHwnd, activeRules, nowTicks, ref nextTabMaskScanTicks);
                        continue;
                    }
                }
                else
                {
                    _lastCommittedPageByHwnd[fgHwnd] = (rawAddressUrl, cleanTitle);
                }

                if (auditVisits && (!string.IsNullOrWhiteSpace(evalUrl) || !string.IsNullOrWhiteSpace(cleanTitle)))
                {
                    RecordVisitIfChanged(browserName, evalUrl, cleanTitle, nowTicks);
                }

                var matchedRules = FindAllMatchingRules(activeRules, evalUrl, evalTitle);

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
                    RecordMonitorAlertIfDue(alertRule, browserName, evalUrl, cleanTitle, nowTicks);
                }

                // 2. Enforceable rules
                var enforceableMatches = matchedRules.Where(r => r.Mode != WebRuleMode.MonitorAlertOnly).ToList();
                var currentMatchedIds = new HashSet<string>(enforceableMatches.Select(r => r.Id), StringComparer.OrdinalIgnoreCase);

                ProcessRelockOnTabLeave(currentMatchedIds, isSameBrowserTabSwitch: sameBrowserAsBefore, fgIsOwnProcess: false, nowTicks);

                WebGuardRule? matchedRule = enforceableMatches.FirstOrDefault();
                if (matchedRule == null)
                {
                    _dispatcher.BeginInvoke(DispatcherPriority.Send, HideWebOverlayOnUi);
                    MaybeUpdateBackgroundTabMasks(fgHwnd, activeRules, nowTicks, ref nextTabMaskScanTicks);
                    continue;
                }

                if (IsRuleTemporarilyUnlocked(matchedRule.Id, nowTicks))
                {
                    lock (_stateLock)
                    {
                        _lastMatchedUnlockedRuleIds.Add(matchedRule.Id);
                    }
                    _dispatcher.BeginInvoke(DispatcherPriority.Send, HideWebOverlayOnUi);
                    MaybeUpdateBackgroundTabMasks(fgHwnd, activeRules, nowTicks, ref nextTabMaskScanTicks);
                    continue;
                }

                _dispatcher.BeginInvoke(DispatcherPriority.Send, HideAllTabMasksOnUi);
                string displayTarget = !string.IsNullOrWhiteSpace(evalUrl) ? evalUrl : cleanTitle;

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

    private void MaybeUpdateBackgroundTabMasks(IntPtr fgHwnd, List<WebGuardRule> activeRules, long nowTicks, ref long nextTabMaskScanTicks)
    {
        if (!_configService.Config.HideSensitiveTabTitles)
        {
            _dispatcher.BeginInvoke(HideAllTabMasksOnUi);
            return;
        }

        long freezeUntil = Interlocked.Read(ref _tabMaskFreezeUntilTicks);
        if (nowTicks < freezeUntil)
            return;

        if (nowTicks >= nextTabMaskScanTicks)
        {
            nextTabMaskScanTicks = nowTicks + 140;
            UpdateBackgroundTabMasks(fgHwnd, activeRules, nowTicks);
        }
    }

    private static bool AreSameCommittedUrl(string a, string b)
    {
        string na = WebPolicyService.NormalizeForBrowserPolicy(a);
        string nb = WebPolicyService.NormalizeForBrowserPolicy(b);
        return !string.IsNullOrWhiteSpace(na) && string.Equals(na, nb, StringComparison.OrdinalIgnoreCase);
    }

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
            if (root == null || !Win32.TryGetAccurateWindowRect(browserHwnd, out var winRect))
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

                    if (isSelected && IsRuleTemporarilyUnlocked(hitRule.Id, nowTicks))
                        continue;

                    Rect r = tab.Current.BoundingRectangle;
                    if (r.IsEmpty || r.Width < 36 || r.Height < 14)
                        continue;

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

        _dispatcher.BeginInvoke(DispatcherPriority.Send, () => ApplyTabMasksOnUi(browserHwnd, rectsToMask));
    }

    private void ApplyTabMasksOnUi(IntPtr browserHwnd, List<(int Left, int Top, int Width, int Height)> rects)
    {
        if (_disposed || rects.Count == 0 || _promptInFlight || _overlayTargetHwnd != IntPtr.Zero ||
            Win32.GetForegroundWindow() != browserHwnd)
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
                _tabMaskPool[i].ShowAtPixelRect(browserHwnd, l, t, w, h);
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
            if (set.Count > 10)
                set.Clear();
            set.Add(cleanTitle);
        }
    }

    private WebGuardRule? FindFastTitlePreDropRule(List<WebGuardRule> rules, string cleanTabTitle)
    {
        foreach (var rule in rules)
        {
            string rawPat = rule.Pattern.Trim();
            if (string.IsNullOrWhiteSpace(rawPat))
                continue;

            if (!IsDomainOrPathPattern(rawPat))
            {
                if (cleanTabTitle.Contains(rawPat, StringComparison.OrdinalIgnoreCase))
                    return rule;
            }
            else
            {
                lock (_learnedTabTitlesByRule)
                {
                    if (_learnedTabTitlesByRule.TryGetValue(rule.Id, out var learned) &&
                        learned.Contains(cleanTabTitle))
                    {
                        return rule;
                    }
                }
            }
        }
        return null;
    }

    private WebGuardRule? FindMatchingRuleForTabTitle(List<WebGuardRule> rules, string cleanTabTitle)
    {
        foreach (var rule in rules)
        {
            string rawPat = rule.Pattern.Trim();
            if (string.IsNullOrWhiteSpace(rawPat))
                continue;

            // 1. Keyword rule: directly matches tab title
            if (!IsDomainOrPathPattern(rawPat))
            {
                if (cleanTabTitle.Contains(rawPat, StringComparison.OrdinalIgnoreCase))
                    return rule;
            }
            else
            {
                // 2. Domain rule: match full domain string in title (avoids false positives like "news" from news.163.com)
                string cleanDomain = WebPolicyService.NormalizeForBrowserPolicy(rawPat).TrimStart('*').TrimStart('.');
                int slash = cleanDomain.IndexOf('/');
                if (slash > 0) cleanDomain = cleanDomain[..slash];
                if (!string.IsNullOrWhiteSpace(cleanDomain) &&
                    cleanTabTitle.Contains(cleanDomain, StringComparison.OrdinalIgnoreCase))
                {
                    return rule;
                }
            }

            // 3. Match titles learned dynamically when visiting the domain or pre-injected via OpenTabPicker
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
        if (fgIsOwnProcess)
            return;

        List<string> snapshot;
        lock (_stateLock)
        {
            if (_lastMatchedUnlockedRuleIds.Count == 0)
                return;
            snapshot = _lastMatchedUnlockedRuleIds.ToList();
        }

        var rulesSnapshot = GetRulesSnapshotSafe();

        foreach (string prevRuleId in snapshot)
        {
            if (currentMatchedRuleIds != null && currentMatchedRuleIds.Contains(prevRuleId))
                continue;

            var rule = rulesSnapshot.FirstOrDefault(r =>
                string.Equals(r.Id, prevRuleId, StringComparison.OrdinalIgnoreCase));

            bool shouldRelock = false;
            lock (_stateLock)
            {
                if (_unlockedRules.TryGetValue(prevRuleId, out var state))
                {
                    long requiredGraceMs = isSameBrowserTabSwitch ? 0 : 600;
                    if (rule is { RelockOnTabLeave: true } && (nowTicks - state.UnlockedAtTicks) >= requiredGraceMs)
                    {
                        _unlockedRules.Remove(prevRuleId);
                        shouldRelock = true;
                    }
                }
                _lastMatchedUnlockedRuleIds.Remove(prevRuleId);
            }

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

        var rulesSnapshot = GetRulesSnapshotSafe();
        foreach (var rule in rulesSnapshot)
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
                foreach (var r in GetRulesSnapshotSafe()) r.NotifyStatusChanged();
                RulesStateChanged?.Invoke();
            });
        }
    }

    private string ComputeActiveHardBlockSignature()
    {
        DateTime localNow = DateTime.Now;
        var activeIds = GetRulesSnapshotSafe()
            .Where(r => r.Mode == WebRuleMode.HardBlock &&
                        !r.IsTemporarilyAllowed &&
                        IsRuleActiveBySchedule(_configService.Config, r, localNow))
            .Select(r => r.Id)
            .OrderBy(id => id, StringComparer.Ordinal);
        return string.Join(",", activeIds);
    }

    private List<WebGuardRule> GetActiveEvaluationRules(DateTime localNow)
    {
        return GetRulesSnapshotSafe()
            .Where(r => !string.IsNullOrWhiteSpace(r.Pattern) &&
                        !r.IsTemporarilyAllowed &&
                        IsRuleActiveBySchedule(_configService.Config, r, localNow))
            .ToList();
    }

    /// <summary>
    /// 判断规则是「域名/路径规则」（如 ithome.com、mail.google.com/mail）还是「标题/通用关键词规则」（如 IT之家、工资表）。
    /// </summary>
    public static bool IsDomainOrPathPattern(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return false;

        string s = raw.Trim();
        if (s.Any(char.IsWhiteSpace))
            return false;

        // Contains non-ASCII (e.g. Chinese keywords) -> treat as title/general keyword
        if (s.Any(c => c > 127))
            return false;

        string stripped = WebPolicyService.NormalizeForBrowserPolicy(s).TrimStart('*').TrimStart('.');
        int slash = stripped.IndexOf('/');
        string hostPart = slash > 0 ? stripped[..slash] : stripped;
        return hostPart.Contains('.') && hostPart.Length >= 4;
    }

    /// <summary>
    /// 严格按 Host 后缀 + 可选 Path 前缀匹配 URL，彻底忽略 ?q=... 搜索参数，防止搜索该域名时误锁搜索引擎页面。
    /// </summary>
    private static bool MatchesDomainOrPathUrl(string rawUrl, string rawPattern)
    {
        if (string.IsNullOrWhiteSpace(rawUrl))
            return false;

        string normUrl = Win32.NormalizeRedirectUrl(rawUrl);
        if (!Uri.TryCreate(normUrl, UriKind.Absolute, out var uri) || string.IsNullOrWhiteSpace(uri.Host))
            return false;

        string pat = WebPolicyService.NormalizeForBrowserPolicy(rawPattern).TrimStart('*').TrimStart('.');
        if (string.IsNullOrWhiteSpace(pat))
            return false;

        string patHost = pat;
        string? patPath = null;
        int slash = pat.IndexOf('/');
        if (slash > 0)
        {
            patHost = pat[..slash];
            patPath = pat[slash..].TrimEnd('*');
        }

        if (patHost.StartsWith("www.", StringComparison.OrdinalIgnoreCase))
        {
            patHost = patHost[4..];
        }

        string actualHost = uri.Host.ToLowerInvariant();
        bool hostMatch = actualHost.Equals(patHost, StringComparison.OrdinalIgnoreCase) ||
                         actualHost.EndsWith("." + patHost, StringComparison.OrdinalIgnoreCase);
        if (!hostMatch)
            return false;

        if (!string.IsNullOrWhiteSpace(patPath))
        {
            return uri.AbsolutePath.StartsWith(patPath, StringComparison.OrdinalIgnoreCase);
        }

        return true;
    }

    private static List<WebGuardRule> FindAllMatchingRules(List<WebGuardRule> rules, string url, string title)
    {
        var matches = new List<WebGuardRule>();

        foreach (var rule in rules)
        {
            string rawPattern = rule.Pattern.Trim();
            if (string.IsNullOrWhiteSpace(rawPattern))
                continue;

            bool hit;
            if (IsDomainOrPathPattern(rawPattern))
            {
                // Strict Host + Path match only -> searching "ithome.com" on Google/Baidu will NOT false-trigger!
                hit = MatchesDomainOrPathUrl(url, rawPattern);
            }
            else
            {
                // Keyword rule -> match title or normalized URL
                hit = (!string.IsNullOrWhiteSpace(title) &&
                       title.Contains(rawPattern, StringComparison.OrdinalIgnoreCase)) ||
                      (!string.IsNullOrWhiteSpace(url) &&
                       url.Contains(rawPattern, StringComparison.OrdinalIgnoreCase));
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
        lock (_stateLock)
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

    private async void HandleDirectInterceptOnUi(IntPtr browserHwnd, WebGuardRule rule, string browserName, string displayTarget)
    {
        if (_disposed || !Win32.IsWindow(browserHwnd) || _curtainTransitionInFlight)
            return;

        long nowTicks = Environment.TickCount64;
        if (_redirectCooldownUntilTicks.TryGetValue(browserHwnd, out long until) && nowTicks < until)
            return;

        if (rule.InterceptAction == WebInterceptAction.KeepOverlay)
        {
            ShowReusableWebOverlayOnUi(browserHwnd, rule, displayTarget);
            _auditLogService.Record(AuditLevel.Warn, "网页拦截", $"已遮罩拦截「{rule.Name}」({browserName}: {Truncate(displayTarget, 80)})");
            Log($"已直接遮罩拦截：{rule.Name}");
            return;
        }

        // Cover browser with topmost privacy curtain while executing close/redirect so zero frames flash
        await ExecuteZeroFlashInterceptBehindCurtainAsync(browserHwnd, rule, browserName, displayTarget);
    }

    private async void HandleMatchedWebPageOnUi(IntPtr browserHwnd, WebGuardRule rule, string browserName, string displayTarget)
    {
        if (_disposed || !Win32.IsWindow(browserHwnd) || _curtainTransitionInFlight)
            return;

        ShowReusableWebOverlayOnUi(browserHwnd, rule, displayTarget);

        if (_promptInFlight)
            return;

        _promptInFlight = true;
        _reusableWebOverlay?.SetCenterCardVisible(false);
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
                    lock (_stateLock)
                    {
                        _unlockedRules[rule.Id] = (nowTicks, nowTicks + durationSec * 1000L);
                        _lastMatchedUnlockedRuleIds.Add(rule.Id);
                    }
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
                    var closeRule = new WebGuardRule
                    {
                        Id = rule.Id,
                        Name = rule.Name,
                        Pattern = rule.Pattern,
                        Mode = rule.Mode,
                        InterceptAction = WebInterceptAction.CloseTab
                    };
                    await ExecuteZeroFlashInterceptBehindCurtainAsync(browserHwnd, closeRule, browserName, displayTarget);
                }
                else if (rule.InterceptAction == WebInterceptAction.KeepOverlay)
                {
                    _reusableWebOverlay?.SetCenterCardVisible(true);
                    _auditLogService.Record(AuditLevel.Warn, "网页拦截", $"取消解锁「{rule.Name}」({browserName}: {Truncate(displayTarget, 80)})，保持遮罩");
                    Log($"已保持网页遮罩：{rule.Name}");
                }
                else
                {
                    // Keep dark curtain solidly above browser during Ctrl+W / redirect AND while checking the next tab!
                    await ExecuteZeroFlashInterceptBehindCurtainAsync(browserHwnd, rule, browserName, displayTarget);
                }
            }
        }
        finally
        {
            _promptInFlight = false;
            _wakeEvent.Set();
        }
    }

    /// <summary>
    /// 零闪现取消/关闭/重定向幕布流程：
    /// 1. 保持暗色隐私幕布以 HWND_TOPMOST + SWP_NOACTIVATE 盖在浏览器正前方（不抢焦点、零透光）；
    /// 2. 在幕布背后恢复浏览器输入并发送 Ctrl+W 或无剪贴板重定向；
    /// 3. 在幕布背后等待浏览器完成切标签/跳转（~200ms / ~380ms），并直接检测新露出的标签页是否同样受保护；
    /// 4. 若下一个标签页也受保护：全程不撤幕布，直接无缝交由 MonitorLoop 弹出下一次解锁（0 帧暴露下一个敏感页）！
    ///    若下一个标签页安全：此时才平滑撤下幕布。
    /// </summary>
    private async Task ExecuteZeroFlashInterceptBehindCurtainAsync(
        IntPtr browserHwnd,
        WebGuardRule rule,
        string browserName,
        string displayTarget)
    {
        _curtainTransitionInFlight = true;
        try
        {
            HideAllTabMasksOnUi();

            // Keep curtain locked solidly on top of browser while sending keyboard commands underneath
            ShowReusableWebOverlayOnUi(browserHwnd, rule, displayTarget, keepCurtainTopMost: true);
            _reusableWebOverlay?.SetCenterCardVisible(false);

            // Re-enable browser input FIRST, then transfer real foreground focus ON THE UI THREAD!
            RestoreBrowserInput(browserHwnd);
            string beforeTitle = Win32.GetWindowTitle(browserHwnd);
            bool isRedirect = rule.InterceptAction == WebInterceptAction.RedirectToUrl;

            // Ensure browser genuinely owns foreground on UI thread before dispatching Ctrl+W / Ctrl+L
            await EnsureBrowserForegroundOnUiAsync(browserHwnd);

            if (isRedirect)
            {
                string safeTarget = DoesRedirectConflictWithPattern(rule.RedirectUrl, rule.Pattern)
                    ? "about:blank"
                    : Win32.NormalizeRedirectUrl(rule.RedirectUrl);

                await Task.Run(() => Win32.TypeUrlAndEnter(safeTarget));
                _auditLogService.Record(AuditLevel.Warn, "网页重定向",
                    $"已拦截「{rule.Name}」({browserName}: {Truncate(displayTarget, 70)}) 并重定向至 {safeTarget}");
                Log($"已将受限网页重定向至：{safeTarget}");

                await Task.Delay(380);
                _redirectCooldownUntilTicks[browserHwnd] = Environment.TickCount64 + 350;
                HideWebOverlayOnUi();
                return;
            }

            // CloseTab: focus browser on UI thread and send Ctrl+W once (retry only if focus wasn't acquired)
            bool gotFocus = await EnsureBrowserForegroundOnUiAsync(browserHwnd);
            Win32.SendCtrlWOnly();

            bool tabClosedOrChanged = false;
            long waitDeadline = Environment.TickCount64 + 260;
            while (Environment.TickCount64 < waitDeadline)
            {
                await Task.Delay(45);
                if (!Win32.IsWindow(browserHwnd) || !Win32.IsWindowVisible(browserHwnd) || Win32.IsIconic(browserHwnd))
                {
                    tabClosedOrChanged = true;
                    break;
                }
                string curTitle = Win32.GetWindowTitle(browserHwnd);
                if (!string.Equals(curTitle, beforeTitle, StringComparison.Ordinal))
                {
                    tabClosedOrChanged = true;
                    break;
                }
            }

            // If focus wasn't confirmed AND title didn't change, retry focus + Ctrl+W once
            if (!tabClosedOrChanged && !gotFocus && Win32.IsWindow(browserHwnd))
            {
                await EnsureBrowserForegroundOnUiAsync(browserHwnd);
                Win32.SendCtrlWOnly();
                await Task.Delay(220);
                if (!Win32.IsWindow(browserHwnd) || !Win32.IsWindowVisible(browserHwnd) || Win32.IsIconic(browserHwnd) ||
                    !string.Equals(Win32.GetWindowTitle(browserHwnd), beforeTitle, StringComparison.Ordinal))
                {
                    tabClosedOrChanged = true;
                }
            }

            _auditLogService.Record(AuditLevel.Warn, "网页拦截",
                $"已拦截「{rule.Name}」({browserName}: {Truncate(displayTarget, 70)}) 并关闭该标签页");
            Log($"已关闭受限标签页：{rule.Name}");

            // If browser exited (was the last tab) or hid, lift curtain immediately
            if (!Win32.IsWindow(browserHwnd) || !Win32.IsWindowVisible(browserHwnd) || Win32.IsIconic(browserHwnd))
            {
                _cancelStreakByHwnd.TryRemove(browserHwnd, out _);
                HideWebOverlayOnUi();
                return;
            }

            if (tabClosedOrChanged)
            {
                _cancelStreakByHwnd.TryRemove(browserHwnd, out _);
            }
            else
            {
                // Track repeated unchanged title cancels: distinguishes identical sibling tabs from stubborn beforeunload tabs
                var prev = _cancelStreakByHwnd.GetOrAdd(browserHwnd, (beforeTitle, 0));
                int nextStreak = string.Equals(prev.Title, beforeTitle, StringComparison.Ordinal) ? prev.Streak + 1 : 1;
                _cancelStreakByHwnd[browserHwnd] = (beforeTitle, nextStreak);

                if (nextStreak >= 2)
                {
                    _cancelStreakByHwnd.TryRemove(browserHwnd, out _);
                    Win32.ShowWindowAsync(browserHwnd, Win32.SW_MINIMIZE);
                    await Task.Delay(80);
                    HideWebOverlayOnUi();
                    Log("标签页暂无法关闭（可能含离开提示或为最后一个不可关标签），已自动最小化浏览器窗口");
                    return;
                }
            }

            // Brief settle for newly focused tab's address bar to update behind curtain
            await Task.Delay(60);

            bool nextTabIsProtected = await CheckIfCurrentTabStillProtectedAsync(browserHwnd, browserName);
            if (!nextTabIsProtected)
            {
                HideWebOverlayOnUi();
            }
            else
            {
                if (_disabledBrowserWindows.Add(browserHwnd))
                {
                    Win32.EnableWindow(browserHwnd, false);
                }
            }
        }
        finally
        {
            _curtainTransitionInFlight = false;
            _wakeEvent.Set();
        }
    }

    private async Task<bool> EnsureBrowserForegroundOnUiAsync(IntPtr browserHwnd)
    {
        for (int i = 0; i < 4; i++)
        {
            if (Win32.ForceForegroundWindow(browserHwnd))
            {
                await Task.Delay(35);
                return true;
            }
            await Task.Delay(35);
        }
        return Win32.GetForegroundWindow() == browserHwnd;
    }

    private Task<bool> CheckIfCurrentTabStillProtectedAsync(IntPtr browserHwnd, string browserName)
    {
        var tcs = new TaskCompletionSource<bool>();
        var thread = new Thread(() =>
        {
            try
            {
                long nowTicks = Environment.TickCount64;
                var activeRules = GetActiveEvaluationRules(DateTime.Now)
                    .Where(r => r.Mode != WebRuleMode.MonitorAlertOnly)
                    .ToList();

                if (activeRules.Count == 0)
                {
                    tcs.TrySetResult(false);
                    return;
                }

                string rawTitle = Win32.GetWindowTitle(browserHwnd);
                string cleanTitle = CleanBrowserTitle(rawTitle);

                // Quick title / learned-title check
                var titleHit = FindMatchingRuleForTabTitle(activeRules, cleanTitle);
                if (titleHit != null && !IsRuleTemporarilyUnlocked(titleHit.Id, nowTicks))
                {
                    tcs.TrySetResult(true);
                    return;
                }

                // Full UIA URL check on the newly active tab
                string url = string.Empty;
                try
                {
                    var root = AutomationElement.FromHandle(browserHwnd);
                    var addr = root != null ? FindAddressBarElement(root, browserName) : null;
                    if (addr != null &&
                        addr.TryGetCurrentPattern(ValuePattern.Pattern, out object? vpObj) &&
                        vpObj is ValuePattern vp)
                    {
                        url = vp.Current.Value ?? string.Empty;
                    }
                }
                catch
                {
                    // Ignore transient UIA error
                }

                var hits = FindAllMatchingRules(activeRules, url, rawTitle);
                bool stillLocked = hits.Any(r => !IsRuleTemporarilyUnlocked(r.Id, nowTicks));
                tcs.TrySetResult(stillLocked);
            }
            catch
            {
                tcs.TrySetResult(false);
            }
        })
        {
            IsBackground = true,
            Name = "AppPrivacyLock.CurtainCheckSTA"
        };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        return tcs.Task;
    }

    private void ShowReusableWebOverlayOnUi(IntPtr browserHwnd, WebGuardRule rule, string displayTarget, bool keepCurtainTopMost = false)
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
        _reusableWebOverlay.SetCenterCardVisible(!_promptInFlight && !_curtainTransitionInFlight);
        if (!_reusableWebOverlay.IsVisible)
        {
            _reusableWebOverlay.Show();
        }

        if (!_curtainTransitionInFlight && _disabledBrowserWindows.Add(browserHwnd))
        {
            Win32.EnableWindow(browserHwnd, false);
        }

        _reusableWebOverlay.SyncPosition(rect, bringAboveTarget: true, forceTopMost: keepCurtainTopMost);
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
