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
public partial class WebGuardService : IDisposable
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
    private GuardDecisions.PageGrant? _pageGrant;
    private readonly Dictionary<string, HashSet<string>> _learnedTabTitlesByRule = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, long> _alertCooldownUntilTicks = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<IntPtr, (string Url, string CleanTitle, string? Selected)> _lastCommittedPageByHwnd = new();
    private LockOverlayWindow? _reusableWebOverlay;
    private readonly DispatcherTimer _coverTimer;
    private uint _coveredPid;
    private bool _maintainingCover;
    private int _scanGeneration;
    private long _pendingBrowserScan;
    private IntPtr _manualRetryWindow;
    private sealed record PendingRedirect(IntPtr Window, string Destination, string SourceTitle);
    private PendingRedirect? _unconfirmedRedirect;
    private (string Target, string? SelectedTab)? _interceptedTab;
    private int _authorizationEpoch;
    private readonly object _policySync = new();
    private int _policyGeneration;

    private IntPtr _overlayTargetHwnd;
    private WebGuardRule? _overlayActiveRule;
    private string _overlayDisplayTarget = string.Empty;
    private readonly WindowInputLocks _disabledBrowserWindows = new(WindowRecovery.WebInput);
    private readonly HashSet<IntPtr> _previewProtectedWindows = new();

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
        _coverTimer = new DispatcherTimer(DispatcherPriority.Render, dispatcher)
        {
            Interval = TimeSpan.FromMilliseconds(90)
        };
        _coverTimer.Tick += (_, _) => MaintainCover();
        RegisterReaderClient();
    }

    public void Start()
    {
        if (_cts != null)
            return;

        _cts = new CancellationTokenSource();
        _lastHardBlockSignature = ComputeActiveHardBlockSignature();
        SyncHardBlockPoliciesAsync();

        InitializeOverlays();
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

    internal void InitializeOverlays()
    {
        _dispatcher.VerifyAccess();
        {
            var placeholder = new ProtectedAppItem { Id = "__web_reusable__", DisplayName = "网页隐私锁" };
            _reusableWebOverlay = new LockOverlayWindow(IntPtr.Zero, placeholder, reusableMode: true);
            _reusableWebOverlay.PreviewMouseLeftButtonDown += (_, _) =>
            {
                if (_promptInFlight && !_curtainTransitionInFlight) _appGuardService.RaiseActivePrompt();
            };
            _reusableWebOverlay.UnlockRequested += (_, target) => RecoverCoveredPageOnUi(target);
            _reusableWebOverlay.CloseTabRequested += async target =>
            {
                if (_disposed || _promptInFlight || _curtainTransitionInFlight || _manualRetryWindow != target ||
                    _overlayTargetHwnd != target || _overlayActiveRule is not { } rule ||
                    _interceptedTab is not { SelectedTab: not null } source) return;
                await ExecuteZeroFlashInterceptBehindCurtainAsync(target, rule, "浏览器", source.Target,
                    interceptedPage: source, closeAfterRedirectFailure: true);
            };
            _reusableWebOverlay.MinimizeRequested += target =>
            {
                if (_overlayTargetHwnd != target) return;
                Interlocked.Increment(ref _scanGeneration);
                _authorizationEpoch++;
                Win32.ShowWindowAsync(target, Win32.SW_MINIMIZE);
                // MaintainCover releases input and hides the curtain once the browser is minimized.
            };
            _reusableWebOverlay.PreWarm();

            for (int i = 0; i < 3; i++)
            {
                var mask = new TabMaskWindow();
                mask.PreWarm();
                _tabMaskPool.Add(mask);
            }
        }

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

        if (eventType == Win32.EVENT_OBJECT_DESTROY)
            _previewProtectedWindows.Remove(hwnd);

        if (eventType is Win32.EVENT_OBJECT_DESTROY or Win32.EVENT_OBJECT_HIDE or Win32.EVENT_SYSTEM_MINIMIZESTART)
        {
            lock (_stateLock)
            {
                if (_pageGrant?.Window == hwnd && (_pageGrant.RelockOnLeave || eventType == Win32.EVENT_OBJECT_DESTROY))
                    _pageGrant = null;
            }
            if (eventType == Win32.EVENT_OBJECT_DESTROY) _lastCommittedPageByHwnd.TryRemove(hwnd, out _);
        }
        if (eventType == Win32.EVENT_SYSTEM_FOREGROUND && _promptInFlight &&
            !_curtainTransitionInFlight && hwnd != _overlayTargetHwnd &&
            Win32.IsStandardTopLevelWindow(hwnd) && TryGetBrowserProcessName(hwnd, out _))
        {
            // A second browser needs its own scan; never move the only cover away from
            // a visible protected window or interpret an interruption as a cancel.
            _dispatcher.BeginInvoke(DispatcherPriority.Send, () =>
            {
                if (_disposed || !_promptInFlight || _curtainTransitionInFlight ||
                    _overlayTargetHwnd == IntPtr.Zero || hwnd == _overlayTargetHwnd ||
                    Win32.GetForegroundWindow() != hwnd || _reusableWebOverlay == null) return;
                _authorizationEpoch++;
                _appGuardService.DismissWebPrompt(_reusableWebOverlay);
                Win32.ShowWindowAsync(_overlayTargetHwnd, Win32.SW_MINIMIZE);
            });
        }
        if (hwnd == _overlayTargetHwnd && !_curtainTransitionInFlight)
            _dispatcher.BeginInvoke(DispatcherPriority.Send, MaintainCover);
        if (eventType is Win32.EVENT_SYSTEM_FOREGROUND
            or Win32.EVENT_SYSTEM_MINIMIZEEND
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

    public void ResetAfterImport()
    {
        HideWebOverlayOnUi();
        HideAllTabMasksOnUi();
        lock (_learnedTabTitlesByRule) _learnedTabTitlesByRule.Clear();
        _lastCommittedPageByHwnd.Clear();
        LockAllWebRules();
    }

    public void LockAllWebRules(string reason = "已重新锁定全部网页隐私规则")
    {
        lock (_stateLock)
        {
            Interlocked.Increment(ref _scanGeneration);
            _authorizationEpoch++;
            _manualRetryWindow = IntPtr.Zero;
            _pageGrant = null;
        }
        bool changed = false;
        foreach (var rule in _configService.Config.WebRules)
        {
            if (rule.TempAllowUntilUtcTicks == 0) continue;
            changed = true;
            rule.TempAllowUntilUtcTicks = 0;
            rule.NotifyStatusChanged();
        }
        if (_overlayTargetHwnd != IntPtr.Zero)
            Interlocked.Exchange(ref _pendingBrowserScan, _overlayTargetHwnd.ToInt64());
        SyncHardBlockPoliciesAsync();
        if (changed)
        {
            try { _configService.Save(); }
            catch (Exception ex) { Diagnostics.Report("撤销临时授权保存失败", ex); Log("临时授权已撤销，配置保存失败"); }
        }
        Log(reason);
        RulesStateChanged?.Invoke();
    }

    public void SyncHardBlockPoliciesAsync()
    {
        if (!_dispatcher.CheckAccess())
        {
            _dispatcher.BeginInvoke(SyncHardBlockPoliciesAsync);
            return;
        }
        if (_disposed) return;
        RefreshBrowserPreviewProtection();
        _wakeEvent.Set();
        var payload = WebPolicyService.BuildEffectivePayload(_configService.Config);
        int generation = Interlocked.Increment(ref _policyGeneration);
        _ = Task.Run(() =>
        {
            bool ok;
            string msg;
            lock (_policySync)
            {
                if (_disposed || generation != Volatile.Read(ref _policyGeneration)) return;
                ok = WebPolicyService.SyncPolicies(payload, out msg);
            }
            if (_disposed || generation != Volatile.Read(ref _policyGeneration)) return;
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
        return Task.Run(() => ReadBrowser(IntPtr.Zero, "picker").Pages ?? new List<OpenBrowserTabInfo>());
    }

    private static List<OpenBrowserTabInfo> EnumerateInReader()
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

                    var tabItems = FindBrowserTabItems(root);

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

        return results;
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
        long nextReaderWarningTicks = 0;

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
                    _dispatcher.BeginInvoke(() => { if (!_disposed) RunPolicyMaintenance(); });
                }

                if (nowTicks >= nextCachePruneTicks)
                {
                    nextCachePruneTicks = nowTicks + 15000;
                    foreach (IntPtr stale in _lastCommittedPageByHwnd.Keys.Where(h => !Win32.IsWindow(h)).ToList())
                    {
                        _lastCommittedPageByHwnd.TryRemove(stale, out _);
                    }
                }

                int scan = Volatile.Read(ref _scanGeneration);
                bool CurrentScan() => !_disposed && !_promptInFlight && !_curtainTransitionInFlight &&
                    scan == Volatile.Read(ref _scanGeneration);
                if (!CurrentScan()) continue;

                if (!_configService.Config.ProtectionEnabled || !_configService.Config.WebGuardEnabled)
                {
                    RevokePage();
                    _dispatcher.BeginInvoke(() =>
                    {
                        if (!CurrentScan()) return;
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
                    RevokePage();
                    _dispatcher.BeginInvoke(() =>
                    {
                        if (!CurrentScan()) return;
                        HideWebOverlayOnUi();
                        HideAllTabMasksOnUi();
                    });
                    continue;
                }

                IntPtr fgHwnd = Win32.GetForegroundWindow();
                // EnableWindow(false) can shift focus to the curtain or another window.
                // Scan the covered browser if a follow-up scan was queued OR if an active cover has no
                // prompt/manual-retry UI (prevents blank-curtain deadlock if a single-shot scan was preempted).
                var pending = new IntPtr(Interlocked.Exchange(ref _pendingBrowserScan, 0));
                IntPtr coveredHwnd = Volatile.Read(ref _overlayTargetHwnd);
                IntPtr manualRetryHwnd = Volatile.Read(ref _manualRetryWindow);
                bool scanningCoveredBrowser = false;
                if (pending != IntPtr.Zero && pending == coveredHwnd && Win32.IsWindow(pending))
                {
                    fgHwnd = pending;
                    scanningCoveredBrowser = true;
                }
                else if (coveredHwnd != IntPtr.Zero &&
                         manualRetryHwnd != coveredHwnd &&
                         Win32.IsWindow(coveredHwnd) &&
                         Win32.IsWindowVisible(coveredHwnd) &&
                         !Win32.IsIconic(coveredHwnd) &&
                         (fgHwnd == IntPtr.Zero || IsOwnProcessWindow(fgHwnd)))
                {
                    fgHwnd = coveredHwnd;
                    scanningCoveredBrowser = true;
                }
                bool fgIsSelf = IsOwnProcessWindow(fgHwnd);

                if (fgHwnd == IntPtr.Zero || !Win32.IsStandardTopLevelWindow(fgHwnd) || Win32.IsIconic(fgHwnd))
                {
                    if (!fgIsSelf) LeavePage(nowTicks);
                    _dispatcher.BeginInvoke(HideAllTabMasksOnUi);
                    continue;
                }

                if (!TryGetBrowserProcessName(fgHwnd, out string browserName))
                {
                    if (!fgIsSelf) LeavePage(nowTicks);
                    _dispatcher.BeginInvoke(HideAllTabMasksOnUi);
                    continue;
                }

                Interlocked.Exchange(ref _lastBrowserHwndLong, fgHwnd.ToInt64());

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
                    if (fastHit != null && !IsLastPageGranted(fgHwnd, fastCleanTitle, fastHit.Id, nowTicks))
                    {
                        _dispatcher.BeginInvoke(DispatcherPriority.Send, () =>
                        {
                            if (CurrentScan() && Win32.GetForegroundWindow() == fgHwnd &&
                                _manualRetryWindow != fgHwnd && !IsLastPageGranted(fgHwnd, fastCleanTitle, fastHit.Id, Environment.TickCount64))
                            {
                                HideAllTabMasksOnUi();
                                ShowReusableWebOverlayOnUi(fgHwnd, fastHit, fastCleanTitle, previewOnly: true);
                            }
                        });
                    }
                }

                var reading = ReadBrowser(fgHwnd, "address");
                if (!reading.Success)
                {
                    if (nowTicks >= nextReaderWarningTicks)
                    {
                        nextReaderWarningTicks = nowTicks + 10000;
                        Log("浏览器读取暂不可用，无法确认当前网页。");
                    }
                    var lastUrl = _lastCommittedPageByHwnd.TryGetValue(fgHwnd, out var lastPage) ? lastPage.Url : "";
                    bool knownProtected = FindAllMatchingRules(activeRules, lastUrl, fastRawTitle)
                        .Any(r => r.Mode != WebRuleMode.MonitorAlertOnly);
                    if (knownProtected)
                        _dispatcher.BeginInvoke(() =>
                        {
                            if (CurrentScan() && Win32.GetForegroundWindow() == fgHwnd)
                                MinimizeUncovered(fgHwnd);
                        });
                    else if (scanningCoveredBrowser)
                        _dispatcher.BeginInvoke(() => { if (CurrentScan()) KeepForManualRetry(fgHwnd); });
                    continue;
                }
                var (rawAddressUrl, addressBarHasFocus) = (reading.Url, reading.Focused);
                if (!CurrentScan()) continue;
                string rawTitle = Win32.GetWindowTitle(fgHwnd);
                string cleanTitle = CleanBrowserTitle(rawTitle);

                string evalUrl = rawAddressUrl;
                string evalTitle = rawTitle;

                if (addressBarHasFocus && !scanningCoveredBrowser)
                {
                    // Distinguish "actively typing a new URL draft" vs "sitting on an already-loaded sensitive page and clicking address bar"
                    if (_lastCommittedPageByHwnd.TryGetValue(fgHwnd, out var committed) &&
                        !string.IsNullOrWhiteSpace(committed.Url) &&
                        committed.Selected == reading.Selected &&
                        AreSameCommittedUrl(rawAddressUrl, committed.Url))
                    {
                        // User merely clicked the address bar of an already loaded page -> still enforce relock!
                        evalUrl = committed.Url;
                        evalTitle = committed.CleanTitle;
                    }
                    else
                    {
                        // Release a speculative title mask when the address is still a draft.
                        _dispatcher.BeginInvoke(DispatcherPriority.Send, () =>
                        {
                            if (CurrentScan() && _overlayTargetHwnd == fgHwnd && !_disabledBrowserWindows.Contains(fgHwnd))
                                HideWebOverlayOnUi();
                        });
                        MaybeUpdateBackgroundTabMasks(fgHwnd, activeRules, nowTicks, ref nextTabMaskScanTicks, reading);
                        continue;
                    }
                }
                else
                {
                    _lastCommittedPageByHwnd[fgHwnd] = (rawAddressUrl, cleanTitle, reading.Selected);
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
                string displayTarget = !string.IsNullOrWhiteSpace(evalUrl) ? evalUrl : cleanTitle;
                if (!string.IsNullOrWhiteSpace(evalUrl) || IsNewTabTitle(cleanTitle) || enforceableMatches.Count > 0)
                    LeavePage(nowTicks, fgHwnd, displayTarget, reading.Selected);

                WebGuardRule? matchedRule = GuardDecisions.SelectRule(enforceableMatches,
                    id => IsGranted(fgHwnd, displayTarget, id, nowTicks, reading.Selected));
                if (matchedRule == null)
                {
                    if (scanningCoveredBrowser && string.IsNullOrWhiteSpace(evalUrl) && !IsNewTabTitle(cleanTitle))
                    {
                        _dispatcher.BeginInvoke(() => { if (CurrentScan()) KeepForManualRetry(fgHwnd); });
                        continue;
                    }
                    _dispatcher.BeginInvoke(DispatcherPriority.Send, () =>
                    {
                        if (CurrentScan() && _overlayTargetHwnd == fgHwnd) HideWebOverlayOnUi();
                    });
                    MaybeUpdateBackgroundTabMasks(fgHwnd, activeRules, nowTicks, ref nextTabMaskScanTicks, reading);
                    continue;
                }

                _dispatcher.BeginInvoke(DispatcherPriority.Send, HideAllTabMasksOnUi);
                if (matchedRule.Mode == WebRuleMode.DirectIntercept)
                {
                    _dispatcher.BeginInvoke(DispatcherPriority.Send, () => { if (CurrentScan()) HandleDirectInterceptOnUi(fgHwnd, matchedRule, browserName, displayTarget, reading.Selected); });
                }
                else
                {
                    _dispatcher.BeginInvoke(DispatcherPriority.Send, () => { if (CurrentScan()) HandleMatchedWebPageOnUi(fgHwnd, matchedRule, browserName, displayTarget, reading.Selected); });
                }
            }
            catch (Exception ex)
            {
                Diagnostics.Report("网页监控失败", ex);
            }
        }
    }

    private void MaybeUpdateBackgroundTabMasks(IntPtr fgHwnd, List<WebGuardRule> activeRules, long nowTicks,
        ref long nextTabMaskScanTicks, Reading reading)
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
            UpdateBackgroundTabMasks(fgHwnd, activeRules, nowTicks, reading);
        }
    }

    private static bool AreSameCommittedUrl(string a, string b)
    {
        string na = WebPolicyService.NormalizeForBrowserPolicy(a);
        string nb = WebPolicyService.NormalizeForBrowserPolicy(b);
        return !string.IsNullOrWhiteSpace(na) && string.Equals(na, nb, StringComparison.OrdinalIgnoreCase);
    }

    private void UpdateBackgroundTabMasks(IntPtr browserHwnd, List<WebGuardRule> activeRules, long nowTicks, Reading reading)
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
            var tabRead = ReadBrowser(browserHwnd, "tabs");
            var tabs = tabRead.Tabs;
            if (tabs == null || !Win32.TryGetAccurateWindowRect(browserHwnd, out var winRect))
            {
                _dispatcher.BeginInvoke(HideAllTabMasksOnUi);
                return;
            }

            foreach (var tab in tabs)
            {
                if (rectsToMask.Count >= MaxTabMasks) break;
                try
                {
                    string rawName = tab.Name;
                    if (string.IsNullOrWhiteSpace(rawName))
                        continue;

                    string cleanTabName = CleanBrowserTitle(rawName);
                    if (string.IsNullOrWhiteSpace(cleanTabName) || IsNewTabTitle(cleanTabName))
                        continue;

                    bool isSelected = tab.Selected;
                    if (isSelected && IsConfirmedBlankTab(reading, tabRead.Selected, cleanTabName))
                        continue;
                    WebGuardRule? hitRule = FindMatchingRuleForTabTitle(maskRules, cleanTabName);
                    if (hitRule == null)
                        continue;

                    if (isSelected && IsLastPageGranted(browserHwnd, cleanTabName, hitRule.Id, nowTicks))
                        continue;

                    Rect r = new(tab.X, tab.Y, tab.Width, tab.Height);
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

    internal static bool IsConfirmedBlankTab(Reading address, string? selectedTab, string cleanTitle) =>
        address.Success && !address.Focused && address.Selected != null && address.Selected == selectedTab &&
        string.Equals(address.Url, "about:blank", StringComparison.OrdinalIgnoreCase) &&
        string.Equals(cleanTitle, "about:blank", StringComparison.OrdinalIgnoreCase);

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

    private void RevokePage()
    {
        lock (_stateLock) _pageGrant = null;
    }

    private void LeavePage(long now, IntPtr hwnd = default, string target = "", string? selected = null)
    {
        lock (_stateLock)
        {
            if (_pageGrant is not { } grant || now < grant.Started) return;
            if (now >= grant.Until) { _pageGrant = null; return; }
            if (!grant.RelockOnLeave || grant.Matches(hwnd, target, selected) ||
                GuardDecisions.DeferRelock(hwnd != IntPtr.Zero, now - grant.Started)) return;
            _pageGrant = null;
        }
        _auditLogService.Record(AuditLevel.Info, "网页隐私锁", "已离开受保护页面，自动重新上锁");
    }

    private bool IsGranted(IntPtr hwnd, string target, string id, long now, string? selected)
    {
        lock (_stateLock) return _pageGrant?.Allows(hwnd, target, id, now, selected) == true;
    }

    private bool IsLastPageGranted(IntPtr hwnd, string title, string id, long now) =>
        _lastCommittedPageByHwnd.TryGetValue(hwnd, out var last) && last.CleanTitle == title &&
        IsGranted(hwnd, string.IsNullOrEmpty(last.Url) ? title : last.Url, id, now, last.Selected);

    private void RunPolicyMaintenance()
    {
        _disabledBrowserWindows.RetryPending();
        RefreshBrowserPreviewProtection();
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

    private void RefreshBrowserPreviewProtection()
    {
        bool hasActiveRules = GetActiveEvaluationRules(DateTime.Now)
            .Any(rule => rule.Mode != WebRuleMode.MonitorAlertOnly);
        if (!hasActiveRules)
        {
            RestoreBrowserPreviews();
            return;
        }

        // Scope taskbar preview hiding strictly to browsers currently under an active cover
        // so normal safe browsing keeps normal Windows taskbar thumbnails.
        IntPtr covered = Volatile.Read(ref _overlayTargetHwnd);
        foreach (IntPtr hwnd in _previewProtectedWindows.ToList())
        {
            if (hwnd == covered && Win32.IsWindow(hwnd))
                continue;
            if (Win32.IsWindow(hwnd))
                WindowRecovery.RestoreTaskbarPreview(hwnd);
            _previewProtectedWindows.Remove(hwnd);
        }
    }

    private void ProtectBrowserPreview(IntPtr hwnd)
    {
        if (hwnd == IntPtr.Zero || _previewProtectedWindows.Contains(hwnd) || !Win32.IsWindow(hwnd)) return;
        _previewProtectedWindows.Add(hwnd);
        if (!WindowRecovery.ProtectTaskbarPreview(hwnd))
            Diagnostics.Report("浏览器任务栏预览保护未完全应用");
    }

    private void RestoreBrowserPreview(IntPtr hwnd)
    {
        if (hwnd == IntPtr.Zero || !_previewProtectedWindows.Remove(hwnd)) return;
        if (Win32.IsWindow(hwnd))
            WindowRecovery.RestoreTaskbarPreview(hwnd);
    }

    private void RestoreBrowserPreviews()
    {
        foreach (IntPtr hwnd in _previewProtectedWindows)
        {
            if (Win32.IsWindow(hwnd))
                WindowRecovery.RestoreTaskbarPreview(hwnd);
        }
        _previewProtectedWindows.Clear();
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

    internal async void HandleDirectInterceptOnUi(IntPtr browserHwnd, WebGuardRule rule, string browserName,
        string displayTarget, string? selectedTab)
    {
        if (_disposed || !Win32.IsWindow(browserHwnd) || _curtainTransitionInFlight ||
            _manualRetryWindow == browserHwnd || !_configService.Config.WebRules.Contains(rule) ||
            Win32.GetForegroundWindow() != browserHwnd && _overlayTargetHwnd != browserHwnd)
            return;

        if (rule.InterceptAction == WebInterceptAction.KeepOverlay)
        {
            ShowReusableWebOverlayOnUi(browserHwnd, rule, displayTarget);
            _auditLogService.Record(AuditLevel.Warn, "网页拦截", $"已遮罩拦截「{rule.Name}」({browserName}: {Truncate(displayTarget, 80)})");
            Log($"已直接遮罩拦截：{rule.Name}");
            return;
        }

        // Cover browser with topmost privacy curtain while executing close/redirect so zero frames flash
        await ExecuteZeroFlashInterceptBehindCurtainAsync(browserHwnd, rule, browserName, displayTarget,
            interceptedPage: (displayTarget, selectedTab));
    }

    private async void RecoverCoveredPageOnUi(IntPtr hwnd)
    {
        if (_disposed || _overlayTargetHwnd != hwnd || _overlayActiveRule == null ||
            _promptInFlight || _curtainTransitionInFlight) return;

        var rule = _overlayActiveRule;
        int epoch = _authorizationEpoch;
        Interlocked.Increment(ref _scanGeneration);
        _reusableWebOverlay?.SetRecoveryMessage("正在检查当前网页…");
        _curtainTransitionInFlight = true;
        Reading current;
        try { current = await Task.Run(() => ReadBrowser(hwnd, "address", waitForCooldown: true)); }
        finally { _curtainTransitionInFlight = false; }
        if (_disposed || _overlayTargetHwnd != hwnd || epoch != _authorizationEpoch) return;

        string title = Win32.GetWindowTitle(hwnd);
        string target = string.IsNullOrWhiteSpace(current.Url) ? CleanBrowserTitle(title) : current.Url;
        bool confirmedRedirect = _unconfirmedRedirect is { } redirect && redirect.Window == hwnd &&
            HasReachedRedirectDestination(current.Url, redirect.Destination, current.Focused, redirect.SourceTitle, title);
        bool isSafeBlankOrNewTab = IsInternalNewTabUrl(current.Url) || IsNewTabTitle(CleanBrowserTitle(title));
        if (current.Success && !confirmedRedirect && rule.Mode == WebRuleMode.DirectIntercept &&
            _interceptedTab is { } source && MatchesInterceptedPage(source, target, current.Selected, current.Focused) &&
            IsRuleActiveBySchedule(_configService.Config, rule, DateTime.Now))
        {
            _manualRetryWindow = IntPtr.Zero;
            HandleDirectInterceptOnUi(hwnd, rule, "浏览器", source.Target, source.SelectedTab);
            return;
        }
        if (!current.Success ||
            (current.Focused && !confirmedRedirect && !isSafeBlankOrNewTab &&
             !AreSameCommittedUrl(current.Url, _overlayDisplayTarget)) ||
            (string.IsNullOrWhiteSpace(current.Url) && !isSafeBlankOrNewTab))
        {
            KeepForManualRetry(hwnd, isRedirect: _unconfirmedRedirect != null);
            return;
        }

        var nextRule = GuardDecisions.SelectRule(
            FindAllMatchingRules(GetActiveEvaluationRules(DateTime.Now), current.Url, title),
            id => IsGranted(hwnd, target, id, Environment.TickCount64, current.Selected));
        if (nextRule == null)
        {
            RevokePage();
            _lastCommittedPageByHwnd.TryRemove(hwnd, out _);
            HideWebOverlayOnUi();
            Win32.ForceForegroundWindow(hwnd);
            return;
        }

        _manualRetryWindow = IntPtr.Zero;
        string browserName = TryGetBrowserProcessName(hwnd, out var processName) ? GetFriendlyBrowserName(processName) : "浏览器";
        if (nextRule.Mode == WebRuleMode.DirectIntercept)
        {
            if (confirmedRedirect && ReferenceEquals(nextRule, rule))
                KeepForManualRetry(hwnd, isRedirect: true);
            else
                HandleDirectInterceptOnUi(hwnd, nextRule, browserName, target, current.Selected);
        }
        else
        {
            HandleMatchedWebPageOnUi(hwnd, nextRule, browserName, target, current.Selected);
        }
    }

    internal async void HandleMatchedWebPageOnUi(IntPtr browserHwnd, WebGuardRule rule, string browserName,
        string displayTarget, string? selectedTab)
    {
        if (rule.Mode == WebRuleMode.DirectIntercept)
        {
            HandleDirectInterceptOnUi(browserHwnd, rule, browserName, displayTarget, selectedTab);
            return;
        }

        if (_disposed || !Win32.IsWindow(browserHwnd) || _curtainTransitionInFlight ||
            _manualRetryWindow == browserHwnd || !_configService.Config.WebRules.Contains(rule) ||
            Win32.GetForegroundWindow() != browserHwnd && _overlayTargetHwnd != browserHwnd)
            return;

        if (_promptInFlight || rule.IsTemporarilyAllowed ||
            IsGranted(browserHwnd, displayTarget, rule.Id, Environment.TickCount64, selectedTab)) return;
        if (_appGuardService.PromptBusy)
        {
            ShowReusableWebOverlayOnUi(browserHwnd, rule, displayTarget);
            _appGuardService.RaiseActivePrompt();
            return;
        }

        _promptInFlight = true;
        Interlocked.Increment(ref _scanGeneration);
        try
        {
            if (!ShowReusableWebOverlayOnUi(browserHwnd, rule, displayTarget)) return;
            string title = rule.Mode == WebRuleMode.HardBlock
                ? $"已屏蔽网站：{rule.Name}"
                : $"网页隐私锁：{rule.Name}";
            string subtitle = rule.Mode == WebRuleMode.HardBlock
                ? $"规则「{rule.Pattern}」已禁止访问；验证身份可临时放行 10 分钟"
                : $"访问受保护网页「{rule.Pattern}」需要验证身份";

            int epoch = _authorizationEpoch;
            bool ok = await _appGuardService.PromptReusableUnlockAsync(title, subtitle, browserHwnd, _reusableWebOverlay);

            if (_disposed || epoch != _authorizationEpoch || !_configService.Config.WebRules.Contains(rule))
            {
                if (!_disposed && _overlayTargetHwnd == browserHwnd) KeepForManualRetry(browserHwnd);
                return;
            }
            if (!TryVisibleBounds(browserHwnd, out _) || _overlayTargetHwnd != browserHwnd)
            {
                MaintainCover();
                return;
            }
            if (!ok)
            {
                if (rule.Mode != WebRuleMode.HardBlock && rule.InterceptAction == WebInterceptAction.KeepOverlay)
                {
                    _manualRetryWindow = browserHwnd;
                    _reusableWebOverlay?.SetCenterCardVisible(true);
                    _auditLogService.Record(AuditLevel.Warn, "网页拦截", $"取消解锁「{rule.Name}」，保持遮罩");
                }
                else
                    await ExecuteZeroFlashInterceptBehindCurtainAsync(browserHwnd, rule, browserName, displayTarget,
                        interceptedPage: (displayTarget, selectedTab));
                return;
            }

            // A navigation/redirect may finish while the user is typing. Do not authorize
            // or close a new page on the strength of an earlier prompt.
            var current = await Task.Run(() => ReadBrowser(browserHwnd, "address"));
            if (_disposed || epoch != _authorizationEpoch || _overlayTargetHwnd != browserHwnd) return;
            var currentTarget = string.IsNullOrWhiteSpace(current.Url)
                ? CleanBrowserTitle(Win32.GetWindowTitle(browserHwnd)) : current.Url;
            if (!current.Success)
            {
                KeepForManualRetry(browserHwnd);
                return;
            }
            var samePageRules = FindAllMatchingRules(GetActiveEvaluationRules(DateTime.Now),
                current.Url, Win32.GetWindowTitle(browserHwnd));
            if (current.Focused && currentTarget != displayTarget || current.Selected != selectedTab || !samePageRules.Contains(rule) ||
                (selectedTab == null && currentTarget != displayTarget))
            {
                Interlocked.Exchange(ref _pendingBrowserScan, browserHwnd.ToInt64());
                return;
            }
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
                lock (_stateLock)
                    _pageGrant = GuardDecisions.GrantPage(browserHwnd, currentTarget, rule, samePageRules, nowTicks, selectedTab);
                _auditLogService.Record(AuditLevel.Info, "网页隐私锁", $"已验证解锁受保护网页「{rule.Name}」({browserName}: {Truncate(displayTarget, 80)})");
            }

            // Re-evaluate overlapping rules before releasing the curtain.
            var remainingRules = GetActiveEvaluationRules(DateTime.Now);
            var remaining = FindAllMatchingRules(remainingRules, current.Url, Win32.GetWindowTitle(browserHwnd));
            if (GuardDecisions.SelectRule(remaining, id => IsGranted(browserHwnd, currentTarget, id,
                Environment.TickCount64, selectedTab)) == null)
                HideWebOverlayOnUi();
            else
                Interlocked.Exchange(ref _pendingBrowserScan, browserHwnd.ToInt64());
            if (_overlayTargetHwnd == IntPtr.Zero) Win32.ForceForegroundWindow(browserHwnd);
            Log($"已放行网页：{rule.Name}");
        }
        catch (Exception error)
        {
            Diagnostics.ReportCritical("网页解锁界面异常", error);
            if (!_disposed && _overlayTargetHwnd == browserHwnd)
            {
                if (_reusableWebOverlay != null) _appGuardService.DismissWebPrompt(_reusableWebOverlay);
                KeepForManualRetry(browserHwnd);
            }
        }
        finally
        {
            _promptInFlight = false;
            if (!_disposed) _wakeEvent.Set();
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
    internal async Task ExecuteZeroFlashInterceptBehindCurtainAsync(
        IntPtr browserHwnd,
        WebGuardRule rule,
        string browserName,
        string displayTarget,
        int initialRedirectWaitMs = 3000,
        (string Target, string? SelectedTab)? interceptedPage = null,
        bool closeAfterRedirectFailure = false)
    {
        _curtainTransitionInFlight = true;
        Interlocked.Increment(ref _scanGeneration);
        bool isRedirect = !closeAfterRedirectFailure && rule.Mode != WebRuleMode.HardBlock &&
            rule.InterceptAction == WebInterceptAction.RedirectToUrl;
        try
        {
            HideAllTabMasksOnUi();

            // Keep curtain locked solidly on top of browser while sending keyboard commands underneath
            if (!ShowReusableWebOverlayOnUi(browserHwnd, rule, displayTarget, keepCurtainTopMost: true)) return;
            _interceptedTab = interceptedPage;
            _reusableWebOverlay?.SetCenterCardVisible(false);

            // Re-enable browser input FIRST, then transfer real foreground focus ON THE UI THREAD!
            if (!RestoreBrowserInput(browserHwnd))
            {
                KeepForManualRetry(browserHwnd, isRedirect);
                return;
            }
            int epoch = _authorizationEpoch;

            // Ensure browser genuinely owns foreground on UI thread before dispatching Ctrl+W / Ctrl+L
            if (!await EnsureBrowserForegroundOnUiAsync(browserHwnd) || epoch != _authorizationEpoch || _disposed)
            {
                KeepForManualRetry(browserHwnd, isRedirect);
                return;
            }

            bool TargetAlive() => !_disposed && epoch == _authorizationEpoch &&
                _overlayTargetHwnd == browserHwnd && Win32.IsWindow(browserHwnd) &&
                Win32.IsWindowVisible(browserHwnd) && !Win32.IsIconic(browserHwnd) &&
                Win32.IsWindowEnabled(browserHwnd);

            bool CurrentTarget() => TargetAlive() && Win32.GetForegroundWindow() == browserHwnd;

            if (interceptedPage is { } source)
            {
                // The address can change as an intercepted navigation commits (e.g. 302 adding www. or query params).
                // Prefer the selected tab's identity when available, fall back to same-rule matching when no tab ID exists,
                // and wait through any brief sidecar restart cooldown.
                bool confirmed = false;
                for (int attempt = 0; attempt < 4 && TargetAlive(); attempt++)
                {
                    var current = await Task.Run(() => ReadBrowser(browserHwnd, "address", waitForCooldown: true));
                    if (!TargetAlive()) break;
                    string title = Win32.GetWindowTitle(browserHwnd);
                    string target = string.IsNullOrWhiteSpace(current.Url) ? CleanBrowserTitle(title) : current.Url;
                    bool sameTabOrSameRule = MatchesInterceptedPage(source, target, current.Selected, current.Focused) ||
                        (!closeAfterRedirectFailure &&
                         (source.SelectedTab == null || current.Selected == null) &&
                         FindAllMatchingRules(new List<WebGuardRule> { rule }, current.Url, title).Count > 0);
                    if (current.Success && (!closeAfterRedirectFailure || source.SelectedTab == current.Selected) &&
                        sameTabOrSameRule)
                    {
                        confirmed = true;
                        break;
                    }
                    if (source.SelectedTab != null && current.Selected != null && source.SelectedTab != current.Selected)
                        break;
                    await Task.Delay(80);
                }
                if (_disposed || epoch != _authorizationEpoch || _overlayTargetHwnd != browserHwnd) return;
                if (!confirmed || !IsRuleActiveBySchedule(_configService.Config, rule, DateTime.Now) ||
                    !_configService.Config.WebRules.Contains(rule))
                {
                    KeepForManualRetry(browserHwnd, isRedirect);
                    return;
                }
            }

            if (!await WaitForNavigationKeysReleasedAsync(TargetAlive))
            {
                KeepForManualRetry(browserHwnd, isRedirect);
                return;
            }

            // Re-confirm foreground right before emitting keyboard commands (immune to brief focus jitter during UIA reads)
            if (!CurrentTarget() && !await EnsureBrowserForegroundOnUiAsync(browserHwnd))
            {
                KeepForManualRetry(browserHwnd, isRedirect);
                return;
            }

            if (isRedirect)
            {
                string safeTarget = DoesRedirectConflictWithPattern(rule.RedirectUrl, rule.Pattern)
                    ? "about:blank"
                    : Win32.NormalizeRedirectUrl(rule.RedirectUrl);
                string beforeRedirectTitle = Win32.GetWindowTitle(browserHwnd);
                if (_unconfirmedRedirect is { } previous && previous.Window == browserHwnd &&
                    previous.Destination == safeTarget && IsBlankPageTitle(CleanBrowserTitle(beforeRedirectTitle)))
                    beforeRedirectTitle = previous.SourceTitle;
                var redirect = new PendingRedirect(browserHwnd, safeTarget, beforeRedirectTitle);
                _unconfirmedRedirect = redirect;

                if (!await RedirectThroughAddressBarAsync(browserHwnd, safeTarget, interceptedPage?.SelectedTab, TargetAlive, CurrentTarget))
                {
                    Diagnostics.Report("网页重定向输入未完成");
                    KeepForManualRetry(browserHwnd, isRedirect: true);
                    return;
                }

                // Keep the curtain until the browser reports the committed destination.
                // If the page stole focus mid-load and swallowed the first Enter, retry once automatically around 750ms.
                long redirectStart = Environment.TickCount64;
                long redirectDeadline = redirectStart + initialRedirectWaitMs;
                bool retriedOnce = false;
                while (Environment.TickCount64 < redirectDeadline)
                {
                    await Task.Delay(100);
                    if (_disposed || epoch != _authorizationEpoch || _overlayTargetHwnd != browserHwnd) return;
                    var destination = await Task.Run(() => ReadBrowser(browserHwnd, "destination", waitForCooldown: true));
                    if (_disposed || epoch != _authorizationEpoch || _overlayTargetHwnd != browserHwnd) return;
                    if (CompleteRedirectIfConfirmed(redirect, destination, rule, browserName, displayTarget))
                        return;

                    if (!retriedOnce && initialRedirectWaitMs >= 1200 &&
                        Environment.TickCount64 - redirectStart >= 750 &&
                        destination.Success &&
                        !IsExpectedDestination(destination.Url, safeTarget) &&
                        TargetAlive())
                    {
                        retriedOnce = true;
                        await RedirectThroughAddressBarAsync(browserHwnd, safeTarget, interceptedPage?.SelectedTab, TargetAlive, CurrentTarget);
                    }
                }
                Diagnostics.Report("网页重定向目标未确认");
                KeepForManualRetry(browserHwnd, isRedirect: true);
                _ = RecheckDelayedRedirectAsync(redirect, epoch, rule, browserName, displayTarget);
                return;
            }

            // A single cancel must never close the following tab, even when siblings have identical titles.
            // Retry reading initial tab state if the sidecar transiently failed instead of blindly sending Ctrl+W.
            (int Count, string? Selected, string Title) before = (-1, null, string.Empty);
            for (int attempt = 0; attempt < 3 && TargetAlive(); attempt++)
            {
                before = await ReadTabStateAsync(browserHwnd);
                if (before.Count > 0) break;
                await Task.Delay(80);
            }

            if (!TargetAlive() || before.Count <= 0 ||
                (interceptedPage?.SelectedTab is { } expected && before.Selected != null && before.Selected != expected))
            {
                KeepForManualRetry(browserHwnd);
                return;
            }

            if (!CurrentTarget() && !await EnsureBrowserForegroundOnUiAsync(browserHwnd))
            {
                KeepForManualRetry(browserHwnd);
                return;
            }

            if (!Win32.SendCtrlWOnly())
            {
                KeepForManualRetry(browserHwnd);
                return;
            }

            long deadline = Environment.TickCount64 + 2200;
            bool changed = false;
            do
            {
                await Task.Delay(75);
                if (_disposed || epoch != _authorizationEpoch) return;
                if (!Win32.IsWindow(browserHwnd) || !Win32.IsWindowVisible(browserHwnd) || Win32.IsIconic(browserHwnd))
                {
                    HideWebOverlayOnUi();
                    return;
                }
                var after = await ReadTabStateAsync(browserHwnd);
                changed = GuardDecisions.TabClosed(before, after);
                if (!changed && after.Count >= 0 && after.Count < before.Count)
                {
                    // Guard against Chromium reusing a positional RuntimeId when shifting tabs left:
                    // if tab count strictly decreased AND the active page left the original URL/title, confirm closed.
                    var addr = await Task.Run(() => ReadBrowser(browserHwnd, "address", waitForCooldown: true));
                    string curTitle = Win32.GetWindowTitle(browserHwnd);
                    if (addr.Success &&
                        (!AreSameCommittedUrl(addr.Url, displayTarget) ||
                         !string.Equals(CleanBrowserTitle(curTitle), CleanBrowserTitle(before.Title), StringComparison.OrdinalIgnoreCase)))
                    {
                        changed = true;
                    }
                }
            } while (!changed && Environment.TickCount64 < deadline);

            if (!changed)
            {
                KeepForManualRetry(browserHwnd, closeBlockedHint: true);
                return;
            }
            _auditLogService.Record(AuditLevel.Warn, "网页拦截", $"已发送关闭请求并检测到标签变化（{browserName}）");
            RevokePage();
            _lastCommittedPageByHwnd.TryRemove(browserHwnd, out _);
            await Task.Delay(80);
            bool nextTabIsProtected = await CheckIfCurrentTabStillProtectedAsync(browserHwnd, browserName);
            if (_disposed || epoch != _authorizationEpoch) return;
            if (!nextTabIsProtected)
            {
                HideWebOverlayOnUi();
                Win32.ForceForegroundWindow(browserHwnd);
            }
            else
            {
                QueueCoveredScan(browserHwnd);
            }
        }
        catch (Exception ex)
        {
            Diagnostics.Report(isRedirect ? "网页重定向失败" : "标签切换失败", ex);
            KeepForManualRetry(browserHwnd, isRedirect);
        }
        finally
        {
            _curtainTransitionInFlight = false;
            if (!_disposed) _wakeEvent.Set();
        }
    }

    internal static bool MatchesInterceptedPage((string Target, string? SelectedTab) source, string target,
        string? selectedTab, bool addressFocused)
    {
        if (source.SelectedTab != null && selectedTab != null) return source.SelectedTab == selectedTab;
        return !addressFocused && !string.IsNullOrWhiteSpace(target) &&
            string.Equals(source.Target, target, StringComparison.Ordinal);
    }

    private static async Task<bool> WaitForNavigationKeysReleasedAsync(Func<bool> targetAlive)
    {
        int[] modifierKeys = [0x10, 0x11, 0x12, 0x5B, 0x5C]; // Shift, Ctrl, Alt, Windows keys
        int[] allKeys = [0x0D, 0x1B, 0x10, 0x11, 0x12, 0x5B, 0x5C];
        for (int attempt = 0; attempt < 15 && targetAlive(); attempt++)
        {
            if (!allKeys.Any(key => (Win32.GetAsyncKeyState(key) & 0x8000) != 0)) return true;
            await Task.Delay(30);
        }
        // If only Esc/Enter lingered slightly after cancelling, still proceed as long as no modifier key is held.
        return targetAlive() && !modifierKeys.Any(key => (Win32.GetAsyncKeyState(key) & 0x8000) != 0);
    }

    private static async Task<bool> RedirectThroughAddressBarAsync(IntPtr browser, string target,
        string? sourceTab, Func<bool> targetAlive, Func<bool> currentTarget)
    {
        if (!targetAlive()) return false;
        if (!currentTarget() && !Win32.ForceForegroundWindow(browser)) return false;

        // Primary path: atomic UIA SetFocus() + ValuePattern.SetValue(target) + Enter.
        // Immune to Ctrl+L shortcut conflicts, IME composition, partial selection, and omnibox autocomplete.
        var directSet = await Task.Run(() => SetAddressBarUrl(browser, target, sourceTab));
        if (!targetAlive()) return false;
        if (directSet.Success &&
            (string.Equals(directSet.Url.Trim(), target, StringComparison.OrdinalIgnoreCase) ||
             IsExpectedDestination(directSet.Url, target)))
        {
            await Task.Delay(25);
            if (!targetAlive()) return false;
            if (!currentTarget()) Win32.ForceForegroundWindow(browser);
            if (Win32.SendEnterOnly(browser))
                return true;
        }
        else if (sourceTab != null && directSet.Selected != null && directSet.Selected != sourceTab)
        {
            return false;
        }

        // Fallback path (for browsers where UIA ValuePattern is read-only): Ctrl+L / Alt+D + Unicode SendInput + Enter.
        if (!currentTarget() && !Win32.ForceForegroundWindow(browser)) return false;
        if (!Win32.SendCtrlLOnly()) return false;

        for (int attempt = 0; attempt < 8 && targetAlive(); attempt++)
        {
            await Task.Delay(60);
            if (attempt == 4)
            {
                if (!currentTarget()) Win32.ForceForegroundWindow(browser);
                Win32.SendAltDOnly();
                await Task.Delay(60);
            }
            var state = await Task.Run(() => ReadBrowser(browser, sourceTab == null ? "destination" : "address", waitForCooldown: true));
            if (!targetAlive()) return false;
            if (sourceTab != null && state.Selected != null && sourceTab != state.Selected) return false;
            if (state.Success && state.Focused)
            {
                if (!currentTarget()) Win32.ForceForegroundWindow(browser);
                return Win32.SendUrlTextAndEnter(target, browser);
            }
        }
        return false;
    }

    private async Task RecheckDelayedRedirectAsync(PendingRedirect redirect, int epoch, WebGuardRule rule,
        string browserName, string displayTarget)
    {
        bool StillCovered() => !_disposed && !_curtainTransitionInFlight && !_promptInFlight &&
            _authorizationEpoch == epoch && ReferenceEquals(_unconfirmedRedirect, redirect) &&
            _overlayTargetHwnd == redirect.Window && _manualRetryWindow == redirect.Window;

        // A delayed commit can arrive after the initial deadline. Confirm it without sending
        // another keyboard shortcut or enabling input while the destination is unknown.
        long deadline = Environment.TickCount64 + 12000;
        try
        {
            while (Environment.TickCount64 < deadline)
            {
                await Task.Delay(500);
                if (!StillCovered()) return;
                var reading = await Task.Run(() => ReadBrowser(redirect.Window, "destination", waitForCooldown: true));
                if (!StillCovered() || CompleteRedirectIfConfirmed(redirect, reading, rule, browserName, displayTarget))
                    return;
            }
        }
        catch (Exception ex) { Diagnostics.Report("网页重定向延迟确认失败", ex); }
    }

    private bool CompleteRedirectIfConfirmed(PendingRedirect redirect, Reading reading, WebGuardRule rule,
        string browserName, string displayTarget)
    {
        string title = Win32.GetWindowTitle(redirect.Window);
        if (!reading.Success || !HasReachedRedirectDestination(reading.Url, redirect.Destination, reading.Focused,
            redirect.SourceTitle, title)) return false;

        var matched = GuardDecisions.SelectRule(
            FindAllMatchingRules(GetActiveEvaluationRules(DateTime.Now), reading.Url, title), _ => false);
        if (matched != null)
        {
            if (ReferenceEquals(matched, rule))
                KeepForManualRetry(redirect.Window, isRedirect: true);
            else
            {
                _manualRetryWindow = IntPtr.Zero;
                QueueCoveredScan(redirect.Window);
                _wakeEvent.Set();
            }
            return true;
        }

        RevokePage();
        _lastCommittedPageByHwnd.TryRemove(redirect.Window, out _);
        HideAllTabMasksOnUi();
        HideWebOverlayOnUi();
        Win32.ForceForegroundWindow(redirect.Window);
        _auditLogService.Record(AuditLevel.Warn, "网页重定向",
            $"已拦截「{rule.Name}」({browserName}: {Truncate(displayTarget, 70)}) 并重定向至 {redirect.Destination}");
        return true;
    }

    private static bool IsBlankPageTitle(string cleanTitle) =>
        string.Equals(cleanTitle, "about:blank", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(cleanTitle, "空白页", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(cleanTitle, "无标题", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(cleanTitle, "Untitled", StringComparison.OrdinalIgnoreCase);

    internal static bool HasReachedRedirectDestination(string actual, string expected, bool addressFocused,
        string beforeTitle, string currentTitle)
    {
        if (!IsExpectedDestination(actual, expected)) return false;
        if (!addressFocused) return true;

        // Chrome/Edge/Firefox can leave the omnibox focused after navigating to about:blank.
        // Typing that same address alone does not change the browser window title.
        const string blankPage = "about:blank";
        string previousPageTitle = CleanBrowserTitle(beforeTitle);
        string currentCleanTitle = CleanBrowserTitle(currentTitle);
        return string.Equals(expected, blankPage, StringComparison.OrdinalIgnoreCase) &&
            previousPageTitle.Length > 0 &&
            !IsBlankPageTitle(previousPageTitle) &&
            IsBlankPageTitle(currentCleanTitle);
    }

    internal static bool IsExpectedDestination(string actual, string expected)
    {
        if (string.IsNullOrWhiteSpace(actual) ||
            !Uri.TryCreate(expected, UriKind.Absolute, out var expectedUri)) return false;

        actual = actual.Trim();
        int schemeEnd = actual.IndexOf("://", StringComparison.Ordinal);
        bool hasScheme = schemeEnd > 0 && Uri.CheckSchemeName(actual[..schemeEnd]);
        bool browserOmittedScheme = (expectedUri.Scheme is "http" or "https") && !hasScheme &&
            !actual.StartsWith("about:", StringComparison.OrdinalIgnoreCase);
        string reportedUrl = browserOmittedScheme ? expectedUri.Scheme + "://" + actual : actual;
        if (!Uri.TryCreate(reportedUrl, UriKind.Absolute, out var actualUri)) return false;

        // Browsers can upgrade HTTP to HTTPS, but never allow HTTPS -> HTTP downgrade.
        if (expectedUri.Scheme == "http" && actualUri.Scheme == "https")
        {
            expectedUri = new UriBuilder(expectedUri)
            {
                Scheme = "https",
                Port = expectedUri.IsDefaultPort ? -1 : expectedUri.Port
            }.Uri;
        }

        if (Uri.Compare(actualUri, expectedUri, UriComponents.AbsoluteUri,
            UriFormat.SafeUnescaped, StringComparison.Ordinal) == 0)
            return true;

        // Allow realistic server-side redirects for HTTP/HTTPS destinations (e.g. baidu.com -> www.baidu.com/,
        // bing.com -> cn.bing.com/?mkt=zh-CN, example.org -> example.org/home) while strictly enforcing
        // scheme, port, host family, and any explicit path prefix configured by the user.
        if (expectedUri.Scheme is not ("http" or "https") ||
            !string.Equals(actualUri.Scheme, expectedUri.Scheme, StringComparison.OrdinalIgnoreCase))
            return false;

        if (actualUri.Port != expectedUri.Port)
            return false;

        string expHost = expectedUri.Host.ToLowerInvariant();
        string actHost = actualUri.Host.ToLowerInvariant();
        string expCore = expHost.StartsWith("www.", StringComparison.Ordinal) ? expHost[4..] : expHost;
        string actCore = actHost.StartsWith("www.", StringComparison.Ordinal) ? actHost[4..] : actHost;

        bool isRootDestination = (expectedUri.AbsolutePath == "/" || string.IsNullOrEmpty(expectedUri.AbsolutePath)) &&
            string.IsNullOrEmpty(expectedUri.Query);

        bool hostAllowed = actHost == expHost || actCore == expCore ||
            (isRootDestination && expCore.Contains('.') && actCore.EndsWith("." + expCore, StringComparison.Ordinal));
        if (!hostAllowed)
            return false;

        if (isRootDestination)
            return true;

        string expPath = expectedUri.AbsolutePath.TrimEnd('/');
        string actPath = actualUri.AbsolutePath.TrimEnd('/');
        bool pathAllowed = string.Equals(actPath, expPath, StringComparison.OrdinalIgnoreCase) ||
            actPath.StartsWith(expPath + "/", StringComparison.OrdinalIgnoreCase);
        if (!pathAllowed)
            return false;

        if (!string.IsNullOrEmpty(expectedUri.Query) &&
            !string.Equals(actualUri.Query, expectedUri.Query, StringComparison.Ordinal))
            return false;

        return true;
    }

    private void QueueCoveredScan(IntPtr hwnd)
    {
        if (!TryBlockBrowserInput(hwnd))
        {
            MinimizeUncovered(hwnd);
            HideWebOverlayOnUi();
            return;
        }
        Interlocked.Exchange(ref _pendingBrowserScan, hwnd.ToInt64());
    }

    private void KeepForManualRetry(IntPtr hwnd, bool isRedirect = false, bool closeBlockedHint = false)
    {
        if (_disposed || _overlayTargetHwnd != hwnd) return;
        Volatile.Write(ref _manualRetryWindow, hwnd);
        if (!TryVisibleBounds(hwnd, out var rect) || _reusableWebOverlay?.SyncPosition(rect) != true ||
            !TryBlockBrowserInput(hwnd))
        {
            MinimizeUncovered(hwnd);
            HideWebOverlayOnUi();
            return;
        }
        _reusableWebOverlay?.SetCenterCardVisible(true);
        _reusableWebOverlay?.SetUnlockActionLabel(_overlayActiveRule?.Mode == WebRuleMode.DirectIntercept
            ? "重新检查网页" : "验证并解锁");
        _reusableWebOverlay?.SetCloseTabVisible(_interceptedTab is { SelectedTab: not null });
        _reusableWebOverlay?.SetRecoveryMessage(isRedirect
            ? "尚未确认重定向完成，可重试、关闭此标签或最小化。"
            : closeBlockedHint
                ? "标签页未能自动关闭（可能有离开确认弹窗），可点「最小化」或验证后手动处理。"
                : "尚未确认当前网页，可重试或最小化。");
        Log(isRedirect
            ? "未确认网页已到达重定向目标，已保留遮罩。可重新检查或最小化浏览器。"
            : closeBlockedHint
                ? "关闭标签未生效（可能存在离开确认弹窗），已保留遮罩。可最小化或验证后处理。"
                : "未确认网页状态，已保留遮罩。可重新检查或最小化浏览器。");
    }

    private static Task<(int Count, string? Selected, string Title)> ReadTabStateAsync(IntPtr hwnd) =>
        Task.Run(() =>
        {
            var state = ReadBrowser(hwnd, "state", waitForCooldown: true);
            return (state.Count, state.Selected, Win32.GetWindowTitle(hwnd));
        });

    private async Task<bool> EnsureBrowserForegroundOnUiAsync(IntPtr browserHwnd)
    {
        for (int i = 0; i < 5; i++)
        {
            if (Win32.ForceForegroundWindow(browserHwnd))
            {
                await Task.Delay(35);
                if (Win32.GetForegroundWindow() == browserHwnd) return true;
            }
            await Task.Delay(40);
        }
        return Win32.GetForegroundWindow() == browserHwnd;
    }

    private Task<bool> CheckIfCurrentTabStillProtectedAsync(IntPtr browserHwnd, string browserName) =>
        Task.Run(() =>
        {
            var activeRules = GetActiveEvaluationRules(DateTime.Now)
                .Where(r => r.Mode != WebRuleMode.MonitorAlertOnly).ToList();
            if (activeRules.Count == 0) return false;
            var reading = ReadBrowser(browserHwnd, "address", waitForCooldown: true);
            string title = Win32.GetWindowTitle(browserHwnd);
            string cleanTitle = CleanBrowserTitle(title);
            bool safeNewOrBlank = IsInternalNewTabUrl(reading.Url) || IsNewTabTitle(cleanTitle);
            if (!reading.Success)
                return true;
            if (safeNewOrBlank)
                return FindAllMatchingRules(activeRules, reading.Url, title).Count > 0;
            if (string.IsNullOrWhiteSpace(reading.Url))
            {
                // Briefly wait once for newly revealed tab to populate URL before assuming protected
                Thread.Sleep(120);
                reading = ReadBrowser(browserHwnd, "address", waitForCooldown: true);
                title = Win32.GetWindowTitle(browserHwnd);
                cleanTitle = CleanBrowserTitle(title);
                if (!reading.Success) return true;
                if (IsInternalNewTabUrl(reading.Url) || IsNewTabTitle(cleanTitle))
                    return FindAllMatchingRules(activeRules, reading.Url, title).Count > 0;
                if (string.IsNullOrWhiteSpace(reading.Url))
                    return FindAllMatchingRules(activeRules, reading.Url, title).Count > 0;
            }
            return FindAllMatchingRules(activeRules, reading.Url, title).Count > 0;
        });

    private static bool TryVisibleBounds(IntPtr hwnd, out Win32.RECT rect)
    {
        rect = default;
        return Win32.IsWindowVisible(hwnd) && !Win32.IsIconic(hwnd) &&
            Win32.TryGetAccurateWindowRect(hwnd, out rect) && rect.Width > 0 && rect.Height > 0 &&
            rect.Left > -30000 && rect.Top > -30000;
    }

    private void MinimizeUncovered(IntPtr hwnd)
    {
        if (Win32.IsWindowVisible(hwnd) && !Win32.IsIconic(hwnd))
        {
            Win32.ShowWindowAsync(hwnd, Win32.SW_MINIMIZE);
            Log("网页遮罩或浏览器读取不可用，已请求最小化以保护内容");
        }
    }

    private void MaintainCover()
    {
        var hwnd = _overlayTargetHwnd;
        if (_disposed || _maintainingCover || hwnd == IntPtr.Zero || _reusableWebOverlay == null) return;
        _maintainingCover = true;
        try
        {
            Win32.GetWindowThreadProcessId(hwnd, out uint pid);
            bool sameWindow = pid != 0 && pid == _coveredPid;
            if (sameWindow && TryVisibleBounds(hwnd, out var rect) &&
                _reusableWebOverlay.SyncPosition(rect, forceTopMost: _curtainTransitionInFlight)) return;
            if (sameWindow) MinimizeUncovered(hwnd);
            else _disabledBrowserWindows.Forget(hwnd);
            _authorizationEpoch++;
            Interlocked.Increment(ref _scanGeneration);
            _appGuardService.DismissWebPrompt(_reusableWebOverlay);
            HideWebOverlayOnUi();
        }
        finally { _maintainingCover = false; }
    }

    private bool ShowReusableWebOverlayOnUi(IntPtr browserHwnd, WebGuardRule rule, string displayTarget, bool keepCurtainTopMost = false, bool previewOnly = false)
    {
        if (_reusableWebOverlay == null || !TryVisibleBounds(browserHwnd, out var rect))
        {
            MinimizeUncovered(browserHwnd);
            return false;
        }

        if (_overlayTargetHwnd != IntPtr.Zero && _overlayTargetHwnd != browserHwnd)
        {
            if (Win32.IsWindowVisible(_overlayTargetHwnd) && !Win32.IsIconic(_overlayTargetHwnd) &&
                _disabledBrowserWindows.Contains(_overlayTargetHwnd))
                Win32.ShowWindow(_overlayTargetHwnd, Win32.SW_MINIMIZE);
            RestoreBrowserInput(_overlayTargetHwnd);
            RestoreBrowserPreview(_overlayTargetHwnd);
        }

        if (_overlayTargetHwnd != browserHwnd || !ReferenceEquals(_overlayActiveRule, rule) || (!keepCurtainTopMost && !previewOnly))
        {
            Volatile.Write(ref _manualRetryWindow, IntPtr.Zero);
            _unconfirmedRedirect = null;
            _interceptedTab = null;
        }
        Volatile.Write(ref _overlayTargetHwnd, browserHwnd);
        ProtectBrowserPreview(browserHwnd);
        Win32.GetWindowThreadProcessId(browserHwnd, out _coveredPid);
        _overlayActiveRule = rule;
        _overlayDisplayTarget = displayTarget;

        var virtualItem = new ProtectedAppItem
        {
            Id = $"__web_{rule.Id}",
            DisplayName = $"{rule.ModeBadgeText} · {(string.IsNullOrWhiteSpace(rule.Name) ? rule.Pattern : rule.Name)}",
            ProcessName = Truncate(displayTarget, 48)
        };

        _reusableWebOverlay.UpdateTarget(browserHwnd, virtualItem);
        _reusableWebOverlay.SetRecoveryMessage(null);
        _reusableWebOverlay.SetCloseTabVisible(false);
        _reusableWebOverlay.SetUnlockActionLabel(rule.Mode == WebRuleMode.DirectIntercept
            ? "重新检查网页" : "验证并解锁");
        _reusableWebOverlay.SetCenterCardVisible(!previewOnly && !_promptInFlight && !_curtainTransitionInFlight);
        if (!_reusableWebOverlay.IsVisible)
        {
            _reusableWebOverlay.Show();
        }

        if (!_reusableWebOverlay.SyncPosition(rect, forceTopMost: keepCurtainTopMost))
        {
            MinimizeUncovered(browserHwnd);
            HideWebOverlayOnUi();
            return false;
        }
        if (!previewOnly && !_curtainTransitionInFlight && !TryBlockBrowserInput(browserHwnd))
        {
            MinimizeUncovered(browserHwnd);
            HideWebOverlayOnUi();
            return false;
        }
        _coverTimer.Start();
        return true;
    }

    private void HideWebOverlayOnUi()
    {
        _coverTimer.Stop();
        try
        {
            if (_reusableWebOverlay is { IsVisible: true }) _reusableWebOverlay.Hide();
        }
        finally
        {
            IntPtr prevTarget = Volatile.Read(ref _overlayTargetHwnd);
            if (prevTarget != IntPtr.Zero)
            {
                RestoreBrowserInput(prevTarget);
                RestoreBrowserPreview(prevTarget);
            }
            Volatile.Write(ref _overlayTargetHwnd, IntPtr.Zero);
            Interlocked.Exchange(ref _pendingBrowserScan, 0);
            Volatile.Write(ref _manualRetryWindow, IntPtr.Zero);
            _unconfirmedRedirect = null;
            _interceptedTab = null;
            _overlayActiveRule = null;
        }
    }

    private bool RestoreBrowserInput(IntPtr browserHwnd) => _disabledBrowserWindows.Release(browserHwnd);

    private bool TryBlockBrowserInput(IntPtr hwnd)
    {
        return _disabledBrowserWindows.Acquire(hwnd);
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

    private static AutomationElement? FindAddressBarElement(AutomationElement root, string browserName)
    {
        // Search only browser UI chrome (skipping ControlType.Document, Bookmarks, Extensions) so large web pages never hang UIA.
        var edits = FindChromeElementsSkippingDocument(
            root,
            e => e.Current.ControlType == ControlType.Edit,
            maxResults: 12,
            maxNodesVisited: 1200,
            maxDepth: 14);

        AutomationElement? fallbackCandidate = null;
        foreach (var elem in edits)
        {
            try
            {
                if (!elem.TryGetCurrentPattern(ValuePattern.Pattern, out object? patObj) ||
                    patObj is not ValuePattern vp)
                    continue;

                string autoId = elem.Current.AutomationId ?? string.Empty;
                if (autoId.Equals("view_1012", StringComparison.OrdinalIgnoreCase) ||
                    autoId.Equals("urlbar-input", StringComparison.OrdinalIgnoreCase))
                {
                    return elem;
                }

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

        if (fallbackCandidate != null)
            return fallbackCandidate;

        // Last-resort fallback for uncommon browsers with deeper chrome trees
        if (browserName.Contains("firefox", StringComparison.OrdinalIgnoreCase) ||
            browserName.Contains("waterfox", StringComparison.OrdinalIgnoreCase) ||
            browserName.Contains("librewolf", StringComparison.OrdinalIgnoreCase))
        {
            return root.FindFirst(
                TreeScope.Descendants,
                new AndCondition(
                    new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Edit),
                    new PropertyCondition(AutomationElement.AutomationIdProperty, "urlbar-input")));
        }

        return null;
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
        title.Equals("新建标签页", StringComparison.OrdinalIgnoreCase) ||
        title.Equals("空白页", StringComparison.OrdinalIgnoreCase) ||
        title.Equals("无标题", StringComparison.OrdinalIgnoreCase) ||
        title.Equals("about:blank", StringComparison.OrdinalIgnoreCase) ||
        title.Equals("New Tab", StringComparison.OrdinalIgnoreCase) ||
        title.Equals("Untitled", StringComparison.OrdinalIgnoreCase) ||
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

        void Cleanup()
        {
            App.RunExitCleanup(
                ("结束网页验证", () =>
                {
                    if (_reusableWebOverlay != null) _appGuardService.DismissWebPrompt(_reusableWebOverlay);
                }),
                ("关闭网页遮罩", HideWebOverlayOnUi),
                ("恢复浏览器输入", _disabledBrowserWindows.ReleaseAll),
                ("恢复浏览器预览", RestoreBrowserPreviews),
                ("释放网页遮罩窗口", () => _reusableWebOverlay?.ForceCloseReusable()));
            _reusableWebOverlay = null;
            foreach (var mask in _tabMaskPool) mask.ForceClose();
            _tabMaskPool.Clear();
        }
        if (_dispatcher.CheckAccess()) Cleanup();
        else _dispatcher.Invoke(Cleanup);
        UnregisterReaderClient();
    }
}
