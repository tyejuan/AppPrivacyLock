using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Text.Json.Serialization;
using System.Windows.Media;
using AppPrivacyLock.Services;

namespace AppPrivacyLock.Models;

public enum LockMode
{
    /// <summary>
    /// 最小化拦截模式：锁定时隐藏/最小化目标窗口（连任务栏与 Alt+Tab 缩略图也防窥），点击切回时触发解锁。
    /// </summary>
    MinimizeIntercept = 0,

    /// <summary>
    /// 实时遮罩覆盖模式：窗口保持在原位置，上方覆盖一层隐私锁屏遮罩并禁用底层点击。
    /// </summary>
    BlurOverlay = 1
}

public enum AppearanceMode { System, Light, Dark }
public enum AppearanceSkin { Mist, Stone, Iris }

public class AppConfig
{
    internal AppConfig CopyForImport() => (AppConfig)MemberwiseClone();
    public AppearanceMode AppearanceMode { get; set; }
    public AppearanceSkin AppearanceSkin { get; set; }
    public bool ProtectionEnabled { get; set; } = true;
    public LockMode LockMode { get; set; } = LockMode.MinimizeIntercept;
    public bool EnableWindowsHello { get; set; } = true;
    public bool AutoTriggerWindowsHello { get; set; } = true;
    public string? PasswordHash { get; set; }
    public string? PasswordSalt { get; set; }
    public string? RecoveryKeyHash { get; set; }
    public string? RecoveryKeySalt { get; set; }

    /// <summary>
    /// 自定义全局一键锁屏快捷键（默认 Ctrl + Alt + L）
    /// </summary>
    public uint LockHotkeyModifiers { get; set; } = 0x0002 | 0x0001; // MOD_CONTROL | MOD_ALT
    public uint LockHotkeyVirtualKey { get; set; } = 0x4C;          // VK_L
    public string LockHotkeyDisplay { get; set; } = "Ctrl + Alt + L";

    /// <summary>
    /// 增强版老板键：触发一键锁屏时同步最小化其他普通窗口（瞬间清屏）
    /// </summary>
    public bool BossKeyMinimizeOtherWindows { get; set; } = false;

    /// <summary>
    /// 增强版老板键：触发一键锁屏时同步将系统音量静音（幂等静音，不会误取消静音）
    /// </summary>
    public bool BossKeyMuteAudio { get; set; } = false;

    /// <summary>
    /// 切走或无操作自动重锁秒数（0 表示不按时间自动重锁）
    /// </summary>
    public int AutoRelockSeconds { get; set; } = 180;

    /// <summary>
    /// 目标应用最小化后立即重新上锁
    /// </summary>
    public bool RelockOnMinimize { get; set; } = true;

    /// <summary>
    /// 系统锁屏 (Win+L) 时自动锁定全部应用
    /// </summary>
    public bool RelockOnSessionLock { get; set; } = true;

    /// <summary>
    /// 点击关闭主窗口时最小化到系统托盘继续保护
    /// </summary>
    public bool MinimizeToTrayOnClose { get; set; } = true;

    /// <summary>
    /// 启动主程序打开界面时需要验证身份（密码或 Windows Hello）
    /// </summary>
    public bool RequireAuthOnStartup { get; set; } = true;

    /// <summary>
    /// 从托盘打开主设置界面时也需要验证身份
    /// </summary>
    public bool RequireAuthForSettings { get; set; } = false;

    /// <summary>
    /// 开启软件自我保护（防右键退出、防暂停/移除绕过、防任务管理器强杀 + 双进程看门狗自动拉起）
    /// </summary>
    public bool EnableSelfProtection { get; set; } = false;

    /// <summary>
    /// 启用双进程守护（若主进程被异常结束，200ms 内自动重新拉起并重新锁定全部软件）
    /// </summary>
    public bool EnableWatchdogGuard { get; set; } = true;

    /// <summary>
    /// 高级防强杀：收紧进程内核对象 DACL 拒绝非提权终止（部分杀软可能较敏感，默认关闭）
    /// </summary>
    public bool EnableProcessDaclHardening { get; set; } = false;

    /// <summary>
    /// 尝试打开任务管理器等进程工具时也需要验证身份（拦截任务管理器需以管理员身份运行本程序）
    /// </summary>
    public bool ProtectTaskManager { get; set; } = false;

    /// <summary>
    /// 开机静默后台自启动（--minimized）
    /// </summary>
    public bool StartWithWindows { get; set; } = false;

    /// <summary>
    /// 连续密码验证失败次数（防暴力破解持久化记录）
    /// </summary>
    public int FailedPasswordAttempts { get; set; } = 0;

    /// <summary>
    /// 防暴破冷却截止时间（UTC Ticks）
    /// </summary>
    public long LockoutUntilUtcTicks { get; set; } = 0;

    /// <summary>
    /// 网页守卫总开关（控制网页隐私锁 + 官方策略硬屏蔽）
    /// </summary>
    public bool WebGuardEnabled { get; set; } = true;

    /// <summary>
    /// 记录浏览器网页访问与关键词审计日志（DPAPI 加密，默认关闭，用户按需开启）
    /// </summary>
    public bool EnableWebVisitAuditLog { get; set; } = false;

    /// <summary>
    /// 为硬屏蔽网站启用系统 hosts 域名兜底（默认关闭，优先采用 Chrome/Edge/Firefox 官方企业策略）
    /// </summary>
    public bool UseHostsFallbackForHardBlock { get; set; } = false;

    /// <summary>
    /// 免插件隐藏后台敏感标签页标题（方案 1：用鼠标穿透小遮罩条精准覆盖浏览器标签栏中的敏感标签文字）
    /// </summary>
    public bool HideSensitiveTabTitles { get; set; } = true;

    /// <summary>
    /// 全局定时守护日程（默认关闭 = 7x24 全天候守护）
    /// </summary>
    public ScheduleConfig GlobalSchedule { get; set; } = new();

    public List<ProtectedAppItem> ProtectedApps { get; set; } = new();
    public List<WebGuardRule> WebRules { get; set; } = new();
    public List<TitleLockRule> TitleLockRules { get; set; } = new();
    public List<HiddenFolderItem> HiddenFolders { get; set; } = new();
    public List<HiddenDriveItem> HiddenDrives { get; set; } = new();
}

public enum WebRuleMode
{
    /// <summary>
    /// 引擎 A：UI Automation 网页隐私锁（按回车访问敏感网站时弹出模糊遮罩与密码/Hello 验证，不关闭其他标签页）
    /// </summary>
    PrivacyLock = 0,

    /// <summary>
    /// 引擎 B：浏览器官方企业策略 URLBlocklist（零闪屏底层硬屏蔽，无视无痕/DoH/代理）
    /// </summary>
    HardBlock = 1,

    /// <summary>
    /// 引擎 A：直接拦截模式（不弹密码框，按回车访问即直接重定向到指定网址或关闭该标签页）
    /// </summary>
    DirectIntercept = 2,

    /// <summary>
    /// 引擎 A：仅监控告警模式（不弹窗不拦截，命中即静默写入高危安全审计日志）
    /// </summary>
    MonitorAlertOnly = 3
}

public enum WebInterceptAction
{
    KeepOverlay = 0,
    CloseTab = 1,
    RedirectToUrl = 2
}

public class ScheduleConfig
{
    public bool Enabled { get; set; } = false;

    /// <summary>
    /// 星期位掩码：bit 0 = 周一 (1) ... bit 6 = 周日 (64)，默认 127 表示每天
    /// </summary>
    public int DaysOfWeekMask { get; set; } = 127;

    /// <summary>
    /// 每日开始分钟数（0..1439，默认 09:00 = 540）
    /// </summary>
    public int StartMinutes { get; set; } = 9 * 60;

    /// <summary>
    /// 每日结束分钟数（0..1439，默认 18:00 = 1080）
    /// </summary>
    public int EndMinutes { get; set; } = 18 * 60;

    public bool IsDayEnabled(DayOfWeek day)
    {
        int bit = day == DayOfWeek.Sunday ? 6 : ((int)day - 1);
        return (DaysOfWeekMask & (1 << bit)) != 0;
    }

    public void SetDayEnabled(DayOfWeek day, bool enabled)
    {
        int bit = day == DayOfWeek.Sunday ? 6 : ((int)day - 1);
        if (enabled)
            DaysOfWeekMask |= (1 << bit);
        else
            DaysOfWeekMask &= ~(1 << bit);
    }

    public bool IsActiveAt(DateTime localNow)
    {
        if (!Enabled)
            return true;

        int nowMin = localNow.Hour * 60 + localNow.Minute;
        if (StartMinutes == EndMinutes)
            return IsDayEnabled(localNow.DayOfWeek);

        if (StartMinutes < EndMinutes)
        {
            return IsDayEnabled(localNow.DayOfWeek) && nowMin >= StartMinutes && nowMin < EndMinutes;
        }
        else
        {
            // Overnight schedule (e.g., 22:00 - 07:00)
            if (nowMin >= StartMinutes)
                return IsDayEnabled(localNow.DayOfWeek);

            if (nowMin < EndMinutes)
            {
                var yesterday = localNow.AddDays(-1).DayOfWeek;
                return IsDayEnabled(yesterday);
            }
            return false;
        }
    }

    public string SummaryText
    {
        get
        {
            if (!Enabled)
                return "全天候生效（7×24）";

            string start = $"{StartMinutes / 60:D2}:{StartMinutes % 60:D2}";
            string end = $"{EndMinutes / 60:D2}:{EndMinutes % 60:D2}";
            string days = DaysOfWeekMask switch
            {
                127 => "每天",
                31 => "工作日 (周一至周五)",
                96 => "周末 (周六至周日)",
                0 => "未勾选日期",
                _ => BuildDaysText()
            };
            return $"{days} {start} - {end}";
        }
    }

    private string BuildDaysText()
    {
        string[] names = { "一", "二", "三", "四", "五", "六", "日" };
        var active = new List<string>();
        for (int i = 0; i < 7; i++)
        {
            if ((DaysOfWeekMask & (1 << i)) != 0)
                active.Add(names[i]);
        }
        return "周" + string.Join("、", active);
    }
}

public class WebGuardRule : INotifyPropertyChanged
{
    private bool _isEnabled = true;
    private long _tempAllowUntilUtcTicks;

    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = string.Empty;

    /// <summary>
    /// 匹配规则：域名/URL 片段（如 mail.google.com、bilibili.com/video）或页面标题关键词
    /// </summary>
    public string Pattern { get; set; } = string.Empty;

    public WebRuleMode Mode { get; set; } = WebRuleMode.PrivacyLock;

    /// <summary>
    /// 隐私锁/直接拦截模式的拦截后动作：保持遮罩 / 关闭该标签页 / 重定向到指定网址
    /// </summary>
    public WebInterceptAction InterceptAction { get; set; } = WebInterceptAction.CloseTab;

    /// <summary>
    /// 拦截后重定向的目标地址（InterceptAction == RedirectToUrl 时生效，如 about:blank 或 https://www.bing.com）
    /// </summary>
    public string RedirectUrl { get; set; } = "about:blank";

    /// <summary>
    /// 兼容旧版配置字段：读取 v1.2.0 配置时自动映射到 InterceptAction
    /// </summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool? AutoCloseTabOnCancel
    {
        get => null;
        set
        {
            if (value.HasValue && InterceptAction == WebInterceptAction.CloseTab && !value.Value)
            {
                InterceptAction = WebInterceptAction.KeepOverlay;
            }
        }
    }

    /// <summary>
    /// 隐私锁验证通过后的临时放行时长（秒）
    /// </summary>
    public int UnlockDurationSeconds { get; set; } = 300;

    /// <summary>
    /// 网页隐私锁放行后，一旦切走该敏感标签页或离开浏览器是否立刻重新上锁
    /// </summary>
    public bool RelockOnTabLeave { get; set; } = false;

    /// <summary>
    /// 单条网站规则的独立定时守护日程（启用后覆盖全局日程）
    /// </summary>
    public ScheduleConfig? CustomSchedule { get; set; }

    public bool IsEnabled
    {
        get => _isEnabled;
        set
        {
            if (_isEnabled != value)
            {
                _isEnabled = value;
                OnPropertyChanged();
                NotifyStatusChanged();
            }
        }
    }

    /// <summary>
    /// 硬屏蔽规则的临时放行截止时间（UTC Ticks）
    /// </summary>
    public long TempAllowUntilUtcTicks
    {
        get => _tempAllowUntilUtcTicks;
        set
        {
            if (_tempAllowUntilUtcTicks != value)
            {
                _tempAllowUntilUtcTicks = value;
                OnPropertyChanged();
                NotifyStatusChanged();
            }
        }
    }

    [JsonIgnore]
    public bool IsTemporarilyAllowed =>
        TempAllowUntilUtcTicks > 0 && DateTime.UtcNow.Ticks < TempAllowUntilUtcTicks;

    [JsonIgnore]
    public bool IsHardBlock => Mode == WebRuleMode.HardBlock;

    [JsonIgnore]
    public string ModeBadgeText => Mode switch
    {
        WebRuleMode.HardBlock => "强力屏蔽",
        WebRuleMode.DirectIntercept => "直接拦截",
        WebRuleMode.MonitorAlertOnly => "仅监控告警",
        _ => "网页隐私锁"
    };

    [JsonIgnore]
    public string StatusBadgeText
    {
        get
        {
            if (!IsEnabled) return "已停用";
            if (IsTemporarilyAllowed)
            {
                int mins = Math.Max(1, (int)Math.Ceiling(TimeSpan.FromTicks(TempAllowUntilUtcTicks - DateTime.UtcNow.Ticks).TotalMinutes));
                return $"临时放行({mins}分)";
            }
            if (CustomSchedule is { Enabled: true } && !CustomSchedule.IsActiveAt(DateTime.Now))
            {
                return "时段休眠";
            }
            return Mode switch
            {
                WebRuleMode.HardBlock => "已阻断",
                WebRuleMode.DirectIntercept => InterceptAction == WebInterceptAction.RedirectToUrl ? "重定向" : "自动关闭",
                WebRuleMode.MonitorAlertOnly => "静默审计",
                _ => "守护中"
            };
        }
    }

    [JsonIgnore]
    public string DetailSummaryText
    {
        get
        {
            string actionDesc = InterceptAction switch
            {
                WebInterceptAction.RedirectToUrl => $"重定向至 {(string.IsNullOrWhiteSpace(RedirectUrl) ? "about:blank" : RedirectUrl)}",
                WebInterceptAction.CloseTab => "自动关标签",
                _ => "保持遮罩"
            };

            string baseDesc = Mode switch
            {
                WebRuleMode.HardBlock => "Chrome/Edge/Firefox 官方底层策略阻断（无视无痕与代理）",
                WebRuleMode.DirectIntercept => $"回车访问免弹窗直接拦截 · {actionDesc}",
                WebRuleMode.MonitorAlertOnly => "命中时不拦截，仅静默写入高危安全审计日志",
                _ => $"回车访问验证 · 放行 {Math.Max(1, UnlockDurationSeconds / 60)} 分钟" +
                     (RelockOnTabLeave ? " · 切走即重锁" : string.Empty) +
                     $" · 取消时{actionDesc}"
            };

            if (CustomSchedule is { Enabled: true })
            {
                baseDesc += $" · 独立时段：{CustomSchedule.SummaryText}";
            }
            return baseDesc;
        }
    }

    public void NotifyStatusChanged()
    {
        OnPropertyChanged(nameof(IsTemporarilyAllowed));
        OnPropertyChanged(nameof(IsHardBlock));
        OnPropertyChanged(nameof(ModeBadgeText));
        OnPropertyChanged(nameof(StatusBadgeText));
        OnPropertyChanged(nameof(DetailSummaryText));
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    protected void OnPropertyChanged([CallerMemberName] string? propertyName = null)
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
    }
}

public class TitleLockRule : INotifyPropertyChanged
{
    private bool _isEnabled = true;

    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = string.Empty;
    public string TitleKeyword { get; set; } = string.Empty;

    /// <summary>
    /// 可选限定进程名（不含 .exe，留空表示匹配任意包含该关键词的窗口）
    /// </summary>
    public string ProcessFilter { get; set; } = string.Empty;

    public LockMode LockMode { get; set; } = LockMode.BlurOverlay;
    public int AutoRelockSeconds { get; set; } = 180;

    public bool IsEnabled
    {
        get => _isEnabled;
        set
        {
            if (_isEnabled != value)
            {
                _isEnabled = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(SummaryText));
            }
        }
    }

    [JsonIgnore]
    public string SummaryText
    {
        get
        {
            string scope = string.IsNullOrWhiteSpace(ProcessFilter) ? "所有窗口" : $"仅 {ProcessFilter}.exe";
            string mode = LockMode == LockMode.MinimizeIntercept ? "最小化拦截" : "实时遮罩";
            return $"关键词「{TitleKeyword}」· {scope} · {mode}";
        }
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    protected void OnPropertyChanged([CallerMemberName] string? propertyName = null)
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
    }
}

public class ProtectedAppItem : INotifyPropertyChanged
{
    private bool _isEnabled = true;
    private bool _isUnlocked = false;
    private string _statusText = "已锁定";

    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string DisplayName { get; set; } = string.Empty;
    public string ProcessName { get; set; } = string.Empty;
    public string ExecutablePath { get; set; } = string.Empty;

    /// <summary>
    /// 单应用独立锁定模式（null 表示跟随全局策略）
    /// </summary>
    public LockMode? CustomLockMode { get; set; }

    /// <summary>
    /// 单应用独立超时重锁秒数（null 表示跟随全局策略；0 表示不按时间重锁）
    /// </summary>
    public int? CustomAutoRelockSeconds { get; set; }

    /// <summary>
    /// 单应用独立「最小化/隐入托盘即重锁」策略（null 表示跟随全局策略）
    /// </summary>
    public bool? CustomRelockOnMinimize { get; set; }

    /// <summary>
    /// 单应用独立定时守护日程（启用后覆盖全局日程）
    /// </summary>
    public ScheduleConfig? CustomSchedule { get; set; }

    [JsonIgnore]
    public bool HasCustomPolicy =>
        CustomLockMode.HasValue || CustomAutoRelockSeconds.HasValue || CustomRelockOnMinimize.HasValue ||
        (CustomSchedule is { Enabled: true });

    [JsonIgnore]
    public string PolicySummaryText
    {
        get
        {
            if (!HasCustomPolicy)
                return "跟随全局策略";

            var parts = new List<string>();
            if (CustomLockMode.HasValue)
            {
                parts.Add(CustomLockMode.Value == LockMode.MinimizeIntercept ? "最小化拦截" : "实时遮罩");
            }
            if (CustomAutoRelockSeconds.HasValue)
            {
                parts.Add(FormatSeconds(CustomAutoRelockSeconds.Value));
            }
            if (CustomRelockOnMinimize.HasValue)
            {
                parts.Add(CustomRelockOnMinimize.Value ? "隐藏即锁" : "隐藏不锁");
            }
            if (CustomSchedule is { Enabled: true })
            {
                parts.Add($"时段 {CustomSchedule.SummaryText}");
            }
            return "独立：" + string.Join(" · ", parts);
        }
    }

    public void NotifyPolicyChanged()
    {
        OnPropertyChanged(nameof(HasCustomPolicy));
        OnPropertyChanged(nameof(PolicySummaryText));
    }

    private static string FormatSeconds(int sec) => sec switch
    {
        <= 0 => "不按时重锁",
        < 60 => $"{sec}秒重锁",
        _ => $"{sec / 60}分钟重锁"
    };

    public bool IsEnabled
    {
        get => _isEnabled;
        set
        {
            if (_isEnabled != value)
            {
                _isEnabled = value;
                OnPropertyChanged();
                UpdateStatusText();
            }
        }
    }

    [JsonIgnore]
    public bool IsUnlocked
    {
        get => _isUnlocked;
        set
        {
            if (_isUnlocked != value)
            {
                _isUnlocked = value;
                OnPropertyChanged();
                UpdateStatusText();
            }
        }
    }

    [JsonIgnore]
    public string StatusText
    {
        get => _statusText;
        private set
        {
            if (_statusText != value)
            {
                _statusText = value;
                OnPropertyChanged();
            }
        }
    }

    public void UpdateStatusText()
    {
        if (!IsEnabled)
        {
            StatusText = "已暂停";
        }
        else
        {
            StatusText = IsUnlocked ? "已解锁" : "已锁定";
        }
    }

    [JsonIgnore]
    public ImageSource? AppIcon => AppIconService.GetAppIcon(ExecutablePath);

    [JsonIgnore]
    public string InitialLetter =>
        string.IsNullOrWhiteSpace(DisplayName)
            ? (string.IsNullOrWhiteSpace(ProcessName) ? "A" : ProcessName[..1].ToUpperInvariant())
            : DisplayName.Trim()[..1].ToUpperInvariant();

    public string NormalizedKey =>
        !string.IsNullOrWhiteSpace(ExecutablePath)
            ? ExecutablePath.Trim().ToLowerInvariant()
            : ProcessName.Trim().ToLowerInvariant();

    public event PropertyChangedEventHandler? PropertyChanged;

    protected void OnPropertyChanged([CallerMemberName] string? propertyName = null)
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
    }
}

public enum DriveHideMode
{
    /// <summary>
    /// 彻底卸载盘符（DeleteVolumeMountPointW）：全系统（资源管理器开显示系统文件、CMD、Everything）彻底不可见，毫秒级恢复。
    /// </summary>
    UnmountVolume = 0,

    /// <summary>
    /// 资源管理器视图隐藏（NoDrives + NoViewOnDrive）：资源管理器不可见，且不影响盘内已运行的后台程序。
    /// </summary>
    ExplorerPolicy = 1
}

public class HiddenFolderItem : INotifyPropertyChanged
{
    private bool _isHidden;
    private bool _autoRehideOnLockOrBossKey = true;
    private int _autoRehideMinutes;

    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string DisplayName { get; set; } = string.Empty;
    public string OriginalPath { get; set; } = string.Empty;
    public string VolumeRoot { get; set; } = string.Empty;
    public string VaultEntryName { get; set; } = "v_" + Guid.NewGuid().ToString("N");

    public bool IsHidden
    {
        get => _isHidden;
        set
        {
            if (_isHidden != value)
            {
                _isHidden = value;
                NotifyStateChanged();
            }
        }
    }

    public bool AutoRehideOnLockOrBossKey
    {
        get => _autoRehideOnLockOrBossKey;
        set
        {
            if (_autoRehideOnLockOrBossKey != value)
            {
                _autoRehideOnLockOrBossKey = value;
                NotifyStateChanged();
            }
        }
    }

    public int AutoRehideMinutes
    {
        get => _autoRehideMinutes;
        set
        {
            if (_autoRehideMinutes != value)
            {
                _autoRehideMinutes = value;
                NotifyStateChanged();
            }
        }
    }

    [JsonIgnore]
    public long RevealedAtTicks { get; set; }

    [JsonIgnore]
    public string StatusText => IsHidden ? "已深度隐藏" : "临时显示中";

    [JsonIgnore]
    public string ToggleActionText => IsHidden ? "验证并显示" : "立即隐藏";

    [JsonIgnore]
    public string DetailSummaryText
    {
        get
        {
            var parts = new List<string> { OriginalPath };
            if (AutoRehideOnLockOrBossKey) parts.Add("锁屏/老板键自动重隐");
            if (AutoRehideMinutes > 0) parts.Add($"{AutoRehideMinutes} 分钟后自动重隐");
            return string.Join(" · ", parts);
        }
    }

    public void NotifyStateChanged()
    {
        OnPropertyChanged(nameof(IsHidden));
        OnPropertyChanged(nameof(AutoRehideOnLockOrBossKey));
        OnPropertyChanged(nameof(AutoRehideMinutes));
        OnPropertyChanged(nameof(StatusText));
        OnPropertyChanged(nameof(ToggleActionText));
        OnPropertyChanged(nameof(DetailSummaryText));
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    protected void OnPropertyChanged([CallerMemberName] string? propertyName = null)
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
    }
}

public class HiddenDriveItem : INotifyPropertyChanged
{
    private bool _isHidden;
    private DriveHideMode _hideMode = DriveHideMode.UnmountVolume;
    private bool _autoRehideOnLockOrBossKey = true;
    private int _autoRehideMinutes;

    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string DriveLetter { get; set; } = string.Empty;
    public string VolumeGuidPath { get; set; } = string.Empty;
    public string VolumeLabel { get; set; } = string.Empty;
    public string TotalSizeText { get; set; } = string.Empty;
    public string FileSystem { get; set; } = string.Empty;

    public DriveHideMode HideMode
    {
        get => _hideMode;
        set
        {
            if (_hideMode != value)
            {
                _hideMode = value;
                NotifyStateChanged();
            }
        }
    }

    public bool IsHidden
    {
        get => _isHidden;
        set
        {
            if (_isHidden != value)
            {
                _isHidden = value;
                NotifyStateChanged();
            }
        }
    }

    public bool AutoRehideOnLockOrBossKey
    {
        get => _autoRehideOnLockOrBossKey;
        set
        {
            if (_autoRehideOnLockOrBossKey != value)
            {
                _autoRehideOnLockOrBossKey = value;
                NotifyStateChanged();
            }
        }
    }

    public int AutoRehideMinutes
    {
        get => _autoRehideMinutes;
        set
        {
            if (_autoRehideMinutes != value)
            {
                _autoRehideMinutes = value;
                NotifyStateChanged();
            }
        }
    }

    [JsonIgnore]
    public long RevealedAtTicks { get; set; }

    [JsonIgnore]
    public bool CanChangeMode => !IsHidden;

    [JsonIgnore]
    public string DisplayTitle
    {
        get
        {
            string label = string.IsNullOrWhiteSpace(VolumeLabel) ? "本地磁盘" : VolumeLabel;
            return $"{DriveLetter}:\\  {label}";
        }
    }

    [JsonIgnore]
    public string ModeBadgeText => HideMode == DriveHideMode.UnmountVolume
        ? "彻底卸载盘符"
        : "视图隐藏(保留后台)";

    [JsonIgnore]
    public string StatusText => IsHidden
        ? (HideMode == DriveHideMode.UnmountVolume ? "已卸载隐藏" : "已视图隐藏")
        : "当前可见";

    [JsonIgnore]
    public string ToggleActionText => IsHidden ? "验证并恢复" : "立即隐藏";

    [JsonIgnore]
    public string DetailSummaryText
    {
        get
        {
            var parts = new List<string>();
            if (!string.IsNullOrWhiteSpace(TotalSizeText)) parts.Add(TotalSizeText);
            if (!string.IsNullOrWhiteSpace(FileSystem)) parts.Add(FileSystem);
            parts.Add(HideMode == DriveHideMode.UnmountVolume
                ? "全系统彻底不可见（含 CMD / 显示系统文件）"
                : "资源管理器彻底隐藏（盘内软件照常运行）");
            if (AutoRehideOnLockOrBossKey) parts.Add("锁屏/老板键联动");
            return string.Join(" · ", parts);
        }
    }

    public void NotifyStateChanged()
    {
        OnPropertyChanged(nameof(IsHidden));
        OnPropertyChanged(nameof(HideMode));
        OnPropertyChanged(nameof(CanChangeMode));
        OnPropertyChanged(nameof(AutoRehideOnLockOrBossKey));
        OnPropertyChanged(nameof(AutoRehideMinutes));
        OnPropertyChanged(nameof(DisplayTitle));
        OnPropertyChanged(nameof(ModeBadgeText));
        OnPropertyChanged(nameof(StatusText));
        OnPropertyChanged(nameof(ToggleActionText));
        OnPropertyChanged(nameof(DetailSummaryText));
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    protected void OnPropertyChanged([CallerMemberName] string? propertyName = null)
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
    }
}
