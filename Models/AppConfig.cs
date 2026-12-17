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

public class AppConfig
{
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

    public List<ProtectedAppItem> ProtectedApps { get; set; } = new();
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

    [JsonIgnore]
    public bool HasCustomPolicy =>
        CustomLockMode.HasValue || CustomAutoRelockSeconds.HasValue || CustomRelockOnMinimize.HasValue;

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
