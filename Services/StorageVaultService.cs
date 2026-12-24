using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Threading;
using AppPrivacyLock.Models;
using AppPrivacyLock.Native;
using Microsoft.Win32;

namespace AppPrivacyLock.Services;

/// <summary>
/// 文件夹与驱动器深度隐藏 / 显示引擎：
/// - 文件夹（方案 B1）：同卷秒移至 NTFS SYSTEM 独占隔离库 (&lt;Vol&gt;\$APVault\&lt;GUID&gt;)，零拷贝 &lt;10ms，
///   原路径在资源管理器（即使打开显示隐藏与受保护的系统文件）、CMD、Everything 中 100% 不存在；
/// - 驱动器（双模式）：
///   1) 彻底卸载盘符（DeleteVolumeMountPointW / SetVolumeMountPointW）：全系统彻底不可见，毫秒级恢复；
///   2) 资源管理器视图隐藏（HKLM Policies\Explorer NoDrives + NoViewOnDrive）：界面不可见且不中断盘内运行软件；
/// - 优先经由 SYSTEM 守护服务命名管道免 UAC 执行，服务未装时在管理员权限下直接回退执行；
/// - 内置系统盘/关键目录防呆禁区、路径冲突自动避让与卸载前强制还原保护。
/// </summary>
public sealed class StorageVaultService : IDisposable
{
    internal const string VaultDirectoryName = "$APVault";
    private const string ExplorerPoliciesSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer";

    private static readonly Regex VaultEntryPattern = new(@"^v_[0-9a-f]{32}$", RegexOptions.Compiled);
    private static readonly Regex VolumeGuidPattern = new(
        @"^\\\\\?\\Volume\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}\\$",
        RegexOptions.Compiled);

    private readonly ConfigService _configService;
    private readonly AuditLogService _auditLogService;
    private readonly Dispatcher _dispatcher;
    private readonly DispatcherTimer _autoRehideTimer;
    private readonly SemaphoreSlim _opGate = new(1, 1);
    private bool _disposed;

    public event Action<string>? StatusLogged;
    public event Action? StorageStateChanged;

    public StorageVaultService(
        ConfigService configService,
        AuditLogService auditLogService,
        Dispatcher dispatcher)
    {
        _configService = configService;
        _auditLogService = auditLogService;
        _dispatcher = dispatcher;

        _autoRehideTimer = new DispatcherTimer(DispatcherPriority.Background, dispatcher)
        {
            Interval = TimeSpan.FromSeconds(15)
        };
        _autoRehideTimer.Tick += async (_, _) => await CheckAutoRehideTimeoutsAsync();
    }

    public void Start()
    {
        if (!_autoRehideTimer.IsEnabled)
            _autoRehideTimer.Start();
    }

    // =========================================================================
    //  Validation & Guardrails (Pure static helpers — also unit tested)
    // =========================================================================

    public static bool IsValidVaultEntryName(string? name) =>
        !string.IsNullOrWhiteSpace(name) && VaultEntryPattern.IsMatch(name.Trim());

    public static bool IsValidVolumeGuidPath(string? volumeGuid) =>
        !string.IsNullOrWhiteSpace(volumeGuid) && VolumeGuidPattern.IsMatch(volumeGuid.Trim());

    public static bool TryNormalizeDriveLetter(string? raw, out char letter)
    {
        letter = '\0';
        if (string.IsNullOrWhiteSpace(raw)) return false;
        string s = raw.Trim().TrimEnd('\\').TrimEnd(':');
        if (s.Length != 1) return false;
        char c = char.ToUpperInvariant(s[0]);
        if (c < 'A' || c > 'Z') return false;
        letter = c;
        return true;
    }

    public static uint ComputeNoDrivesMask(IEnumerable<HiddenDriveItem> drives)
    {
        uint mask = 0;
        foreach (var d in drives)
        {
            if (d == null || !d.IsHidden || d.HideMode != DriveHideMode.ExplorerPolicy)
                continue;
            if (TryNormalizeDriveLetter(d.DriveLetter, out char letter))
            {
                mask |= 1u << (letter - 'A');
            }
        }
        return mask;
    }

    public static string ResolveNonCollidingRestorePath(string originalPath, Func<string, bool>? pathExists = null)
    {
        pathExists ??= p => Directory.Exists(p) || File.Exists(p);
        string clean = originalPath.TrimEnd('\\');
        if (!pathExists(clean))
            return clean;

        for (int i = 1; i <= 999; i++)
        {
            string candidate = i == 1 ? $"{clean}_已恢复" : $"{clean}_已恢复_{i}";
            if (!pathExists(candidate))
                return candidate;
        }
        return $"{clean}_已恢复_{DateTime.Now:yyyyMMddHHmmss}";
    }

    public static bool IsUnsafeDrive(char letter, out string reason)
    {
        letter = char.ToUpperInvariant(letter);
        string root = $"{letter}:\\";

        string? sysRoot = Path.GetPathRoot(Environment.SystemDirectory);
        if (!string.IsNullOrWhiteSpace(sysRoot) &&
            string.Equals(root, sysRoot, StringComparison.OrdinalIgnoreCase))
        {
            reason = "为防止系统无法正常运行，禁止隐藏系统盘。";
            return true;
        }

        string? appRoot = !string.IsNullOrWhiteSpace(Environment.ProcessPath)
            ? Path.GetPathRoot(Environment.ProcessPath)
            : null;
        if (!string.IsNullOrWhiteSpace(appRoot) &&
            string.Equals(root, appRoot, StringComparison.OrdinalIgnoreCase))
        {
            reason = "为防止锁死隐私锁自身，禁止隐藏本程序所在磁盘。";
            return true;
        }

        string? profileRoot = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        if (!string.IsNullOrWhiteSpace(profileRoot) &&
            string.Equals(root, profileRoot, StringComparison.OrdinalIgnoreCase))
        {
            reason = "禁止隐藏当前 Windows 用户配置所在磁盘。";
            return true;
        }

        string? localAppRoot = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
        if (!string.IsNullOrWhiteSpace(localAppRoot) &&
            string.Equals(root, localAppRoot, StringComparison.OrdinalIgnoreCase))
        {
            reason = "禁止隐藏本地应用数据目录所在磁盘。";
            return true;
        }

        if (File.Exists(Path.Combine(root, "pagefile.sys")) ||
            File.Exists(Path.Combine(root, "swapfile.sys")) ||
            File.Exists(Path.Combine(root, "hiberfil.sys")))
        {
            reason = "检测到该磁盘包含 Windows 系统页面/休眠文件，为避免系统异常已禁止隐藏。";
            return true;
        }

        reason = string.Empty;
        return false;
    }

    public static bool IsUnsafeFolderPath(string? rawPath, out string reason)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            reason = "文件夹路径不能为空。";
            return true;
        }

        string trimmed = rawPath.Trim();
        if (trimmed.StartsWith(@"\\", StringComparison.Ordinal))
        {
            reason = "不支持隐藏网络共享路径（UNC）。";
            return true;
        }

        string full;
        try
        {
            full = Path.GetFullPath(trimmed).TrimEnd('\\');
        }
        catch
        {
            reason = "文件夹路径格式无效。";
            return true;
        }

        string? root = Path.GetPathRoot(full);
        if (string.IsNullOrWhiteSpace(root) || root.Length < 2 || root[1] != ':')
        {
            reason = "仅支持本地磁盘分区的文件夹。";
            return true;
        }

        if (string.Equals(full, root.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
        {
            reason = "不能将整个磁盘根目录作为文件夹隐藏，请在下方「驱动器隐藏」中操作。";
            return true;
        }

        // Check reserved system directories on any drive
        string[] relativeParts = full[(root.Length)..].Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (relativeParts.Length == 0)
        {
            reason = "不能隐藏磁盘根目录。";
            return true;
        }

        string topSegment = relativeParts[0];
        if (topSegment.Equals(VaultDirectoryName, StringComparison.OrdinalIgnoreCase) ||
            topSegment.Equals("$RECYCLE.BIN", StringComparison.OrdinalIgnoreCase) ||
            topSegment.Equals("System Volume Information", StringComparison.OrdinalIgnoreCase) ||
            topSegment.Equals("Recovery", StringComparison.OrdinalIgnoreCase) ||
            topSegment.Equals("PerfLogs", StringComparison.OrdinalIgnoreCase))
        {
            reason = "禁止隐藏系统保留目录或隔离库目录。";
            return true;
        }

        // Paths that must NEVER be hidden or have any ancestor/descendant hidden
        string[] protectedTrees =
        {
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            Path.GetDirectoryName(Environment.ProcessPath ?? string.Empty) ?? string.Empty,
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AppPrivacyLock")
        };

        foreach (string tree in protectedTrees)
        {
            if (string.IsNullOrWhiteSpace(tree)) continue;
            string normTree = Path.GetFullPath(tree).TrimEnd('\\');
            if (IsSameOrSubPath(full, normTree) || IsSameOrSubPath(normTree, full))
            {
                reason = "为防止破坏系统或锁死本程序，禁止隐藏系统目录、程序安装目录及其上级目录。";
                return true;
            }
        }

        // Protect Users root and current user profile root itself (subfolders like Documents\MySecret ARE allowed!)
        string rawProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string userProfile = !string.IsNullOrWhiteSpace(rawProfile) ? Path.GetFullPath(rawProfile).TrimEnd('\\') : string.Empty;
        string? usersRoot = !string.IsNullOrWhiteSpace(userProfile) ? Path.GetDirectoryName(userProfile)?.TrimEnd('\\') : null;
        string[] rawExactProtectedDirs =
        {
            userProfile,
            usersRoot ?? string.Empty,
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory)
        };

        foreach (string rawExact in rawExactProtectedDirs)
        {
            if (string.IsNullOrWhiteSpace(rawExact)) continue;
            string exact = Path.GetFullPath(rawExact).TrimEnd('\\');
            if (string.Equals(full, exact, StringComparison.OrdinalIgnoreCase) || IsSameOrSubPath(exact, full))
            {
                reason = "为避免影响 Windows 账户与桌面正常使用，禁止隐藏用户主目录或桌面根目录（可隐藏其中的具体子文件夹）。";
                return true;
            }
        }

        reason = string.Empty;
        return false;
    }

    private static bool IsSameOrSubPath(string candidate, string basePath)
    {
        if (string.Equals(candidate, basePath, StringComparison.OrdinalIgnoreCase))
            return true;
        return candidate.StartsWith(basePath + "\\", StringComparison.OrdinalIgnoreCase);
    }

    // =========================================================================
    //  Low-level Direct Operations (executed by SYSTEM service or Elevated Admin)
    // =========================================================================

    public static bool HideFolderDirect(string originalPath, string vaultEntryName, out string error)
    {
        error = string.Empty;
        try
        {
            if (IsUnsafeFolderPath(originalPath, out string unsafeReason))
            {
                error = unsafeReason;
                return false;
            }
            if (!IsValidVaultEntryName(vaultEntryName))
            {
                error = "隔离库条目标识无效。";
                return false;
            }

            string fullOriginal = Path.GetFullPath(originalPath).TrimEnd('\\');
            if (!Directory.Exists(fullOriginal))
            {
                error = "目标文件夹不存在，可能已被移动或删除。";
                return false;
            }

            var attrs = File.GetAttributes(fullOriginal);
            if ((attrs & FileAttributes.ReparsePoint) != 0)
            {
                error = "暂不支持直接隐藏符号链接、联接点或云盘占位目录，请隐藏实际物理文件夹。";
                return false;
            }

            string? root = Path.GetPathRoot(fullOriginal);
            if (string.IsNullOrWhiteSpace(root))
            {
                error = "无法确定文件夹所在磁盘分区。";
                return false;
            }

            var driveInfo = new DriveInfo(root);
            if (!driveInfo.IsReady || !string.Equals(driveInfo.DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase))
            {
                error = $"文件夹所在分区 ({root}) 为 {driveInfo.DriveFormat} 格式，深度 SYSTEM 隔离库需要 NTFS 分区。";
                return false;
            }

            string vaultDir = EnsureSystemVaultDirectory(root);
            string destPath = Path.Combine(vaultDir, vaultEntryName);
            if (Directory.Exists(destPath) || File.Exists(destPath))
            {
                error = "隔离库中已存在同标识条目，请先尝试恢复或更换条目。";
                return false;
            }

            if (!Win32.MoveFileExW(fullOriginal, destPath, 0))
            {
                int win32Err = Marshal.GetLastWin32Error();
                error = FormatMoveError(win32Err, isHide: true);
                return false;
            }

            string? parent = Path.GetDirectoryName(fullOriginal);
            if (!string.IsNullOrWhiteSpace(parent))
            {
                Win32.SHChangeNotify(Win32.SHCNE_UPDATEDIR, Win32.SHCNF_PATHW | Win32.SHCNF_FLUSH, parent, IntPtr.Zero);
            }
            return true;
        }
        catch (Exception ex)
        {
            error = $"隐藏文件夹失败：{ex.Message}";
            return false;
        }
    }

    public static bool ShowFolderDirect(string originalPath, string vaultEntryName, out string restoredPath, out string error)
    {
        restoredPath = originalPath;
        error = string.Empty;
        try
        {
            if (IsUnsafeFolderPath(originalPath, out string unsafeReason))
            {
                error = unsafeReason;
                return false;
            }
            if (!IsValidVaultEntryName(vaultEntryName))
            {
                error = "隔离库条目标识无效。";
                return false;
            }

            string fullOriginal = Path.GetFullPath(originalPath).TrimEnd('\\');
            string? root = Path.GetPathRoot(fullOriginal);
            if (string.IsNullOrWhiteSpace(root))
            {
                error = "无法确定文件夹所在磁盘分区。";
                return false;
            }

            string vaultDir = Path.Combine(root, VaultDirectoryName);
            string srcPath = Path.Combine(vaultDir, vaultEntryName);

            if (!Directory.Exists(srcPath))
            {
                if (Directory.Exists(fullOriginal))
                {
                    restoredPath = fullOriginal;
                    return true; // Already restored (idempotent)
                }
                error = "在隔离库中未找到该隐藏文件夹，可能所在磁盘未挂载或已被外部恢复。";
                return false;
            }

            string? parent = Path.GetDirectoryName(fullOriginal);
            if (!string.IsNullOrWhiteSpace(parent) && !Directory.Exists(parent))
            {
                Directory.CreateDirectory(parent);
            }

            string targetPath = ResolveNonCollidingRestorePath(fullOriginal);
            if (!Win32.MoveFileExW(srcPath, targetPath, 0))
            {
                int win32Err = Marshal.GetLastWin32Error();
                error = FormatMoveError(win32Err, isHide: false);
                return false;
            }

            restoredPath = targetPath;
            TryRemoveEmptyVaultDirectory(vaultDir);

            if (!string.IsNullOrWhiteSpace(parent))
            {
                Win32.SHChangeNotify(Win32.SHCNE_UPDATEDIR, Win32.SHCNF_PATHW | Win32.SHCNF_FLUSH, parent, IntPtr.Zero);
            }
            return true;
        }
        catch (Exception ex)
        {
            error = $"恢复文件夹失败：{ex.Message}";
            return false;
        }
    }

    public static bool HideDriveDirect(char letter, string expectedVolumeGuid, out string error)
    {
        error = string.Empty;
        try
        {
            letter = char.ToUpperInvariant(letter);
            if (IsUnsafeDrive(letter, out string unsafeReason))
            {
                error = unsafeReason;
                return false;
            }

            string mountPoint = $"{letter}:\\";
            if (!TryGetVolumeGuidForMountPoint(mountPoint, out string actualGuid))
            {
                // Already unmounted
                return true;
            }

            if (!string.IsNullOrWhiteSpace(expectedVolumeGuid) &&
                !string.Equals(actualGuid, expectedVolumeGuid, StringComparison.OrdinalIgnoreCase))
            {
                error = $"盘符 {letter}: 当前指向的卷与记录不一致，已中止卸载以防误操作。";
                return false;
            }

            if (!Win32.DeleteVolumeMountPointW(mountPoint))
            {
                int err = Marshal.GetLastWin32Error();
                error = err == 5
                    ? $"权限不足，无法卸载盘符 {letter}:（请安装 SYSTEM 守护服务或以管理员运行）。"
                    : $"卸载盘符 {letter}: 失败（错误码 {err}），请关闭该磁盘中正在运行的文件或程序后重试。";
                return false;
            }

            Win32.SHChangeNotify(Win32.SHCNE_DRIVEREMOVED, Win32.SHCNF_PATHW | Win32.SHCNF_FLUSH, mountPoint, IntPtr.Zero);
            return true;
        }
        catch (Exception ex)
        {
            error = $"隐藏驱动器失败：{ex.Message}";
            return false;
        }
    }

    public static bool ShowDriveDirect(char letter, string volumeGuidPath, out string error)
    {
        error = string.Empty;
        try
        {
            letter = char.ToUpperInvariant(letter);
            if (letter < 'A' || letter > 'Z')
            {
                error = "盘符无效。";
                return false;
            }
            if (!IsValidVolumeGuidPath(volumeGuidPath))
            {
                error = "卷 GUID 格式无效，无法恢复挂载点。";
                return false;
            }

            string mountPoint = $"{letter}:\\";
            if (TryGetVolumeGuidForMountPoint(mountPoint, out string existingGuid))
            {
                if (string.Equals(existingGuid, volumeGuidPath, StringComparison.OrdinalIgnoreCase))
                    return true; // Already mounted cleanly

                error = $"盘符 {letter}: 当前已被其他磁盘或 U 盘占用，请先安全弹出或更改该设备盘符后再恢复。";
                return false;
            }

            if (!Win32.SetVolumeMountPointW(mountPoint, volumeGuidPath))
            {
                int err = Marshal.GetLastWin32Error();
                error = err == 5
                    ? $"权限不足，无法恢复盘符 {letter}:（请安装 SYSTEM 守护服务或以管理员运行）。"
                    : $"恢复盘符 {letter}: 失败（错误码 {err}），请确认该磁盘已连接且盘符未被占用。";
                return false;
            }

            Win32.SHChangeNotify(Win32.SHCNE_DRIVEADD, Win32.SHCNF_PATHW | Win32.SHCNF_FLUSH, mountPoint, IntPtr.Zero);
            return true;
        }
        catch (Exception ex)
        {
            error = $"恢复驱动器失败：{ex.Message}";
            return false;
        }
    }

    public static bool ApplyExplorerNoDrivesDirect(uint bitmask, out string error)
    {
        error = string.Empty;
        try
        {
            using var key = Registry.LocalMachine.CreateSubKey(ExplorerPoliciesSubKey, writable: true);
            if (key == null)
            {
                error = "无法打开系统 Explorer 策略注册表项。";
                return false;
            }

            if (bitmask == 0)
            {
                key.DeleteValue("NoDrives", throwOnMissingValue: false);
                key.DeleteValue("NoViewOnDrive", throwOnMissingValue: false);
            }
            else
            {
                int signedMask = unchecked((int)bitmask);
                key.SetValue("NoDrives", signedMask, RegistryValueKind.DWord);
                key.SetValue("NoViewOnDrive", signedMask, RegistryValueKind.DWord);
            }

            Win32.SendMessageTimeoutW(
                Win32.HWND_BROADCAST,
                Win32.WM_SETTINGCHANGE,
                UIntPtr.Zero,
                "Policy",
                Win32.SMTO_ABORTIFHUNG,
                500,
                out _);
            Win32.SHChangeNotify(Win32.SHCNE_ASSOCCHANGED, Win32.SHCNF_IDLIST, null, IntPtr.Zero);
            return true;
        }
        catch (Exception ex)
        {
            error = $"更新 Explorer 隐藏驱动器策略失败：{ex.Message}";
            return false;
        }
    }

    private static string EnsureSystemVaultDirectory(string volumeRoot)
    {
        string vaultPath = Path.Combine(volumeRoot, VaultDirectoryName);
        var dir = new DirectoryInfo(vaultPath);

        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        security.AddAccessRule(new FileSystemAccessRule(
            systemSid,
            FileSystemRights.FullControl,
            InheritanceFlags.None,
            PropagationFlags.None,
            AccessControlType.Allow));

        // When running as elevated Admin without SYSTEM service, grant Administrators access to the container
        // so the app itself can restore entries; when running as SYSTEM service, lock strictly to SYSTEM only!
        using var current = WindowsIdentity.GetCurrent();
        bool runningAsSystem = current.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) == true;
        if (!runningAsSystem)
        {
            var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            security.AddAccessRule(new FileSystemAccessRule(
                adminSid,
                FileSystemRights.FullControl,
                InheritanceFlags.None,
                PropagationFlags.None,
                AccessControlType.Allow));
        }

        if (!dir.Exists)
        {
            dir.Create(security);
        }
        else
        {
            if ((dir.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new UnauthorizedAccessException("隔离库路径异常（检测到符号链接），已中止操作。");
            dir.SetAccessControl(security);
        }

        File.SetAttributes(
            vaultPath,
            FileAttributes.Directory | FileAttributes.Hidden | FileAttributes.System | FileAttributes.NotContentIndexed);
        return vaultPath;
    }

    private static void TryRemoveEmptyVaultDirectory(string vaultDir)
    {
        try
        {
            if (!Directory.Exists(vaultDir)) return;
            if (Directory.GetFileSystemEntries(vaultDir).Length == 0)
            {
                File.SetAttributes(vaultDir, FileAttributes.Normal);
                Directory.Delete(vaultDir, recursive: false);
            }
        }
        catch
        {
            // Non-fatal: leave empty vault if busy
        }
    }

    private static string FormatMoveError(int win32Err, bool isHide) => win32Err switch
    {
        32 or 33 => isHide
            ? "该文件夹内有文件正在被其他程序占用（如文档、视频、命令行或资源管理器窗口），请先关闭后再隐藏。"
            : "恢复目标路径正被其他程序占用，请稍后重试。",
        5 => isHide
            ? "权限不足或文件夹正被系统/其他程序占用，请先关闭占用程序，并确认已安装 SYSTEM 守护服务。"
            : "权限不足，无法恢复文件夹（请确认 SYSTEM 守护服务运行中或以管理员身份运行）。",
        183 => "目标位置已存在同名文件或文件夹。",
        _ => $"{(isHide ? "隐藏" : "恢复")}文件夹失败（Win32 错误码 {win32Err}）。"
    };

    public static bool TryGetVolumeGuidForMountPoint(string mountPoint, out string volumeGuid)
    {
        volumeGuid = string.Empty;
        string normalized = mountPoint.EndsWith('\\') ? mountPoint : mountPoint + "\\";
        var sb = new StringBuilder(128);
        if (!Win32.GetVolumeNameForVolumeMountPointW(normalized, sb, (uint)sb.Capacity))
            return false;
        string value = sb.ToString();
        if (!IsValidVolumeGuidPath(value))
            return false;
        volumeGuid = value;
        return true;
    }

    public static string FormatBytes(long bytes)
    {
        if (bytes <= 0) return string.Empty;
        string[] units = { "B", "KB", "MB", "GB", "TB" };
        double val = bytes;
        int idx = 0;
        while (val >= 1024 && idx < units.Length - 1)
        {
            val /= 1024;
            idx++;
        }
        return $"{val:0.#} {units[idx]}";
    }

    // =========================================================================
    //  High-level Operations (IPC -> SYSTEM Service, or Elevated Direct Fallback)
    // =========================================================================

    public bool CanOperatePrivilegedVault(out string hint)
    {
        if (GuardianIpc.IsServiceAlive())
        {
            hint = "SYSTEM 守护服务运行中（免 UAC 深度隔离保护）";
            return true;
        }
        if (ProcessProtectionService.IsElevated())
        {
            hint = "当前为管理员模式（建议在「自我保护」安装 SYSTEM 服务以获得最高隔离等级）";
            return true;
        }
        hint = "需要安装 SYSTEM 守护服务（推荐，免 UAC）或以管理员身份运行本程序才能隐藏文件夹与驱动器。";
        return false;
    }

    public async Task<(bool Ok, string Message)> HideFolderAsync(HiddenFolderItem item)
    {
        await _opGate.WaitAsync();
        try
        {
            var (ok, err) = await Task.Run(() => ExecuteHideFolder(item.OriginalPath, item.VaultEntryName));
            if (!ok) return (false, err);

            item.IsHidden = true;
            item.RevealedAtTicks = 0;
            _configService.Save();
            _auditLogService.Record(AuditLevel.Info, "文件隐身", $"已深度隐藏文件夹「{item.DisplayName}」({item.OriginalPath})");
            Log($"已深度隐藏文件夹：{item.DisplayName}");
            StorageStateChanged?.Invoke();
            return (true, $"已深度隐藏文件夹「{item.DisplayName}」");
        }
        finally { _opGate.Release(); }
    }

    public async Task<(bool Ok, string Message, string RestoredPath)> ShowFolderAsync(HiddenFolderItem item)
    {
        await _opGate.WaitAsync();
        try
        {
            var (ok, restored, err) = await Task.Run(() => ExecuteShowFolder(item.OriginalPath, item.VaultEntryName));
            if (!ok) return (false, err, item.OriginalPath);

            bool renamed = !string.Equals(restored, item.OriginalPath, StringComparison.OrdinalIgnoreCase);
            item.OriginalPath = restored;
            item.DisplayName = Path.GetFileName(restored.TrimEnd('\\'));
            item.IsHidden = false;
            item.RevealedAtTicks = Environment.TickCount64;
            _configService.Save();
            _auditLogService.Record(AuditLevel.Info, "文件显示",
                renamed
                    ? $"已验证恢复显示文件夹至避让路径：{restored}"
                    : $"已验证恢复显示文件夹「{item.DisplayName}」({restored})");
            Log($"已恢复显示文件夹：{item.DisplayName}");
            StorageStateChanged?.Invoke();
            return (true,
                renamed ? $"原路径已存在同名目录，已安全恢复至：{restored}" : $"已恢复显示「{item.DisplayName}」",
                restored);
        }
        finally { _opGate.Release(); }
    }

    public async Task<(bool Ok, string Message)> HideDriveAsync(HiddenDriveItem item)
    {
        await _opGate.WaitAsync();
        try
        {
            if (!TryNormalizeDriveLetter(item.DriveLetter, out char letter))
                return (false, "盘符无效。");
            if (IsUnsafeDrive(letter, out string unsafeReason))
                return (false, unsafeReason);

            if (item.HideMode == DriveHideMode.UnmountVolume)
            {
                if (string.IsNullOrWhiteSpace(item.VolumeGuidPath) &&
                    TryGetVolumeGuidForMountPoint($"{letter}:\\", out string discoveredGuid))
                {
                    item.VolumeGuidPath = discoveredGuid;
                }
                if (!IsValidVolumeGuidPath(item.VolumeGuidPath))
                    return (false, $"无法获取盘符 {letter}: 的卷 GUID，已中止操作以保障可恢复性。");

                // Save VolumeGuid BEFORE unmounting so even a sudden power cut never loses the GUID!
                _configService.Save();

                var (ok, err) = await Task.Run(() => ExecuteHideDrive(letter, item.VolumeGuidPath));
                if (!ok) return (false, err);

                item.IsHidden = true;
                item.RevealedAtTicks = 0;
                _configService.Save();
                _auditLogService.Record(AuditLevel.Info, "磁盘隐身", $"已彻底卸载隐藏驱动器 {letter}:\\ ({item.VolumeLabel})");
                Log($"已彻底隐藏驱动器：{letter}:\\");
                StorageStateChanged?.Invoke();
                return (true, $"已彻底隐藏驱动器 {letter}:\\（全系统与 CMD 均不可见）");
            }
            else
            {
                item.IsHidden = true;
                item.RevealedAtTicks = 0;
                uint mask = ComputeNoDrivesMask(_configService.Config.HiddenDrives);
                var (ok, err) = await Task.Run(() => ExecuteSyncNoDrives(mask));
                if (!ok)
                {
                    item.IsHidden = false;
                    return (false, err);
                }

                _configService.Save();
                _auditLogService.Record(AuditLevel.Info, "磁盘隐身", $"已通过 Explorer 策略视图隐藏驱动器 {letter}:\\（后台运行不受影响）");
                Log($"已视图隐藏驱动器：{letter}:\\");
                StorageStateChanged?.Invoke();
                return (true, $"已隐藏驱动器 {letter}:\\（盘内程序继续运行；若已打开的「此电脑」窗口未即时消失，重开资源管理器即可生效）");
            }
        }
        finally { _opGate.Release(); }
    }

    public async Task<(bool Ok, string Message)> ShowDriveAsync(HiddenDriveItem item)
    {
        await _opGate.WaitAsync();
        try
        {
            if (!TryNormalizeDriveLetter(item.DriveLetter, out char letter))
                return (false, "盘符无效。");

            if (item.HideMode == DriveHideMode.UnmountVolume)
            {
                var (ok, err) = await Task.Run(() => ExecuteShowDrive(letter, item.VolumeGuidPath));
                if (!ok) return (false, err);
            }
            else
            {
                bool prev = item.IsHidden;
                item.IsHidden = false;
                uint mask = ComputeNoDrivesMask(_configService.Config.HiddenDrives);
                var (ok, err) = await Task.Run(() => ExecuteSyncNoDrives(mask));
                if (!ok)
                {
                    item.IsHidden = prev;
                    return (false, err);
                }
            }

            item.IsHidden = false;
            item.RevealedAtTicks = Environment.TickCount64;
            _configService.Save();
            _auditLogService.Record(AuditLevel.Info, "磁盘显示", $"已验证恢复显示驱动器 {letter}:\\ ({item.VolumeLabel})");
            Log($"已恢复显示驱动器：{letter}:\\");
            StorageStateChanged?.Invoke();
            return (true, $"已恢复显示驱动器 {letter}:\\");
        }
        finally { _opGate.Release(); }
    }

    public async Task<(int HiddenCount, int SkippedCount)> RehideTemporarilyRevealedAsync(string reason)
    {
        int hidden = 0;
        int skipped = 0;

        foreach (var folder in _configService.Config.HiddenFolders.ToList())
        {
            if (folder.IsHidden || !folder.AutoRehideOnLockOrBossKey) continue;
            var (ok, msg) = await HideFolderAsync(folder);
            if (ok) hidden++;
            else
            {
                skipped++;
                _auditLogService.Record(AuditLevel.Warn, "自动重隐跳过", $"{reason}：未能自动重隐文件夹「{folder.DisplayName}」({msg})");
            }
        }

        foreach (var drive in _configService.Config.HiddenDrives.ToList())
        {
            if (drive.IsHidden || !drive.AutoRehideOnLockOrBossKey) continue;
            var (ok, msg) = await HideDriveAsync(drive);
            if (ok) hidden++;
            else
            {
                skipped++;
                _auditLogService.Record(AuditLevel.Warn, "自动重隐跳过", $"{reason}：未能自动重隐驱动器 {drive.DriveLetter}:\\ ({msg})");
            }
        }

        if (hidden > 0)
            Log($"{reason}：已自动重新隐藏 {hidden} 项文件/驱动器");

        return (hidden, skipped);
    }

    private async Task CheckAutoRehideTimeoutsAsync()
    {
        if (_disposed) return;
        long now = Environment.TickCount64;

        foreach (var folder in _configService.Config.HiddenFolders.ToList())
        {
            if (folder.IsHidden || folder.AutoRehideMinutes <= 0 || folder.RevealedAtTicks <= 0) continue;
            if (now - folder.RevealedAtTicks >= folder.AutoRehideMinutes * 60_000L)
            {
                var (ok, _) = await HideFolderAsync(folder);
                if (!ok) folder.RevealedAtTicks = now; // Retry after next interval if currently busy
            }
        }

        foreach (var drive in _configService.Config.HiddenDrives.ToList())
        {
            if (drive.IsHidden || drive.AutoRehideMinutes <= 0 || drive.RevealedAtTicks <= 0) continue;
            if (now - drive.RevealedAtTicks >= drive.AutoRehideMinutes * 60_000L)
            {
                var (ok, _) = await HideDriveAsync(drive);
                if (!ok) drive.RevealedAtTicks = now;
            }
        }
    }

    /// <summary>
    /// 扫描本机可用非系统本地分区，并与配置中已托管/已卸载的驱动器列表合并。
    /// </summary>
    public List<HiddenDriveItem> DiscoverAndMergeLocalDrives()
    {
        var configured = _configService.Config.HiddenDrives;
        var merged = new List<HiddenDriveItem>();
        var seenLetters = new HashSet<char>();

        foreach (var existing in configured)
        {
            if (TryNormalizeDriveLetter(existing.DriveLetter, out char c))
            {
                existing.DriveLetter = c.ToString();
                seenLetters.Add(c);
                merged.Add(existing);
            }
        }

        try
        {
            foreach (var di in DriveInfo.GetDrives())
            {
                if (di.DriveType != DriveType.Fixed && di.DriveType != DriveType.Removable)
                    continue;
                if (!TryNormalizeDriveLetter(di.Name, out char letter))
                    continue;
                if (IsUnsafeDrive(letter, out _))
                    continue;

                string label = string.Empty;
                string sizeText = string.Empty;
                string fs = string.Empty;
                try
                {
                    if (di.IsReady)
                    {
                        label = di.VolumeLabel;
                        sizeText = FormatBytes(di.TotalSize);
                        fs = di.DriveFormat;
                    }
                }
                catch { }

                TryGetVolumeGuidForMountPoint($"{letter}:\\", out string guid);

                var existing = merged.FirstOrDefault(x =>
                    TryNormalizeDriveLetter(x.DriveLetter, out char ec) && ec == letter);
                if (existing != null)
                {
                    if (!string.IsNullOrWhiteSpace(guid)) existing.VolumeGuidPath = guid;
                    if (!string.IsNullOrWhiteSpace(label)) existing.VolumeLabel = label;
                    if (!string.IsNullOrWhiteSpace(sizeText)) existing.TotalSizeText = sizeText;
                    if (!string.IsNullOrWhiteSpace(fs)) existing.FileSystem = fs;
                    existing.NotifyStateChanged();
                }
                else if (seenLetters.Add(letter))
                {
                    merged.Add(new HiddenDriveItem
                    {
                        DriveLetter = letter.ToString(),
                        VolumeGuidPath = guid,
                        VolumeLabel = label,
                        TotalSizeText = sizeText,
                        FileSystem = fs,
                        HideMode = DriveHideMode.UnmountVolume,
                        IsHidden = false,
                        AutoRehideOnLockOrBossKey = true
                    });
                }
            }
        }
        catch { }

        return merged.OrderBy(d => d.DriveLetter, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>
    /// 卸载前强制恢复所有处于隐藏状态的文件夹和驱动器（绝不留下卸载后找不回的数据）。
    /// </summary>
    public static bool RestoreAllHiddenForUninstall(AppConfig config, out List<string> failures)
    {
        failures = new List<string>();
        bool anyPolicyDrive = false;

        foreach (var drive in config.HiddenDrives.Where(d => d.IsHidden))
        {
            if (!TryNormalizeDriveLetter(drive.DriveLetter, out char letter)) continue;
            if (drive.HideMode == DriveHideMode.UnmountVolume)
            {
                var (ok, err) = ExecuteShowDrive(letter, drive.VolumeGuidPath);
                if (!ok) failures.Add($"驱动器 {letter}:\\ ({err})");
            }
            else
            {
                anyPolicyDrive = true;
            }
        }

        if (anyPolicyDrive)
        {
            var (ok, err) = ExecuteSyncNoDrives(0);
            if (!ok) failures.Add($"清理资源管理器隐藏盘策略 ({err})");
        }

        foreach (var folder in config.HiddenFolders.Where(f => f.IsHidden))
        {
            var (ok, _, err) = ExecuteShowFolder(folder.OriginalPath, folder.VaultEntryName);
            if (!ok) failures.Add($"文件夹「{folder.DisplayName}」({err})");
        }

        return failures.Count == 0;
    }

    private static (bool Ok, string Error) ExecuteHideFolder(string originalPath, string vaultEntryName)
    {
        if (GuardianIpc.IsServiceAlive())
        {
            var res = GuardianIpc.VaultHideFolder(originalPath, vaultEntryName);
            if (res.Ok) NotifyDesktopParentFolderChanged(originalPath);
            return res;
        }
        if (ProcessProtectionService.IsElevated())
            return (HideFolderDirect(originalPath, vaultEntryName, out string err), err);
        return (false, "需要安装 SYSTEM 守护服务（推荐）或以管理员身份运行本程序才能隐藏文件夹。");
    }

    private static (bool Ok, string RestoredPath, string Error) ExecuteShowFolder(string originalPath, string vaultEntryName)
    {
        if (GuardianIpc.IsServiceAlive())
        {
            var res = GuardianIpc.VaultShowFolder(originalPath, vaultEntryName);
            if (res.Ok) NotifyDesktopParentFolderChanged(res.RestoredPath);
            return res;
        }
        if (ProcessProtectionService.IsElevated())
        {
            bool ok = ShowFolderDirect(originalPath, vaultEntryName, out string restored, out string err);
            return (ok, restored, err);
        }
        return (false, originalPath, "需要安装 SYSTEM 守护服务（推荐）或以管理员身份运行本程序才能恢复文件夹。");
    }

    private static (bool Ok, string Error) ExecuteHideDrive(char letter, string volumeGuid)
    {
        if (GuardianIpc.IsServiceAlive())
        {
            var res = GuardianIpc.VaultHideDrive(letter, volumeGuid);
            if (res.Ok)
                Win32.SHChangeNotify(Win32.SHCNE_DRIVEREMOVED, Win32.SHCNF_PATHW | Win32.SHCNF_FLUSH, $"{letter}:\\", IntPtr.Zero);
            return res;
        }
        if (ProcessProtectionService.IsElevated())
            return (HideDriveDirect(letter, volumeGuid, out string err), err);
        return (false, "需要安装 SYSTEM 守护服务（推荐）或以管理员身份运行本程序才能隐藏驱动器。");
    }

    private static (bool Ok, string Error) ExecuteShowDrive(char letter, string volumeGuid)
    {
        if (GuardianIpc.IsServiceAlive())
        {
            var res = GuardianIpc.VaultShowDrive(letter, volumeGuid);
            if (res.Ok)
                Win32.SHChangeNotify(Win32.SHCNE_DRIVEADD, Win32.SHCNF_PATHW | Win32.SHCNF_FLUSH, $"{letter}:\\", IntPtr.Zero);
            return res;
        }
        if (ProcessProtectionService.IsElevated())
            return (ShowDriveDirect(letter, volumeGuid, out string err), err);
        return (false, "需要安装 SYSTEM 守护服务（推荐）或以管理员身份运行本程序才能恢复驱动器。");
    }

    private static (bool Ok, string Error) ExecuteSyncNoDrives(uint bitmask)
    {
        if (GuardianIpc.IsServiceAlive())
        {
            var res = GuardianIpc.VaultSyncNoDrives(bitmask);
            if (res.Ok)
            {
                Win32.SendMessageTimeoutW(Win32.HWND_BROADCAST, Win32.WM_SETTINGCHANGE, UIntPtr.Zero, "Policy", Win32.SMTO_ABORTIFHUNG, 500, out _);
                Win32.SHChangeNotify(Win32.SHCNE_ASSOCCHANGED, Win32.SHCNF_IDLIST, null, IntPtr.Zero);
            }
            return res;
        }
        if (ProcessProtectionService.IsElevated())
            return (ApplyExplorerNoDrivesDirect(bitmask, out string err), err);
        return (false, "需要安装 SYSTEM 守护服务（推荐）或以管理员身份运行本程序才能同步资源管理器驱动器策略。");
    }

    private static void NotifyDesktopParentFolderChanged(string folderPath)
    {
        try
        {
            string? parent = Path.GetDirectoryName(folderPath.TrimEnd('\\'));
            if (!string.IsNullOrWhiteSpace(parent))
                Win32.SHChangeNotify(Win32.SHCNE_UPDATEDIR, Win32.SHCNF_PATHW | Win32.SHCNF_FLUSH, parent, IntPtr.Zero);
        }
        catch { }
    }

    private void Log(string msg) => StatusLogged?.Invoke($"[{DateTime.Now:HH:mm:ss}] {msg}");

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _autoRehideTimer.Stop();
        _opGate.Dispose();
    }
}
