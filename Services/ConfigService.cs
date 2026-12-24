using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AppPrivacyLock.Models;
using Microsoft.Win32;

namespace AppPrivacyLock.Services;

public class ConfigService : IDisposable
{
    private const string RegistrySubKey = @"Software\AppPrivacyLock";
    private const string RegistryConfigValueName = "ConfigBlob";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    private readonly object _backupLock = new();
    private int _backupGeneration;
    private Task? _latestBackup;
    private readonly object _syncLock = new();
    private readonly bool _readOnlyMode;
    private readonly string _configDirectory;
    private readonly string _encryptedConfigPath;
    private readonly string _legacyPlainConfigPath;
    private readonly string _elevateTokenPath;
    private readonly string _uninstallTokenPath;
    private readonly string _serviceUninstallTokenPath;
    private readonly string _lockoutStatePath;
    private FileStream? _lockedConfigStream;
    private bool _disposed;

    public AppConfig Config { get; private set; }
    public bool IsReadOnlyMode => _readOnlyMode;
    public bool WasRecoveredFromRegistryBackup { get; private set; }
    public bool WasRecoveredFromSystemServiceBackup { get; private set; }
    public bool WasMigratedFromPlaintext { get; private set; }
    public string ConfigDirectory => _configDirectory;
    public string ConfigFilePath => _encryptedConfigPath;

    public ConfigService(bool readOnlyMode = false)
    {
        _readOnlyMode = readOnlyMode;
        _configDirectory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "AppPrivacyLock");
        _encryptedConfigPath = Path.Combine(_configDirectory, "config.dat");
        _legacyPlainConfigPath = Path.Combine(_configDirectory, "config.json");
        _elevateTokenPath = Path.Combine(_configDirectory, ".elevate_token");
        _uninstallTokenPath = Path.Combine(_configDirectory, ".uninstall_token");
        _serviceUninstallTokenPath = Path.Combine(_configDirectory, ".svc_uninstall_token");
        _lockoutStatePath = Path.Combine(_configDirectory, "lockout.dat");

        Config = LoadAndProtect();
        SyncLockoutFromSharedFile();
    }

    private AppConfig LoadAndProtect()
    {
        Directory.CreateDirectory(_configDirectory);

        bool encryptedEvidence = File.Exists(_encryptedConfigPath) || File.Exists(_lockoutStatePath);
        bool priorConfig = encryptedEvidence || File.Exists(_legacyPlainConfigPath);
        // 1. Primary: encrypted config.dat
        AppConfig? loaded = TryLoadEncryptedFile();

        // 2. Fallback & Tamper/Deletion Auto-Recovery: Registry mirror
        if (loaded == null)
        {
            using var key = Registry.CurrentUser.OpenSubKey(RegistrySubKey);
            encryptedEvidence |= key?.GetValue(RegistryConfigValueName) != null;
            priorConfig |= encryptedEvidence;
            loaded = TryLoadFromRegistryBackup();
            if (loaded != null)
            {
                WasRecoveredFromRegistryBackup = true;
            }
        }

        // 3. Tier-3 Auto-Recovery: SYSTEM Guardian Service backup in C:\ProgramData\AppPrivacyLock\
        if (loaded == null)
        {
            byte[]? svcBackup = GuardianIpc.TryFetchEncryptedBackup();
            if (svcBackup != null && svcBackup.Length > 0)
            {
                try
                {
                    priorConfig = encryptedEvidence = true;
                    loaded = DecryptConfigBlob(svcBackup);
                    if (loaded != null)
                    {
                        WasRecoveredFromSystemServiceBackup = true;
                    }
                }
                catch
                {
                    // Ignore corrupted backup
                }
            }
        }

        // 4. One-time migration from legacy plaintext config.json (v0.1/v0.2)
        if (loaded == null && !encryptedEvidence && File.Exists(_legacyPlainConfigPath))
        {
            loaded = TryLoadLegacyPlaintext();
            if (loaded != null)
            {
                WasMigratedFromPlaintext = true;
            }
        }

        if (loaded == null && priorConfig)
            throw new InvalidDataException("已有配置无法解密或读取。已保留原文件，请检查 Windows 账户、权限和备份后重试。");
        AppConfig result = loaded ?? new AppConfig();
        foreach (var app in result.ProtectedApps)
        {
            app.IsUnlocked = false;
            app.UpdateStatusText();
        }

        Config = result;

        if (!_readOnlyMode)
        {
            // Open config.dat with FileShare.Read (NO Write, NO Delete) so external deletion/renaming of
            // config.dat and its parent directory is blocked while AppPrivacyLock is running.
            AcquireRuntimeFileLock();

            // Always sync encrypted file + registry backup (and clean up legacy plaintext file if migrated)
            if (WasRecoveredFromRegistryBackup || WasRecoveredFromSystemServiceBackup || WasMigratedFromPlaintext || !HasRegistryBackup())
            {
                Save();
            }

            if (WasMigratedFromPlaintext)
            {
                try { File.Delete(_legacyPlainConfigPath); } catch { }
            }
        }

        return result;
    }

    private void AcquireRuntimeFileLock()
    {
        try
        {
            Directory.CreateDirectory(_configDirectory);
            _lockedConfigStream?.Dispose();
            _lockedConfigStream = new FileStream(
                _encryptedConfigPath,
                FileMode.OpenOrCreate,
                FileAccess.ReadWrite,
                FileShare.Read);
        }
        catch
        {
            _lockedConfigStream = null;
        }
    }

    private AppConfig? TryLoadEncryptedFile()
    {
        try
        {
            if (!File.Exists(_encryptedConfigPath))
                return null;

            // Use FileShare.ReadWrite so --verify-uninstall can read config.dat even while main tray app holds write lock
            using var fs = new FileStream(_encryptedConfigPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            if (fs.Length == 0)
                return null;

            byte[] encrypted = new byte[fs.Length];
            int offset = 0;
            while (offset < encrypted.Length)
            {
                int read = fs.Read(encrypted, offset, encrypted.Length - offset);
                if (read <= 0) break;
                offset += read;
            }
            if (offset == 0)
                return null;

            return DecryptConfigBlob(encrypted);
        }
        catch
        {
            return null;
        }
    }

    private AppConfig? TryLoadFromRegistryBackup()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RegistrySubKey, writable: false);
            if (key?.GetValue(RegistryConfigValueName) is byte[] encrypted && encrypted.Length > 0)
            {
                return DecryptConfigBlob(encrypted);
            }
        }
        catch
        {
            Diagnostics.Report("注册表配置读取失败");
        }
        return null;
    }

    private bool HasRegistryBackup()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RegistrySubKey, writable: false);
            return key?.GetValue(RegistryConfigValueName) is byte[] b && b.Length > 0;
        }
        catch
        {
            return false;
        }
    }

    private static AppConfig? ParseConfig(string json)
    {
        var config = JsonSerializer.Deserialize<AppConfig>(json, JsonOptions);
        if (config?.ProtectedApps == null || config.WebRules == null || config.TitleLockRules == null ||
            config.ProtectedApps.Any(a => a == null) || config.WebRules.Any(w => w == null) ||
            config.TitleLockRules.Any(t => t == null) ||
            string.IsNullOrEmpty(config.PasswordHash) != string.IsNullOrEmpty(config.PasswordSalt))
            return null;
        config.HiddenFolders ??= new();
        config.HiddenDrives ??= new();
        config.HiddenFolders.RemoveAll(f => f == null);
        config.HiddenDrives.RemoveAll(d => d == null);
        return config;
    }

    private AppConfig? TryLoadLegacyPlaintext()
    {
        try
        {
            string json = File.ReadAllText(_legacyPlainConfigPath);
            return ParseConfig(json);
        }
        catch
        {
            return null;
        }
    }

    private static AppConfig? DecryptConfigBlob(byte[] encryptedBytes)
    {
        byte[] plainBytes = DpapiCrypto.Unprotect(encryptedBytes);
        try
        {
            string json = Encoding.UTF8.GetString(plainBytes);
            return ParseConfig(json);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    public void ReplaceConfig(AppConfig next)
    {
        var old = Config;
        Config = next;
        try { Save(); }
        catch
        {
            Config = old;
            Save();
            throw;
        }
    }

    public void Save()
    {
        if (_readOnlyMode)
            return;

        lock (_syncLock)
        {
            Directory.CreateDirectory(_configDirectory);
            string json = JsonSerializer.Serialize(Config, JsonOptions);
            byte[] plainBytes = Encoding.UTF8.GetBytes(json);
            byte[] encryptedBytes;
            try
            {
                encryptedBytes = DpapiCrypto.Protect(plainBytes);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plainBytes);
            }

            // 1. Write to locked FileStream without ever releasing the anti-delete lock
            try
            {
                if (_lockedConfigStream == null)
                {
                    AcquireRuntimeFileLock();
                }

                if (_lockedConfigStream != null)
                {
                    _lockedConfigStream.Position = 0;
                    _lockedConfigStream.Write(encryptedBytes, 0, encryptedBytes.Length);
                    _lockedConfigStream.SetLength(encryptedBytes.Length);
                    _lockedConfigStream.Flush(flushToDisk: true);
                }
                else
                {
                    File.WriteAllBytes(_encryptedConfigPath, encryptedBytes);
                }
            }
            catch
            {
                // Fallback direct write if stream broke
                File.WriteAllBytes(_encryptedConfigPath, encryptedBytes);
            }

            // 2. Mirror encrypted blob to HKCU Registry so deleting the config folder cannot reset password
            try
            {
                using var key = Registry.CurrentUser.CreateSubKey(RegistrySubKey, writable: true);
                key?.SetValue(RegistryConfigValueName, encryptedBytes, RegistryValueKind.Binary);
            }
            catch
            {
                Diagnostics.Report("注册表备份写入失败");
            }

            // 3. Asynchronously mirror encrypted blob to SYSTEM Guardian Service (C:\ProgramData) if running
            int generation = Interlocked.Increment(ref _backupGeneration);
            _latestBackup = Task.Run(() =>
            {
                lock (_backupLock)
                {
                    if (generation != Volatile.Read(ref _backupGeneration)) return;
                    if (!GuardianIpc.SyncEncryptedBackup(encryptedBytes))
                        Diagnostics.Report("服务备份不可用");
                }
            });
        }
    }

    public bool HasPassword()
    {
        return !string.IsNullOrWhiteSpace(Config.PasswordHash)
            && !string.IsNullOrWhiteSpace(Config.PasswordSalt);
    }

    public void SetPassword(string plainPassword)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
            plainPassword,
            salt,
            iterations: 100_000,
            HashAlgorithmName.SHA256,
            outputLength: 32);

        Config.PasswordSalt = Convert.ToBase64String(salt);
        Config.PasswordHash = Convert.ToBase64String(hash);
        Config.FailedPasswordAttempts = 0;
        Config.LockoutUntilUtcTicks = 0;
        Save();
    }

    public bool VerifyPassword(string plainPassword)
    {
        if (!HasPassword() || string.IsNullOrEmpty(plainPassword))
            return false;

        return VerifySecret(plainPassword, Config.PasswordSalt!, Config.PasswordHash!);
    }

    public bool HasRecoveryKey()
    {
        return !string.IsNullOrWhiteSpace(Config.RecoveryKeyHash)
            && !string.IsNullOrWhiteSpace(Config.RecoveryKeySalt);
    }

    /// <summary>
    /// 生成新的应急恢复密钥（仅返回本次明文供用户抄录，本地仅存加盐 PBKDF2 哈希）。
    /// </summary>
    public string GenerateAndStoreRecoveryKey()
    {
        const string alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
        Span<char> raw = stackalloc char[16];
        byte[] rnd = RandomNumberGenerator.GetBytes(16);
        for (int i = 0; i < 16; i++)
        {
            raw[i] = alphabet[rnd[i] % alphabet.Length];
        }

        string formatted = $"APLK-{new string(raw[..4])}-{new string(raw[4..8])}-{new string(raw[8..12])}-{new string(raw[12..16])}";
        string normalized = NormalizeRecoveryKey(formatted);

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
            normalized,
            salt,
            iterations: 100_000,
            HashAlgorithmName.SHA256,
            outputLength: 32);

        Config.RecoveryKeySalt = Convert.ToBase64String(salt);
        Config.RecoveryKeyHash = Convert.ToBase64String(hash);
        Save();
        return formatted;
    }

    public bool VerifyRecoveryKey(string inputKey)
    {
        if (!HasRecoveryKey() || string.IsNullOrWhiteSpace(inputKey))
            return false;

        string normalized = NormalizeRecoveryKey(inputKey);
        return VerifySecret(normalized, Config.RecoveryKeySalt!, Config.RecoveryKeyHash!);
    }

    private static string NormalizeRecoveryKey(string key)
    {
        return key.Trim().Replace("-", "").Replace(" ", "").ToUpperInvariant();
    }

    private static bool VerifySecret(string plain, string saltB64, string hashB64)
    {
        try
        {
            byte[] salt = Convert.FromBase64String(saltB64);
            byte[] expectedHash = Convert.FromBase64String(hashB64);
            byte[] actualHash = Rfc2898DeriveBytes.Pbkdf2(
                plain,
                salt,
                iterations: 100_000,
                HashAlgorithmName.SHA256,
                outputLength: expectedHash.Length);

            return CryptographicOperations.FixedTimeEquals(expectedHash, actualHash);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// 获取防暴破剩余冷却秒数（0 表示当前允许输入密码）。
    /// 始终与独立共享 lockout.dat 同步，确保卸载/升级只读验证子进程也无法通过重开弹窗重置冷却。
    /// </summary>
    public int GetRemainingLockoutSeconds()
    {
        SyncLockoutFromSharedFile();
        if (Config.LockoutUntilUtcTicks <= 0)
            return 0;

        long remainingTicks = Config.LockoutUntilUtcTicks - DateTime.UtcNow.Ticks;
        if (remainingTicks <= 0)
            return 0;

        return (int)Math.Ceiling(TimeSpan.FromTicks(remainingTicks).TotalSeconds);
    }

    /// <summary>
    /// 记录一次密码错误；连续失败达阈值自动触发阶梯冷却（5次->30秒，8次->60秒，10次以上->180秒）。
    /// 返回本次触发的冷却秒数（0 表示未触发冷却）。
    /// </summary>
    public int RecordPasswordFailure()
    {
        SyncLockoutFromSharedFile();
        Config.FailedPasswordAttempts++;
        int lockoutSeconds = Config.FailedPasswordAttempts switch
        {
            >= 10 => 180,
            >= 8 => 60,
            >= 5 => 30,
            _ => 0
        };

        if (lockoutSeconds > 0)
        {
            Config.LockoutUntilUtcTicks = DateTime.UtcNow.AddSeconds(lockoutSeconds).Ticks;
        }

        WriteSharedLockoutState(Config.FailedPasswordAttempts, Config.LockoutUntilUtcTicks);
        Save();
        return lockoutSeconds;
    }

    public void ResetPasswordFailures()
    {
        WriteSharedLockoutState(0, 0);
        if (Config.FailedPasswordAttempts != 0 || Config.LockoutUntilUtcTicks != 0)
        {
            Config.FailedPasswordAttempts = 0;
            Config.LockoutUntilUtcTicks = 0;
            Save();
        }
    }

    private void SyncLockoutFromSharedFile()
    {
        try
        {
            if (!File.Exists(_lockoutStatePath))
                return;

            byte[] encrypted;
            using (var fs = new FileStream(_lockoutStatePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                if (fs.Length == 0)
                    return;
                encrypted = new byte[fs.Length];
                _ = fs.Read(encrypted, 0, encrypted.Length);
            }

            byte[] plain = DpapiCrypto.Unprotect(encrypted);
            string text;
            try
            {
                text = Encoding.UTF8.GetString(plain).Trim();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plain);
            }

            string[] parts = text.Split('|');
            if (parts.Length == 2 &&
                int.TryParse(parts[0], out int fails) &&
                long.TryParse(parts[1], out long untilTicks))
            {
                if (fails > Config.FailedPasswordAttempts || untilTicks > Config.LockoutUntilUtcTicks)
                {
                    Config.FailedPasswordAttempts = Math.Max(Config.FailedPasswordAttempts, fails);
                    Config.LockoutUntilUtcTicks = Math.Max(Config.LockoutUntilUtcTicks, untilTicks);
                }
            }
        }
        catch
        {
            // Ignore transient lockout read errors
        }
    }

    private void WriteSharedLockoutState(int fails, long untilTicks)
    {
        try
        {
            Directory.CreateDirectory(_configDirectory);
            byte[] plain = Encoding.UTF8.GetBytes($"{fails}|{untilTicks}");
            byte[] encrypted;
            try
            {
                encrypted = DpapiCrypto.Protect(plain);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plain);
            }

            using var fs = new FileStream(_lockoutStatePath, FileMode.OpenOrCreate, FileAccess.Write, FileShare.ReadWrite);
            fs.Position = 0;
            fs.Write(encrypted, 0, encrypted.Length);
            fs.SetLength(encrypted.Length);
            fs.Flush(true);
        }
        catch
        {
            // Keep app functional
        }
    }

    /// <summary>
    /// 生成一次性提权重启令牌（15 秒内有效），防止他人直接通过命令行参数绕过启动密码验证。
    /// </summary>
    public string CreateOneTimeRestartToken()
    {
        Directory.CreateDirectory(_configDirectory);
        string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        long expireUtcTicks = DateTime.UtcNow.AddSeconds(15).Ticks;
        byte[] encrypted = DpapiCrypto.Protect(Encoding.UTF8.GetBytes($"{token}|{expireUtcTicks}"));
        File.WriteAllBytes(_elevateTokenPath, encrypted);
        return token;
    }

    /// <summary>
    /// 校验并立即销毁一次性重启令牌。
    /// </summary>
    public bool ConsumeOneTimeRestartToken(string? providedToken)
    {
        if (string.IsNullOrWhiteSpace(providedToken) || !File.Exists(_elevateTokenPath))
            return false;

        try
        {
            byte[] encrypted = File.ReadAllBytes(_elevateTokenPath);
            File.Delete(_elevateTokenPath);

            string content = Encoding.UTF8.GetString(DpapiCrypto.Unprotect(encrypted)).Trim();
            string[] parts = content.Split('|');
            if (parts.Length != 2)
                return false;

            if (!long.TryParse(parts[1], out long expireTicks) || DateTime.UtcNow.Ticks > expireTicks)
                return false;

            return CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(parts[0]),
                Encoding.UTF8.GetBytes(providedToken.Trim()));
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// 签发一次性授权退出令牌（45 秒有效，DPAPI 加密），用于卸载/覆盖升级时通知运行中的主进程和平退出。
    /// </summary>
    public void CreateOneTimeAuthorizedExitToken(string purpose = "UNINSTALL")
    {
        Directory.CreateDirectory(_configDirectory);
        string safePurpose = string.IsNullOrWhiteSpace(purpose) ? "UNINSTALL" : purpose.Trim().ToUpperInvariant();
        string nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        long expireUtcTicks = DateTime.UtcNow.AddSeconds(45).Ticks;
        byte[] plain = Encoding.UTF8.GetBytes($"{safePurpose}|{nonce}|{expireUtcTicks}");
        try
        {
            byte[] encrypted = DpapiCrypto.Protect(plain);
            File.WriteAllBytes(_uninstallTokenPath, encrypted);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    /// <summary>
    /// 校验并销毁一次性授权退出令牌（支持 UNINSTALL / UPGRADE）。
    /// </summary>
    public bool ConsumeOneTimeAuthorizedExitToken(out string? purpose)
    {
        purpose = null;
        if (!File.Exists(_uninstallTokenPath))
            return false;

        try
        {
            byte[] encrypted = File.ReadAllBytes(_uninstallTokenPath);
            File.Delete(_uninstallTokenPath);

            byte[] plain = DpapiCrypto.Unprotect(encrypted);
            string content;
            try
            {
                content = Encoding.UTF8.GetString(plain).Trim();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plain);
            }

            string[] parts = content.Split('|');
            if (parts.Length != 3 || (parts[0] != "UNINSTALL" && parts[0] != "UPGRADE"))
                return false;

            purpose = parts[0];
            return long.TryParse(parts[2], out long expireTicks) && DateTime.UtcNow.Ticks <= expireTicks;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// 签发一次性 SYSTEM 服务卸载令牌（120 秒有效），防止未鉴权命令行直接调用 --uninstall-service。
    /// </summary>
    public string CreateOneTimeServiceUninstallToken()
    {
        Directory.CreateDirectory(_configDirectory);
        string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        long expireUtcTicks = DateTime.UtcNow.AddSeconds(120).Ticks;
        byte[] plain = Encoding.UTF8.GetBytes($"SVC_UNINSTALL|{token}|{expireUtcTicks}");
        try
        {
            byte[] encrypted = DpapiCrypto.Protect(plain);
            File.WriteAllBytes(_serviceUninstallTokenPath, encrypted);
            return token;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    /// <summary>
    /// 校验并销毁一次性 SYSTEM 服务卸载令牌（若 providedToken 为空则允许校验同会话已签发的令牌文件，例如 Inno Setup 卸载阶段）。
    /// </summary>
    public bool ConsumeOneTimeServiceUninstallToken(string? providedToken = null)
    {
        if (!File.Exists(_serviceUninstallTokenPath))
            return false;

        try
        {
            byte[] encrypted = File.ReadAllBytes(_serviceUninstallTokenPath);
            File.Delete(_serviceUninstallTokenPath);

            byte[] plain = DpapiCrypto.Unprotect(encrypted);
            string content;
            try
            {
                content = Encoding.UTF8.GetString(plain).Trim();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plain);
            }

            string[] parts = content.Split('|');
            if (parts.Length != 3 || parts[0] != "SVC_UNINSTALL")
                return false;

            if (!long.TryParse(parts[2], out long expireTicks) || DateTime.UtcNow.Ticks > expireTicks)
                return false;

            if (!string.IsNullOrWhiteSpace(providedToken))
            {
                return CryptographicOperations.FixedTimeEquals(
                    Encoding.UTF8.GetBytes(parts[1]),
                    Encoding.UTF8.GetBytes(providedToken.Trim()));
            }

            return true;
        }
        catch
        {
            return false;
        }
    }

    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;
        try { _latestBackup?.Wait(800); } catch (Exception ex) { Diagnostics.Report("服务备份失败", ex); }
        _lockedConfigStream?.Dispose();
        _lockedConfigStream = null;
    }
}
