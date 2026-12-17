using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AppPrivacyLock.Models;

namespace AppPrivacyLock.Services;

/// <summary>
/// 跨电脑加密配置迁移服务（.aplk 格式）：
/// 采用 PBKDF2-SHA256 (150,000 轮) + AES-256-GCM 认证加密，
/// 不依赖本机 DPAPI，可在新电脑通过导出时设定的口令安全还原受保护列表、网站规则、标题锁与日程策略。
/// </summary>
public static class ConfigBackupCrypto
{
    private const int Pbkdf2Iterations = 150_000;
    private const int SaltLength = 16;
    private const int NonceLength = 12;
    private const int TagLength = 16;

    private sealed class BackupEnvelope
    {
        public string Format { get; set; } = "AppPrivacyLock-Backup-v1";
        public DateTime ExportedAtUtc { get; set; } = DateTime.UtcNow;
        public string Salt { get; set; } = string.Empty;
        public string Nonce { get; set; } = string.Empty;
        public string Tag { get; set; } = string.Empty;
        public string Ciphertext { get; set; } = string.Empty;
    }

    public sealed class PortablePayload
    {
        public LockMode LockMode { get; set; } = LockMode.MinimizeIntercept;
        public int AutoRelockSeconds { get; set; } = 180;
        public bool RelockOnMinimize { get; set; } = true;
        public bool RelockOnSessionLock { get; set; } = true;
        public bool MinimizeToTrayOnClose { get; set; } = true;
        public bool BossKeyMinimizeOtherWindows { get; set; } = false;
        public bool BossKeyMuteAudio { get; set; } = false;
        public bool WebGuardEnabled { get; set; } = true;
        public bool EnableWebVisitAuditLog { get; set; } = false;
        public bool UseHostsFallbackForHardBlock { get; set; } = false;
        public bool HideSensitiveTabTitles { get; set; } = true;
        public ScheduleConfig GlobalSchedule { get; set; } = new();
        public List<ProtectedAppItem> ProtectedApps { get; set; } = new();
        public List<WebGuardRule> WebRules { get; set; } = new();
        public List<TitleLockRule> TitleLockRules { get; set; } = new();
    }

    public static void ExportToFile(string filePath, AppConfig config, string passphrase)
    {
        if (string.IsNullOrWhiteSpace(passphrase) || passphrase.Length < 4)
            throw new ArgumentException("导出加密口令至少需要 4 位字符。");

        var payload = new PortablePayload
        {
            LockMode = config.LockMode,
            AutoRelockSeconds = config.AutoRelockSeconds,
            RelockOnMinimize = config.RelockOnMinimize,
            RelockOnSessionLock = config.RelockOnSessionLock,
            MinimizeToTrayOnClose = config.MinimizeToTrayOnClose,
            BossKeyMinimizeOtherWindows = config.BossKeyMinimizeOtherWindows,
            BossKeyMuteAudio = config.BossKeyMuteAudio,
            WebGuardEnabled = config.WebGuardEnabled,
            EnableWebVisitAuditLog = config.EnableWebVisitAuditLog,
            UseHostsFallbackForHardBlock = config.UseHostsFallbackForHardBlock,
            HideSensitiveTabTitles = config.HideSensitiveTabTitles,
            GlobalSchedule = config.GlobalSchedule ?? new ScheduleConfig(),
            ProtectedApps = config.ProtectedApps ?? new List<ProtectedAppItem>(),
            WebRules = config.WebRules ?? new List<WebGuardRule>(),
            TitleLockRules = config.TitleLockRules ?? new List<TitleLockRule>()
        };

        byte[] salt = RandomNumberGenerator.GetBytes(SaltLength);
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceLength);
        byte[] tag = new byte[TagLength];
        byte[] key = Rfc2898DeriveBytes.Pbkdf2(passphrase, salt, Pbkdf2Iterations, HashAlgorithmName.SHA256, 32);
        byte[] plainBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payload));
        byte[] cipherBytes = new byte[plainBytes.Length];

        try
        {
            using var aes = new AesGcm(key, TagLength);
            aes.Encrypt(nonce, plainBytes, cipherBytes, tag);

            var envelope = new BackupEnvelope
            {
                Salt = Convert.ToBase64String(salt),
                Nonce = Convert.ToBase64String(nonce),
                Tag = Convert.ToBase64String(tag),
                Ciphertext = Convert.ToBase64String(cipherBytes)
            };

            string json = JsonSerializer.Serialize(envelope, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(filePath, json, Encoding.UTF8);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }

    public static PortablePayload ImportFromFile(string filePath, string passphrase)
    {
        if (string.IsNullOrWhiteSpace(passphrase))
            throw new ArgumentException("请输入导出时设置的加密口令。");

        string raw = File.ReadAllText(filePath, Encoding.UTF8);
        var envelope = JsonSerializer.Deserialize<BackupEnvelope>(raw)
            ?? throw new InvalidDataException("备份文件格式无效。");

        if (envelope.Format != "AppPrivacyLock-Backup-v1")
            throw new InvalidDataException("不支持的备份文件版本。");

        byte[] salt = Convert.FromBase64String(envelope.Salt);
        byte[] nonce = Convert.FromBase64String(envelope.Nonce);
        byte[] tag = Convert.FromBase64String(envelope.Tag);
        byte[] cipherBytes = Convert.FromBase64String(envelope.Ciphertext);
        byte[] plainBytes = new byte[cipherBytes.Length];
        byte[] key = Rfc2898DeriveBytes.Pbkdf2(passphrase, salt, Pbkdf2Iterations, HashAlgorithmName.SHA256, 32);

        try
        {
            using var aes = new AesGcm(key, TagLength);
            aes.Decrypt(nonce, cipherBytes, tag, plainBytes);

            string json = Encoding.UTF8.GetString(plainBytes);
            return JsonSerializer.Deserialize<PortablePayload>(json)
                ?? throw new InvalidDataException("解密后的配置内容为空。");
        }
        catch (CryptographicException)
        {
            throw new InvalidOperationException("解密失败：口令错误或备份文件已被篡改。");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plainBytes);
        }
    }
}
