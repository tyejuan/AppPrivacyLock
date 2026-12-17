using System.IO;
using System.Text;
using System.Text.Json;

namespace AppPrivacyLock.Services;

public enum AuditLevel
{
    Info = 0,
    Warn = 1,
    Alert = 2
}

public class AuditLogEntry
{
    public DateTime Timestamp { get; set; } = DateTime.Now;
    public AuditLevel Level { get; set; } = AuditLevel.Info;
    public string Category { get; set; } = string.Empty;
    public string Message { get; set; } = string.Empty;

    public string TimeText => Timestamp.ToString("yyyy-MM-dd HH:mm:ss");

    public string LevelBadge => Level switch
    {
        AuditLevel.Alert => "高危告警",
        AuditLevel.Warn => "安全提醒",
        _ => "常规记录"
    };
}

/// <summary>
/// 持久化安全审计日志服务（DPAPI 加密保存于 audit.dat，运行期防删除锁定，保留最近 500 条）。
/// </summary>
public class AuditLogService : IDisposable
{
    private const int MaxEntries = 500;
    private readonly object _lock = new();
    private readonly string _logPath;
    private FileStream? _lockedStream;
    private List<AuditLogEntry> _entries = new();
    private bool _disposed;

    public event Action<AuditLogEntry>? EntryAdded;
    public event Action? EntriesReset;

    public AuditLogService(string configDirectory)
    {
        Directory.CreateDirectory(configDirectory);
        _logPath = Path.Combine(configDirectory, "audit.dat");
        LoadAndLock();
    }

    private void LoadAndLock()
    {
        lock (_lock)
        {
            try
            {
                if (File.Exists(_logPath))
                {
                    byte[] encrypted = File.ReadAllBytes(_logPath);
                    if (encrypted.Length > 0)
                    {
                        byte[] plain = DpapiCrypto.Unprotect(encrypted);
                        string json = Encoding.UTF8.GetString(plain);
                        var loaded = JsonSerializer.Deserialize<List<AuditLogEntry>>(json);
                        if (loaded != null)
                        {
                            _entries = loaded;
                        }
                    }
                }
            }
            catch
            {
                _entries = new List<AuditLogEntry>();
            }

            try
            {
                _lockedStream = new FileStream(_logPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.Read);
            }
            catch
            {
                _lockedStream = null;
            }
        }
    }

    public void Record(AuditLevel level, string category, string message)
    {
        AuditLogEntry entry;
        lock (_lock)
        {
            if (_disposed)
                return;

            entry = new AuditLogEntry
            {
                Timestamp = DateTime.Now,
                Level = level,
                Category = category,
                Message = message
            };
            _entries.Add(entry);

            if (_entries.Count > MaxEntries)
            {
                _entries.RemoveRange(0, _entries.Count - MaxEntries);
            }

            PersistLocked();
        }

        EntryAdded?.Invoke(entry);
    }

    public List<AuditLogEntry> GetEntriesNewestFirst(bool alertsAndWarningsOnly = false)
    {
        lock (_lock)
        {
            IEnumerable<AuditLogEntry> query = _entries;
            if (alertsAndWarningsOnly)
            {
                query = query.Where(e => e.Level != AuditLevel.Info);
            }
            return query.OrderByDescending(e => e.Timestamp).ToList();
        }
    }

    public void ClearAll()
    {
        lock (_lock)
        {
            _entries.Clear();
            RecordInternalNoLock(AuditLevel.Warn, "安全日志", "已通过身份验证清空历史安全审计日志");
            PersistLocked();
        }

        EntriesReset?.Invoke();
    }

    private void RecordInternalNoLock(AuditLevel level, string category, string message)
    {
        _entries.Add(new AuditLogEntry
        {
            Timestamp = DateTime.Now,
            Level = level,
            Category = category,
            Message = message
        });
    }

    private void PersistLocked()
    {
        try
        {
            string json = JsonSerializer.Serialize(_entries);
            byte[] encrypted = DpapiCrypto.Protect(Encoding.UTF8.GetBytes(json));

            if (_lockedStream != null)
            {
                _lockedStream.Position = 0;
                _lockedStream.Write(encrypted, 0, encrypted.Length);
                _lockedStream.SetLength(encrypted.Length);
                _lockedStream.Flush(flushToDisk: true);
            }
            else
            {
                File.WriteAllBytes(_logPath, encrypted);
            }
        }
        catch
        {
            // Keep app running even if disk write fails
        }
    }

    public void Dispose()
    {
        lock (_lock)
        {
            if (_disposed)
                return;
            _disposed = true;
            _lockedStream?.Dispose();
            _lockedStream = null;
        }
    }
}
