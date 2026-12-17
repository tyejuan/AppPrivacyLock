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
    private readonly string _pendingQueuePath;
    private readonly bool _externalAppendOnly;
    private FileStream? _lockedStream;
    private List<AuditLogEntry> _entries = new();
    private bool _disposed;

    public event Action<AuditLogEntry>? EntryAdded;
    public event Action? EntriesReset;

    public AuditLogService(string configDirectory, bool externalAppendOnly = false)
    {
        Directory.CreateDirectory(configDirectory);
        _externalAppendOnly = externalAppendOnly;
        _logPath = Path.Combine(configDirectory, "audit.dat");
        _pendingQueuePath = Path.Combine(configDirectory, "audit_pending.dat");

        if (!_externalAppendOnly)
        {
            LoadAndLock();
            IngestPendingExternalEntries();
        }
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
        var entry = new AuditLogEntry
        {
            Timestamp = DateTime.Now,
            Level = level,
            Category = category,
            Message = message
        };

        if (_externalAppendOnly)
        {
            AppendToPendingQueue(entry);
            return;
        }

        lock (_lock)
        {
            if (_disposed)
                return;

            _entries.Add(entry);

            if (_entries.Count > MaxEntries)
            {
                _entries.RemoveRange(0, _entries.Count - MaxEntries);
            }

            PersistLocked();
        }

        EntryAdded?.Invoke(entry);
    }

    /// <summary>
    /// 将卸载/升级验证子进程写入 audit_pending.dat 的加密安全记录合并到主日志 audit.dat。
    /// </summary>
    public bool IngestPendingExternalEntries()
    {
        if (_externalAppendOnly || !File.Exists(_pendingQueuePath))
            return false;

        List<AuditLogEntry>? imported = null;
        try
        {
            using var fs = new FileStream(_pendingQueuePath, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
            if (fs.Length > 0)
            {
                byte[] enc = new byte[fs.Length];
                _ = fs.Read(enc, 0, enc.Length);
                byte[] plain = DpapiCrypto.Unprotect(enc);
                string json = Encoding.UTF8.GetString(plain);
                imported = JsonSerializer.Deserialize<List<AuditLogEntry>>(json);
            }
            fs.SetLength(0);
            fs.Flush(true);
        }
        catch
        {
            return false;
        }

        if (imported == null || imported.Count == 0)
            return false;

        lock (_lock)
        {
            if (_disposed)
                return false;

            _entries.AddRange(imported);
            _entries = _entries.OrderBy(e => e.Timestamp).ToList();
            if (_entries.Count > MaxEntries)
            {
                _entries.RemoveRange(0, _entries.Count - MaxEntries);
            }
            PersistLocked();
        }

        EntriesReset?.Invoke();
        return true;
    }

    private void AppendToPendingQueue(AuditLogEntry entry)
    {
        try
        {
            using var fs = new FileStream(_pendingQueuePath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.ReadWrite);
            List<AuditLogEntry> queue = new();
            if (fs.Length > 0)
            {
                try
                {
                    byte[] enc = new byte[fs.Length];
                    _ = fs.Read(enc, 0, enc.Length);
                    byte[] plain = DpapiCrypto.Unprotect(enc);
                    var loaded = JsonSerializer.Deserialize<List<AuditLogEntry>>(Encoding.UTF8.GetString(plain));
                    if (loaded != null) queue = loaded;
                }
                catch
                {
                    queue = new List<AuditLogEntry>();
                }
            }

            queue.Add(entry);
            if (queue.Count > 100)
            {
                queue.RemoveRange(0, queue.Count - 100);
            }

            byte[] outEnc = DpapiCrypto.Protect(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(queue)));
            fs.Position = 0;
            fs.Write(outEnc, 0, outEnc.Length);
            fs.SetLength(outEnc.Length);
            fs.Flush(true);
        }
        catch
        {
            // Keep maintenance dialog resilient
        }
    }

    public List<AuditLogEntry> GetEntriesNewestFirst(bool alertsAndWarningsOnly = false)
    {
        IngestPendingExternalEntries();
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
