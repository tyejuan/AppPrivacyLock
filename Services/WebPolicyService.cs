using System.IO;
using System.Text;
using System.Text.Json;
using AppPrivacyLock.Models;
using Microsoft.Win32;

namespace AppPrivacyLock.Services;

/// <summary>
/// 引擎 B：浏览器官方企业策略 (URLBlocklist / WebsiteFilter) + 可选 hosts 兜底的零闪屏网站硬屏蔽服务。
/// - 优先通过 SYSTEM 守护服务 (AppPrivacyLockSvc) 写入 HKLM 策略，桌面端无需管理员权限即可生效；
/// - 若未安装服务但当前已以管理员运行，则直接写入 HKLM；
/// - 严格追踪本软件写入的策略项与 hosts 托管区块，绝不破坏用户原有 hosts 或企业 IT 策略。
/// </summary>
public static class WebPolicyService
{
    private const string TrackingSubKey = @"SOFTWARE\AppPrivacyLock\WebPolicyState";
    private const string TrackedPatternsValue = "ManagedPatterns";

    private static readonly string[] ChromiumBlocklistKeys =
    {
        @"SOFTWARE\Policies\Google\Chrome\URLBlocklist",
        @"SOFTWARE\Policies\Microsoft\Edge\URLBlocklist",
        @"SOFTWARE\Policies\BraveSoftware\Brave\URLBlocklist"
    };

    private const string FirefoxBlockKey = @"SOFTWARE\Policies\Mozilla\Firefox\WebsiteFilter\Block";
    private const string HostsBeginMarker = "# BEGIN AppPrivacyLock Managed Blocklist";
    private const string HostsEndMarker = "# END AppPrivacyLock Managed Blocklist";

    public sealed class WebPolicyPayload
    {
        public List<string> Patterns { get; set; } = new();
        public bool UseHostsFallback { get; set; }
    }

    public static bool SyncPolicies(AppConfig config, out string statusMessage)
    {
        var payload = BuildEffectivePayload(config);
        string json = JsonSerializer.Serialize(payload);

        if (GuardianIpc.SyncWebBlockPolicies(json))
        {
            statusMessage = payload.Patterns.Count > 0
                ? $"已通过 SYSTEM 服务同步 {payload.Patterns.Count} 条底层浏览器屏蔽策略"
                : "已清空底层浏览器屏蔽策略";
            return true;
        }

        if (ProcessProtectionService.IsElevated())
        {
            bool ok = ApplyPayloadDirect(payload, out string err);
            statusMessage = ok
                ? (payload.Patterns.Count > 0
                    ? $"已通过管理员权限写入 {payload.Patterns.Count} 条底层浏览器屏蔽策略"
                    : "已清空底层浏览器屏蔽策略")
                : $"写入底层屏蔽策略失败：{err}";
            return ok;
        }

        statusMessage = payload.Patterns.Count > 0
            ? "未启用 SYSTEM 服务且非管理员权限：硬屏蔽暂由前端标签页监控引擎兜底"
            : "底层浏览器策略未激活";
        return false;
    }

    public static bool ClearAllManagedPolicies()
    {
        var empty = new WebPolicyPayload { Patterns = new List<string>(), UseHostsFallback = false };
        string json = JsonSerializer.Serialize(empty);

        if (GuardianIpc.SyncWebBlockPolicies(json))
            return true;

        if (ProcessProtectionService.IsElevated())
            return ApplyPayloadDirect(empty, out _);

        return false;
    }

    public static bool ApplyFromJsonPayload(string json, out string error)
    {
        try
        {
            var payload = JsonSerializer.Deserialize<WebPolicyPayload>(json);
            if (payload == null)
            {
                error = "无效的策略负载";
                return false;
            }
            return ApplyPayloadDirect(payload, out error);
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    public static bool ApplyPayloadDirect(WebPolicyPayload payload, out string error)
    {
        try
        {
            var normalized = payload.Patterns
                .Select(NormalizeForBrowserPolicy)
                .Where(p => !string.IsNullOrWhiteSpace(p))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            var previousTracked = LoadTrackedPatterns();

            foreach (string keyPath in ChromiumBlocklistKeys)
            {
                SyncRegistryListKey(keyPath, previousTracked, normalized);
            }

            var prevFirefox = previousTracked.SelectMany(ToFirefoxPatterns).ToHashSet(StringComparer.OrdinalIgnoreCase);
            var nextFirefox = normalized.SelectMany(ToFirefoxPatterns).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            SyncRegistryListKey(FirefoxBlockKey, prevFirefox, nextFirefox);

            SaveTrackedPatterns(normalized);

            // Always clean or update hosts managed section
            UpdateHostsManagedSection(payload.UseHostsFallback ? normalized : new List<string>());

            error = string.Empty;
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    private static WebPolicyPayload BuildEffectivePayload(AppConfig config)
    {
        var payload = new WebPolicyPayload
        {
            UseHostsFallback = config.UseHostsFallbackForHardBlock
        };

        if (!config.ProtectionEnabled || !config.WebGuardEnabled)
            return payload;

        if (config.GlobalSchedule != null && !config.GlobalSchedule.IsActiveAt(DateTime.Now))
            return payload;

        foreach (var rule in config.WebRules)
        {
            if (!rule.IsEnabled || rule.Mode != WebRuleMode.HardBlock || rule.IsTemporarilyAllowed)
                continue;

            string norm = NormalizeForBrowserPolicy(rule.Pattern);
            if (!string.IsNullOrWhiteSpace(norm))
            {
                payload.Patterns.Add(norm);
            }
        }

        payload.Patterns = payload.Patterns.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        return payload;
    }

    public static string NormalizeForBrowserPolicy(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return string.Empty;

        string s = raw.Trim().ToLowerInvariant();
        if (s.StartsWith("https://", StringComparison.Ordinal))
            s = s["https://".Length..];
        else if (s.StartsWith("http://", StringComparison.Ordinal))
            s = s["http://".Length..];

        s = s.TrimEnd('/');
        if (s.Contains(' ') || s.Contains('\r') || s.Contains('\n'))
            return string.Empty;

        return s;
    }

    private static IEnumerable<string> ToFirefoxPatterns(string pattern)
    {
        string clean = pattern.TrimStart('*').TrimStart('.');
        if (string.IsNullOrWhiteSpace(clean))
            yield break;

        if (clean.Contains('/'))
        {
            yield return $"*://{clean}*";
            yield return $"*://*.{clean}*";
        }
        else
        {
            yield return $"*://{clean}/*";
            yield return $"*://*.{clean}/*";
        }
    }

    private static HashSet<string> LoadTrackedPatterns()
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(TrackingSubKey, writable: false);
            if (key?.GetValue(TrackedPatternsValue) is string[] arr)
            {
                foreach (string s in arr)
                {
                    if (!string.IsNullOrWhiteSpace(s))
                        result.Add(s);
                }
            }
        }
        catch
        {
            // Ignore
        }
        return result;
    }

    private static void SaveTrackedPatterns(List<string> patterns)
    {
        try
        {
            using var key = Registry.LocalMachine.CreateSubKey(TrackingSubKey, writable: true);
            key?.SetValue(TrackedPatternsValue, patterns.ToArray(), RegistryValueKind.MultiString);
        }
        catch
        {
            // Ignore
        }
    }

    private static void SyncRegistryListKey(string subKeyPath, HashSet<string> previousManaged, List<string> newManaged)
    {
        // Preserve any non-AppPrivacyLock enterprise policy entries already present
        var preserved = new List<string>();
        using (var existing = Registry.LocalMachine.OpenSubKey(subKeyPath, writable: false))
        {
            if (existing != null)
            {
                foreach (string name in existing.GetValueNames())
                {
                    if (existing.GetValue(name) is string val &&
                        !string.IsNullOrWhiteSpace(val) &&
                        !previousManaged.Contains(val) &&
                        !newManaged.Contains(val, StringComparer.OrdinalIgnoreCase))
                    {
                        preserved.Add(val);
                    }
                }
            }
        }

        var combined = new List<string>(preserved);
        combined.AddRange(newManaged);

        if (combined.Count == 0)
        {
            try { Registry.LocalMachine.DeleteSubKeyTree(subKeyPath, throwOnMissingSubKey: false); } catch { }
            return;
        }

        using var writeKey = Registry.LocalMachine.CreateSubKey(subKeyPath, writable: true);
        if (writeKey == null)
            return;

        foreach (string oldName in writeKey.GetValueNames())
        {
            writeKey.DeleteValue(oldName, throwOnMissingValue: false);
        }

        for (int i = 0; i < combined.Count; i++)
        {
            writeKey.SetValue((i + 1).ToString(), combined[i], RegistryValueKind.String);
        }
    }

    private static void UpdateHostsManagedSection(List<string> patterns)
    {
        string hostsPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.System),
            "drivers", "etc", "hosts");

        if (!File.Exists(hostsPath))
            return;

        var lines = File.ReadAllLines(hostsPath, Encoding.UTF8).ToList();
        var cleaned = new List<string>(lines.Count);
        bool insideBlock = false;
        bool hadExistingBlock = false;

        foreach (string line in lines)
        {
            if (line.Trim() == HostsBeginMarker)
            {
                insideBlock = true;
                hadExistingBlock = true;
                continue;
            }
            if (line.Trim() == HostsEndMarker)
            {
                insideBlock = false;
                continue;
            }
            if (!insideBlock)
            {
                cleaned.Add(line);
            }
        }

        // Extract pure domain entries valid for hosts file (skip URL paths/wildcards)
        var domains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string p in patterns)
        {
            string host = p.TrimStart('*').TrimStart('.');
            if (host.Contains('/') || host.Contains('*') || host.Contains(':') || !host.Contains('.'))
                continue;

            domains.Add(host);
            if (!host.StartsWith("www.", StringComparison.OrdinalIgnoreCase))
            {
                domains.Add("www." + host);
            }
        }

        if (domains.Count == 0 && !hadExistingBlock)
            return;

        while (cleaned.Count > 0 && string.IsNullOrWhiteSpace(cleaned[^1]))
        {
            cleaned.RemoveAt(cleaned.Count - 1);
        }

        if (domains.Count > 0)
        {
            cleaned.Add(string.Empty);
            cleaned.Add(HostsBeginMarker);
            foreach (string d in domains.OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
            {
                cleaned.Add($"0.0.0.0 {d}");
            }
            cleaned.Add(HostsEndMarker);
        }

        File.WriteAllLines(hostsPath, cleaned, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
    }
}
