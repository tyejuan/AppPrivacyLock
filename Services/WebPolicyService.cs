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
    private static readonly object ApplyLock = new();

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
        public List<string>? HostsPatterns { get; set; }
    }

    public static bool SyncPolicies(WebPolicyPayload payload, out string statusMessage)
    {
        string json = JsonSerializer.Serialize(payload);

        if (GuardianIpc.SyncWebBlockPolicies(json))
        {
            statusMessage = "已通过 SYSTEM 服务同步此桌面的底层浏览器屏蔽策略";
            return true;
        }

        if (CanWriteMachinePolicyDirectly())
        {
            bool ok = ApplyPayloadDirect(payload, out string err);
            statusMessage = ok
                ? (payload.Patterns.Count > 0
                    ? $"已通过管理员权限写入 {payload.Patterns.Count} 条底层浏览器屏蔽策略"
                    : "已清空底层浏览器屏蔽策略")
                : $"写入底层屏蔽策略失败：{err}";
            return ok;
        }

        statusMessage = "未能同步底层浏览器策略，先前已写入的规则可能仍然生效";
        return false;
    }

    internal static bool ClearDesktopManagedPolicies()
    {
        var empty = new WebPolicyPayload { Patterns = new List<string>(), UseHostsFallback = false };
        string json = JsonSerializer.Serialize(empty);

        if (GuardianIpc.SyncWebBlockPolicies(json))
            return true;

        if (CanWriteMachinePolicyDirectly())
            return ApplyPayloadDirect(empty, out _);

        return false;
    }

    private static bool CanWriteMachinePolicyDirectly()
    {
        if (!ProcessProtectionService.IsElevated()) return false;
        // IPC to SYSTEM Guardian Service is always attempted first before falling back here.
        // Allow direct elevated write/cleanup whenever the service is not actively running
        // (e.g., standalone admin mode, stopped service, or uninstall cleanup).
        return GuardianServiceManager.GetStatus() != GuardianServiceState.Running;
    }

    internal static WebPolicyPayload MergeDesktopPolicies(IEnumerable<WebPolicyPayload> policies)
    {
        var patterns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var hosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var policy in policies)
        {
            patterns.UnionWith(policy.Patterns);
            if (policy.UseHostsFallback) hosts.UnionWith(policy.Patterns);
        }
        return new WebPolicyPayload
        {
            Patterns = patterns.Order(StringComparer.OrdinalIgnoreCase).ToList(),
            HostsPatterns = hosts.Order(StringComparer.OrdinalIgnoreCase).ToList()
        };
    }

    public static bool ApplyPayloadDirect(WebPolicyPayload payload, out string error)
    {
        lock (ApplyLock)
        try
        {
            var normalized = payload.Patterns
                .Select(NormalizeForBrowserPolicy)
                .Where(p => !string.IsNullOrWhiteSpace(p))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            foreach (string keyPath in ChromiumBlocklistKeys)
                SyncRegistryListKey(keyPath, normalized);

            var nextFirefox = normalized.SelectMany(ToFirefoxPatterns).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            SyncRegistryListKey(FirefoxBlockKey, nextFirefox);

            // Always clean or update hosts managed section
            var allowedForHosts = payload.HostsPatterns?.Select(NormalizeForBrowserPolicy)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            var hosts = allowedForHosts == null ? null : normalized.Where(allowedForHosts.Contains).ToList();
            UpdateHostsManagedSection(hosts ?? (payload.UseHostsFallback ? normalized : new List<string>()));

            error = string.Empty;
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    internal static WebPolicyPayload BuildEffectivePayload(AppConfig config)
    {
        var payload = new WebPolicyPayload
        {
            UseHostsFallback = config.UseHostsFallbackForHardBlock
        };

        if (!config.ProtectionEnabled || !config.WebGuardEnabled)
            return payload;

        DateTime localNow = DateTime.Now;
        foreach (var rule in config.WebRules)
        {
            if (rule.Mode != WebRuleMode.HardBlock ||
                rule.IsTemporarilyAllowed ||
                !WebGuardService.IsRuleActiveBySchedule(config, rule, localNow))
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

    // Only slots created by this version and still containing the exact original value belong to us.
    // The v1.2.8 pattern list has no slot ownership information and cannot authorize deletion.
    private static void SyncRegistryListKey(string path, List<string> desired)
    {
        string id = "Slots_" + (Array.IndexOf(ChromiumBlocklistKeys, path) + 1);
        using var tracking = Registry.LocalMachine.CreateSubKey(TrackingSubKey, true);
        var owned = tracking.GetValue(id) is string json
            ? JsonSerializer.Deserialize<Dictionary<string, string>>(json) ?? new()
            : new Dictionary<string, string>();
        if (desired.Count == 0 && owned.Count == 0) return;
        using var key = Registry.LocalMachine.CreateSubKey(path, true);
        void Persist() => tracking.SetValue(id, JsonSerializer.Serialize(owned), RegistryValueKind.String);
        foreach (var (name, value) in owned.ToArray())
        {
            if (int.TryParse(name, out int index) && index > 0 && name == index.ToString() &&
                key.GetValue(name) is string current && current == value &&
                key.GetValueKind(name) == RegistryValueKind.String)
            {
                if (desired.Contains(value, StringComparer.OrdinalIgnoreCase)) continue;
                key.DeleteValue(name, false);
            }
            owned.Remove(name);
            Persist();
        }

        var existing = key.GetValueNames().Select(n => key.GetValue(n)).OfType<string>()
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        int slot = 1;
        foreach (var value in desired)
        {
            if (!existing.Add(value)) continue;
            while (key.GetValue(slot.ToString()) != null) slot++;
            string name = slot.ToString();
            key.SetValue(name, value, RegistryValueKind.String);
            if (!Equals(key.GetValue(name), value)) throw new IOException("策略写入校验失败");
            owned[name] = value;
            try { Persist(); }
            catch
            {
                if (Equals(key.GetValue(name), value)) key.DeleteValue(name, false);
                throw;
            }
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
                if (insideBlock) throw new InvalidDataException("hosts 托管区块重复嵌套");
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

        if (insideBlock) throw new InvalidDataException("hosts 托管区块缺少结束标记");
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
