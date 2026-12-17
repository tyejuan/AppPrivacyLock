using System.Net.Http;
using System.Reflection;
using System.Text.Json;

namespace AppPrivacyLock.Services;

public sealed record UpdateCheckResult(
    bool Success,
    bool HasUpdate,
    string CurrentVersion,
    string LatestVersion,
    string ReleaseUrl,
    string Summary,
    string ErrorMessage);

/// <summary>
/// 纯只读 GitHub Releases 新版本检查服务（不自动下载、不后台执行任何文件，完全透明安全）。
/// </summary>
public static class UpdateCheckService
{
    private const string LatestReleaseApiUrl = "https://api.github.com/repos/tyejuan/AppPrivacyLock/releases/latest";
    private const string ReleasesPageUrl = "https://github.com/tyejuan/AppPrivacyLock/releases";

    public static string GetCurrentVersionString()
    {
        var ver = Assembly.GetExecutingAssembly().GetName().Version;
        if (ver == null)
            return "1.2.0";
        return $"{ver.Major}.{ver.Minor}.{Math.Max(0, ver.Build)}";
    }

    public static async Task<UpdateCheckResult> CheckLatestAsync(CancellationToken ct = default)
    {
        string currentStr = GetCurrentVersionString();
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(8) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd($"AppPrivacyLock/{currentStr}");
            http.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");

            using var resp = await http.GetAsync(LatestReleaseApiUrl, ct);
            if (!resp.IsSuccessStatusCode)
            {
                return new UpdateCheckResult(false, false, currentStr, currentStr, ReleasesPageUrl, string.Empty,
                    $"GitHub 接口返回状态码 {(int)resp.StatusCode}");
            }

            string body = await resp.Content.ReadAsStringAsync(ct);
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;

            string tag = root.TryGetProperty("tag_name", out var tagEl) ? (tagEl.GetString() ?? string.Empty) : string.Empty;
            string htmlUrl = root.TryGetProperty("html_url", out var urlEl) ? (urlEl.GetString() ?? ReleasesPageUrl) : ReleasesPageUrl;
            string notes = root.TryGetProperty("body", out var bodyEl) ? (bodyEl.GetString() ?? string.Empty) : string.Empty;

            string latestClean = tag.Trim().TrimStart('v', 'V');
            bool hasUpdate = IsNewerVersion(latestClean, currentStr);

            string shortNotes = notes.Length > 360 ? notes[..360] + "..." : notes;
            return new UpdateCheckResult(true, hasUpdate, currentStr,
                string.IsNullOrWhiteSpace(latestClean) ? currentStr : latestClean,
                htmlUrl, shortNotes, string.Empty);
        }
        catch (Exception ex)
        {
            return new UpdateCheckResult(false, false, currentStr, currentStr, ReleasesPageUrl, string.Empty, ex.Message);
        }
    }

    private static bool IsNewerVersion(string latest, string current)
    {
        if (Version.TryParse(NormalizeToThreeParts(latest), out var vLatest) &&
            Version.TryParse(NormalizeToThreeParts(current), out var vCurrent))
        {
            return vLatest > vCurrent;
        }
        return false;
    }

    private static string NormalizeToThreeParts(string v)
    {
        string clean = v.Split('-')[0].Trim();
        int dots = clean.Count(c => c == '.');
        return dots switch
        {
            0 => clean + ".0.0",
            1 => clean + ".0",
            _ => clean
        };
    }
}
