using AppPrivacyLock.Models;

namespace AppPrivacyLock.Services;

internal static class GuardDecisions
{
    internal static bool MatchesProcess(ProtectedAppItem app, string processName, string? path) =>
        !string.IsNullOrWhiteSpace(app.ExecutablePath) && !string.IsNullOrWhiteSpace(path)
            ? string.Equals(app.ExecutablePath, path, StringComparison.OrdinalIgnoreCase)
            : !string.IsNullOrWhiteSpace(app.ProcessName) &&
              string.Equals(app.ProcessName, processName, StringComparison.OrdinalIgnoreCase);

    internal static bool DeferRelock(bool sameBrowser, long elapsedMs) => !sameBrowser && elapsedMs < 600;

    internal static WebGuardRule? SelectRule(IEnumerable<WebGuardRule> matches, Func<string, bool> unlocked) =>
        matches.Where(r => r.Mode != WebRuleMode.MonitorAlertOnly && !unlocked(r.Id))
            .OrderBy(r => r.Mode switch { WebRuleMode.HardBlock => 0, WebRuleMode.DirectIntercept => 1, _ => 2 })
            .FirstOrDefault();

    // The caller supplies matches for ONE page. Never grant the rules' other URLs.
    internal sealed record PageGrant(IntPtr Window, string Target, HashSet<string> Ids,
        long Started, long Until, bool RelockOnLeave, string? SelectedTab)
    {
        internal bool Matches(IntPtr window, string target, string? selectedTab) =>
            window == Window && Target == target && SelectedTab == selectedTab;

        internal bool Allows(IntPtr window, string target, string id, long now, string? selectedTab = null) =>
            Matches(window, target, selectedTab) && now < Until && Ids.Contains(id);
    }

    internal static PageGrant GrantPage(IntPtr window, string target, WebGuardRule verified,
        IEnumerable<WebGuardRule> hits, long now, string? selectedTab = null)
    {
        var scope = hits.Where(r => r.Mode == WebRuleMode.PrivacyLock)
            .Prepend(verified).DistinctBy(r => r.Id).ToArray();
        return new(window, target, scope.Select(r => r.Id).ToHashSet(StringComparer.OrdinalIgnoreCase),
            now, now + scope.Min(r => Math.Max(1, r.UnlockDurationSeconds)) * 1000L,
            scope.Any(r => r.RelockOnTabLeave), selectedTab);
    }

    internal static bool TabClosed((int Count, string? Selected, string Title) before,
        (int Count, string? Selected, string Title) after) =>
        before.Count > 0 && after.Count >= 0 && after.Count < before.Count &&
        (before.Selected == null || after.Selected == null || before.Selected != after.Selected);
}
