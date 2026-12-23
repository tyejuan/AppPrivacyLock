using System.IO;
using AppPrivacyLock.Models;
using AppPrivacyLock.Services;
using static AppPrivacyLock.Services.GuardDecisions;

int passed = 0;
void Check(bool condition, string name)
{
    if (!condition) throw new InvalidOperationException(name);
    Console.WriteLine($"PASS {++passed} {name}");
}

var app = new ProtectedAppItem { ProcessName = "Chat", ExecutablePath = @"C:\Apps\Chat.exe" };
Check(!MatchesProcess(app, "Chat", @"D:\Chat.exe"), "different path");
Check(MatchesProcess(app, "chat", null), "missing path fallback");
Check(MatchesProcess(app, "Chat", @"c:\apps\chat.exe"), "path case");
Check(TabClosed((3, "A", "same"), (2, "B", "same")), "identical sibling");
Check(!TabClosed((3, "A", "same"), (3, "B", "same")), "selection change alone is not closure");
Check(!TabClosed((3, "A", "one"), (3, "A", "two")), "dynamic title");
Check(!TabClosed((3, "A", "same"), (-1, null, "same")), "UIA timeout");
Check(DeferRelock(false, 599) && !DeferRelock(false, 600) && !DeferRelock(true, 0), "grace period");
Check(WebGuardService.IsExpectedDestination("example.org/notice", "http://example.org/notice"),
    "redirect address with browser-omitted HTTP scheme");
Check(WebGuardService.IsExpectedDestination("https://example.org/notice", "http://example.org/notice"),
    "redirect upgraded to HTTPS");
Check(WebGuardService.IsExpectedDestination("example.org/notice?next=https://example.net",
    "http://example.org/notice?next=https://example.net"), "address query is not mistaken for a scheme");
Check(!WebGuardService.IsExpectedDestination("http://example.org/notice", "https://example.org/notice") &&
      !WebGuardService.IsExpectedDestination("example.org/notices", "http://example.org/notice") &&
      !WebGuardService.IsExpectedDestination("example.org:8080/notice", "http://example.org/notice") &&
      !WebGuardService.IsExpectedDestination("", "about:blank") &&
      WebGuardService.IsExpectedDestination("about:blank", "about:blank"), "redirect destination remains specific");
Check(WebGuardService.HasReachedRedirectDestination("about:blank", "about:blank", true,
    "关于版本 - Google Chrome", "about:blank - Google Chrome"), "Chrome keeps address focus after blank navigation");
Check(WebGuardService.HasReachedRedirectDestination("about:blank", "about:blank", true,
    "IT之家 - Microsoft Edge", "空白页 - Microsoft Edge") &&
      WebGuardService.HasReachedRedirectDestination("about:blank", "about:blank", true,
    "IT之家 - Mozilla Firefox", "无标题 - Mozilla Firefox"), "Edge and Firefox localized blank titles confirm redirect");
Check(WebGuardService.IsExpectedDestination("https://www.baidu.com/", "https://baidu.com") &&
      WebGuardService.IsExpectedDestination("https://cn.bing.com/?mkt=zh-CN", "https://www.bing.com") &&
      WebGuardService.IsExpectedDestination("www.google.com/?gws_rd=ssl", "https://google.com") &&
      WebGuardService.IsExpectedDestination("https://example.org/home?tab=1", "https://example.org") &&
      !WebGuardService.IsExpectedDestination("https://evil-baidu.com/", "https://baidu.com") &&
      !WebGuardService.IsExpectedDestination("http://www.baidu.com/", "https://baidu.com"),
    "real-world root redirects allow www/subdomain/path while rejecting other domains or HTTPS downgrade");
Check(!WebGuardService.HasReachedRedirectDestination("about:blank", "about:blank", true,
          "关于版本 - Google Chrome", "关于版本 - Google Chrome") &&
      !WebGuardService.HasReachedRedirectDestination("about:blank", "about:blank", true,
          "about:blank - Google Chrome", "about:blank - Google Chrome") &&
      !WebGuardService.HasReachedRedirectDestination("", "about:blank", true,
          "关于版本 - Google Chrome", "about:blank - Google Chrome") &&
      !WebGuardService.HasReachedRedirectDestination("example.org/notice", "https://example.org/notice", true,
          "关于版本 - Google Chrome", "Notice - Google Chrome"), "focused draft does not release the curtain");

var privacy = new WebGuardRule { Mode = WebRuleMode.PrivacyLock, Pattern = "example.org" };
var block = new WebGuardRule { Mode = WebRuleMode.HardBlock, Pattern = "example.org/private" };
var direct = new WebGuardRule { Mode = WebRuleMode.DirectIntercept };
var audit = new WebGuardRule { Mode = WebRuleMode.MonitorAlertOnly };
Check(SelectRule([privacy, direct, block], _ => false) == block, "hard block priority");
Check(SelectRule([privacy, direct], id => id == privacy.Id) == direct, "independent authorization");
Check(SelectRule([audit, privacy], id => id == privacy.Id) == null, "audit only");
var duplicate = new WebGuardRule { Mode = WebRuleMode.PrivacyLock, Pattern = "example.org" };
var path = new WebGuardRule { Mode = WebRuleMode.PrivacyLock, Pattern = "example.org/private" };
privacy.UnlockDurationSeconds = 60;
duplicate.UnlockDurationSeconds = 300;
path.RelockOnTabLeave = true;
var grant = GrantPage(10, "example.org/private", privacy, [privacy, duplicate, path, direct, block], 100);
Check(grant.Ids.SetEquals([privacy.Id, duplicate.Id, path.Id]), "one page shares privacy verification only");
Check(grant.Allows(10, "example.org/private", path.Id, 101), "different patterns on same page");
Check(!grant.Allows(10, "example.org/other", privacy.Id, 101), "separate path remains protected");
Check(!grant.Allows(11, "example.org/private", privacy.Id, 101), "different window remains protected");
Check(grant.RelockOnLeave && grant.Until == 60100 && !grant.Allows(10, grant.Target, path.Id, 60100), "strictest page policy");
Check(SelectRule([privacy, direct, block], id => grant.Allows(10, grant.Target, id, 101)) == block, "block never inherited");
Check(TabClosed((2, null, "same"), (1, null, "same")), "same title without selection provider");
var selectedGrant = GrantPage(10, "example.org/private", privacy, [privacy, path], 100, "tab-A");
Check(selectedGrant.Allows(10, selectedGrant.Target, privacy.Id, 101, "tab-A") &&
      !selectedGrant.Allows(10, selectedGrant.Target, privacy.Id, 101, "tab-B") &&
      !selectedGrant.Allows(10, selectedGrant.Target, privacy.Id, 101), "authorization stays with the selected tab");
var cfg = new AppConfig { ProtectedApps = [app], WebRules = [privacy, block] };
var file = Path.GetTempFileName();
try
{
    ConfigBackupCrypto.ExportToFile(file, cfg, "test-passphrase");
    var restored = ConfigBackupCrypto.ImportFromFile(file, "test-passphrase");
    Check(restored.ProtectedApps.Single().ExecutablePath == app.ExecutablePath &&
          restored.WebRules.Last().Id == block.Id, "encrypted migration");
}
finally { File.Delete(file); }


var blankReading = new WebGuardService.Reading(true, "about:blank", Selected: "tab-a");
Check(WebGuardService.IsConfirmedBlankTab(blankReading, "tab-a", "about:blank") &&
      !WebGuardService.IsConfirmedBlankTab(blankReading, "tab-b", "about:blank") &&
      !WebGuardService.IsConfirmedBlankTab(blankReading with { Focused = true }, "tab-a", "about:blank") &&
      !WebGuardService.IsConfirmedBlankTab(blankReading with { Url = "example.org" }, "tab-a", "about:blank"),
    "only the committed blank tab drops the title mask");

var cancelledPage = ("example.org/private", "tab-a");
Check(WebGuardService.MatchesInterceptedPage(cancelledPage, "example.org/loaded", "tab-a", false) &&
      WebGuardService.MatchesInterceptedPage(cancelledPage, "example.org/private", null, false) &&
      !WebGuardService.MatchesInterceptedPage(cancelledPage, "example.org/private", null, true) &&
      !WebGuardService.MatchesInterceptedPage(cancelledPage, "example.org/private", "tab-b", false) &&
      !WebGuardService.MatchesInterceptedPage(cancelledPage, "example.org/other", null, false),
    "same tab can commit a new address without acting on another tab or a draft");
Check(TabClosed((2, "A", "old"), (1, "B", "safe")) &&
      !TabClosed((2, "A", "old"), (2, "A", "loaded")) &&
      !TabClosed((2, "A", "old"), (1, "A", "same selected tab")),
    "a navigation or unrelated closure does not confirm a tab closed");

if (args.Contains("--sessions"))
{
    int session = System.Diagnostics.Process.GetCurrentProcess().SessionId;
    Check(SystemGuardianService.GetActiveDesktopSessions().Contains((uint)session),
        "guardian can discover the current active desktop session");
}

var firstPolicy = new WebPolicyService.WebPolicyPayload { Patterns = ["one.example"], UseHostsFallback = true };
var secondPolicy = new WebPolicyService.WebPolicyPayload { Patterns = ["two.example"], UseHostsFallback = false };
var mergedPolicies = WebPolicyService.MergeDesktopPolicies([firstPolicy, secondPolicy]);
Check(mergedPolicies.Patterns.SequenceEqual(new[] { "one.example", "two.example" }) &&
      mergedPolicies.HostsPatterns!.SequenceEqual(new[] { "one.example" }),
    "desktop rules merge without transferring hosts preferences");
var afterDesktopClear = WebPolicyService.MergeDesktopPolicies([new(), secondPolicy]);
Check(afterDesktopClear.Patterns.SequenceEqual(new[] { "two.example" }) &&
      afterDesktopClear.HostsPatterns!.Count == 0, "one desktop cannot erase another desktop's rules");
Check(SystemGuardianService.ProcessBackupCommand("GET_BACKUP", null) == "ERR|IDENTITY_REQUIRED" &&
      SystemGuardianService.ProcessBackupCommand("SYNC_BACKUP|dGVzdA==", null) == "ERR|IDENTITY_REQUIRED",
    "backup read and write both reject missing identity");

bool continuedCleanup = false;
AppPrivacyLock.App.RunExitCleanup(
    ("回归测试退出步骤", () => throw new InvalidOperationException()),
    ("回归测试后续退出步骤", () => continuedCleanup = true));
Check(continuedCleanup, "shutdown continues after an independent cleanup failure");

if (args.Contains("--chrome"))
{
    ChromeRegression.Run();
    Check(true, "Chrome redirects to about:blank and releases the browser");
}

if (args.Contains("--windows"))
{
    Exception? failure = null;
    var ui = new Thread(() =>
    {
        try { WindowRegression.Run(); }
        catch (Exception e) { failure = e; }
    });
    ui.SetApartmentState(ApartmentState.STA);
    ui.Start();
    ui.Join();
    if (failure != null) throw failure;
    Check(true, "real WPF cover, recovery action, appearance palettes, owned prompt and restore");
}

