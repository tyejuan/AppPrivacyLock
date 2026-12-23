using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text;
using System.Windows;
using System.Windows.Threading;
using AppPrivacyLock.Models;
using AppPrivacyLock.Native;
using AppPrivacyLock.Services;
using AppPrivacyLock.Views;

internal static class ChromeRegression
{
    // Only use an isolated Chrome profile and a local page. Do not start the
    // monitoring loop, register hooks or synchronize the machine's policies.
    internal static void Run()
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            var app = new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
            foreach (string file in new[] { "Icons", "Theme" })
                app.Resources.MergedDictionaries.Add(new ResourceDictionary
                {
                    Source = new Uri($"/AppPrivacyLock;component/Resources/{file}.xaml", UriKind.Relative)
                });
            app.Startup += async (_, _) =>
            {
                try { await TestNavigation(app); }
                catch (Exception error) { failure = error; }
                finally { app.Shutdown(); }
            };
            app.Run();
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();
        if (failure != null) throw new Exception("Chrome regression failed", failure);
    }

    private static async Task TestNavigation(Application app)
    {
        var directory = Directory.CreateTempSubdirectory("aplk-chrome-");
        var config = (ConfigService)RuntimeHelpers.GetUninitializedObject(typeof(ConfigService));
        var rule = new WebGuardRule
        {
            Mode = WebRuleMode.DirectIntercept, Pattern = "aplk-redirect-test",
            InterceptAction = WebInterceptAction.RedirectToUrl, RedirectUrl = "about:blank"
        };
        typeof(ConfigService).GetProperty(nameof(ConfigService.Config))!.SetValue(config,
            new AppConfig { WebRules = [rule], ProtectTaskManager = false,
                EnableWindowsHello = false, PasswordHash = "test-hash", PasswordSalt = "test-salt" });
        using var audit = new AuditLogService(directory.FullName);
        using var guard = new AppGuardService(config, new WindowsHelloService(), audit, app.Dispatcher);
        guard.InitializeUnlockWindow();
        using var service = new WebGuardService(config, guard, audit, app.Dispatcher);
        service.InitializeOverlays();
        service.StatusLogged += Console.WriteLine;
        var cover = app.Windows.OfType<LockOverlayWindow>().Single();
        var chrome = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            @"Google\Chrome\Application\chrome.exe");
        var profile = Path.Combine(directory.FullName, "profile");
        foreach (var (title, initialWait) in new[] { ("Redirect fixture", 3000), ("about:blank", 3000),
            ("Delayed confirmation", 0), ("Password cancellation", 3000) })
        {
            var file = Path.Combine(directory.FullName, "aplk-redirect-test.html");
            File.WriteAllText(file, $"<title>{title}</title><p>Redirect fixture</p>");
            var start = new ProcessStartInfo(chrome)
            {
                UseShellExecute = false,
                ArgumentList = { "--user-data-dir=" + profile, "--no-first-run", "--no-default-browser-check",
                    "--disable-background-networking", "--disable-background-mode", "--force-renderer-accessibility",
                    "--new-window", new Uri(file).AbsoluteUri }
            };
            using var process = Process.Start(start) ?? throw new Exception("Chrome unavailable");
            try
            {
                for (int i = 0; i < 100; i++)
                {
                    await Task.Delay(100);
                    process.Refresh();
                    if (process.MainWindowHandle != IntPtr.Zero && process.MainWindowTitle.StartsWith(title)) break;
                }
                var hwnd = process.MainWindowHandle;
                if (hwnd == IntPtr.Zero || !process.MainWindowTitle.StartsWith(title))
                    throw new Exception("Test window did not load");
                await Task.Delay(400);
                if (!WindowRecovery.ProtectTaskbarPreview(hwnd))
                    throw new Exception("The DWM preview protection could not be applied to Chrome");
                if (title == "Password cancellation")
                {
                    rule.Mode = WebRuleMode.PrivacyLock;
                    var page = WebGuardService.ReadBrowser(hwnd, "address");
                    if (!page.Success || !page.Url.Contains("aplk-redirect-test", StringComparison.Ordinal))
                        throw new Exception("Could not read the protected test page");
                    service.HandleMatchedWebPageOnUi(hwnd, rule, "Chrome", page.Url, page.Selected);
                    var unlock = app.Windows.OfType<UnlockWindow>().Single();
                    if (!unlock.IsVisible) throw new Exception("The password window did not open");
                    var cancel = (System.Windows.Controls.Button)unlock.FindName("CancelButton");
                    cancel.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Button.ClickEvent));
                    for (int i = 0; i < 100 && cover.IsVisible; i++)
                    {
                        await Task.Delay(100);
                        if (unlock.IsVisible) throw new Exception("Password cancellation reopened the prompt");
                    }
                }
                else
                {
                    await service.ExecuteZeroFlashInterceptBehindCurtainAsync(hwnd, rule, "Chrome", new Uri(file).AbsoluteUri, initialWait);
                }
                if (initialWait == 0)
                {
                    if (!cover.IsVisible || Win32.IsWindowEnabled(hwnd))
                        throw new Exception("The timeout did not preserve protection");
                    for (int i = 0; i < 60 && cover.IsVisible; i++)
                        await Task.Delay(100);
                }
                var reading = WebGuardService.ReadBrowser(hwnd, "address");
                Console.WriteLine($"Source={title}, titleBlank={Win32.GetWindowTitle(hwnd).StartsWith("about:blank")}, " +
                    $"addressBlank={reading.Url == "about:blank"}, focused={reading.Focused}, " +
                    $"covered={cover.IsVisible}, enabled={Win32.IsWindowEnabled(hwnd)}");
                if (!reading.Success || reading.Url != "about:blank" || cover.IsVisible ||
                    !Win32.IsWindowEnabled(hwnd) || Win32.IsIconic(hwnd))
                    throw new Exception("Chrome did not return to an interactive blank page");
            }
            finally
            {
                if (!process.HasExited)
                {
                    WindowRecovery.RestoreInput(process.MainWindowHandle, WindowRecovery.WebInput);
                    WindowRecovery.RestoreTaskbarPreview(process.MainWindowHandle);
                    process.CloseMainWindow();
                    await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(8));
                }
            }
        }

        await TestFirstNavigationAsync(app, service, cover, rule, chrome, profile);
    }

    private static async Task TestFirstNavigationAsync(Application app, WebGuardService service,
        LockOverlayWindow cover, WebGuardRule rule, string chrome, string profile)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(50));
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var bodyRequested = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseNavigation = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var server = Task.Run(async () =>
        {
            while (!cancellation.IsCancellationRequested)
            {
                var client = await listener.AcceptTcpClientAsync(cancellation.Token);
                _ = ServeAsync(client);
            }
        });
        async Task ServeAsync(TcpClient client)
        {
            using (client)
            {
                try
                {
                    using var stream = client.GetStream();
                    using var request = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
                    string? line = await request.ReadLineAsync(cancellation.Token);
                    while (await request.ReadLineAsync(cancellation.Token) is { Length: > 0 }) { }
                    if (line?.Contains("aplk-loading", StringComparison.Ordinal) == true)
                    {
                        bodyRequested.TrySetResult();
                        await releaseNavigation.Task.WaitAsync(cancellation.Token);
                        await stream.WriteAsync(Encoding.ASCII.GetBytes(
                            "HTTP/1.1 302 Found\r\nLocation: /arrived\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"), cancellation.Token);
                    }
                    else
                    {
                        const string payload = "<title>Navigation committed</title>";
                        await stream.WriteAsync(Encoding.ASCII.GetBytes(
                            $"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {payload.Length}\r\nConnection: close\r\n\r\n{payload}"), cancellation.Token);
                    }
                }
                catch (Exception error) when (error is IOException or OperationCanceledException) { }
            }
        }
        try
        {
            foreach (bool closeOnCancel in new[] { true, false })
            {
                bodyRequested = new(TaskCreationOptions.RunContinuationsAsynchronously);
                releaseNavigation = new(TaskCreationOptions.RunContinuationsAsynchronously);
                var start = new ProcessStartInfo(chrome)
                {
                    UseShellExecute = false,
                    ArgumentList = { "--user-data-dir=" + profile + (closeOnCancel ? "-close" : "-direct"),
                        "--no-first-run", "--disable-background-networking", "--disable-background-mode",
                        "--force-renderer-accessibility", "--new-window" }
                };
                if (closeOnCancel)
                {
                    string siblingFile = Path.Combine(Path.GetDirectoryName(profile)!, "aplk-sibling.html");
                    File.WriteAllText(siblingFile, "<title>Safe sibling fixture</title>");
                    start.ArgumentList.Add(new Uri(siblingFile).AbsoluteUri);
                }
                start.ArgumentList.Add("about:blank");
                using var process = Process.Start(start) ?? throw new Exception("Chrome unavailable");
                try
                {
                    await WaitUntil(() =>
                    {
                        process.Refresh();
                        return process.MainWindowHandle != IntPtr.Zero;
                    }, "Blank Chrome test window was not created");
                    var hwnd = process.MainWindowHandle;
                    int initialCount = 0;
                    await WaitUntil(() =>
                    {
                        initialCount = WebGuardService.ReadBrowser(hwnd, "state").Count;
                        return initialCount >= (closeOnCancel ? 2 : 1);
                    }, "The expected test tab count was not reached");
                    if (!Win32.ForceForegroundWindow(hwnd))
                        throw new Exception("Could not focus the protected test tab");

                    rule.Pattern = "aplk-loading";
                    rule.Mode = closeOnCancel ? WebRuleMode.PrivacyLock : WebRuleMode.DirectIntercept;
                    rule.InterceptAction = closeOnCancel ? WebInterceptAction.CloseTab : WebInterceptAction.RedirectToUrl;
                    string url = $"http://127.0.0.1:{port}/aplk-loading";
                    if (!Win32.TypeUrlAndEnter(url, hwnd)) throw new Exception("Could not submit the test address");
                    await bodyRequested.Task.WaitAsync(TimeSpan.FromSeconds(5));
                    WebGuardService.Reading page = new();
                    await WaitUntil(() =>
                    {
                        page = WebGuardService.ReadBrowser(hwnd, "address");
                        return page.Success && page.Url.Contains("aplk-loading", StringComparison.Ordinal) &&
                            page.Selected != null;
                    }, "Chrome did not expose the first navigation before it committed");

                    var unlock = app.Windows.OfType<UnlockWindow>().Single();
                    if (closeOnCancel)
                    {
                        service.HandleMatchedWebPageOnUi(hwnd, rule, "Chrome", page.Url, page.Selected);
                        if (!unlock.IsVisible) throw new Exception("First navigation did not open password prompt");
                        releaseNavigation.TrySetResult();
                        await WaitUntil(() => Win32.GetWindowTitle(hwnd).StartsWith("Navigation committed", StringComparison.Ordinal),
                            "The original tab did not finish navigation under the prompt");
                        var cancel = (System.Windows.Controls.Button)unlock.FindName("CancelButton");
                        cancel.RaiseEvent(new RoutedEventArgs(System.Windows.Controls.Button.ClickEvent));
                    }
                    else
                    {
                        service.HandleDirectInterceptOnUi(hwnd, rule, "Chrome", page.Url, page.Selected);
                    }
                    await WaitUntil(() =>
                    {
                        if (unlock.IsVisible) throw new Exception("An unexpected password prompt opened during interception");
                        if (cover.IsVisible || !Win32.IsWindowEnabled(hwnd)) return false;
                        string current = WebGuardService.ReadBrowser(hwnd, "address").Url;
                        return current == "about:blank" ||
                            closeOnCancel && current.Contains("aplk-sibling.html", StringComparison.Ordinal);
                    }, closeOnCancel ? "Cancel did not close the original tab" : "Direct rule did not redirect during the first load");
                    int expectedCount = closeOnCancel ? initialCount - 1 : initialCount;
                    if (WebGuardService.ReadBrowser(hwnd, "state").Count != expectedCount)
                        throw new Exception("The interception changed an unexpected number of tabs");
                    Console.WriteLine(closeOnCancel ? "First navigation cancellation closed only the protected tab."
                        : "First navigation redirected while the original response was still pending, without a password prompt.");
                }
                finally
                {
                    releaseNavigation.TrySetResult();
                    if (!process.HasExited)
                    {
                        WindowRecovery.RestoreInput(process.MainWindowHandle, WindowRecovery.WebInput);
                        process.CloseMainWindow();
                        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(8));
                    }
                }
            }
        }
        finally
        {
            await cancellation.CancelAsync();
            try { await server; } catch (OperationCanceledException) { }
        }
    }

    private static async Task WaitUntil(Func<bool> condition, string error)
    {
        long deadline = Environment.TickCount64 + 10000;
        do
        {
            if (condition()) return;
            await Task.Delay(100);
        } while (Environment.TickCount64 < deadline);
        throw new Exception(error);
    }
}
