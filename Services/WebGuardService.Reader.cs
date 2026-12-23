using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Windows.Automation;
using AppPrivacyLock.Native;

namespace AppPrivacyLock.Services;

public partial class WebGuardService
{
    internal const string ReaderArgument = "--browser-reader";
    internal sealed record TabInfo(string Name, bool Selected, double X, double Y, double Width, double Height);
    internal sealed record Reading(bool Success = false, string Url = "", bool Focused = false,
        int Count = -1, string? Selected = null, List<TabInfo>? Tabs = null, List<OpenBrowserTabInfo>? Pages = null);

    // One private, inherited stdin/stdout pair. No browser data on the command line,
    // network listener, shared memory or disk. All UIA objects stay in the reader.
    private static readonly object ReaderGate = new();
    private static Process? _reader;
    private static long _retryAfter;
    private static int _activeGuardCount;

    internal static void RegisterReaderClient() => Interlocked.Increment(ref _activeGuardCount);

    internal static void UnregisterReaderClient()
    {
        if (Interlocked.Decrement(ref _activeGuardCount) > 0) return;
        Interlocked.Exchange(ref _activeGuardCount, 0);
        if (Monitor.TryEnter(ReaderGate, 350))
        {
            try { CloseReader(forceKill: true); }
            finally { Monitor.Exit(ReaderGate); }
        }
    }

    internal static Reading SetAddressBarUrl(IntPtr hwnd, string targetUrl, string? expectedSelectedTab = null)
    {
        if (hwnd == IntPtr.Zero || string.IsNullOrWhiteSpace(targetUrl)) return new();
        string urlB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(targetUrl));
        string tabB64 = string.IsNullOrWhiteSpace(expectedSelectedTab)
            ? "-"
            : Convert.ToBase64String(Encoding.UTF8.GetBytes(expectedSelectedTab));
        return SendReaderCommand($"seturl {hwnd.ToInt64()} {urlB64} {tabB64}", timeoutSec: 3, waitForCooldown: true);
    }

    internal static Reading ReadBrowser(IntPtr hwnd, string operation, bool waitForCooldown = false) =>
        SendReaderCommand($"{operation} {hwnd.ToInt64()}", timeoutSec: operation == "picker" ? 9 : 3, waitForCooldown);

    private static Reading SendReaderCommand(string command, int timeoutSec, bool waitForCooldown)
    {
        lock (ReaderGate)
        {
            long remainingMs = _retryAfter - Environment.TickCount64;
            if (remainingMs > 0)
            {
                if (!waitForCooldown) return new();
                Thread.Sleep((int)Math.Min(remainingMs, 250));
            }
            try
            {
                if (_reader == null || _reader.HasExited)
                {
                    _reader?.Dispose();
                    string readerPath = Path.Combine(AppContext.BaseDirectory, "AppPrivacyLock-BrowserReader.exe");
                    if (!File.Exists(readerPath)) throw new FileNotFoundException("浏览器读取组件不存在", readerPath);
                    _reader = Process.Start(new ProcessStartInfo(readerPath, ReaderArgument)
                    {
                        UseShellExecute = false, CreateNoWindow = true,
                        RedirectStandardInput = true, RedirectStandardOutput = true,
                        StandardInputEncoding = new UTF8Encoding(false), StandardOutputEncoding = Encoding.UTF8
                    }) ?? throw new IOException();
                }
                _reader.StandardInput.WriteLine(command);
                _reader.StandardInput.Flush();
                string? line = _reader.StandardOutput.ReadLineAsync()
                    .WaitAsync(TimeSpan.FromSeconds(timeoutSec)).GetAwaiter().GetResult();
                return JsonSerializer.Deserialize<Reading>(line ?? throw new EndOfStreamException()) ?? new();
            }
            catch (Exception ex)
            {
                Diagnostics.Report("浏览器读取进程中断", ex);
                _retryAfter = Environment.TickCount64 + 150;
                CloseReader(forceKill: true);
                return new();
            }
        }
    }

    private static void CloseReader(bool forceKill = false)
    {
        var proc = _reader;
        _reader = null;
        if (proc == null) return;
        try { proc.StandardInput.Close(); } catch { }
        try
        {
            if (forceKill && !proc.HasExited && !proc.WaitForExit(120))
            {
                proc.Kill(entireProcessTree: false);
            }
        }
        catch { }
        try { proc.Dispose(); } catch { }
    }

    internal static int RunBrowserReader()
    {
        if (!Console.IsInputRedirected || !Console.IsOutputRedirected) return 2;
        // WPF starts in STA. Keep UI Automation on a single non-UI MTA thread.
        var worker = new Thread(ReaderLoop) { IsBackground = true, Name = "Browser UIA" };
        worker.SetApartmentState(ApartmentState.MTA);
        worker.Start();
        worker.Join();
        return 0;
    }

    private static void ReaderLoop()
    {
        try
        {
            using var input = new StreamReader(Console.OpenStandardInput(), Encoding.UTF8);
            using var output = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false)) { AutoFlush = true };
            using var deadline = new System.Threading.Timer(_ => Environment.Exit(3));
            while (input.ReadLine() is string line)
            {
                var parts = line.Split(' ');
                if (parts.Length < 2 || !long.TryParse(parts[1], out long value)) return;
                deadline.Change(parts[0] == "picker" ? 8000 : 2500, Timeout.Infinite);
                Reading result;
                try
                {
                    if (parts[0] == "seturl" && parts.Length == 4)
                    {
                        string targetUrl = Encoding.UTF8.GetString(Convert.FromBase64String(parts[2]));
                        string? expectedTab = parts[3] == "-"
                            ? null
                            : Encoding.UTF8.GetString(Convert.FromBase64String(parts[3]));
                        result = SetUrlInReader(new IntPtr(value), targetUrl, expectedTab);
                    }
                    else
                    {
                        result = InspectBrowser(new IntPtr(value), parts[0]);
                    }
                }
                catch (Exception) { result = new(); }
                output.WriteLine(JsonSerializer.Serialize(result));
                deadline.Change(Timeout.Infinite, Timeout.Infinite);
            }
        }
        catch (IOException) { } // Parent closed its end.
    }

    /// <summary>
    /// Breadth-first search of browser UI chrome that strictly skips ControlType.Document (web page DOM),
    /// BookmarkBarView, ExtensionsToolbarDesktop, SavedTabGroupBar and MultiContentsView so large web pages
    /// or bookmark bars never hang UIA or exhaust the node budget.
    /// </summary>
    internal static List<AutomationElement> FindChromeElementsSkippingDocument(
        AutomationElement root,
        Func<AutomationElement, bool> predicate,
        int maxResults,
        int maxNodesVisited = 1200,
        int maxDepth = 14)
    {
        var matches = new List<AutomationElement>();
        var walker = TreeWalker.ControlViewWalker;
        var queue = new Queue<(AutomationElement Elem, int Depth)>();
        queue.Enqueue((root, 0));
        int visited = 0;

        while (queue.Count > 0 && visited < maxNodesVisited && matches.Count < maxResults)
        {
            var (node, depth) = queue.Dequeue();
            visited++;

            if (depth > 0)
            {
                ControlType? ct = null;
                string cls = string.Empty;
                string autoId = string.Empty;
                try
                {
                    ct = node.Current.ControlType;
                    cls = node.Current.ClassName ?? string.Empty;
                    autoId = node.Current.AutomationId ?? string.Empty;
                }
                catch (ElementNotAvailableException) { continue; }
                catch { continue; }

                // Never descend into rendered web page content, bookmarks bar, or extension overflow containers
                if (ct == ControlType.Document ||
                    autoId.Equals("view_1025", StringComparison.OrdinalIgnoreCase) ||
                    cls.Equals("BookmarkBarView", StringComparison.OrdinalIgnoreCase) ||
                    cls.Equals("SavedTabGroupBar", StringComparison.OrdinalIgnoreCase) ||
                    cls.Equals("ExtensionsToolbarDesktop", StringComparison.OrdinalIgnoreCase) ||
                    cls.Equals("MultiContentsView", StringComparison.OrdinalIgnoreCase))
                    continue;

                try
                {
                    if (predicate(node))
                    {
                        matches.Add(node);
                        if (matches.Count >= maxResults)
                            break;
                    }
                }
                catch { }
            }

            if (depth >= maxDepth)
                continue;

            try
            {
                var child = walker.GetFirstChild(node);
                while (child != null)
                {
                    queue.Enqueue((child, depth + 1));
                    child = walker.GetNextSibling(child);
                }
            }
            catch { }
        }

        return matches;
    }

    private static List<AutomationElement> FindBrowserTabItems(AutomationElement root)
    {
        // Locate the single top-most TabStrip container (Chrome uses Pane with AutomationId="view_21"/ClassName="TabStrip";
        // Edge/Firefox use ControlType.Tab). Stop at 1 match so nested Tab containers are never double-counted.
        var tabContainers = FindChromeElementsSkippingDocument(
            root,
            e => e.Current.ControlType == ControlType.Tab ||
                 string.Equals(e.Current.AutomationId, "view_21", StringComparison.OrdinalIgnoreCase) ||
                 string.Equals(e.Current.ClassName, "TabStrip", StringComparison.OrdinalIgnoreCase),
            maxResults: 1,
            maxNodesVisited: 600,
            maxDepth: 12);

        var tabs = new List<AutomationElement>();
        var seenIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (var container in tabContainers)
        {
            try
            {
                var items = container.FindAll(
                    TreeScope.Descendants,
                    new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.TabItem));
                for (int i = 0; i < items.Count; i++)
                {
                    try
                    {
                        string id = string.Join(".", items[i].GetRuntimeId());
                        if (string.IsNullOrEmpty(id) || seenIds.Add(id))
                            tabs.Add(items[i]);
                    }
                    catch (ElementNotAvailableException) { }
                }
            }
            catch { }
        }

        if (tabs.Count > 0)
            return tabs;

        // Fallback: find TabItem directly inside browser chrome (skipping Document & Bookmarks)
        return FindChromeElementsSkippingDocument(
            root,
            e => e.Current.ControlType == ControlType.TabItem,
            maxResults: 120,
            maxNodesVisited: 1200,
            maxDepth: 14);
    }

    private static Reading SetUrlInReader(IntPtr hwnd, string targetUrl, string? expectedTab)
    {
        if (!Win32.IsStandardTopLevelWindow(hwnd) || !TryGetBrowserProcessName(hwnd, out var browser))
            return new();
        var root = AutomationElement.FromHandle(hwnd);
        if (root == null) return new();

        string? selectedId = null;
        if (expectedTab != null)
        {
            foreach (var item in FindBrowserTabItems(root))
            {
                try
                {
                    if (item.TryGetCurrentPattern(SelectionItemPattern.Pattern, out var pat) &&
                        pat is SelectionItemPattern sel && sel.Current.IsSelected)
                    {
                        selectedId = string.Join(".", item.GetRuntimeId());
                        break;
                    }
                }
                catch (ElementNotAvailableException) { }
            }
            if (selectedId != null && selectedId != expectedTab)
                return new(false, Selected: selectedId);
        }

        var address = FindAddressBarElement(root, browser);
        if (address == null ||
            !address.TryGetCurrentPattern(ValuePattern.Pattern, out var valObj) ||
            valObj is not ValuePattern vp ||
            vp.Current.IsReadOnly)
        {
            return new(false, Selected: selectedId);
        }

        address.SetFocus();
        vp.SetValue(targetUrl);
        return new(true, vp.Current.Value ?? targetUrl, address.Current.HasKeyboardFocus, Selected: selectedId);
    }

    private static Reading InspectBrowser(IntPtr hwnd, string operation)
    {
        if (operation == "picker") return new(true, Pages: EnumerateInReader());
        if (!Win32.IsStandardTopLevelWindow(hwnd) || !TryGetBrowserProcessName(hwnd, out var browser))
            return new();
        var root = AutomationElement.FromHandle(hwnd);
        if (root == null) return new();

        if (operation is "address" or "destination")
        {
            var address = FindAddressBarElement(root, browser);
            string? selectedId = null;
            if (operation == "address")
            {
                foreach (var item in FindBrowserTabItems(root))
                {
                    try
                    {
                        if (item.TryGetCurrentPattern(SelectionItemPattern.Pattern, out var pat) &&
                            pat is SelectionItemPattern sel && sel.Current.IsSelected)
                        {
                            selectedId = string.Join(".", item.GetRuntimeId());
                            break;
                        }
                    }
                    catch (ElementNotAvailableException) { }
                }
            }
            if (address != null && address.TryGetCurrentPattern(ValuePattern.Pattern, out var value) &&
                value is ValuePattern pattern)
                return new(true, pattern.Current.Value ?? "", address.Current.HasKeyboardFocus, Selected: selectedId);
            return new(true, Selected: selectedId);
        }

        if (operation is not ("state" or "tabs")) return new();
        var tabItems = FindBrowserTabItems(root);
        var tabs = new List<TabInfo>();
        string? selected = null;
        foreach (var item in tabItems)
        {
            try
            {
                bool active = item.TryGetCurrentPattern(SelectionItemPattern.Pattern, out var pattern) &&
                    pattern is SelectionItemPattern selection && selection.Current.IsSelected;
                if (active) selected = string.Join(".", item.GetRuntimeId());
                if (operation == "state" || item.Current.IsOffscreen) continue;
                var rect = item.Current.BoundingRectangle;
                if (!rect.IsEmpty && rect.Width >= 36 && rect.Height >= 14)
                    tabs.Add(new(item.Current.Name ?? "", active, rect.X, rect.Y, rect.Width, rect.Height));
            }
            catch (ElementNotAvailableException) { }
        }
        return new(true, Count: tabItems.Count, Selected: selected, Tabs: tabs);
    }
}
