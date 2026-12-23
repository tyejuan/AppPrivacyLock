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

    internal static Reading ReadBrowser(IntPtr hwnd, string operation, bool waitForCooldown = false)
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
                _reader.StandardInput.WriteLine($"{operation} {hwnd.ToInt64()}");
                _reader.StandardInput.Flush();
                string? line = _reader.StandardOutput.ReadLineAsync()
                    .WaitAsync(TimeSpan.FromSeconds(operation == "picker" ? 9 : 3)).GetAwaiter().GetResult();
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
                if (parts.Length != 2 || !long.TryParse(parts[1], out long value)) return;
                deadline.Change(parts[0] == "picker" ? 8000 : 2500, Timeout.Infinite);
                Reading result;
                try { result = InspectBrowser(new IntPtr(value), parts[0]); }
                catch (Exception) { result = new(); }
                output.WriteLine(JsonSerializer.Serialize(result));
                deadline.Change(Timeout.Infinite, Timeout.Infinite);
            }
        }
        catch (IOException) { } // Parent closed its end.
    }

    /// <summary>
    /// Breadth-first search of browser UI chrome that strictly skips ControlType.Document (web page DOM),
    /// preventing massive web DOMs from hanging UI Automation and eliminating brittle hardcoded view_XXXX IDs.
    /// </summary>
    internal static List<AutomationElement> FindChromeElementsSkippingDocument(
        AutomationElement root,
        Func<AutomationElement, bool> predicate,
        int maxResults,
        int maxNodesVisited = 400,
        int maxDepth = 10)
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
                try { ct = node.Current.ControlType; }
                catch (ElementNotAvailableException) { continue; }
                catch { continue; }

                // Never descend into rendered web page content (thousands of DOM nodes!)
                if (ct == ControlType.Document)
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
        // Locate Tab container(s) in browser chrome while skipping web page Document trees
        var tabContainers = FindChromeElementsSkippingDocument(
            root,
            e => e.Current.ControlType == ControlType.Tab,
            maxResults: 4,
            maxNodesVisited: 450,
            maxDepth: 10);

        var tabs = new List<AutomationElement>();
        foreach (var container in tabContainers)
        {
            try
            {
                var items = container.FindAll(
                    TreeScope.Descendants,
                    new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.TabItem));
                for (int i = 0; i < items.Count; i++)
                    tabs.Add(items[i]);
            }
            catch { }
        }

        if (tabs.Count > 0)
            return tabs;

        // Fallback: find TabItem directly inside browser chrome (skipping Document)
        return FindChromeElementsSkippingDocument(
            root,
            e => e.Current.ControlType == ControlType.TabItem,
            maxResults: 120,
            maxNodesVisited: 600,
            maxDepth: 12);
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
