using System.IO;

namespace AppPrivacyLock.Services;

internal static class Diagnostics
{
    private static readonly object Gate = new();
    private static readonly bool Enabled = Environment.GetEnvironmentVariable("APPPRIVACYLOCK_DIAGNOSTICS") == "1";

    // Callers supply constant event labels only. Never record URLs, titles, secrets or exception messages.
    internal static void Report(string label, Exception? error = null)
    {
        if (!Enabled) return;
        ReportCritical(label, error);
    }

    internal static void ReportCritical(string label, Exception? error = null)
    {
        try
        {
            lock (Gate)
            {
                var directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "AppPrivacyLock");
                Directory.CreateDirectory(directory);
                var file = Path.Combine(directory, "diagnostics.log");
                if (File.Exists(file) && new FileInfo(file).Length > 524288) File.Move(file, file + ".old", true);
                File.AppendAllText(file, $"{DateTimeOffset.Now:O} {label} {error?.GetType().Name}{Environment.NewLine}");
            }
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        catch (System.Security.SecurityException) { }
    }
}
