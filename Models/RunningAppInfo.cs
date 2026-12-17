using System.Windows.Media;
using AppPrivacyLock.Services;

namespace AppPrivacyLock.Models;

public class RunningAppInfo
{
    public string DisplayName { get; set; } = string.Empty;
    public string ProcessName { get; set; } = string.Empty;
    public string ExecutablePath { get; set; } = string.Empty;
    public string WindowTitle { get; set; } = string.Empty;
    public int ProcessId { get; set; }
    public IntPtr WindowHandle { get; set; }

    public ImageSource? AppIcon => AppIconService.GetAppIcon(ExecutablePath);

    public string InitialLetter =>
        string.IsNullOrWhiteSpace(DisplayName)
            ? (string.IsNullOrWhiteSpace(ProcessName) ? "A" : ProcessName[..1].ToUpperInvariant())
            : DisplayName.Trim()[..1].ToUpperInvariant();
}
