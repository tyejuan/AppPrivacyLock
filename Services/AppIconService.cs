using System.Collections.Concurrent;
using System.Drawing;
using System.IO;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace AppPrivacyLock.Services;

/// <summary>
/// 统一管理程序内置托盘图标以及目标应用 EXE 的真实图标提取与缓存。
/// </summary>
public static class AppIconService
{
    private static readonly ConcurrentDictionary<string, ImageSource?> ExeIconCache = new(StringComparer.OrdinalIgnoreCase);

    public static Icon LoadEmbeddedTrayIcon(bool active)
    {
        string resourcePath = active
            ? "pack://application:,,,/Assets/tray-active.ico"
            : "pack://application:,,,/Assets/tray-paused.ico";

        try
        {
            var streamInfo = System.Windows.Application.GetResourceStream(new Uri(resourcePath));
            if (streamInfo != null)
            {
                using var stream = streamInfo.Stream;
                using var temp = new Icon(stream);
                return (Icon)temp.Clone();
            }
        }
        catch
        {
            // Fallback below
        }

        return SystemIcons.Shield;
    }

    public static ImageSource? GetAppIcon(string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
            return null;

        return ExeIconCache.GetOrAdd(executablePath, path =>
        {
            try
            {
                if (!File.Exists(path))
                    return null;

                using var icon = Icon.ExtractAssociatedIcon(path);
                if (icon == null)
                    return null;

                var source = Imaging.CreateBitmapSourceFromHIcon(
                    icon.Handle,
                    Int32Rect.Empty,
                    BitmapSizeOptions.FromWidthAndHeight(32, 32));
                source.Freeze();
                return source;
            }
            catch
            {
                return null;
            }
        });
    }
}
