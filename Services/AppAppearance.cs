using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using AppPrivacyLock.Models;
using AppPrivacyLock.Native;
using Microsoft.Win32;

namespace AppPrivacyLock.Services;

internal static class AppAppearance
{
    private sealed record Palette(
        uint Canvas, uint Sidebar, uint Surface, uint Elevated, uint Input, uint Border, uint StrongBorder,
        uint Text, uint Secondary, uint Muted, uint Accent, uint AccentText, uint Selection);

    private static readonly Palette MistLight = new(0xF6F8FC, 0xEDF2F9, 0xFFFFFF, 0xE8EFFA, 0xF0F4FA,
        0xD7E0ED, 0xA1AFC4, 0x1A293B, 0x455971, 0x53657A, 0x2858B7, 0x2453AD, 0xE0EAFF);
    private static readonly Palette MistDark = new(0x303B4A, 0x354151, 0x3B4757, 0x465568, 0x303A48,
        0x576578, 0x8493A8, 0xF0F4FA, 0xD2DCEB, 0xB8C6D8, 0x2D58AC, 0xC2D4FF, 0x495C7A);
    private static readonly Palette StoneLight = new(0xF6F4EE, 0xECE9DF, 0xFFFCF5, 0xEEECE2, 0xF2EEE4,
        0xDAD5C8, 0xA7AC9B, 0x2B302A, 0x495344, 0x565E53, 0x365D4A, 0x355C49, 0xE1EBE0);
    private static readonly Palette StoneDark = new(0x3A3B35, 0x41433C, 0x44463F, 0x53574B, 0x383A33,
        0x66695D, 0x8D9383, 0xF2F0E6, 0xDADCCE, 0xC1C5B6, 0x3C644E, 0xBCE0C6, 0x4C6153);
    private static readonly Palette IrisLight = new(0xF7F3FA, 0xEAE1F2, 0xFFFBFF, 0xEDE5F4, 0xF2EAF7,
        0xDED2E7, 0xAC99BD, 0x31253E, 0x564564, 0x62536E, 0x684398, 0x67449B, 0xEDE2F8);
    private static readonly Palette IrisDark = new(0x3D3748, 0x463E53, 0x4C4359, 0x574C66, 0x40374D,
        0x685B77, 0x9988AD, 0xF8F1FC, 0xE2D6EA, 0xD3C6DB, 0x70499B, 0xE1CAFF, 0x5B4A70);

    internal static bool IsDark { get; private set; }

    internal static void Apply(AppConfig config)
    {
        IsDark = config.AppearanceMode switch
        {
            AppearanceMode.Light => false,
            AppearanceMode.Dark => true,
            _ => ReadSystemDarkMode()
        };
        var palette = (config.AppearanceSkin, IsDark) switch
        {
            (AppearanceSkin.Stone, false) => StoneLight,
            (AppearanceSkin.Stone, true) => StoneDark,
            (AppearanceSkin.Iris, false) => IrisLight,
            (AppearanceSkin.Iris, true) => IrisDark,
            (_, true) => MistDark,
            _ => MistLight
        };
        var app = System.Windows.Application.Current;
        var resources = app.Resources;
        void Set(string key, uint rgb)
        {
            var brush = new SolidColorBrush(System.Windows.Media.Color.FromRgb((byte)(rgb >> 16), (byte)(rgb >> 8), (byte)rgb));
            brush.Freeze();
            resources[key] = brush;
        }

        static uint ShiftRgb(uint rgb, int delta)
        {
            byte r = (byte)Math.Clamp((int)((rgb >> 16) & 0xFF) + delta, 0, 255);
            byte g = (byte)Math.Clamp((int)((rgb >> 8) & 0xFF) + delta, 0, 255);
            byte b = (byte)Math.Clamp((int)(rgb & 0xFF) + delta, 0, 255);
            return ((uint)r << 16) | ((uint)g << 8) | b;
        }

        Set("BgCanvas", palette.Canvas);
        Set("BgSidebar", palette.Sidebar);
        Set("BgSurface", palette.Surface);
        Set("BgSurfaceElevated", palette.Elevated);
        Set("BgInput", palette.Input);
        Set("BorderSubtle", palette.Border);
        Set("BorderStrong", palette.StrongBorder);
        Set("AccentPrimary", palette.Accent);
        Set("AccentHover", ShiftRgb(palette.Accent, IsDark ? 18 : -16));
        Set("AccentPressed", ShiftRgb(palette.Accent, IsDark ? -14 : -32));
        Set("AccentSoftBg", palette.Selection);
        Set("AccentText", palette.AccentText);
        Set("TextPrimary", palette.Text);
        Set("TextSecondary", palette.Secondary);
        Set("TextMuted", palette.Muted);
        Set("SuccessBg", IsDark ? 0x324D48u : 0xE0EFE7u);
        Set("SuccessBorder", IsDark ? 0x598979u : 0x92B7A1u);
        Set("SuccessFg", IsDark ? 0xA6DFC5u : 0x237251u);
        Set("WarnBg", IsDark ? 0x564D3Bu : 0xF8EDD7u);
        Set("WarnBorder", IsDark ? 0x8F7A4Du : 0xC7AB6Du);
        Set("WarnFg", IsDark ? 0xF3D79Cu : 0x805511u);
        Set("DangerBg", IsDark ? 0x59434Du : 0xFAE7EAu);
        Set("DangerFg", IsDark ? 0xFFC1C9u : 0xA52D49u);

        foreach (Window window in app.Windows)
            Win32.EnableDarkTitleBar(new WindowInteropHelper(window).Handle);
    }

    private static bool ReadSystemDarkMode()
    {
        try
        {
            using var appearance = Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            return appearance?.GetValue("AppsUseLightTheme") is 0;
        }
        catch (Exception error) when (error is System.Security.SecurityException or
            UnauthorizedAccessException or System.IO.IOException)
        {
            // The theme is optional. Use the light palette when Windows cannot report it.
            return false;
        }
    }
}
