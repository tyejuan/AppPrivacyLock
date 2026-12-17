using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace AppPrivacyLock.Services;

/// <summary>
/// 现代化暗色系统托盘右键菜单渲染器，保持与主界面一致的 Fluent 暗色质感。
/// </summary>
internal sealed class DarkTrayMenuRenderer : ToolStripProfessionalRenderer
{
    public DarkTrayMenuRenderer() : base(new DarkColorTable())
    {
        RoundedEdges = true;
    }

    protected override void OnRenderToolStripBackground(ToolStripRenderEventArgs e)
    {
        using var bg = new SolidBrush(Color.FromArgb(21, 28, 40));
        e.Graphics.FillRectangle(bg, e.AffectedBounds);
    }

    protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e)
    {
        var rect = new Rectangle(0, 0, e.AffectedBounds.Width - 1, e.AffectedBounds.Height - 1);
        using var pen = new Pen(Color.FromArgb(46, 59, 82), 1);
        e.Graphics.DrawRectangle(pen, rect);
    }

    protected override void OnRenderMenuItemBackground(ToolStripItemRenderEventArgs e)
    {
        var rect = new Rectangle(4, 2, e.Item.Width - 8, e.Item.Height - 4);
        if (e.Item.Selected && e.Item.Enabled)
        {
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            using var brush = new SolidBrush(Color.FromArgb(37, 52, 77));
            using var path = RoundedRect(rect, 6);
            e.Graphics.FillPath(brush, path);
        }
    }

    protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
    {
        if (!e.Item.Enabled)
        {
            e.TextColor = Color.FromArgb(100, 116, 139);
        }
        else if (e.Item.Tag as string == "danger")
        {
            e.TextColor = Color.FromArgb(248, 113, 113);
        }
        else
        {
            e.TextColor = Color.FromArgb(241, 245, 249);
        }
        base.OnRenderItemText(e);
    }

    protected override void OnRenderSeparator(ToolStripSeparatorRenderEventArgs e)
    {
        int y = e.Item.Height / 2;
        using var pen = new Pen(Color.FromArgb(38, 49, 68), 1);
        e.Graphics.DrawLine(pen, 10, y, e.Item.Width - 10, y);
    }

    private static GraphicsPath RoundedRect(Rectangle bounds, int radius)
    {
        int d = radius * 2;
        var path = new GraphicsPath();
        path.AddArc(bounds.X, bounds.Y, d, d, 180, 90);
        path.AddArc(bounds.Right - d, bounds.Y, d, d, 270, 90);
        path.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0, 90);
        path.AddArc(bounds.X, bounds.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }

    private sealed class DarkColorTable : ProfessionalColorTable
    {
        public override Color MenuBorder => Color.FromArgb(46, 59, 82);
        public override Color ToolStripDropDownBackground => Color.FromArgb(21, 28, 40);
        public override Color ImageMarginGradientBegin => Color.FromArgb(21, 28, 40);
        public override Color ImageMarginGradientMiddle => Color.FromArgb(21, 28, 40);
        public override Color ImageMarginGradientEnd => Color.FromArgb(21, 28, 40);
    }
}
