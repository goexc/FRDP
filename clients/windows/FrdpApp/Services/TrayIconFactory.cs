using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;

namespace FrdpApp.Services;

/// <summary>
/// Generates a high-contrast alert system tray icon for the "being remotely controlled" state
/// while keeping the Win32 HICON lifecycle leak-free.
/// </summary>
public static class TrayIconFactory
{
    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    /// <summary>
    /// Creates a crisp 32x32 warm orange-red alert tray icon clearly distinguishable from the
    /// default blue FRDP icon at 16x16–32x32 DPI on both light and dark Windows taskbars.
    /// </summary>
    public static Icon CreateRemoteControlledTrayIcon()
    {
        using var bmp = new Bitmap(32, 32, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.InterpolationMode = InterpolationMode.HighQualityBicubic;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
            g.Clear(Color.Transparent);

            // Warm vivid orange-red rounded tile (#EA580C -> #DC2626) with subtle crisp border
            using var bgPath = CreateRoundedRect(new RectangleF(1.5f, 1.5f, 29f, 29f), 7f);
            using (var bgBrush = new LinearGradientBrush(
                new PointF(0, 0),
                new PointF(32, 32),
                Color.FromArgb(255, 249, 115, 22), // #F97316
                Color.FromArgb(255, 220, 38, 38))) // #DC2626
            {
                g.FillPath(bgBrush, bgPath);
            }
            using (var borderPen = new Pen(Color.FromArgb(220, 255, 255, 255), 1.2f))
            {
                g.DrawPath(borderPen, bgPath);
            }

            // Crisp white monitor outline representing active remote display
            using var screenPath = CreateRoundedRect(new RectangleF(6.5f, 7.5f, 19f, 13f), 2.2f);
            using (var screenPen = new Pen(Color.White, 2.2f))
            {
                g.DrawPath(screenPen, screenPath);
            }
            using (var standPen = new Pen(Color.White, 2.2f) { StartCap = LineCap.Round, EndCap = LineCap.Round })
            {
                g.DrawLine(standPen, 16f, 20.8f, 16f, 24.5f);
                g.DrawLine(standPen, 11.5f, 24.8f, 20.5f, 24.8f);
            }

            // Center live control dot inside monitor
            using (var pulseBrush = new SolidBrush(Color.White))
            {
                g.FillEllipse(pulseBrush, 13.5f, 11.5f, 5f, 5f);
            }
        }

        IntPtr hIcon = bmp.GetHicon();
        try
        {
            using var wrapped = Icon.FromHandle(hIcon);
            return (Icon)wrapped.Clone();
        }
        finally
        {
            DestroyIcon(hIcon);
        }
    }

    private static GraphicsPath CreateRoundedRect(RectangleF bounds, float radius)
    {
        float d = radius * 2f;
        var path = new GraphicsPath();
        path.AddArc(bounds.X, bounds.Y, d, d, 180, 90);
        path.AddArc(bounds.Right - d, bounds.Y, d, d, 270, 90);
        path.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0, 90);
        path.AddArc(bounds.X, bounds.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }
}
