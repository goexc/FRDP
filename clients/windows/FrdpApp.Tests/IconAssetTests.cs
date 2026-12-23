using System.Drawing;
using System.IO;
using System.Windows.Media.Imaging;
using FrdpApp.Services;
using Xunit;

namespace FrdpApp.Tests;

public class IconAssetTests
{
    private static string ResolveAppIconPath()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "clients", "windows", "FrdpApp", "Assets", "frdp.ico");
            if (File.Exists(candidate))
            {
                return candidate;
            }
            dir = dir.Parent;
        }
        throw new FileNotFoundException("Could not locate Assets/frdp.ico from test base directory.");
    }

    [Fact]
    public void AppIcon_LoadsInWinFormsTrayAndWpfDecoder()
    {
        var icoPath = ResolveAppIconPath();
        var raw = File.ReadAllBytes(icoPath);
        Assert.True(raw.Length > 1024);

        // Verify exact code path used by MainWindow.InitializeTrayIcon (System.Drawing.Icon)
        using (var ms = new MemoryStream(raw))
        using (var defaultIcon = new Icon(ms))
        {
            Assert.True(defaultIcon.Width >= 16);
            Assert.True(defaultIcon.Height >= 16);
            using var bmp = defaultIcon.ToBitmap();
            Assert.Equal(defaultIcon.Width, bmp.Width);
            Assert.Equal(defaultIcon.Height, bmp.Height);
        }

        using (var ms16 = new MemoryStream(raw))
        using (var tray16 = new Icon(ms16, 16, 16))
        {
            Assert.Equal(16, tray16.Width);
            Assert.Equal(16, tray16.Height);
            using var bmp16 = tray16.ToBitmap();
            Assert.Equal(16, bmp16.Width);
        }

        // Verify WPF IconBitmapDecoder exposes all multi-DPI frames including 16x16 and 256x256
        using (var msWpf = new MemoryStream(raw))
        {
            var decoder = new IconBitmapDecoder(msWpf, BitmapCreateOptions.PreservePixelFormat, BitmapCacheOption.OnLoad);
            Assert.Contains(decoder.Frames, f => f.PixelWidth == 16 && f.PixelHeight == 16);
            Assert.Contains(decoder.Frames, f => f.PixelWidth == 32 && f.PixelHeight == 32);
            Assert.Contains(decoder.Frames, f => f.PixelWidth == 256 && f.PixelHeight == 256);
        }
    }

    [Fact]
    public void AlertTrayIcon_GeneratesValid32PxBitmap()
    {
        using var alertIcon = TrayIconFactory.CreateRemoteControlledTrayIcon();
        Assert.Equal(32, alertIcon.Width);
        Assert.Equal(32, alertIcon.Height);
    }
}
