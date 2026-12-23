using System.Diagnostics;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using FrdpApp.Models;
using FrdpApp.Native;

namespace FrdpApp.Services;

/// <summary>
/// Launches Windows native mstsc.exe with optimized temporary .rdp display/performance settings.
/// Contains zero credentials (only local loopback endpoint and NLA/video/redirection preferences).
/// </summary>
public static class RdpLauncher
{
    /// <summary>
    /// Computes a deterministic per-host local loopback address (127.27.x.y) and port (23400-38399)
    /// so Windows Credential Manager (TERMSRV/&lt;ip&gt;), RDP certificate trust, and LocalDevices consent
    /// persist cleanly per remote host without cross-host collisions or random-port cache invalidation.
    /// </summary>
    public static (string BindAddr, int BindPort) ComputeDeterministicLoopback(HostConnectionInfo host)
    {
        string seed = !string.IsNullOrWhiteSpace(host.XtcpProxyName)
            ? host.XtcpProxyName.Trim().ToLowerInvariant()
            : (!string.IsNullOrWhiteSpace(host.Id) ? host.Id.Trim().ToLowerInvariant() : host.Name.Trim().ToLowerInvariant());

        if (string.IsNullOrEmpty(seed))
        {
            return ("127.27.1.1", 23400);
        }

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes("frdp-loopback-v1:" + seed));
        int octet2 = 1 + (hash[0] % 250); // 1..250
        int octet3 = 1 + (hash[1] % 250); // 1..250
        int port = 23400 + (BitConverter.ToUInt16(hash, 2) % 15000); // 23400..38399
        return ($"127.27.{octet2}.{octet3}", port);
    }

    public static Process? LaunchMstsc(
        string localEndpoint,
        string? username,
        string preset,
        bool redirectClipboard = true,
        bool redirectPrinters = true)
    {
        string cleanEndpoint = ValidateAndNormalizeLoopbackEndpoint(localEndpoint);

        string tmpDir = FrdpConstants.TempRdpDir;
        Directory.CreateDirectory(tmpDir);
        SweepStaleTempRdpFiles(tmpDir);

        string rdpFile = Path.Combine(tmpDir, $"session-{Guid.NewGuid():N}.rdp");

        // Extract host IP without port so we can match Windows Credential Manager's TERMSRV/<ip> entry.
        string hostOnly = ExtractHostPart(cleanEndpoint);
        string? savedUser = WindowsCredentialHelper.TryGetSavedRdpUsername(hostOnly)
            ?? WindowsCredentialHelper.TryGetSavedRdpUsername(cleanEndpoint);
        string? effectiveUser = !string.IsNullOrWhiteSpace(savedUser) ? savedUser : username?.Trim();

        string content = BuildRdpContent(cleanEndpoint, effectiveUser, preset, redirectClipboard, redirectPrinters);
        File.WriteAllText(rdpFile, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));

        string mstscPath = Path.Combine(Environment.SystemDirectory, "mstsc.exe");
        bool hasDirectExe = File.Exists(mstscPath);
        var proc = Process.Start(new ProcessStartInfo
        {
            FileName = hasDirectExe ? mstscPath : "mstsc.exe",
            Arguments = $"\"{rdpFile}\"",
            UseShellExecute = !hasDirectExe
        });

        // Clean up temp .rdp file asynchronously after mstsc has loaded it.
        _ = Task.Run(async () =>
        {
            await Task.Delay(TimeSpan.FromSeconds(15));
            try
            {
                if (File.Exists(rdpFile)) File.Delete(rdpFile);
            }
            catch { }
        });

        return proc;
    }

    internal static string BuildRdpContent(
        string localEndpoint,
        string? effectiveUser,
        string preset,
        bool redirectClipboard = true,
        bool redirectPrinters = true)
    {
        string cleanEndpoint = ValidateAndNormalizeLoopbackEndpoint(localEndpoint);
        string? safeUser = SanitizeSingleLineRdpValue(effectiveUser, "RDP 用户名");
        bool isLite = string.Equals(preset, "relay_lite", StringComparison.OrdinalIgnoreCase);

        var sb = new StringBuilder();
        sb.AppendLine($"full address:s:{cleanEndpoint}");
        // Allow mstsc to automatically reuse credentials saved in Windows Credential Manager (TERMSRV/<ip>).
        sb.AppendLine("prompt for credentials:i:0");
        sb.AppendLine("promptcredentialonce:i:1");
        sb.AppendLine("enablecredsspsupport:i:1");
        sb.AppendLine("authentication level:i:2");
        sb.AppendLine("negotiate security layer:i:1");
        sb.AppendLine("screen mode id:i:2");
        sb.AppendLine("smart sizing:i:1");
        sb.AppendLine("dynamic resolution:i:1");
        sb.AppendLine("use multimon:i:0");
        sb.AppendLine("compression:i:1");

        // Explicit local resource redirection: only enable Clipboard & Printers (when checked);
        // explicitly disable Smart Cards / Windows Hello for Business, WebAuthn, COM/POS/Location/Drives
        // so Windows does not enable them by default or warn about unused sensitive devices.
        sb.AppendLine($"redirectclipboard:i:{(redirectClipboard ? 1 : 0)}");
        sb.AppendLine($"redirectprinters:i:{(redirectPrinters ? 1 : 0)}");
        sb.AppendLine("redirectsmartcards:i:0");
        sb.AppendLine("redirectwebauthn:i:0");
        sb.AppendLine("redirectcomports:i:0");
        sb.AppendLine("redirectposdevices:i:0");
        sb.AppendLine("redirectlocation:i:0");
        sb.AppendLine("drivestoredirect:s:");

        if (!string.IsNullOrWhiteSpace(safeUser))
        {
            sb.AppendLine($"username:s:{safeUser}");
        }

        if (isLite)
        {
            // Low-bandwidth stcp relay preset: reduce chroma/animations while keeping crisp interactive control.
            sb.AppendLine("session bpp:i:16");
            sb.AppendLine("connection type:i:3");
            sb.AppendLine("audiomode:i:2");
            sb.AppendLine("disable wallpaper:i:1");
            sb.AppendLine("disable full window drag:i:1");
            sb.AppendLine("disable menu anims:i:1");
            sb.AppendLine("disable themes:i:1");
            sb.AppendLine("allow font smoothing:i:1");
            sb.AppendLine("allow desktop composition:i:0");
        }
        else
        {
            // P2P high-quality preset: 32-bit color, smooth fonts, audio redirection, LAN mode.
            sb.AppendLine("session bpp:i:32");
            sb.AppendLine("connection type:i:6");
            sb.AppendLine("audiomode:i:0");
            sb.AppendLine("disable wallpaper:i:0");
            sb.AppendLine("disable full window drag:i:0");
            sb.AppendLine("disable menu anims:i:0");
            sb.AppendLine("disable themes:i:0");
            sb.AppendLine("allow font smoothing:i:1");
            sb.AppendLine("allow desktop composition:i:1");
        }

        return sb.ToString();
    }

    private static void SweepStaleTempRdpFiles(string tmpDir)
    {
        try
        {
            DateTime cutoff = DateTime.UtcNow.AddMinutes(-5);
            foreach (string file in Directory.EnumerateFiles(tmpDir, "session-*.rdp"))
            {
                try
                {
                    if (File.GetLastWriteTimeUtc(file) < cutoff)
                    {
                        File.Delete(file);
                    }
                }
                catch { }
            }
        }
        catch { }
    }

    internal static string ValidateAndNormalizeLoopbackEndpoint(string localEndpoint)
    {
        if (string.IsNullOrWhiteSpace(localEndpoint))
        {
            throw new ArgumentException("本地回环连接地址不能为空。", nameof(localEndpoint));
        }
        string trimmed = localEndpoint.Trim();
        if (FrdpConstants.ContainsControlChar(trimmed))
        {
            throw new ArgumentException("本地回环连接地址包含非法控制字符。", nameof(localEndpoint));
        }
        if (!IPEndPoint.TryParse(trimmed, out IPEndPoint? ep) ||
            !IPAddress.IsLoopback(ep.Address) ||
            ep.Port < 1 || ep.Port > 65535)
        {
            throw new ArgumentException($"仅允许连接至合法本机回环地址，收到非法端点: {trimmed}", nameof(localEndpoint));
        }
        return ep.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
            ? $"[{ep.Address}]:{ep.Port}"
            : $"{ep.Address}:{ep.Port}";
    }

    internal static string? SanitizeSingleLineRdpValue(string? value, string fieldName)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        string trimmed = value.Trim();
        if (FrdpConstants.ContainsControlChar(trimmed))
        {
            throw new ArgumentException($"{fieldName}包含非法换行或控制字符，已阻止写入 .rdp 配置文件。");
        }
        return trimmed;
    }

    private static string ExtractHostPart(string endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint)) return string.Empty;
        string trimmed = endpoint.Trim();
        if (trimmed.StartsWith('['))
        {
            int closeBracket = trimmed.IndexOf(']');
            if (closeBracket > 1)
            {
                return trimmed[1..closeBracket];
            }
            return trimmed;
        }
        int lastColon = trimmed.LastIndexOf(':');
        if (lastColon > 0 && trimmed.IndexOf(':') == lastColon)
        {
            return trimmed[..lastColon];
        }
        return trimmed;
    }
}
