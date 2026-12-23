using System.IO;
using System.Text.Json;

namespace FrdpApp.Services;

/// <summary>
/// Shared constants, JSON serializer configurations, and pure utility helpers used across the WPF client.
/// </summary>
public static class FrdpConstants
{
    public const string DefaultStunServer = "stun.miwifi.com:3478";
    public const int DefaultRelayPort = 7100;
    public const int DefaultTelemetryPort = 7103;
    public const int DefaultFallbackTimeoutMs = 5000;

    public const int PrewarmP2PDelayMs = 4000;
    public const int StunRetryPrewarmDelayMs = 3500;
    public const int P2PSwitchTakeoverWaitMs = 25000;
    public const int AutoDisconnectGraceSeconds = 15;

    private static readonly HashSet<int> ReservedRelayPorts = [22, 80, 443, 1443, 3389, 8080, 8443, 8444];

    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public static readonly JsonSerializerOptions CompactJsonOptions = new()
    {
        WriteIndented = false,
        PropertyNameCaseInsensitive = true
    };

    public static string DefaultAppDataDir => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "FRDP");

    public static string LogsDir => Path.Combine(DefaultAppDataDir, "logs");

    public static string TempRdpDir => Path.Combine(DefaultAppDataDir, "tmp");

    public static (int Port1, int Port2) ComputeDefaultStunPorts(int bindPort)
    {
        if (bindPort < 1024 || bindPort > 65535) bindPort = DefaultRelayPort;
        int Pick(int start, params int[] exclude)
        {
            for (int p = start; p <= 65535; p++)
            {
                if (p >= 1024 && !ReservedRelayPorts.Contains(p) && !exclude.Contains(p)) return p;
            }
            for (int p = start - 1; p >= 1024; p--)
            {
                if (!ReservedRelayPorts.Contains(p) && !exclude.Contains(p)) return p;
            }
            return start;
        }
        int p1 = Pick(bindPort + 1, bindPort);
        int p2 = Pick(p1 + 1, bindPort, p1);
        return (p1, p2);
    }

    public static int ComputeDefaultTelemetryPort(int bindPort)
    {
        if (bindPort < 1024 || bindPort > 65535) bindPort = DefaultRelayPort;
        var (p1, p2) = ComputeDefaultStunPorts(bindPort);
        int start = Math.Max(bindPort + 3, p2 + 1);
        for (int p = start; p <= 65535; p++)
        {
            if (p >= 1024 && !ReservedRelayPorts.Contains(p) && p != bindPort && p != p1 && p != p2)
                return p;
        }
        for (int p = start - 1; p >= 1024; p--)
        {
            if (!ReservedRelayPorts.Contains(p) && p != bindPort && p != p1 && p != p2)
                return p;
        }
        return DefaultTelemetryPort;
    }

    public static bool IsStunOnRelayHost(string? relayAddr, string? stunServer, out int stunPort)
    {
        stunPort = 0;
        if (string.IsNullOrWhiteSpace(relayAddr) || string.IsNullOrWhiteSpace(stunServer)) return false;
        string trimmedRelay = relayAddr.Trim();
        string trimmedStun = stunServer.Trim();
        if (!trimmedStun.StartsWith(trimmedRelay + ":", StringComparison.OrdinalIgnoreCase)) return false;
        return int.TryParse(trimmedStun[(trimmedRelay.Length + 1)..], out stunPort) && stunPort is >= 1024 and <= 65535;
    }

    public static string MaskSecret(string? secret)
    {
        if (string.IsNullOrEmpty(secret)) return "(未设置)";
        if (secret.Length <= 10) return "******";
        return $"{secret[..6]}...{secret[^4..]}（已脱敏）";
    }

    public static bool ContainsControlChar(string? s)
    {
        if (string.IsNullOrEmpty(s)) return false;
        foreach (char c in s)
        {
            if (c < 0x20 || c == 0x7F) return true;
        }
        return false;
    }
}
