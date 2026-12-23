using FrdpApp.Models;
using FrdpApp.Services;
using Xunit;

namespace FrdpApp.Tests;

public sealed class RdpLauncherTests
{
    [Fact]
    public void ComputeDeterministicLoopback_IsStableAndDistinctPerHost()
    {
        var hostA = new HostConnectionInfo { Id = "a", XtcpProxyName = "rdp-xtcp-alpha" };
        var hostB = new HostConnectionInfo { Id = "b", XtcpProxyName = "rdp-xtcp-beta" };

        var epA1 = RdpLauncher.ComputeDeterministicLoopback(hostA);
        var epA2 = RdpLauncher.ComputeDeterministicLoopback(hostA);
        var epB = RdpLauncher.ComputeDeterministicLoopback(hostB);

        Assert.Equal(epA1, epA2);
        Assert.NotEqual(epA1, epB);
        Assert.StartsWith("127.27.", epA1.BindAddr);
        Assert.InRange(epA1.BindPort, 23400, 38399);
        Assert.StartsWith("127.27.", epB.BindAddr);
        Assert.InRange(epB.BindPort, 23400, 38399);
    }

    [Fact]
    public void BuildRdpContent_EnforcesSecurityHardeningAndPresets()
    {
        string hq = RdpLauncher.BuildRdpContent("127.27.5.10:25000", "Alice", "p2p_hq", redirectClipboard: true, redirectPrinters: false);
        Assert.Contains("full address:s:127.27.5.10:25000", hq);
        Assert.Contains("enablecredsspsupport:i:1", hq);
        Assert.Contains("authentication level:i:2", hq);
        Assert.Contains("redirectsmartcards:i:0", hq);
        Assert.Contains("redirectwebauthn:i:0", hq);
        Assert.Contains("drivestoredirect:s:", hq);
        Assert.Contains("redirectclipboard:i:1", hq);
        Assert.Contains("redirectprinters:i:0", hq);
        Assert.Contains("username:s:Alice", hq);
        Assert.Contains("session bpp:i:32", hq);
        Assert.Contains("connection type:i:6", hq);

        string lite = RdpLauncher.BuildRdpContent("127.27.5.10:25000", null, "relay_lite");
        Assert.Contains("session bpp:i:16", lite);
        Assert.Contains("connection type:i:3", lite);
        Assert.DoesNotContain("username:s:", lite);
    }

    [Theory]
    [InlineData("admin\r\ndrivestoredirect:s:*")]
    [InlineData("admin\nauthentication level:i:0")]
    [InlineData("admin\0evil")]
    public void BuildRdpContent_RejectsRdpOptionInjectionInUsername(string maliciousUser)
    {
        Assert.Throws<ArgumentException>(() =>
            RdpLauncher.BuildRdpContent("127.27.5.10:25000", maliciousUser, "p2p_hq"));
    }

    [Theory]
    [InlineData("192.168.1.10:3389")]
    [InlineData("8.8.8.8:3389")]
    [InlineData("0.0.0.0:3389")]
    [InlineData("127.0.0.1:0")]
    [InlineData("127.0.0.1:70000")]
    [InlineData("127.0.0.1:3389\r\ndrivestoredirect:s:*")]
    [InlineData("")]
    public void ValidateAndNormalizeLoopbackEndpoint_RejectsNonLoopbackOrMalformedEndpoints(string badEndpoint)
    {
        Assert.Throws<ArgumentException>(() => RdpLauncher.ValidateAndNormalizeLoopbackEndpoint(badEndpoint));
    }

    [Fact]
    public void ValidateAndNormalizeLoopbackEndpoint_AcceptsIPv4AndIPv6Loopback()
    {
        Assert.Equal("127.27.8.9:24567", RdpLauncher.ValidateAndNormalizeLoopbackEndpoint(" 127.27.8.9:24567 "));
        Assert.Equal("[::1]:24567", RdpLauncher.ValidateAndNormalizeLoopbackEndpoint("[::1]:24567"));
    }

    [Fact]
    public void HostConnectionInfo_ClonePreservesAllSecurityAndTelemetryFields()
    {
        var orig = new HostConnectionInfo
        {
            Id = "id-1",
            Name = "Design Studio",
            HostName = "STUDIO-PC",
            RelayAddr = "203.0.113.5",
            RelayPort = 7100,
            AuthToken = "tok-abc",
            Protocol = "tcp",
            WireProtocol = "v2",
            TlsCaCertPem = "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
            StunServer = "203.0.113.5:7101",
            XtcpProxyName = "rdp-xtcp-1",
            StcpProxyName = "rdp-stcp-1",
            SecretKey = "sk-xyz",
            RdpUsername = "studio",
            RdpPort = 3390,
            KeepTunnelOpen = false,
            FallbackTimeoutMs = 7500,
            PreferredPreset = "relay_lite",
            StcpBandwidthLimit = "8MB",
            TelemetryEnabled = true,
            TelemetryPort = 7103
        };

        var copy = orig.Clone();
        copy.Name = "Mutated";
        copy.TelemetryEnabled = false;
        copy.TelemetryPort = 9999;

        Assert.Equal("Design Studio", orig.Name);
        Assert.True(orig.TelemetryEnabled);
        Assert.Equal(7103, orig.TelemetryPort);
        Assert.Equal(orig.TlsCaCertPem, copy.TlsCaCertPem);
        Assert.Equal(orig.StcpBandwidthLimit, copy.StcpBandwidthLimit);
        Assert.Equal(orig.FallbackTimeoutMs, copy.FallbackTimeoutMs);
        Assert.Equal(orig.KeepTunnelOpen, copy.KeepTunnelOpen);
    }
}
