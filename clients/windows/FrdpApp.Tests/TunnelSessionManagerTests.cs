using FrdpApp.Models;
using FrdpApp.Services;
using Xunit;

namespace FrdpApp.Tests;

public sealed class TunnelSessionManagerTests
{
    private sealed class FakeVisitorEngine : IVisitorEngine
    {
        public readonly Dictionary<string, (Action<EngineEvent> OnEvent, Action<int> OnExited)> Running = new(StringComparer.OrdinalIgnoreCase);
        public readonly List<string> StoppedHosts = [];
        public readonly List<(string HostId, object Event)> TelemetrySent = [];

        public bool IsVisitorRunning => Running.Count > 0;
        public int ActiveVisitorCount => Running.Count;
        public bool IsVisitorRunningForHost(string hostId) => Running.ContainsKey(hostId);
        public IReadOnlyList<string> GetActiveVisitorHostIds() => Running.Keys.ToList();

        public Task StartVisitorAsync(string hostId, object visitorRequest, Action<EngineEvent> onEvent, Action<int> onExited, Func<bool>? shouldContinue = null)
        {
            if (shouldContinue is not null && !shouldContinue()) return Task.CompletedTask;
            Running[hostId] = (onEvent, onExited);
            return Task.CompletedTask;
        }

        public Task StopVisitorAsync(string hostId)
        {
            Running.Remove(hostId);
            StoppedHosts.Add(hostId);
            return Task.CompletedTask;
        }

        public void StopVisitor(string hostId, bool waitSynchronously = false)
        {
            Running.Remove(hostId);
            StoppedHosts.Add(hostId);
        }

        public Task StopAllVisitorsAsync()
        {
            StoppedHosts.AddRange(Running.Keys);
            Running.Clear();
            return Task.CompletedTask;
        }

        public void StopAllVisitors(bool waitSynchronously = false)
        {
            StoppedHosts.AddRange(Running.Keys);
            Running.Clear();
        }

        public void SendVisitorTelemetryEvent(string hostId, object telemetryEvent)
        {
            TelemetrySent.Add((hostId, telemetryEvent));
        }

        public void Emit(string hostId, EngineEvent ev)
        {
            if (Running.TryGetValue(hostId, out var handlers))
            {
                handlers.OnEvent(ev);
            }
        }
    }

    private static HostConnectionInfo MakeHost(string id, string name, string proxy) => new()
    {
        Id = id,
        Name = name,
        RelayAddr = "203.0.113.10",
        RelayPort = 7100,
        AuthToken = "tok-1234567890",
        SecretKey = "sk-1234567890",
        Protocol = "quic",
        XtcpProxyName = proxy,
        StcpProxyName = proxy + "-stcp",
        KeepTunnelOpen = true
    };

    private static TunnelSessionManager CreateManager(FakeVisitorEngine engine, List<string> launchedEndpoints)
    {
        var mgr = new TunnelSessionManager(
            engine,
            runOnUi: a => a(),
            resolvePreset: h => h.PreferredPreset,
            getPreferences: () => new TunnelLaunchPreferences(true, true, true));
        mgr.LaunchMstscFunc = (ep, _, _, _, _) =>
        {
            launchedEndpoints.Add(ep);
            return null;
        };
        return mgr;
    }

    [Fact]
    public async Task ConcurrentMultiHostSessions_RunAndDisconnectIndependently()
    {
        var engine = new FakeVisitorEngine();
        var launched = new List<string>();
        using var mgr = CreateManager(engine, launched);

        var hostA = MakeHost("host-a", "Office PC", "rdp-xtcp-office");
        var hostB = MakeHost("host-b", "Home PC", "rdp-xtcp-home");

        await mgr.StartSessionAsync(hostA, autoLaunchMstsc: false, forceRelay: false, telemetryPort: 0, telemetryUpload: false, tunDetected: false);
        await mgr.StartSessionAsync(hostB, autoLaunchMstsc: false, forceRelay: false, telemetryPort: 0, telemetryUpload: false, tunDetected: false);

        Assert.Equal(2, mgr.ActiveSessionCount);
        Assert.True(mgr.IsHostRunning("host-a"));
        Assert.True(mgr.IsHostRunning("host-b"));

        var sessA = mgr.GetSession("host-a")!;
        var sessB = mgr.GetSession("host-b")!;
        Assert.NotEqual(sessA.LoopbackKey, sessB.LoopbackKey);

        // Host A achieves P2P while Host B falls back to STCP relay independently.
        engine.Emit("host-a", new EngineEvent { Type = "state", State = "ready", Step = "visitor_ready", LocalAddr = sessA.LoopbackKey });
        engine.Emit("host-a", new EngineEvent { Type = "state", State = "p2p_xtcp", Step = "p2p_ready", RemoteAddr = "198.51.100.5:41234" });
        engine.Emit("host-b", new EngineEvent { Type = "state", State = "ready", Step = "visitor_ready", LocalAddr = sessB.LoopbackKey });
        engine.Emit("host-b", new EngineEvent { Type = "state", State = "relay_stcp", Step = "stcp_fallback", Message = "使用加密中转" });

        Assert.Equal("P2P 直连 · 低延迟", sessA.BadgeText);
        Assert.Equal("P2P", sessA.GetListIndicator().Label);
        Assert.Equal("加密中转 · 已加密", sessB.BadgeText);
        Assert.Equal("中转", sessB.GetListIndicator().Label);

        // Disconnecting Host A MUST NOT affect Host B.
        mgr.DisconnectHost("host-a");
        Assert.False(mgr.IsHostRunning("host-a"));
        Assert.True(mgr.IsHostRunning("host-b"));
        Assert.Equal(1, mgr.ActiveSessionCount);
        Assert.Equal("加密中转 · 已加密", sessB.BadgeText);

        mgr.DisconnectAll();
        Assert.Equal(0, mgr.ActiveSessionCount);
    }

    [Fact]
    public async Task BackgroundP2PWhileOnRelay_OffersOneClickUpgradeAndPromotesOnP2PActive()
    {
        var engine = new FakeVisitorEngine();
        var launched = new List<string>();
        using var mgr = CreateManager(engine, launched);

        var host = MakeHost("host-p2p", "Studio", "rdp-xtcp-studio");
        await mgr.StartSessionAsync(host, autoLaunchMstsc: false, forceRelay: false, telemetryPort: 0, telemetryUpload: false, tunDetected: false);
        var s = mgr.GetSession("host-p2p")!;

        engine.Emit("host-p2p", new EngineEvent { Type = "state", State = "ready", LocalAddr = s.LoopbackKey });
        engine.Emit("host-p2p", new EngineEvent { Type = "state", State = "relay_stcp" });
        Assert.True(s.HasFallenBackToRelay);

        // Background hole punch succeeds while user already connected via relay -> should NOT falsely claim upgraded in place.
        engine.Emit("host-p2p", new EngineEvent { Type = "state", State = "p2p_xtcp", Step = "p2p_ready", RemoteAddr = "203.0.113.88:52000" });
        Assert.True(s.P2PReadyInBackground);
        Assert.True(s.CanOneClickSwitchP2P);
        Assert.Equal("中转中 · 可切 P2P", s.BadgeText);

        // Confirmed active P2P data stream promotes cleanly to P2P 直连.
        engine.Emit("host-p2p", new EngineEvent { Type = "state", State = "p2p_xtcp", Step = "p2p_active", RemoteAddr = "203.0.113.88:52000" });
        Assert.False(s.P2PReadyInBackground);
        Assert.False(s.HasFallenBackToRelay);
        Assert.Equal("P2P 直连 · 低延迟", s.BadgeText);
    }

    [Fact]
    public async Task StaleSessionEvents_AreIgnoredAndErrorsRemainIsolatedPerHost()
    {
        var engine = new FakeVisitorEngine();
        using var mgr = CreateManager(engine, []);

        var hostA = MakeHost("host-a", "Host A", "rdp-xtcp-a");
        var hostB = MakeHost("host-b", "Host B", "rdp-xtcp-b");

        await mgr.StartSessionAsync(hostA, false, false, 0, false, false);
        long oldSessionId = mgr.GetSession("host-a")!.SessionId;

        engine.Emit("host-a", new EngineEvent { Type = "error", Level = "error", Message = "auth token rejected" });
        Assert.Equal("连接异常", mgr.GetSession("host-a")!.BadgeText);
        Assert.Null(mgr.GetSession("host-b"));

        mgr.DisconnectHost("host-a");
        // Late event from old session MUST be discarded.
        mgr.HandleVisitorEvent("host-a", oldSessionId, new EngineEvent { Type = "state", State = "p2p_xtcp", Step = "p2p_ready" });
        Assert.False(mgr.IsHostRunning("host-a"));
        Assert.Equal("未连接", mgr.GetSession("host-a")!.BadgeText);
    }

    [Fact]
    public async Task LoopbackCollisionBetweenDuplicateProxyNames_ReleasesOldSessionFirst()
    {
        var engine = new FakeVisitorEngine();
        using var mgr = CreateManager(engine, []);

        var dup1 = MakeHost("host-dup-1", "Dup 1", "rdp-xtcp-same");
        var dup2 = MakeHost("host-dup-2", "Dup 2", "rdp-xtcp-same");

        await mgr.StartSessionAsync(dup1, false, false, 0, false, false);
        Assert.True(mgr.IsHostRunning("host-dup-1"));

        await mgr.StartSessionAsync(dup2, false, false, 0, false, false);
        Assert.False(mgr.IsHostRunning("host-dup-1"));
        Assert.True(mgr.IsHostRunning("host-dup-2"));
        Assert.Contains("host-dup-1", engine.StoppedHosts);
    }
}
