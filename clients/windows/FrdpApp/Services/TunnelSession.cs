using FrdpApp.Models;

namespace FrdpApp.Services;

/// <summary>
/// Encapsulates all runtime tunnel, P2P prewarm, seamless P2P takeover, and tracked mstsc state
/// for a single remote host, enabling isolated concurrent multi-host sessions.
/// </summary>
public sealed class TunnelSession
{
    public const string DefaultIdleMessage = "点击下方按钮将自动建立安全加密隧道并启动 Windows 远程桌面。";

    public string HostId { get; }
    public HostConnectionInfo Host { get; set; }
    public long SessionId { get; set; }
    public string TelemetrySessionId { get; set; } = string.Empty;

    public string BindAddr { get; set; } = string.Empty;
    public int BindPort { get; set; }
    public string LoopbackKey => string.IsNullOrWhiteSpace(BindAddr) || BindPort <= 0
        ? string.Empty
        : $"{BindAddr}:{BindPort}";

    public bool IsRunning { get; set; }
    public string ActiveLocalEndpoint { get; set; } = string.Empty;
    public DateTime PrewarmStartedUtc { get; set; } = DateTime.MinValue;
    public DateTime LastManualMstscLaunchUtc { get; set; } = DateTime.MinValue;

    public bool AutoLaunchPending { get; set; }
    public bool MstscLaunchedForSession { get; set; }
    public bool PrewarmScheduled { get; set; }
    public bool StunRetryInProgress { get; set; }
    public bool HasFallenBackToRelay { get; set; }
    public bool P2PReadyInBackground { get; set; }
    public bool P2PSwitchInProgress { get; set; }
    public int P2PSwitchNewPid { get; set; }
    public string P2PBackgroundRemoteAddr { get; set; } = string.Empty;

    public bool ForceRelay { get; set; }
    public bool KeepTunnelOpen { get; set; } = true;
    public string EffectiveProtocol { get; set; } = string.Empty;
    public string WireProtocol { get; set; } = "v2";
    public bool TlsVerified { get; set; } = true;

    public string LiveLocalAddrText { get; set; } = "-";
    public string LiveRemoteAddrText { get; set; } = "-";
    public string LiveNatTypeText { get; set; } = "-";
    public string LiveTransportText { get; set; } = "-";
    public string BadgeText { get; set; } = "未连接";
    public string BadgeBgKey { get; set; } = "NeutralPillBg";
    public string BadgeFgKey { get; set; } = "TextSecondary";
    public string TunnelMessage { get; set; } = DefaultIdleMessage;
    public string SidebarStatusText { get; set; } = "主动连接：未连接";
    public string SidebarDotKey { get; set; } = "neutral";

    public int ActiveMstscCount { get; set; }
    public HashSet<int> TrackedMstscPids { get; } = [];

    internal CancellationTokenSource? PrewarmCts { get; set; }
    internal CancellationTokenSource? P2PSwitchCts { get; set; }
    internal CancellationTokenSource? AutoDisconnectCts { get; set; }

    public bool CanLaunchMstsc => IsRunning && !string.IsNullOrWhiteSpace(ActiveLocalEndpoint) && !P2PSwitchInProgress;
    public bool CanOneClickSwitchP2P => IsRunning && P2PReadyInBackground && !P2PSwitchInProgress;

    public TunnelSession(HostConnectionInfo host)
    {
        HostId = host.Id;
        Host = host.Clone();
    }

    public (string Label, string ColorHex) GetListIndicator()
    {
        if (!IsRunning) return (string.Empty, "#94A3B8");
        if (BadgeText.Contains("P2P", StringComparison.OrdinalIgnoreCase) && !BadgeText.Contains("探测"))
        {
            return ("P2P", "#059669");
        }
        if (BadgeText.Contains("中转", StringComparison.OrdinalIgnoreCase))
        {
            return ("中转", "#2563EB");
        }
        if (BadgeText.Contains("异常", StringComparison.OrdinalIgnoreCase))
        {
            return ("异常", "#DC2626");
        }
        return ("连接中", "#D97706");
    }

    internal void CancelPrewarm()
    {
        var cts = PrewarmCts;
        PrewarmCts = null;
        if (cts is null) return;
        try { cts.Cancel(); } catch { }
        try { cts.Dispose(); } catch { }
    }

    internal void CancelP2PSwitch()
    {
        var cts = P2PSwitchCts;
        P2PSwitchCts = null;
        if (cts is null) return;
        try { cts.Cancel(); } catch { }
        try { cts.Dispose(); } catch { }
    }

    internal void CancelAutoDisconnect()
    {
        var cts = AutoDisconnectCts;
        AutoDisconnectCts = null;
        if (cts is null) return;
        try { cts.Cancel(); } catch { }
        try { cts.Dispose(); } catch { }
    }

    internal void CancelAllTimers()
    {
        CancelPrewarm();
        CancelP2PSwitch();
        CancelAutoDisconnect();
    }

    public void ResetToStopped(string message)
    {
        CancelAllTimers();
        IsRunning = false;
        ActiveLocalEndpoint = string.Empty;
        TelemetrySessionId = string.Empty;
        PrewarmStartedUtc = DateTime.MinValue;
        AutoLaunchPending = false;
        MstscLaunchedForSession = false;
        PrewarmScheduled = false;
        StunRetryInProgress = false;
        HasFallenBackToRelay = false;
        P2PReadyInBackground = false;
        P2PSwitchInProgress = false;
        P2PSwitchNewPid = 0;
        P2PBackgroundRemoteAddr = string.Empty;
        ForceRelay = false;
        KeepTunnelOpen = true;
        EffectiveProtocol = string.Empty;
        WireProtocol = string.Empty;
        TlsVerified = false;
        LiveLocalAddrText = "-";
        LiveRemoteAddrText = "-";
        LiveNatTypeText = "-";
        LiveTransportText = "-";
        ActiveMstscCount = 0;
        TrackedMstscPids.Clear();
        BadgeText = "未连接";
        BadgeBgKey = "NeutralPillBg";
        BadgeFgKey = "TextSecondary";
        TunnelMessage = message;
        SidebarStatusText = "主动连接：未连接";
        SidebarDotKey = "neutral";
    }
}
