using System.Diagnostics;
using FrdpApp.Models;
using FrdpApp.Native;

namespace FrdpApp.Services;

public readonly record struct TunnelLaunchPreferences(
    bool RedirectClipboard,
    bool RedirectPrinters,
    bool AutoDisconnectOnMstscExit);

/// <summary>
/// Manages concurrent per-host visitor tunnel sessions, P2P prewarm, seamless P2P mstsc takeover,
/// and per-session auto-disconnect countdowns independently of WPF controls.
/// </summary>
public sealed class TunnelSessionManager : IDisposable
{
    private readonly IVisitorEngine _engine;
    private readonly Action<Action> _runOnUi;
    private readonly Func<HostConnectionInfo, string> _resolvePreset;
    private readonly Func<TunnelLaunchPreferences> _getPreferences;
    private readonly Dictionary<string, TunnelSession> _sessions = new(StringComparer.OrdinalIgnoreCase);
    private long _nextSessionId;
    private bool _disposed;

    // Injectable seams for unit tests (default to real Win32 / RdpLauncher implementations).
    internal Func<string, string?, string, bool, bool, Process?> LaunchMstscFunc { get; set; } = RdpLauncher.LaunchMstsc;
    internal Func<int, string, bool> HasEstablishedTcpToFunc { get; set; } = TcpConnectionHelper.HasEstablishedTcpTo;
    internal Func<int, bool> IsProcessAliveFunc { get; set; } = IsProcessAliveDefault;
    internal Func<int, bool> CloseMstscSafelyFunc { get; set; } = CloseMstscProcessSafelyDefault;
    internal int PrewarmP2PDelayMs { get; set; } = FrdpConstants.PrewarmP2PDelayMs;
    internal int StunRetryPrewarmDelayMs { get; set; } = FrdpConstants.StunRetryPrewarmDelayMs;
    internal int P2PSwitchTakeoverWaitMs { get; set; } = FrdpConstants.P2PSwitchTakeoverWaitMs;
    internal int AutoDisconnectGraceSeconds { get; set; } = FrdpConstants.AutoDisconnectGraceSeconds;

    public event Action<string>? SessionUpdated;
    public event Action? ActiveSessionsChanged;
    public event Action<string, string>? LogEmitted;

    public TunnelSessionManager(
        IVisitorEngine engine,
        Action<Action> runOnUi,
        Func<HostConnectionInfo, string> resolvePreset,
        Func<TunnelLaunchPreferences> getPreferences)
    {
        _engine = engine;
        _runOnUi = runOnUi;
        _resolvePreset = resolvePreset;
        _getPreferences = getPreferences;
    }

    public int ActiveSessionCount => _sessions.Values.Count(s => s.IsRunning);

    public IReadOnlyList<TunnelSession> GetActiveSessions() =>
        _sessions.Values.Where(s => s.IsRunning).ToList();

    public TunnelSession? GetSession(string? hostId)
    {
        if (string.IsNullOrWhiteSpace(hostId)) return null;
        return _sessions.TryGetValue(hostId, out var s) ? s : null;
    }

    public bool IsHostRunning(string? hostId) =>
        !string.IsNullOrWhiteSpace(hostId) &&
        _sessions.TryGetValue(hostId, out var s) &&
        s.IsRunning;

    public TunnelSession? GetPrimaryActiveSession()
    {
        TunnelSession? first = null;
        foreach (var s in _sessions.Values)
        {
            if (!s.IsRunning) continue;
            first ??= s;
            if (s.SidebarDotKey == "danger") return s;
        }
        return first;
    }

    public TunnelSession? FindLoopbackCollision(string hostId, string bindAddr, int bindPort)
    {
        string targetKey = $"{bindAddr}:{bindPort}";
        foreach (var s in _sessions.Values)
        {
            if (!s.IsRunning) continue;
            if (string.Equals(s.HostId, hostId, StringComparison.OrdinalIgnoreCase)) continue;
            if (string.Equals(s.LoopbackKey, targetKey, StringComparison.OrdinalIgnoreCase))
            {
                return s;
            }
        }
        return null;
    }

    public static string FormatLiveTransport(HostConnectionInfo? host, string effectiveProto, string wireProto, bool tlsVerified)
    {
        var parts = new List<string>();
        string prefProto = string.IsNullOrWhiteSpace(host?.Protocol) ? "quic" : host.Protocol.ToLowerInvariant();
        string actualProto = string.IsNullOrWhiteSpace(effectiveProto) ? prefProto : effectiveProto.ToLowerInvariant();
        if (prefProto == "quic" && actualProto == "tcp")
        {
            parts.Add("TCP (QUIC 自动回退)");
        }
        else
        {
            parts.Add(actualProto.ToUpperInvariant());
        }
        string actualWire = string.IsNullOrWhiteSpace(wireProto) ? "v2" : wireProto;
        parts.Add($"Wire {actualWire}");
        parts.Add(tlsVerified ? "TLS CA 强校验" : "TLS CA 待校验");
        return string.Join(" · ", parts);
    }

    public async Task StartSessionAsync(
        HostConnectionInfo host,
        bool autoLaunchMstsc,
        bool forceRelay,
        int telemetryPort,
        bool telemetryUpload,
        bool tunDetected)
    {
        if (_disposed) return;

        var (bindAddr, bindPort) = RdpLauncher.ComputeDeterministicLoopback(host);

        // If two distinct saved host records map to the exact same deterministic loopback (e.g. duplicate xtcpProxyName),
        // cleanly close the colliding tunnel before binding the new one.
        var colliding = FindLoopbackCollision(host.Id, bindAddr, bindPort);
        if (colliding is not null)
        {
            EmitLog("warn", $"「{host.Name}」与「{colliding.Host.Name}」复用同一回环端点 ({bindAddr}:{bindPort})，已自动断开旧会话以释放端口。");
            await DisconnectHostAsync(colliding.HostId, $"因回环端口冲突已让位于「{host.Name}」。");
        }

        if (!_sessions.TryGetValue(host.Id, out var session))
        {
            session = new TunnelSession(host);
            _sessions[host.Id] = session;
        }
        else
        {
            session.CancelAllTimers();
            session.Host = host.Clone();
        }

        long sessionId = Interlocked.Increment(ref _nextSessionId);
        session.SessionId = sessionId;
        session.IsRunning = true;
        session.BindAddr = bindAddr;
        session.BindPort = bindPort;
        session.AutoLaunchPending = autoLaunchMstsc;
        session.MstscLaunchedForSession = false;
        session.PrewarmScheduled = false;
        session.StunRetryInProgress = false;
        session.HasFallenBackToRelay = false;
        session.P2PReadyInBackground = false;
        session.P2PSwitchInProgress = false;
        session.P2PSwitchNewPid = 0;
        session.P2PBackgroundRemoteAddr = string.Empty;
        session.ForceRelay = forceRelay;
        session.KeepTunnelOpen = host.KeepTunnelOpen;
        session.EffectiveProtocol = string.IsNullOrWhiteSpace(host.Protocol) ? "quic" : host.Protocol.ToLowerInvariant();
        session.WireProtocol = "v2";
        session.TlsVerified = true;
        session.ActiveMstscCount = 0;
        session.TrackedMstscPids.Clear();
        session.ActiveLocalEndpoint = string.Empty;
        session.TelemetrySessionId = $"s-{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}-{Guid.NewGuid().ToString("N")[..4]}";
        session.PrewarmStartedUtc = DateTime.MinValue;

        session.BadgeText = "连接中...";
        session.BadgeBgKey = "BrandSoftBg";
        session.BadgeFgKey = "BrandPrimary";
        session.LiveLocalAddrText = "分配中...";
        session.LiveRemoteAddrText = "-";
        session.LiveNatTypeText = forceRelay ? "已跳过 (强制中转)" : "探测中...";
        session.LiveTransportText = FormatLiveTransport(session.Host, session.EffectiveProtocol, session.WireProtocol, session.TlsVerified);
        session.TunnelMessage = $"正在建立连向「{session.Host.Name}」的加密隧道...";
        session.SidebarStatusText = "主动连接：连接中";
        session.SidebarDotKey = "brand";

        NotifySessionAndActiveChanged(host.Id);

        string activePreset = _resolvePreset(session.Host);
        var req = new
        {
            host = session.Host,
            localBindAddr = bindAddr,
            localBindPort = bindPort,
            forceRelayOnly = forceRelay,
            sessionId = session.TelemetrySessionId,
            telemetryEnabled = telemetryUpload && telemetryPort > 0,
            telemetryPort,
            rdpPreset = activePreset,
            tunDetected
        };

        try
        {
            await _engine.StartVisitorAsync(
                host.Id,
                req,
                ev => _runOnUi(() => HandleVisitorEvent(host.Id, sessionId, ev)),
                exitCode => _runOnUi(() => HandleVisitorExited(host.Id, sessionId, exitCode)),
                shouldContinue: () => !_disposed && session.SessionId == sessionId);
        }
        catch (Exception ex)
        {
            EmitLog("error", $"启动「{host.Name}」远程连接异常: {ex.Message}");
            if (session.SessionId == sessionId)
            {
                session.ResetToStopped($"启动连接失败：{ex.Message}");
                NotifySessionAndActiveChanged(host.Id);
            }
        }
    }

    public void DisconnectHost(string hostId, string? reasonMessage = null)
    {
        if (!_sessions.TryGetValue(hostId, out var session)) return;
        session.SessionId = Interlocked.Increment(ref _nextSessionId);
        session.ResetToStopped(reasonMessage ?? "已断开远程隧道。");
        _engine.StopVisitor(hostId, waitSynchronously: false);
        NotifySessionAndActiveChanged(hostId);
    }

    public async Task DisconnectHostAsync(string hostId, string? reasonMessage = null)
    {
        if (_sessions.TryGetValue(hostId, out var session))
        {
            session.SessionId = Interlocked.Increment(ref _nextSessionId);
            session.ResetToStopped(reasonMessage ?? "已断开远程隧道。");
        }
        await _engine.StopVisitorAsync(hostId).ConfigureAwait(false);
        _runOnUi(() => NotifySessionAndActiveChanged(hostId));
    }

    public void DisconnectAll(string? reasonMessage = null)
    {
        string msg = reasonMessage ?? "已断开远程隧道。";
        var affectedIds = new List<string>();
        foreach (var session in _sessions.Values)
        {
            if (session.IsRunning)
            {
                session.SessionId = Interlocked.Increment(ref _nextSessionId);
                session.ResetToStopped(msg);
                affectedIds.Add(session.HostId);
            }
        }
        _engine.StopAllVisitors(waitSynchronously: false);
        foreach (string id in affectedIds)
        {
            SessionUpdated?.Invoke(id);
        }
        ActiveSessionsChanged?.Invoke();
    }

    public void RemoveHostState(string hostId, string? reasonMessage = null)
    {
        if (_sessions.TryGetValue(hostId, out var session) && session.IsRunning)
        {
            DisconnectHost(hostId, reasonMessage);
        }
        _sessions.Remove(hostId);
    }

    public void CancelAllAutoDisconnectTimers()
    {
        foreach (var session in _sessions.Values)
        {
            session.CancelAutoDisconnect();
        }
    }

    public void LaunchMstscNow(string hostId, bool bypassDebounce = false)
    {
        if (!_sessions.TryGetValue(hostId, out var session) || !session.IsRunning) return;
        if (!bypassDebounce && (DateTime.UtcNow - session.LastManualMstscLaunchUtc) < TimeSpan.FromMilliseconds(1200))
        {
            return;
        }
        session.LastManualMstscLaunchUtc = DateTime.UtcNow;
        LaunchMstscAndTrack(session, session.SessionId, isAutoLaunch: false);
    }

    internal void SendUiTelemetry(TunnelSession session, string eventName, string stage, bool? ok = null, long costMs = 0, string? reason = null, Dictionary<string, object?>? fields = null)
    {
        if (!session.IsRunning || string.IsNullOrWhiteSpace(session.TelemetrySessionId)) return;
        _engine.SendVisitorTelemetryEvent(session.HostId, new
        {
            role = "ui",
            sessionId = session.TelemetrySessionId,
            @event = eventName,
            stage,
            ok,
            costMs,
            reason,
            fields
        });
    }

    internal void HandleVisitorEvent(string hostId, long sessionId, EngineEvent ev)
    {
        if (!_sessions.TryGetValue(hostId, out var s) || s.SessionId != sessionId) return;

        if (ev.Type == "log" || ev.Type == "error")
        {
            EmitLog(string.IsNullOrWhiteSpace(ev.Level) ? "info" : ev.Level, $"[{s.Host.Name}] {ev.Message}");
        }
        if (ev.Type == "error")
        {
            s.CancelAutoDisconnect();
            s.TunnelMessage = "连接异常：" + ev.Message;
            s.BadgeText = "连接异常";
            s.BadgeBgKey = "DangerBg";
            s.BadgeFgKey = "DangerText";
            s.SidebarStatusText = "主动连接：连接异常";
            s.SidebarDotKey = "danger";
            NotifySessionAndActiveChanged(hostId);
            return;
        }
        if (ev.Type != "state") return;

        if (!string.IsNullOrWhiteSpace(ev.LocalAddr))
        {
            s.ActiveLocalEndpoint = ev.LocalAddr;
            s.LiveLocalAddrText = ev.LocalAddr;
        }
        if (!string.IsNullOrWhiteSpace(ev.RemoteAddr))
        {
            s.LiveRemoteAddrText = ev.RemoteAddr;
        }
        if (!string.IsNullOrWhiteSpace(ev.NatType))
        {
            s.LiveNatTypeText = ev.NatType;
        }
        if (!string.IsNullOrWhiteSpace(ev.Protocol) || !string.IsNullOrWhiteSpace(ev.WireProtocol) || ev.TlsVerified)
        {
            if (!string.IsNullOrWhiteSpace(ev.Protocol)) s.EffectiveProtocol = ev.Protocol;
            if (!string.IsNullOrWhiteSpace(ev.WireProtocol)) s.WireProtocol = ev.WireProtocol;
            if (ev.TlsVerified) s.TlsVerified = true;
            s.LiveTransportText = FormatLiveTransport(s.Host, s.EffectiveProtocol, s.WireProtocol, s.TlsVerified);
        }
        if (!string.IsNullOrWhiteSpace(ev.Message) && s.AutoDisconnectCts is null)
        {
            bool skipStunReloadReadyMsg = s.StunRetryInProgress
                && string.Equals(ev.State, "ready", StringComparison.OrdinalIgnoreCase)
                && string.Equals(ev.Step, "visitor_ready", StringComparison.OrdinalIgnoreCase);
            if (!skipStunReloadReadyMsg)
            {
                s.TunnelMessage = ev.Message;
            }
        }

        switch (ev.State)
        {
            case "connecting":
                s.StunRetryInProgress = false;
                if (string.Equals(ev.Step, "proto_fallback_tcp", StringComparison.OrdinalIgnoreCase))
                {
                    SetBadge(s, "TCP 回退重连中...", "WarningBg", "WarningText", "主动连接：TCP 回退", "warning");
                }
                else if (string.Equals(ev.Step, "control_reconnecting", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(ev.Step, "login_retry", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(ev.Step, "reconnecting", StringComparison.OrdinalIgnoreCase))
                {
                    s.CancelP2PSwitch();
                    s.P2PReadyInBackground = false;
                    s.P2PSwitchInProgress = false;
                    s.P2PSwitchNewPid = 0;
                    s.P2PBackgroundRemoteAddr = string.Empty;
                    s.LiveRemoteAddrText = "-";
                    SetBadge(s, "中转重连中...", "WarningBg", "WarningText", "主动连接：重连中", "warning");
                }
                else
                {
                    SetBadge(s, "连接中...", "BrandSoftBg", "BrandPrimary", "主动连接：连接中", "brand");
                }
                break;

            case "ready":
                if (string.Equals(ev.Step, "p2p_stun_retry", StringComparison.OrdinalIgnoreCase))
                {
                    s.StunRetryInProgress = true;
                    if (!s.HasFallenBackToRelay && !s.P2PReadyInBackground)
                    {
                        SetBadge(s, "STUN 重试中...", "BrandSoftBg", "BrandPrimary", "主动连接：P2P 重试", "brand");
                    }
                    if (s.AutoLaunchPending && !s.MstscLaunchedForSession)
                    {
                        ReschedulePrewarmLaunch(
                            s,
                            sessionId,
                            StunRetryPrewarmDelayMs,
                            $"首轮 STUN 探测偶发超时，正在立即重试连向「{s.Host.Name}」的 P2P 直连（最多再等 {StunRetryPrewarmDelayMs / 1000} 秒后自动打开桌面）...");
                    }
                    break;
                }
                if (string.Equals(ev.Step, "p2p_attempt_failed", StringComparison.OrdinalIgnoreCase))
                {
                    s.StunRetryInProgress = false;
                    if (s.AutoLaunchPending && !s.MstscLaunchedForSession)
                    {
                        long waitedMs = s.PrewarmStartedUtc != DateTime.MinValue ? (long)(DateTime.UtcNow - s.PrewarmStartedUtc).TotalMilliseconds : 0;
                        SendUiTelemetry(s, "ui_prewarm", "early_cancel_failed", ok: false, costMs: waitedMs, reason: "p2p_attempt_failed");
                        s.CancelPrewarm();
                        LaunchMstscOnce(s, sessionId);
                    }
                    break;
                }
                if (!s.StunRetryInProgress && !s.HasFallenBackToRelay && !s.P2PReadyInBackground)
                {
                    SetBadge(s,
                        s.ForceRelay ? "中转就绪" : "P2P 探测中...",
                        "BrandSoftBg",
                        "BrandPrimary",
                        s.ForceRelay ? "主动连接：中转就绪" : "主动连接：P2P 探测",
                        "brand");
                }
                if (s.AutoLaunchPending && !s.MstscLaunchedForSession && !s.PrewarmScheduled)
                {
                    s.PrewarmScheduled = true;
                    SchedulePrewarmLaunch(s, sessionId);
                }
                break;

            case "p2p_xtcp":
                s.StunRetryInProgress = false;
                s.CancelPrewarm();

                if (string.Equals(ev.Step, "p2p_active", StringComparison.OrdinalIgnoreCase))
                {
                    if (!string.IsNullOrWhiteSpace(ev.RemoteAddr))
                    {
                        s.P2PBackgroundRemoteAddr = ev.RemoteAddr;
                        s.LiveRemoteAddrText = ev.RemoteAddr;
                    }
                    if (s.P2PSwitchInProgress)
                    {
                        if (s.AutoDisconnectCts is null)
                        {
                            s.TunnelMessage = $"新桌面已通过 P2P 直连 ({ev.RemoteAddr}) 建流，等待会话接管完成后将自动关闭旧中转窗口...";
                        }
                        break;
                    }
                    bool wasRelayOrPendingSwitch = s.HasFallenBackToRelay || s.P2PReadyInBackground;
                    s.HasFallenBackToRelay = false;
                    s.P2PReadyInBackground = false;
                    SetBadge(s, "P2P 直连 · 低延迟", "SuccessBg", "SuccessText", "主动连接：P2P 直连", "success");
                    if (s.AutoDisconnectCts is null && wasRelayOrPendingSwitch)
                    {
                        s.TunnelMessage = $"当前远程桌面会话已自动通过 P2P 直连 ({ev.RemoteAddr}) 传输，低延迟运行中。";
                    }
                    break;
                }

                bool existingRelaySessionOpen = s.HasFallenBackToRelay && (s.ActiveMstscCount > 0 || !s.MstscLaunchedForSession);
                if (existingRelaySessionOpen)
                {
                    s.P2PReadyInBackground = true;
                    s.P2PBackgroundRemoteAddr = ev.RemoteAddr;
                    SetBadge(s, "中转中 · 可切 P2P", "WarningBg", "WarningText", "主动连接：可切 P2P", "warning");
                    if (s.AutoDisconnectCts is null)
                    {
                        s.TunnelMessage = $"后台 P2P 打洞已成功 ({ev.RemoteAddr})；当前已打开的桌面仍沿用原加密中转，点击「立即切换 P2P（保留桌面）」即可无缝接管并自动关闭旧窗口。";
                    }
                }
                else
                {
                    s.HasFallenBackToRelay = false;
                    s.P2PReadyInBackground = false;
                    SetBadge(s, "P2P 直连 · 低延迟", "SuccessBg", "SuccessText", "主动连接：P2P 直连", "success");
                    if (s.AutoLaunchPending && !s.MstscLaunchedForSession)
                    {
                        long waitedMs = s.PrewarmStartedUtc != DateTime.MinValue ? (long)(DateTime.UtcNow - s.PrewarmStartedUtc).TotalMilliseconds : 0;
                        SendUiTelemetry(s, "ui_prewarm", "p2p_ready_launch", ok: true, costMs: waitedMs, reason: "p2p_ready");
                        LaunchMstscOnce(s, sessionId);
                    }
                }
                break;

            case "p2p_lost":
                s.StunRetryInProgress = false;
                s.P2PReadyInBackground = false;
                s.P2PBackgroundRemoteAddr = string.Empty;
                s.LiveRemoteAddrText = "-";
                if (s.HasFallenBackToRelay)
                {
                    SetBadge(s, "加密中转 · 已加密", "WarningBg", "WarningText", "主动连接：加密中转", "warning");
                }
                else
                {
                    SetBadge(s, "P2P 重探中...", "WarningBg", "WarningText", "主动连接：P2P 重探", "warning");
                }
                break;

            case "relay_stcp":
                s.StunRetryInProgress = false;
                s.CancelP2PSwitch();
                s.HasFallenBackToRelay = true;
                s.P2PReadyInBackground = false;
                s.P2PSwitchInProgress = false;
                s.P2PSwitchNewPid = 0;
                s.P2PBackgroundRemoteAddr = string.Empty;
                s.LiveRemoteAddrText = "-";
                SetBadge(s, "加密中转 · 已加密", "WarningBg", "WarningText", "主动连接：加密中转", "warning");
                break;

            case "stopped":
                s.ResetToStopped("远程隧道已关闭。");
                break;
        }

        NotifySessionAndActiveChanged(hostId);
    }

    internal void HandleVisitorExited(string hostId, long sessionId, int exitCode)
    {
        if (!_sessions.TryGetValue(hostId, out var s) || s.SessionId != sessionId) return;
        if (!_engine.IsVisitorRunningForHost(hostId))
        {
            s.ResetToStopped(exitCode == 0 ? "远程隧道已关闭。" : $"连接中断 (ExitCode={exitCode})，可在「运行日志」查看详情。");
            NotifySessionAndActiveChanged(hostId);
        }
    }

    private void SchedulePrewarmLaunch(TunnelSession s, long sessionId)
    {
        bool shouldPrewarmP2P = !s.ForceRelay && s.KeepTunnelOpen;
        int delayMs = shouldPrewarmP2P ? PrewarmP2PDelayMs : 150;
        string? statusMsg = shouldPrewarmP2P
            ? $"隧道已就绪，正在优先探测连向「{s.Host.Name}」的 P2P 直连（最多等待 {PrewarmP2PDelayMs / 1000} 秒后自动打开桌面）..."
            : null;
        ReschedulePrewarmLaunch(s, sessionId, delayMs, statusMsg);
    }

    private void ReschedulePrewarmLaunch(TunnelSession s, long sessionId, int delayMs, string? statusMessage)
    {
        s.CancelPrewarm();
        s.PrewarmCts = new CancellationTokenSource();
        var ct = s.PrewarmCts.Token;

        if (s.PrewarmStartedUtc == DateTime.MinValue)
        {
            s.PrewarmStartedUtc = DateTime.UtcNow;
        }
        if (!string.IsNullOrWhiteSpace(statusMessage) && s.AutoDisconnectCts is null)
        {
            s.TunnelMessage = statusMessage;
        }

        string hostId = s.HostId;
        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(delayMs, ct).ConfigureAwait(false);
                _runOnUi(() =>
                {
                    if (_sessions.TryGetValue(hostId, out var curr) && curr.SessionId == sessionId)
                    {
                        long waitedMs = curr.PrewarmStartedUtc != DateTime.MinValue
                            ? (long)(DateTime.UtcNow - curr.PrewarmStartedUtc).TotalMilliseconds
                            : delayMs;
                        SendUiTelemetry(curr, "ui_prewarm", "timeout_launch", ok: false, costMs: waitedMs, reason: $"delay_{delayMs}ms");
                        LaunchMstscOnce(curr, sessionId);
                    }
                });
            }
            catch (TaskCanceledException) { }
        }, ct);
    }

    private void LaunchMstscOnce(TunnelSession s, long sessionId)
    {
        if (s.SessionId != sessionId || s.MstscLaunchedForSession) return;
        s.MstscLaunchedForSession = true;
        s.AutoLaunchPending = false;
        LaunchMstscAndTrack(s, sessionId, isAutoLaunch: true);
    }

    private void LaunchMstscAndTrack(TunnelSession s, long sessionId, bool isAutoLaunch)
    {
        if (s.SessionId != sessionId || string.IsNullOrWhiteSpace(s.ActiveLocalEndpoint)) return;

        s.CancelPrewarm();
        s.CancelAutoDisconnect();
        s.MstscLaunchedForSession = true;
        s.AutoLaunchPending = false;

        bool isOneClickP2PSwitch = !isAutoLaunch && s.P2PReadyInBackground && !s.P2PSwitchInProgress;
        List<int> oldRelayPids = isOneClickP2PSwitch ? s.TrackedMstscPids.ToList() : [];
        string switchTargetRemote = s.P2PBackgroundRemoteAddr;

        string preset = _resolvePreset(s.Host);
        var prefs = _getPreferences();
        Process? proc;
        try
        {
            proc = LaunchMstscFunc(s.ActiveLocalEndpoint, s.Host.RdpUsername, preset, prefs.RedirectClipboard, prefs.RedirectPrinters);
        }
        catch (Exception ex)
        {
            EmitLog("error", $"[{s.Host.Name}] 唤起 mstsc.exe 失败: {ex.Message}");
            s.TunnelMessage = "唤起 Windows 远程桌面失败：" + ex.Message;
            SessionUpdated?.Invoke(s.HostId);
            return;
        }

        int? launchedPid = null;
        if (proc is not null)
        {
            try
            {
                launchedPid = proc.Id;
                s.TrackedMstscPids.Add(proc.Id);
            }
            catch { }
            s.ActiveMstscCount++;
            int pidForWait = launchedPid ?? 0;
            string hostId = s.HostId;
            _ = Task.Run(async () =>
            {
                try { await proc.WaitForExitAsync().ConfigureAwait(false); }
                catch { }
                finally { try { proc.Dispose(); } catch { } }

                _runOnUi(() => HandleTrackedMstscExited(hostId, sessionId, pidForWait));
            });
        }

        if (isOneClickP2PSwitch && oldRelayPids.Count > 0 && launchedPid is int newPid && newPid > 0)
        {
            s.P2PReadyInBackground = false;
            s.P2PSwitchInProgress = true;
            s.P2PSwitchNewPid = newPid;
            SetBadge(s, "正在切换 P2P...", "BrandSoftBg", "BrandPrimary", "主动连接：切换 P2P", "brand");
            s.TunnelMessage = $"正在通过 P2P 直连 ({switchTargetRemote}) 打开新桌面接管当前会话，接管成功后将自动关闭旧中转窗口...";
            EmitLog("info", $"[{s.Host.Name}] 开始一键切换至 P2P 直连 ({switchTargetRemote})：新 mstsc PID={newPid}，待自动清理旧中转窗口 PID=[{string.Join(", ", oldRelayPids)}]");
            SendUiTelemetry(s, "ui_mstsc_launch", "p2p_switch_start", ok: true, fields: new Dictionary<string, object?>
            {
                ["preset"] = preset,
                ["isAutoLaunch"] = isAutoLaunch,
                ["isOneClickP2PSwitch"] = true,
                ["oldRelayCount"] = oldRelayPids.Count
            });
            NotifySessionAndActiveChanged(s.HostId);
            StartP2PSwitchTakeoverMonitor(s, sessionId, newPid, oldRelayPids, s.ActiveLocalEndpoint, switchTargetRemote);
            return;
        }

        if (s.P2PReadyInBackground)
        {
            s.HasFallenBackToRelay = false;
            s.P2PReadyInBackground = false;
            SetBadge(s, "P2P 直连 · 低延迟", "SuccessBg", "SuccessText", "主动连接：P2P 直连", "success");
            s.TunnelMessage = $"已通过新会话切换至 P2P 直连 ({switchTargetRemote}) 并打开远程桌面。";
        }
        else if (!isAutoLaunch)
        {
            s.TunnelMessage = $"已再次打开连向「{s.Host.Name}」的远程桌面。";
        }

        EmitLog("info", isAutoLaunch
            ? $"[{s.Host.Name}] 隧道已就绪，已自动打开原生 mstsc.exe -> {s.ActiveLocalEndpoint}（预设：{preset}）"
            : $"[{s.Host.Name}] 已唤起原生 mstsc.exe -> {s.ActiveLocalEndpoint}（预设：{preset}）");
        SendUiTelemetry(s, "ui_mstsc_launch", isAutoLaunch ? "auto" : "manual", ok: true, fields: new Dictionary<string, object?>
        {
            ["preset"] = preset,
            ["isAutoLaunch"] = isAutoLaunch,
            ["hasFallenBackToRelay"] = s.HasFallenBackToRelay
        });
        NotifySessionAndActiveChanged(s.HostId);
    }

    private void StartP2PSwitchTakeoverMonitor(
        TunnelSession s,
        long sessionId,
        int newPid,
        List<int> oldRelayPids,
        string localEndpoint,
        string targetRemote)
    {
        s.CancelP2PSwitch();
        var cts = new CancellationTokenSource();
        s.P2PSwitchCts = cts;
        var ct = cts.Token;
        string hostId = s.HostId;

        _ = Task.Run(async () =>
        {
            var remainingOld = new List<int>(oldRelayPids);
            var sw = Stopwatch.StartNew();
            DateTime? newEstablishedSince = null;
            int closedCount = 0;

            try
            {
                while (!ct.IsCancellationRequested && sw.ElapsedMilliseconds < P2PSwitchTakeoverWaitMs)
                {
                    await Task.Delay(350, ct).ConfigureAwait(false);

                    if (!IsProcessAliveFunc(newPid))
                    {
                        long abortMs = sw.ElapsedMilliseconds;
                        _runOnUi(() => OnP2PSwitchAborted(hostId, sessionId, newPid, targetRemote, timedOut: false, elapsedMs: abortMs));
                        return;
                    }

                    bool newEstab = HasEstablishedTcpToFunc(newPid, localEndpoint);
                    if (newEstab) newEstablishedSince ??= DateTime.UtcNow;
                    else newEstablishedSince = null;

                    if (newEstab && newEstablishedSince.HasValue && (DateTime.UtcNow - newEstablishedSince.Value).TotalMilliseconds >= 500)
                    {
                        for (int i = remainingOld.Count - 1; i >= 0; i--)
                        {
                            int oldPid = remainingOld[i];
                            if (!IsProcessAliveFunc(oldPid))
                            {
                                remainingOld.RemoveAt(i);
                                continue;
                            }
                            if (!HasEstablishedTcpToFunc(oldPid, localEndpoint))
                            {
                                if (CloseMstscSafelyFunc(oldPid))
                                {
                                    closedCount++;
                                }
                                remainingOld.RemoveAt(i);
                            }
                        }

                        if (remainingOld.Count == 0)
                        {
                            int totalClosed = closedCount;
                            long doneMs = sw.ElapsedMilliseconds;
                            _runOnUi(() => OnP2PSwitchCompleted(hostId, sessionId, newPid, targetRemote, totalClosed, oldWindowsRemaining: false, elapsedMs: doneMs));
                            return;
                        }
                    }
                }

                if (ct.IsCancellationRequested) return;

                bool finalNewEstab = IsProcessAliveFunc(newPid) && HasEstablishedTcpToFunc(newPid, localEndpoint);
                int finalClosed = closedCount;
                long finalMs = sw.ElapsedMilliseconds;
                _runOnUi(() =>
                {
                    if (finalNewEstab)
                    {
                        OnP2PSwitchCompleted(hostId, sessionId, newPid, targetRemote, finalClosed, oldWindowsRemaining: remainingOld.Count > 0, elapsedMs: finalMs);
                    }
                    else
                    {
                        OnP2PSwitchAborted(hostId, sessionId, newPid, targetRemote, timedOut: true, elapsedMs: finalMs);
                    }
                });
            }
            catch (TaskCanceledException) { }
            catch { }
        }, ct);
    }

    private void OnP2PSwitchCompleted(string hostId, long sessionId, int newPid, string targetRemote, int closedCount, bool oldWindowsRemaining, long elapsedMs = 0)
    {
        if (!_sessions.TryGetValue(hostId, out var s) || s.SessionId != sessionId || !s.P2PSwitchInProgress || s.P2PSwitchNewPid != newPid)
            return;

        s.CancelP2PSwitch();
        s.P2PSwitchInProgress = false;
        s.P2PSwitchNewPid = 0;
        s.HasFallenBackToRelay = false;
        s.P2PReadyInBackground = false;
        SetBadge(s, "P2P 直连 · 低延迟", "SuccessBg", "SuccessText", "主动连接：P2P 直连", "success");

        string msg = oldWindowsRemaining
            ? $"已切换至 P2P 直连 ({targetRemote})；旧桌面仍保持独立会话未强制关闭，可按需手动关闭。"
            : (closedCount > 0
                ? $"已切换至 P2P 直连 ({targetRemote})，并自动关闭了 {closedCount} 个旧中转窗口。"
                : $"已切换至 P2P 直连 ({targetRemote}) 并接管远程桌面。");
        s.TunnelMessage = msg;
        EmitLog("info", $"[{s.Host.Name}] {msg}");
        SendUiTelemetry(s, "p2p_takeover", "completed", ok: true, costMs: elapsedMs, fields: new Dictionary<string, object?>
        {
            ["closedCount"] = closedCount,
            ["oldWindowsRemaining"] = oldWindowsRemaining
        });
        NotifySessionAndActiveChanged(hostId);
    }

    private void OnP2PSwitchAborted(string hostId, long sessionId, int newPid, string targetRemote, bool timedOut = false, long elapsedMs = 0)
    {
        if (!_sessions.TryGetValue(hostId, out var s) || s.SessionId != sessionId || !s.P2PSwitchInProgress || s.P2PSwitchNewPid != newPid)
            return;

        s.CancelP2PSwitch();
        s.P2PSwitchInProgress = false;
        s.P2PSwitchNewPid = 0;

        if (s.TrackedMstscPids.Count > 0)
        {
            s.HasFallenBackToRelay = true;
            s.P2PReadyInBackground = true;
            s.P2PBackgroundRemoteAddr = targetRemote;
            SetBadge(s, "中转中 · 可切 P2P", "WarningBg", "WarningText", "主动连接：可切 P2P", "warning");
            string msg = timedOut
                ? "等待新 P2P 桌面接管超时，已保留原加密中转窗口；可随时再次点击「立即切换 P2P（保留桌面）」。"
                : "新 P2P 桌面窗口已关闭，已保留原加密中转桌面；可随时再次点击「立即切换 P2P（保留桌面）」。";
            s.TunnelMessage = msg;
            EmitLog("warn", $"[{s.Host.Name}] {msg}");
        }
        SendUiTelemetry(s, "p2p_takeover", timedOut ? "timeout" : "aborted", ok: false, costMs: elapsedMs, reason: timedOut ? "takeover_timeout_25s" : "new_mstsc_closed");
        NotifySessionAndActiveChanged(hostId);
    }

    internal void HandleTrackedMstscExited(string hostId, long sessionId, int exitedPid)
    {
        if (!_sessions.TryGetValue(hostId, out var s) || s.SessionId != sessionId || !s.IsRunning)
            return;

        if (exitedPid > 0) s.TrackedMstscPids.Remove(exitedPid);
        s.ActiveMstscCount = Math.Max(0, s.ActiveMstscCount - 1);

        if (s.P2PSwitchInProgress && exitedPid > 0 && exitedPid == s.P2PSwitchNewPid)
        {
            OnP2PSwitchAborted(hostId, sessionId, exitedPid, s.P2PBackgroundRemoteAddr);
        }

        if (s.ActiveMstscCount > 0) return;

        bool autoDisconnect = _getPreferences().AutoDisconnectOnMstscExit;
        if (!autoDisconnect)
        {
            EmitLog("info", $"[{s.Host.Name}] 检测到远程桌面窗口已关闭（已在设置中关闭自动断开，隧道继续保持）。");
            s.TunnelMessage = "远程桌面窗口已关闭，隧道保持运行（可点击「再次打开桌面」或手动「断开连接」）。";
            SessionUpdated?.Invoke(hostId);
            return;
        }

        StartAutoDisconnectCountdown(s, sessionId);
    }

    private void StartAutoDisconnectCountdown(TunnelSession s, long sessionId)
    {
        s.CancelAutoDisconnect();
        var cts = new CancellationTokenSource();
        s.AutoDisconnectCts = cts;
        var ct = cts.Token;
        string hostId = s.HostId;

        EmitLog("info", $"[{s.Host.Name}] 检测到远程桌面窗口已关闭，将在 {AutoDisconnectGraceSeconds} 秒后自动断开隧道...");

        _ = Task.Run(async () =>
        {
            try
            {
                for (int remaining = AutoDisconnectGraceSeconds; remaining > 0; remaining--)
                {
                    int sec = remaining;
                    _runOnUi(() =>
                    {
                        if (ct.IsCancellationRequested || !_sessions.TryGetValue(hostId, out var curr) || curr.SessionId != sessionId) return;
                        curr.TunnelMessage = $"远程桌面窗口已关闭，将在 {sec} 秒后自动断开隧道（点击「再次打开桌面」可取消）。";
                        SessionUpdated?.Invoke(hostId);
                    });
                    await Task.Delay(1000, ct).ConfigureAwait(false);
                }

                _runOnUi(() =>
                {
                    if (ct.IsCancellationRequested || !_sessions.TryGetValue(hostId, out var curr) ||
                        curr.SessionId != sessionId || curr.ActiveMstscCount > 0 || !curr.IsRunning)
                        return;

                    EmitLog("info", $"连向「{curr.Host.Name}」的远程桌面已关闭，已自动断开隧道以释放连接。");
                    DisconnectHost(hostId, "远程桌面窗口已关闭，已自动断开隧道。");
                });
            }
            catch (TaskCanceledException) { }
        }, ct);
    }

    private static void SetBadge(TunnelSession s, string text, string bgKey, string fgKey, string sidebarStatus, string sidebarDotKey)
    {
        s.BadgeText = text;
        s.BadgeBgKey = bgKey;
        s.BadgeFgKey = fgKey;
        s.SidebarStatusText = sidebarStatus;
        s.SidebarDotKey = sidebarDotKey;
    }

    private void NotifySessionAndActiveChanged(string hostId)
    {
        SessionUpdated?.Invoke(hostId);
        ActiveSessionsChanged?.Invoke();
    }

    private void EmitLog(string level, string message) => LogEmitted?.Invoke(level, message);

    private static bool IsProcessAliveDefault(int pid)
    {
        if (pid <= 0) return false;
        try
        {
            using var p = Process.GetProcessById(pid);
            return !p.HasExited;
        }
        catch
        {
            return false;
        }
    }

    private static bool CloseMstscProcessSafelyDefault(int pid)
    {
        if (pid <= 0) return false;
        try
        {
            using var proc = Process.GetProcessById(pid);
            if (proc.HasExited) return true;
            if (!string.Equals(proc.ProcessName, "mstsc", StringComparison.OrdinalIgnoreCase))
                return false;

            try
            {
                if (proc.CloseMainWindow() && proc.WaitForExit(500))
                    return true;
            }
            catch { }

            if (!proc.HasExited)
            {
                proc.Kill();
                proc.WaitForExit(1000);
            }
            return true;
        }
        catch (ArgumentException)
        {
            return true;
        }
        catch
        {
            return false;
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        foreach (var s in _sessions.Values)
        {
            s.CancelAllTimers();
        }
        _sessions.Clear();
    }
}
