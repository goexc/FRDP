using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Threading;
using FrdpApp.Models;
using FrdpApp.Native;

namespace FrdpApp.Services;

public sealed class RemoteActivityState
{
    public bool IsBeingControlled => ActiveSessions.Count > 0;
    public bool IsCurrentSessionRemote { get; init; }
    public bool ServiceSnapshotAvailable { get; init; }
    public bool ServiceRunning { get; init; }
    public bool TunnelOnline { get; init; }
    public string TunnelState { get; init; } = string.Empty;
    public string TunnelProtocol { get; init; } = string.Empty;
    public string TunnelWireProtocol { get; init; } = string.Empty;
    public bool TunnelTlsVerified { get; init; }
    public string TunnelLastError { get; init; } = string.Empty;
    public string TunnelConnectedAt { get; init; } = string.Empty;
    public bool LegalNoticeEnabled { get; init; }
    public bool LegalNoticeActive { get; init; }
    public List<ActiveRemoteSession> ActiveSessions { get; init; } = [];
    public List<RemoteSessionRecord> RecentSessions { get; init; } = [];
    public ActiveRemoteSession? PrimaryActiveSession => ActiveSessions.Count > 0 ? ActiveSessions[0] : null;
}

public sealed class LocalConsoleReturnEventArgs
{
    public bool WasJustTakenOver { get; init; }
    public ActiveRemoteSession? TakenOverSession { get; init; }
    public RemoteActivityState LatestState { get; init; } = new();
}

/// <summary>
/// Combines instant Win32 WTS session notifications with FRDPHostService's read-only
/// remote-activity.json snapshot to provide zero-subprocess, real-time host control awareness.
/// </summary>
public sealed class RemoteActivityMonitor : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly Dispatcher _dispatcher;
    private readonly WtsSessionMonitor _wts = new();
    private readonly string _publicDir;
    private readonly string _activityFilePath;
    private FileSystemWatcher? _watcher;
    private DispatcherTimer? _pollTimer;
    private CancellationTokenSource? _returnDelayCts;

    private readonly object _cacheLock = new();
    private RemoteActivitySnapshot? _cachedSnapshot;
    private DateTime _cachedFileMtimeUtc = DateTime.MinValue;
    private readonly Dictionary<uint, string> _localFirstSeenAt = [];
    private int _refreshInFlight;
    private int _pendingForceEmit;
    private int _pendingRefresh;

    private bool _wasCurrentSessionRemote;
    private ActiveRemoteSession? _lastKnownActivePrimary;
    private DateTime _lastActivePrimaryAtUtc = DateTime.MinValue;
    private string _lastStateDigest = string.Empty;
    private bool _disposed;

    public RemoteActivityState CurrentState { get; private set; } = new();

    public event Action<RemoteActivityState>? StateChanged;
    public event Action<LocalConsoleReturnEventArgs>? LocalConsoleReturned;

    public RemoteActivityMonitor(Dispatcher dispatcher)
    {
        _dispatcher = dispatcher;
        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (string.IsNullOrWhiteSpace(programData))
        {
            programData = @"C:\ProgramData";
        }
        _publicDir = Path.Combine(programData, "FRDP", "public");
        _activityFilePath = Path.Combine(_publicDir, "remote-activity.json");
    }

    public void Start(Window window)
    {
        if (_disposed) return;

        _wts.Attach(window, OnWtsSessionChange);
        TryAttachFileWatcher();

        _pollTimer = new DispatcherTimer(DispatcherPriority.Background, _dispatcher)
        {
            Interval = TimeSpan.FromSeconds(4)
        };
        _pollTimer.Tick += (_, _) =>
        {
            if (_watcher is null) TryAttachFileWatcher();
            RefreshNow(forceEmit: false);
        };
        _pollTimer.Start();

        RefreshNow(forceEmit: true);
    }

    public void ApplyExternalSnapshot(RemoteActivitySnapshot? snapshot)
    {
        lock (_cacheLock)
        {
            _cachedSnapshot = snapshot;
            if (snapshot is not null && File.Exists(_activityFilePath))
            {
                try { _cachedFileMtimeUtc = File.GetLastWriteTimeUtc(_activityFilePath); } catch { }
            }
            else
            {
                _cachedFileMtimeUtc = DateTime.MinValue;
            }
        }
        RefreshNow(forceEmit: true);
    }

    public void RefreshNow(bool forceEmit = false)
    {
        if (_disposed) return;
        if (forceEmit)
        {
            Interlocked.Exchange(ref _pendingForceEmit, 1);
        }
        if (Interlocked.CompareExchange(ref _refreshInFlight, 1, 0) != 0)
        {
            Interlocked.Exchange(ref _pendingRefresh, 1);
            return;
        }

        _ = Task.Run(RefreshWorkerLoop);
    }

    private void RefreshWorkerLoop()
    {
        try
        {
            while (!_disposed)
            {
                Interlocked.Exchange(ref _pendingRefresh, 0);
                bool force = Interlocked.Exchange(ref _pendingForceEmit, 0) != 0;

                TryReloadSnapshotIfChanged();
                var state = BuildMergedState();

                if (!_disposed)
                {
                    _dispatcher.BeginInvoke(() => ApplyComputedStateOnUi(state, force));
                }

                if (Volatile.Read(ref _pendingRefresh) == 0 && Volatile.Read(ref _pendingForceEmit) == 0)
                {
                    break;
                }
            }
        }
        catch { }
        finally
        {
            Interlocked.Exchange(ref _refreshInFlight, 0);
            if (!_disposed && (Volatile.Read(ref _pendingRefresh) != 0 || Volatile.Read(ref _pendingForceEmit) != 0))
            {
                RefreshNow(forceEmit: false);
            }
        }
    }

    private void ApplyComputedStateOnUi(RemoteActivityState state, bool forceEmit)
    {
        if (_disposed) return;

        CurrentState = state;

        if (state.PrimaryActiveSession is not null)
        {
            _lastKnownActivePrimary = state.PrimaryActiveSession;
            _lastActivePrimaryAtUtc = DateTime.UtcNow;
        }
        else if (_lastKnownActivePrimary is not null &&
                 (DateTime.UtcNow - _lastActivePrimaryAtUtc) > TimeSpan.FromSeconds(10))
        {
            // Clear stale primary session after a short grace window so an unrelated local unlock
            // hours later never triggers a false "local takeover" alarm.
            _lastKnownActivePrimary = null;
            _lastActivePrimaryAtUtc = DateTime.MinValue;
        }
        _wasCurrentSessionRemote = state.IsCurrentSessionRemote;

        string digest = ComputeDigest(state);
        if (forceEmit || !string.Equals(digest, _lastStateDigest, StringComparison.Ordinal))
        {
            _lastStateDigest = digest;
            StateChanged?.Invoke(state);
        }
    }

    private void OnWtsSessionChange(int eventCode, uint sessionId)
    {
        if (_disposed) return;

        bool wasRemoteBefore = _wasCurrentSessionRemote;
        bool hadRecentActivePrimary = _lastKnownActivePrimary is not null &&
            (DateTime.UtcNow - _lastActivePrimaryAtUtc) <= TimeSpan.FromSeconds(10);
        ActiveRemoteSession? prevPrimary = hadRecentActivePrimary ? _lastKnownActivePrimary : null;

        // Refresh UI and tray icon immediately on the WTS transition.
        RefreshNow(forceEmit: true);

        // Schedule a short settle refresh so FRDPHostService finishes flushing remote-activity.json
        // and Windows Explorer restores the notification area after lock-screen exit.
        if (eventCode == WtsSessionMonitor.WtsConsoleConnect || eventCode == WtsSessionMonitor.WtsSessionUnlock)
        {
            bool justTookOver = eventCode == WtsSessionMonitor.WtsConsoleConnect &&
                (wasRemoteBefore || prevPrimary is not null);
            if (justTookOver)
            {
                _lastKnownActivePrimary = null;
                _lastActivePrimaryAtUtc = DateTime.MinValue;
            }
            ScheduleLocalConsoleReturnCheck(justTookOver, prevPrimary);
        }
        else if (eventCode == WtsSessionMonitor.WtsRemoteConnect || eventCode == WtsSessionMonitor.WtsRemoteDisconnect)
        {
            _ = Task.Run(async () =>
            {
                await Task.Delay(1300);
                if (_disposed) return;
                _ = _dispatcher.BeginInvoke(() => RefreshNow(forceEmit: false));
            });
        }
    }

    private void ScheduleLocalConsoleReturnCheck(bool justTookOver, ActiveRemoteSession? takenOverSession)
    {
        try { _returnDelayCts?.Cancel(); } catch { }
        try { _returnDelayCts?.Dispose(); } catch { }
        var cts = new CancellationTokenSource();
        _returnDelayCts = cts;
        var ct = cts.Token;

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(1100, ct);
                if (ct.IsCancellationRequested || _disposed) return;
                TryReloadSnapshotIfChanged();
                var freshState = BuildMergedState();
                await _dispatcher.InvokeAsync(() =>
                {
                    if (ct.IsCancellationRequested || _disposed) return;
                    ApplyComputedStateOnUi(freshState, forceEmit: true);
                    if (!CurrentState.IsCurrentSessionRemote)
                    {
                        LocalConsoleReturned?.Invoke(new LocalConsoleReturnEventArgs
                        {
                            WasJustTakenOver = justTookOver,
                            TakenOverSession = takenOverSession,
                            LatestState = CurrentState
                        });
                    }
                });
            }
            catch (TaskCanceledException) { }
            catch { }
        }, ct);
    }

    private void TryAttachFileWatcher()
    {
        if (_watcher is not null || !Directory.Exists(_publicDir)) return;
        try
        {
            var fsw = new FileSystemWatcher(_publicDir, "remote-activity.json")
            {
                NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.FileName | NotifyFilters.Size,
                EnableRaisingEvents = true
            };
            FileSystemEventHandler onChange = (_, _) =>
            {
                if (_disposed) return;
                _dispatcher.BeginInvoke(() => RefreshNow(forceEmit: false));
            };
            fsw.Changed += onChange;
            fsw.Created += onChange;
            fsw.Deleted += onChange;
            fsw.Renamed += (_, _) =>
            {
                if (_disposed) return;
                _dispatcher.BeginInvoke(() => RefreshNow(forceEmit: false));
            };
            fsw.Error += (_, _) =>
            {
                if (_disposed) return;
                _dispatcher.BeginInvoke(() =>
                {
                    if (_watcher is not null)
                    {
                        try
                        {
                            _watcher.EnableRaisingEvents = false;
                            _watcher.Dispose();
                        }
                        catch { }
                        _watcher = null;
                    }
                    RefreshNow(forceEmit: false);
                });
            };
            _watcher = fsw;
        }
        catch { }
    }

    private void TryReloadSnapshotIfChanged()
    {
        try
        {
            if (!File.Exists(_activityFilePath))
            {
                // Explicitly clear stale cache when remote-activity.json is removed (e.g., uninstall),
                // preventing UI from ghost-reporting "Service Running / Online".
                lock (_cacheLock)
                {
                    _cachedSnapshot = null;
                    _cachedFileMtimeUtc = DateTime.MinValue;
                }
                return;
            }
            DateTime mtime = File.GetLastWriteTimeUtc(_activityFilePath);
            lock (_cacheLock)
            {
                if (_cachedSnapshot is not null && mtime == _cachedFileMtimeUtc) return;
            }

            using var fs = new FileStream(_activityFilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var parsed = JsonSerializer.Deserialize<RemoteActivitySnapshot>(fs, JsonOptions);
            if (parsed is not null)
            {
                lock (_cacheLock)
                {
                    _cachedSnapshot = parsed;
                    _cachedFileMtimeUtc = mtime;
                }
            }
        }
        catch { }
    }

    private RemoteActivityState BuildMergedState()
    {
        var cur = WtsSessionMonitor.QueryCurrentSession();
        var liveWts = WtsSessionMonitor.QueryActiveRemoteSessions();
        RemoteActivitySnapshot? snap;
        lock (_cacheLock)
        {
            snap = _cachedSnapshot;
        }

        var snapActiveBySid = new Dictionary<uint, ActiveRemoteSession>();
        if (snap?.ActiveSessions is not null)
        {
            foreach (var a in snap.ActiveSessions)
            {
                snapActiveBySid[a.SessionId] = a;
            }
        }

        var active = new List<ActiveRemoteSession>();
        var liveSids = new HashSet<uint>();
        lock (_cacheLock)
        {
            foreach (var obs in liveWts)
            {
                liveSids.Add(obs.SessionId);
                if (!_localFirstSeenAt.TryGetValue(obs.SessionId, out string? firstSeen))
                {
                    firstSeen = DateTime.Now.ToString("O");
                    _localFirstSeenAt[obs.SessionId] = firstSeen;
                }

                if (snapActiveBySid.TryGetValue(obs.SessionId, out var enriched))
                {
                    active.Add(new ActiveRemoteSession
                    {
                        SessionId = obs.SessionId,
                        ClientName = !string.IsNullOrWhiteSpace(obs.ClientName) ? obs.ClientName : enriched.ClientName,
                        UserName = !string.IsNullOrWhiteSpace(obs.UserName) ? obs.UserName : enriched.UserName,
                        ClientAddr = !string.IsNullOrWhiteSpace(obs.ClientAddr) ? obs.ClientAddr : enriched.ClientAddr,
                        AccessChannel = enriched.AccessChannel,
                        PeerAddr = enriched.PeerAddr,
                        ConnectedAt = !string.IsNullOrWhiteSpace(enriched.ConnectedAt) ? enriched.ConnectedAt : firstSeen,
                        ViaFrdp = enriched.ViaFrdp
                    });
                }
                else
                {
                    bool viaFrdp = WtsSessionMonitor.IsLoopbackAddress(obs.ClientAddr);
                    active.Add(new ActiveRemoteSession
                    {
                        SessionId = obs.SessionId,
                        ClientName = !string.IsNullOrWhiteSpace(obs.ClientName) ? obs.ClientName : "远端主机",
                        UserName = obs.UserName,
                        ClientAddr = obs.ClientAddr,
                        AccessChannel = viaFrdp ? "frdp_tunnel" : "direct_rdp",
                        PeerAddr = viaFrdp ? string.Empty : obs.ClientAddr,
                        ConnectedAt = firstSeen,
                        ViaFrdp = viaFrdp
                    });
                }
            }

            // Prune stale local first-seen timestamps.
            foreach (var oldSid in _localFirstSeenAt.Keys.Where(k => !liveSids.Contains(k)).ToList())
            {
                _localFirstSeenAt.Remove(oldSid);
            }
        }

        bool svcRunning = snap?.ServiceRunning ?? false;
        return new RemoteActivityState
        {
            IsCurrentSessionRemote = cur.IsRemoteRdp,
            ServiceSnapshotAvailable = snap is not null,
            ServiceRunning = svcRunning,
            TunnelOnline = svcRunning && (snap?.TunnelOnline ?? false),
            TunnelState = svcRunning ? (snap?.TunnelState ?? string.Empty) : "stopped",
            TunnelProtocol = snap?.TunnelProtocol ?? string.Empty,
            TunnelWireProtocol = snap?.TunnelWireProtocol ?? string.Empty,
            TunnelTlsVerified = snap?.TunnelTlsVerified ?? false,
            TunnelLastError = svcRunning ? (snap?.TunnelLastError ?? string.Empty) : string.Empty,
            TunnelConnectedAt = snap?.TunnelConnectedAt ?? string.Empty,
            LegalNoticeEnabled = snap?.LegalNoticeEnabled ?? false,
            LegalNoticeActive = snap?.LegalNoticeActive ?? false,
            ActiveSessions = active,
            RecentSessions = snap?.RecentSessions is not null ? [.. snap.RecentSessions] : []
        };
    }

    private static string ComputeDigest(RemoteActivityState s)
    {
        var activePart = string.Join(";", s.ActiveSessions.Select(a =>
            $"{a.SessionId}|{a.ClientName}|{a.UserName}|{a.AccessChannel}|{a.PeerAddr}"));
        var recentTop = s.RecentSessions.Count > 0
            ? $"{s.RecentSessions[0].Id}|{s.RecentSessions[0].DisconnectedAt}|{s.RecentSessions[0].EndReason}|{s.RecentSessions[0].AccessChannel}|{s.RecentSessions.Count}"
            : "0";
        return $"{s.IsCurrentSessionRemote}|{s.ServiceRunning}|{s.TunnelOnline}|{s.TunnelState}|{s.TunnelProtocol}|{s.TunnelWireProtocol}|{s.TunnelTlsVerified}|{s.TunnelLastError}|{s.LegalNoticeEnabled}|{s.LegalNoticeActive}|{activePart}|{recentTop}";
    }

    public static string FormatAccessChannel(string? channel) => channel switch
    {
        "frdp_p2p" => "FRDP P2P 直连",
        "frdp_relay" => "FRDP 加密中转",
        "frdp_tunnel" => "FRDP 加密隧道",
        "direct_rdp" => "局域网/直接 RDP",
        _ => "远程桌面"
    };

    public static string FormatEndReason(string? reason) => reason switch
    {
        "local_takeover" => "本地接管",
        "remote_disconnect" => "远端断开",
        "logoff" => "会话注销",
        "service_stop" => "服务停止",
        "" or null => "进行中",
        _ => reason
    };

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try { _returnDelayCts?.Cancel(); } catch { }
        try { _returnDelayCts?.Dispose(); } catch { }
        _pollTimer?.Stop();
        _pollTimer = null;
        if (_watcher is not null)
        {
            _watcher.EnableRaisingEvents = false;
            _watcher.Dispose();
            _watcher = null;
        }
        _wts.Dispose();
    }
}
