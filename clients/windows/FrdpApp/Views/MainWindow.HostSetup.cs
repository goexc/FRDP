using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using FrdpApp.Models;
using FrdpApp.Native;
using FrdpApp.Services;
using Forms = System.Windows.Forms;
using Brush = System.Windows.Media.Brush;
using MessageBox = System.Windows.MessageBox;

namespace FrdpApp.Views;

/// <summary>
/// View 2 (Local Host &amp; Audit Sub-Tab): Windows RDP/NLA/H.264 setup, HostConfigWatcher conflict alerts,
/// FRDPHostService lifecycle, ShareCode card, LegalNotice toggle, and real-time RemoteActivityMonitor audit UI.
/// </summary>
public partial class MainWindow
{
    private void SetSidebarHostSvc(string statusText, Brush dotBrush)
    {
        TxtSidebarHostSvc.Text = statusText;
        DotSidebarHostSvc.Fill = dotBrush;
    }

    private void StartRemoteActivityMonitor()
    {
        if (_remoteMonitor is not null) return;
        _remoteMonitor = new RemoteActivityMonitor(Dispatcher);
        _remoteMonitor.StateChanged += state => RunOnUi(() => ApplyRemoteActivityState(state));
        _remoteMonitor.LocalConsoleReturned += args => RunOnUi(() =>
        {
            ApplyRemoteActivityState(args.LatestState);
            CheckAndNotifyAwayRemoteSessions(args.LatestState, args.WasJustTakenOver, args.TakenOverSession);
        });
        _remoteMonitor.Start(this);
    }

    private void ApplyRemoteActivityState(RemoteActivityState state)
    {
        _remoteState = state;
        bool isControlled = state.IsBeingControlled;
        var primary = state.PrimaryActiveSession;

        if (isControlled && primary is not null)
        {
            string key = $"{primary.SessionId}|{primary.ClientName}|{primary.AccessChannel}|{primary.PeerAddr}";
            if (!_lastLoggedControlledState || !string.Equals(key, _lastLoggedControlledKey, StringComparison.Ordinal))
            {
                _lastLoggedControlledState = true;
                _lastLoggedControlledKey = key;
                string ch = RemoteActivityMonitor.FormatAccessChannel(primary.AccessChannel);
                string peerPart = string.IsNullOrWhiteSpace(primary.PeerAddr) ? "" : $" ({primary.PeerAddr})";
                AppendLog("warn", $"[被控提醒] 当前主机正被「{primary.ClientName}」（账号：{primary.UserName}，方式：{ch}{peerPart}）远程控制。");
            }
        }
        else if (_lastLoggedControlledState)
        {
            _lastLoggedControlledState = false;
            _lastLoggedControlledKey = string.Empty;
            AppendLog("info", "[被控提醒] 远程控制会话已结束，当前主机已恢复空闲待命状态。");
        }

        UpdateSidebarHostControlUi();
        UpdateHostServicePillUi();

        if (isControlled && primary is not null)
        {
            string extraCount = state.ActiveSessions.Count > 1 ? $"（共 {state.ActiveSessions.Count} 个远程会话）" : string.Empty;
            TxtBannerBeingControlledTitle.Text = $"当前主机正被「{primary.ClientName}」远程控制{extraCount}";
            TxtBannerBeingControlledDetail.Text = FormatActiveSessionMeta(primary);
            BannerBeingControlled.Visibility = Visibility.Visible;
        }
        else
        {
            BannerBeingControlled.Visibility = Visibility.Collapsed;
        }

        if (isControlled && primary is not null)
        {
            TxtPillRemoteControlState.Text = "正被远控";
            PillRemoteControlState.Background = (Brush)FindResource("DangerBg");
            TxtPillRemoteControlState.Foreground = (Brush)FindResource("DangerText");

            string extraCount = state.ActiveSessions.Count > 1 ? $"（共 {state.ActiveSessions.Count} 个活动远程会话）" : string.Empty;
            TxtRemoteActiveTitle.Text = $"正被「{primary.ClientName}」远程控制{extraCount}";
            TxtRemoteActiveMeta.Text = FormatActiveSessionMeta(primary);
            PanelRemoteControlActive.Visibility = Visibility.Visible;
            PanelRemoteControlIdle.Visibility = Visibility.Collapsed;
        }
        else
        {
            TxtPillRemoteControlState.Text = "空闲待命";
            PillRemoteControlState.Background = (Brush)FindResource("NeutralPillBg");
            TxtPillRemoteControlState.Foreground = (Brush)FindResource("TextSecondary");

            PanelRemoteControlActive.Visibility = Visibility.Collapsed;
            PanelRemoteControlIdle.Visibility = Visibility.Visible;
        }

        if (state.ServiceSnapshotAvailable)
        {
            SyncLegalNoticeCheckboxUi(state.LegalNoticeEnabled, state.LegalNoticeActive);
        }
        else
        {
            UpdateLegalNoticePill(ChkLegalNoticeOnRemote.IsChecked == true, state.LegalNoticeActive);
        }

        RenderRecentRemoteSessions(state.RecentSessions);
        RefreshTrayAppearance();
    }

    private void UpdateSidebarHostControlUi()
    {
        if (_remoteState.IsBeingControlled && _remoteState.PrimaryActiveSession is { } primary)
        {
            SetSidebarHostSvc("被动连接：正被远控", DotDanger);
            TxtSidebarHostSvc.Foreground = (Brush)FindResource("DangerText");
            string shortChan = primary.AccessChannel switch
            {
                "frdp_p2p" => "P2P",
                "frdp_relay" => "中转",
                "frdp_tunnel" => "FRDP",
                "direct_rdp" => "直连 RDP",
                _ => "RDP"
            };
            TxtSidebarRemoteClient.Text = $"← {primary.ClientName} · {shortChan}";
            TxtSidebarRemoteClient.ToolTip = $"当前正被「{primary.ClientName}」远程控制\n{FormatActiveSessionMeta(primary)}";
            TxtSidebarRemoteClient.Visibility = Visibility.Visible;
            return;
        }

        TxtSidebarHostSvc.Foreground = (Brush)FindResource("TextSecondary");
        TxtSidebarRemoteClient.Visibility = Visibility.Collapsed;
        TxtSidebarRemoteClient.Text = string.Empty;
        TxtSidebarRemoteClient.ToolTip = null;

        bool effectiveHostRunning = _remoteState.ServiceSnapshotAvailable
            ? _remoteState.ServiceRunning
            : _hostServiceRunning;
        if (effectiveHostRunning)
        {
            if (_currentHostConfigIssue == HostConfigIssue.ForceGuestNlaConflict)
            {
                SetSidebarHostSvc("被动连接：配置冲突", DotWarning);
            }
            else if (_currentHostConfigIssue == HostConfigIssue.RdpDisabled)
            {
                SetSidebarHostSvc("被动连接：RDP 异常", DotWarning);
            }
            else if (_remoteState.ServiceSnapshotAvailable && !_remoteState.TunnelOnline)
            {
                if (string.Equals(_remoteState.TunnelState, "error", StringComparison.OrdinalIgnoreCase))
                {
                    SetSidebarHostSvc("被动连接：中转异常", DotDanger);
                }
                else if (string.Equals(_remoteState.TunnelState, "connecting", StringComparison.OrdinalIgnoreCase))
                {
                    SetSidebarHostSvc("被动连接：中转重连", DotWarning);
                }
                else
                {
                    SetSidebarHostSvc("被动连接：已开启", DotSuccess);
                }
            }
            else if (_remoteState.TunnelOnline &&
                     string.Equals(_remoteState.TunnelProtocol, "tcp", StringComparison.OrdinalIgnoreCase) &&
                     string.Equals(_localHostInfo?.Protocol, "quic", StringComparison.OrdinalIgnoreCase))
            {
                SetSidebarHostSvc("被动连接：在线(TCP回退)", DotSuccess);
            }
            else
            {
                SetSidebarHostSvc(_remoteState.TunnelOnline ? "被动连接：已在线" : "被动连接：已开启", DotSuccess);
            }
        }
        else if (_hostServiceInstalled)
        {
            SetSidebarHostSvc("被动连接：已停止", DotWarning);
        }
        else
        {
            SetSidebarHostSvc("被动连接：未开启", DotNeutral);
        }
    }

    private void UpdateHostServicePillUi()
    {
        if (PillSvc is null || TxtPillSvc is null) return;
        bool running = _remoteState.ServiceSnapshotAvailable
            ? _remoteState.ServiceRunning
            : _hostServiceRunning;
        if (!running)
        {
            SetPill(PillSvc, TxtPillSvc, "后台服务未启动", false);
            PillSvc.ToolTip = null;
            return;
        }

        if (_remoteState.ServiceSnapshotAvailable && _remoteState.TunnelOnline)
        {
            string proto = _remoteState.TunnelProtocol?.Trim().ToUpperInvariant() ?? string.Empty;
            bool fellBackTcp = proto == "TCP" && string.Equals(_localHostInfo?.Protocol, "quic", StringComparison.OrdinalIgnoreCase);
            string tag = fellBackTcp ? "TCP回退" : proto;
            SetPill(PillSvc, TxtPillSvc, string.IsNullOrEmpty(tag) ? "中转已在线" : $"中转在线 ({tag})", true);
            string wire = string.IsNullOrWhiteSpace(_remoteState.TunnelWireProtocol) ? "" : $" · Wire {_remoteState.TunnelWireProtocol}";
            string tls = _remoteState.TunnelTlsVerified ? " · TLS 证书已校验" : " · TLS";
            PillSvc.ToolTip = $"FRDPHostService 隧道在线 ({(string.IsNullOrEmpty(tag) ? "TLS" : tag)}{wire}{tls})";
        }
        else if (_remoteState.ServiceSnapshotAvailable && string.Equals(_remoteState.TunnelState, "error", StringComparison.OrdinalIgnoreCase))
        {
            SetPillWarning(PillSvc, TxtPillSvc, "中转连接异常");
            PillSvc.ToolTip = string.IsNullOrWhiteSpace(_remoteState.TunnelLastError)
                ? "FRDPHostService 已运行，但连接公网中转失败"
                : _remoteState.TunnelLastError;
        }
        else if (_remoteState.ServiceSnapshotAvailable && string.Equals(_remoteState.TunnelState, "connecting", StringComparison.OrdinalIgnoreCase))
        {
            SetPillWarning(PillSvc, TxtPillSvc, "中转重连中...");
            PillSvc.ToolTip = string.IsNullOrWhiteSpace(_remoteState.TunnelLastError)
                ? "FRDPHostService 正在连接公网中转服务器"
                : _remoteState.TunnelLastError;
        }
        else
        {
            SetPill(PillSvc, TxtPillSvc, "后台服务运行中", true);
            PillSvc.ToolTip = null;
        }
    }

    private void SyncLegalNoticeCheckboxUi(bool enabled, bool active)
    {
        _syncingLegalNoticeUi = true;
        try
        {
            ChkLegalNoticeOnRemote.IsChecked = enabled;
        }
        finally
        {
            _syncingLegalNoticeUi = false;
        }
        UpdateLegalNoticePill(enabled, active);
    }

    private void UpdateLegalNoticePill(bool enabled, bool active)
    {
        if (active)
        {
            TxtPillLegalNoticeState.Text = "拦截生效中";
            PillLegalNoticeState.Background = (Brush)FindResource("DangerBg");
            TxtPillLegalNoticeState.Foreground = (Brush)FindResource("DangerText");
        }
        else if (enabled)
        {
            TxtPillLegalNoticeState.Text = "已开启（远控时自动生效）";
            PillLegalNoticeState.Background = (Brush)FindResource("SuccessBg");
            TxtPillLegalNoticeState.Foreground = (Brush)FindResource("SuccessText");
        }
        else
        {
            TxtPillLegalNoticeState.Text = "未开启";
            PillLegalNoticeState.Background = (Brush)FindResource("NeutralPillBg");
            TxtPillLegalNoticeState.Foreground = (Brush)FindResource("TextSecondary");
        }
    }

    private void RenderRecentRemoteSessions(List<RemoteSessionRecord> records)
    {
        if (records.Count == 0)
        {
            TxtRecentRemoteCount.Text = "0 条";
            TxtRecentRemoteEmpty.Visibility = Visibility.Visible;
            ScrollRecentRemote.Visibility = Visibility.Collapsed;
            LstRecentRemoteSessions.ItemsSource = null;
            return;
        }

        TxtRecentRemoteCount.Text = $"近 {records.Count} 条";
        TxtRecentRemoteEmpty.Visibility = Visibility.Collapsed;
        ScrollRecentRemote.Visibility = Visibility.Visible;

        var items = new List<RemoteSessionDisplayItem>(Math.Min(records.Count, 15));
        var activeBg = (Brush)FindResource("DangerBg");
        var activeFg = (Brush)FindResource("DangerText");
        var takeoverBg = (Brush)FindResource("WarningBg");
        var takeoverFg = (Brush)FindResource("WarningText");
        var neutralBg = (Brush)FindResource("NeutralPillBg");
        var neutralFg = (Brush)FindResource("TextSecondary");

        foreach (var r in records.Take(15))
        {
            bool isActive = string.IsNullOrWhiteSpace(r.DisconnectedAt);
            bool isTakeover = string.Equals(r.EndReason, "local_takeover", StringComparison.OrdinalIgnoreCase);

            string client = string.IsNullOrWhiteSpace(r.ClientName) ? "远端主机" : r.ClientName;
            string userPart = string.IsNullOrWhiteSpace(r.UserName) ? string.Empty : $" · 账号 {r.UserName}";
            string channel = RemoteActivityMonitor.FormatAccessChannel(r.AccessChannel);
            string peerPart = string.IsNullOrWhiteSpace(r.PeerAddr) ? string.Empty : $" · 来源 {r.PeerAddr}";
            string durPart = isActive ? string.Empty : $" · 持续 {FormatDurationCN(r.DurationSec)}";

            items.Add(new RemoteSessionDisplayItem
            {
                PrimaryLine = $"{client}{userPart}",
                DetailLine = $"{channel}{peerPart}{durPart}",
                TimeRangeLine = FormatSessionTimeRange(r.ConnectedAt, r.DisconnectedAt),
                StatusText = RemoteActivityMonitor.FormatEndReason(r.EndReason),
                StatusBg = isActive ? activeBg : (isTakeover ? takeoverBg : neutralBg),
                StatusFg = isActive ? activeFg : (isTakeover ? takeoverFg : neutralFg)
            });
        }
        LstRecentRemoteSessions.ItemsSource = items;
    }

    private void CheckAndNotifyAwayRemoteSessions(RemoteActivityState state, bool wasJustTakenOver, ActiveRemoteSession? takenOverSession)
    {
        if (state.IsCurrentSessionRemote) return;

        _data.Preferences ??= new AppPreferences();
        bool notifyEnabled = _data.Preferences.NotifyRemoteControlOnUnlock;

        var completed = state.RecentSessions
            .Where(r => !string.IsNullOrWhiteSpace(r.DisconnectedAt) && !string.IsNullOrWhiteSpace(r.Id))
            .ToList();

        string lastSeenId = _data.Preferences.LastSeenRemoteRecordId ?? string.Empty;
        var unseen = new List<RemoteSessionRecord>();
        foreach (var rec in completed)
        {
            if (!string.IsNullOrEmpty(lastSeenId) && string.Equals(rec.Id, lastSeenId, StringComparison.Ordinal))
            {
                break;
            }
            if (string.IsNullOrEmpty(lastSeenId))
            {
                if (DateTimeOffset.TryParse(rec.DisconnectedAt, out var endedAt) &&
                    DateTimeOffset.Now - endedAt > TimeSpan.FromHours(12))
                {
                    break;
                }
            }
            unseen.Add(rec);
        }

        if (notifyEnabled && _trayIcon is not null)
        {
            if (wasJustTakenOver)
            {
                var latestTakeover = unseen.FirstOrDefault(r => string.Equals(r.EndReason, "local_takeover", StringComparison.OrdinalIgnoreCase))
                    ?? unseen.FirstOrDefault();
                string who = takenOverSession?.ClientName
                    ?? latestTakeover?.ClientName
                    ?? "远端主机";
                string ch = RemoteActivityMonitor.FormatAccessChannel(takenOverSession?.AccessChannel ?? latestTakeover?.AccessChannel);
                string body = $"刚才正被「{who}」（{ch}）远程控制，您接管本地桌面后已自动中断远端会话。";
                _balloonAction = TrayBalloonAction.OpenRemoteActivity;
                _trayIcon.ShowBalloonTip(5500, "已接管本地桌面 · 远控已断开", body, Forms.ToolTipIcon.Warning);
                AppendLog("warn", $"[本地接管] {body}");
            }
            else if (unseen.Count > 0)
            {
                var latest = unseen[0];
                string who = string.IsNullOrWhiteSpace(latest.ClientName) ? "远端主机" : latest.ClientName;
                string range = FormatSessionTimeRange(latest.ConnectedAt, latest.DisconnectedAt);
                string ch = RemoteActivityMonitor.FormatAccessChannel(latest.AccessChannel);
                string title = unseen.Count == 1
                    ? "离席期间本机曾被远程控制"
                    : $"离席期间本机曾被远程控制（共 {unseen.Count} 次）";
                string body = unseen.Count == 1
                    ? $"「{who}」曾于 {range} 远程控制本机（{ch}）。双击托盘图标可查看记录。"
                    : $"最近一次来自「{who}」（{range} · {ch}），双击托盘图标可查看完整被控记录。";
                _balloonAction = TrayBalloonAction.OpenRemoteActivity;
                _trayIcon.ShowBalloonTip(6000, title, body, Forms.ToolTipIcon.Warning);
                AppendLog("info", $"[离席被控提醒] {title}：{body}");
            }
        }

        if (completed.Count > 0 && !string.Equals(lastSeenId, completed[0].Id, StringComparison.Ordinal))
        {
            _data.Preferences.LastSeenRemoteRecordId = completed[0].Id;
            try { _store.Save(_data); } catch { }
        }
    }

    private void OnGoRemoteActivityClick(object sender, RoutedEventArgs e)
    {
        NavigateToRemoteActivityCard();
    }

    private void NavigateToRemoteActivityCard()
    {
        SelectSetupSubTab(showRelayTab: false);
        NavSetup.IsChecked = true;
        Dispatcher.BeginInvoke(DispatcherPriority.Loaded, () =>
        {
            try { CardRemoteActivity.BringIntoView(); } catch { }
        });
    }

    private async void OnLegalNoticeToggleChanged(object sender, RoutedEventArgs e)
    {
        if (_syncingLegalNoticeUi || ChkLegalNoticeOnRemote is null) return;

        bool desired = ChkLegalNoticeOnRemote.IsChecked == true;
        if (!EngineClient.IsCurrentProcessAdmin())
        {
            SyncLegalNoticeCheckboxUi(!desired, _remoteState.LegalNoticeActive);
            if (MessageBox.Show(this,
                    "开关 Windows 登录前提示（LegalNoticeText）需要管理员权限。\n是否立即以管理员身份重启 FRDP？",
                    "需要管理员权限", MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes &&
                EngineClient.RestartElevated())
            {
                PrepareForceExit();
                Close();
            }
            return;
        }

        if (!_hostServiceInstalled && _localHostInfo is null)
        {
            SyncLegalNoticeCheckboxUi(false, false);
            TxtLegalNoticeFeedback.Visibility = Visibility.Visible;
            TxtLegalNoticeFeedback.Foreground = (Brush)FindResource("WarningText");
            TxtLegalNoticeFeedback.Text = "请先完成上方「一键开启本机远程访问」安装后台服务，再启用登录前提示。";
            return;
        }

        ChkLegalNoticeOnRemote.IsEnabled = false;
        TxtLegalNoticeFeedback.Visibility = Visibility.Visible;
        TxtLegalNoticeFeedback.Foreground = (Brush)FindResource("TextSecondary");
        TxtLegalNoticeFeedback.Text = desired
            ? "正在开启被控期间登录前提示（不断开当前隧道）..."
            : "正在关闭登录前提示并还原系统原策略...";

        try
        {
            var res = await _engine.RunCommandAsync("host-legal-notice", new { enabled = desired });
            if (res.ExitCode == 0 && res.ResultEvent?.Data is JsonElement el)
            {
                var snap = JsonSerializer.Deserialize<RemoteActivitySnapshot>(el.GetRawText(), FrdpConstants.JsonOptions);
                _remoteMonitor?.ApplyExternalSnapshot(snap);
                SyncLegalNoticeCheckboxUi(desired, snap?.LegalNoticeActive ?? false);
                TxtLegalNoticeFeedback.Foreground = (Brush)FindResource("SuccessText");
                TxtLegalNoticeFeedback.Text = res.ResultEvent?.Message ?? (desired ? "已开启登录前提示。" : "已关闭并还原原策略。");
                AppendLog("info", TxtLegalNoticeFeedback.Text);
            }
            else
            {
                SyncLegalNoticeCheckboxUi(!desired, _remoteState.LegalNoticeActive);
                string errMsg = res.ErrorEvent?.Message ?? "更新登录前提示策略失败";
                TxtLegalNoticeFeedback.Foreground = (Brush)FindResource("DangerText");
                TxtLegalNoticeFeedback.Text = errMsg;
                AppendLog("error", errMsg);
            }
        }
        catch (Exception ex)
        {
            SyncLegalNoticeCheckboxUi(!desired, _remoteState.LegalNoticeActive);
            string errMsg = $"更新登录前提示策略异常：{ex.Message}";
            TxtLegalNoticeFeedback.Foreground = (Brush)FindResource("DangerText");
            TxtLegalNoticeFeedback.Text = errMsg;
            AppendLog("error", errMsg);
        }
        finally
        {
            ChkLegalNoticeOnRemote.IsEnabled = true;
        }
    }

    private void StartHostConfigWatcher()
    {
        _hostConfigWatcher.ConfigChanged += snapshot => RunOnUi(() => _ = OnHostRegistryChangedAsync(snapshot));
        _hostConfigWatcher.Start();
    }

    private async Task OnHostRegistryChangedAsync(HostRegistrySnapshot snapshot)
    {
        if (_hostConfigMutationInProgress || _upgrade.IsExecuting) return;
        string termSvc = snapshot.TermServiceRunning is bool running ? (running ? "Running" : "Stopped") : "未知";
        AppendLog("info", $"检测到本机共享或远程桌面状态变化（forceguest={snapshot.ForceGuest?.ToString() ?? "未设"}，UserAuthentication={snapshot.UserAuthentication?.ToString() ?? "未设"}，fDenyTSConnections={snapshot.DenyTsConnections?.ToString() ?? "未设"}，TermService={termSvc}），正在复核本机被控状态...");
        await RefreshLocalHostStatusAsync(allowConflictPrompt: true);
    }

    private async Task RefreshLocalHostStatusAsync(bool allowConflictPrompt = false)
    {
        var res = await _engine.RunCommandAsync("host-status", null);
        if (res.ExitCode != 0 || res.ResultEvent?.Data is null)
        {
            SetSidebarHostSvc("被动连接：未知", DotNeutral);
            return;
        }

        var st = JsonSerializer.Deserialize<WindowsHostStatus>(res.ResultEvent.Data.Value.GetRawText(), FrdpConstants.JsonOptions);
        if (st is null) return;

        bool isHostModeActive = st.ServiceInstalled || st.ServiceRunning || st.ConfiguredHost is not null;
        HostConfigIssue issue = HostConfigIssue.None;
        if (isHostModeActive && (!st.RdpEnabled || !st.TermServiceRunning))
        {
            issue = HostConfigIssue.RdpDisabled;
        }
        else if (st.RdpEnabled && st.ForceGuestEnabled && st.NlaEnabled)
        {
            issue = HostConfigIssue.ForceGuestNlaConflict;
        }
        else if (isHostModeActive && st.RdpEnabled && st.TermServiceRunning && !st.ForceGuestEnabled && !st.NlaEnabled)
        {
            issue = HostConfigIssue.ClassicNlaDisabled;
        }

        bool rdpReady = st.RdpEnabled && st.TermServiceRunning && (st.ForceGuestEnabled ? !st.NlaEnabled : st.NlaEnabled);

        if (issue == HostConfigIssue.ForceGuestNlaConflict)
        {
            SetPillWarning(PillRdp, TxtPillRdp, "NLA 与共享冲突");
            BannerForceGuestConflict.Visibility = Visibility.Visible;
            TxtForceGuestConflict.Text = "检测到本机 LSA 处于「仅来宾」局域网共享模式 (forceguest=1)，与强制 NLA 冲突会导致远程连接报「无法连接到本地安全机构 (0x80090304)」。点击右侧按钮将自动关闭 NLA（仍保留 TLS 与 FRP 端到端加密），兼顾局域网免密共享与远程访问。";
            BtnFixHostRdpQuick.Content = "立即自动修复";
        }
        else if (issue == HostConfigIssue.RdpDisabled)
        {
            SetPillWarning(PillRdp, TxtPillRdp, !st.RdpEnabled ? "RDP 已被关闭" : "RDP 服务已停止");
            BannerForceGuestConflict.Visibility = Visibility.Visible;
            TxtForceGuestConflict.Text = !st.RdpEnabled
                ? "检测到本机 Windows 远程桌面已被关闭 (fDenyTSConnections=1)，其他电脑当前无法连入本机。点击右侧按钮可立即重新开启（不中断 FRDPHostService 隧道）。"
                : "检测到 Windows 远程桌面服务 (TermService) 未运行，其他电脑当前无法连入本机。点击右侧按钮可立即修复并启动。";
            BtnFixHostRdpQuick.Content = "立即自动修复";
        }
        else if (issue == HostConfigIssue.ClassicNlaDisabled)
        {
            SetPillWarning(PillRdp, TxtPillRdp, "建议开启 NLA");
            BannerForceGuestConflict.Visibility = Visibility.Visible;
            TxtForceGuestConflict.Text = "检测到本机已切回经典共享模式 (forceguest=0)，但远程桌面 NLA 尚未开启。建议点击右侧按钮恢复强制 NLA，以获得更强安全防护与凭据直通体验。";
            BtnFixHostRdpQuick.Content = "恢复 NLA";
        }
        else if (rdpReady)
        {
            SetPill(PillRdp, TxtPillRdp, st.ForceGuestEnabled ? "RDP 已就绪（共享兼容）" : "RDP + NLA 已就绪", true);
            BannerForceGuestConflict.Visibility = Visibility.Collapsed;
            _lastPromptedHostIssue = HostConfigIssue.None;
        }
        else
        {
            SetPill(PillRdp, TxtPillRdp, "RDP 未开启", false);
            BannerForceGuestConflict.Visibility = Visibility.Collapsed;
            _lastPromptedHostIssue = HostConfigIssue.None;
        }

        _currentHostConfigIssue = issue;
        _hostServiceInstalled = st.ServiceInstalled;
        _hostServiceRunning = st.ServiceRunning;
        _localHostInfo = st.ConfiguredHost;
        SyncLegalNoticeCheckboxUi(st.LegalNoticeEnabled, st.RemoteActivity?.LegalNoticeActive ?? _remoteState.LegalNoticeActive);
        _remoteMonitor?.ApplyExternalSnapshot(st.RemoteActivity);
        UpdateSidebarHostControlUi();
        UpdateHostServicePillUi();

        if (rdpReady && st.ServiceRunning)
        {
            Step2Badge.Background = (Brush)FindResource("SuccessText");
            Step2BadgeText.Text = "✓";
            BtnSetupHost.Content = "更新本机配置";
            BtnSetupHost.Style = (Style)FindResource("SecondaryButton");
            if (BtnGenerateShareCode is not null)
            {
                BtnGenerateShareCode.Style = (Style)FindResource("PrimaryButton");
            }
        }
        else
        {
            Step2Badge.Background = (Brush)FindResource("BrandPrimary");
            Step2BadgeText.Text = "2";
            BtnSetupHost.Content = "一键开启本机远程访问";
            BtnSetupHost.Style = (Style)FindResource("PrimaryButton");
            if (BtnGenerateShareCode is not null)
            {
                BtnGenerateShareCode.Style = (Style)FindResource("SecondaryButton");
            }
        }

        string h264 = st.H264HardwareEnabled ? "已开启" : "未开启";
        string shareModel = st.ForceGuestEnabled ? "仅来宾 (自动免 NLA)" : "经典 (强制 NLA)";
        string lockout = st.LockoutThreshold > 0 ? $"账户锁定 {st.LockoutThreshold} 次" : "建议开启账户防爆破锁定";
        TxtStatExtra.Text = $"计算机名：{st.MachineName} · 共享模型：{shareModel} · H.264 硬编：{h264} · {lockout}";

        if (!_hostFormInitialized)
        {
            _hostFormInitialized = true;
            if (string.IsNullOrWhiteSpace(TxtHostDisplayName.Text))
            {
                TxtHostDisplayName.Text = !string.IsNullOrWhiteSpace(_localHostInfo?.Name)
                    ? _localHostInfo.Name
                    : st.MachineName;
            }
            if (string.IsNullOrWhiteSpace(TxtHostRdpUser.Text))
            {
                TxtHostRdpUser.Text = !string.IsNullOrWhiteSpace(_localHostInfo?.RdpUsername)
                    ? _localHostInfo.RdpUsername
                    : st.CurrentUser;
            }
            if (_localHostInfo is not null)
            {
                CmbHostProto.SelectedIndex = string.Equals(_localHostInfo.Protocol, "tcp", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
            }
            if (st.ServiceInstalled || st.RdpEnabled)
            {
                ChkEnableH264.IsChecked = st.H264HardwareEnabled;
                ChkEnableAvc444.IsChecked = st.Avc444Enabled;
            }
        }
        else
        {
            if (string.IsNullOrWhiteSpace(TxtHostDisplayName.Text)) TxtHostDisplayName.Text = st.MachineName;
            if (string.IsNullOrWhiteSpace(TxtHostRdpUser.Text)) TxtHostRdpUser.Text = st.CurrentUser;
        }

        _localTunProxyDetected = st.TunProxyDetected;
        if (st.TunProxyDetected)
        {
            BannerTunWarning.Visibility = Visibility.Visible;
            string stunTarget = _activeRelayInfo?.SelfHostedStun == true
                ? $"中转与自建 STUN（{_activeRelayInfo.ServerAddr}）"
                : $"中转服务器 IP、STUN（{(!string.IsNullOrWhiteSpace(_activeRelayInfo?.StunServer) ? _activeRelayInfo.StunServer : "stun.miwifi.com")}）";
            TxtTunWarning.Text = $"检测到虚拟代理网卡（{string.Join(", ", st.TunProxyAdapters)}）：请将{stunTarget}与 frdp-engine.exe 设为直连（DIRECT），否则可能影响 P2P 直连。";
        }
        else
        {
            BannerTunWarning.Visibility = Visibility.Collapsed;
        }

        if (_activeRelayInfo is null && _localHostInfo is not null && !string.IsNullOrWhiteSpace(_localHostInfo.RelayAddr) && !string.IsNullOrWhiteSpace(_localHostInfo.AuthToken))
        {
            string recStun = string.IsNullOrWhiteSpace(_localHostInfo.StunServer) ? FrdpConstants.DefaultStunServer : _localHostInfo.StunServer;
            bool recSelfHosted = FrdpConstants.IsStunOnRelayHost(_localHostInfo.RelayAddr, recStun, out int recStunPort);
            var recovered = new RelayServerInfo
            {
                Id = $"relay-{_localHostInfo.RelayAddr.Replace('.', '-')}-{_localHostInfo.RelayPort}",
                Name = _localHostInfo.RelayAddr,
                ServerAddr = _localHostInfo.RelayAddr,
                ServerPort = _localHostInfo.RelayPort,
                AuthToken = _localHostInfo.AuthToken,
                Protocol = string.IsNullOrWhiteSpace(_localHostInfo.Protocol) ? "quic" : _localHostInfo.Protocol,
                WireProtocol = _localHostInfo.WireProtocol,
                TlsCaCertPem = _localHostInfo.TlsCaCertPem,
                StunServer = recStun,
                SelfHostedStun = recSelfHosted,
                StunPort = recStunPort,
                TelemetryEnabled = _localHostInfo.TelemetryEnabled,
                TelemetryPort = _localHostInfo.TelemetryPort,
                StcpBandwidthLimit = _localHostInfo.StcpBandwidthLimit
            };
            _store.UpsertRelay(_data, recovered);
            RefreshRelayBindings();
            _activeRelayInfo = recovered;
            _editingRelayForm = false;
            SyncHostProtocolFromActiveRelay();
            UpdateRelayStepView();
            SelectSetupSubTab(showRelayTab: false);
        }
        UpdateShareCard();

        if (allowConflictPrompt && isHostModeActive && !_hostConfigMutationInProgress && !_upgrade.IsExecuting &&
            issue is HostConfigIssue.ForceGuestNlaConflict or HostConfigIssue.RdpDisabled &&
            issue != _lastPromptedHostIssue && !_hostAlertDialogOpen)
        {
            await NotifyAndPromptHostConfigIssueAsync(issue, st);
        }
    }

    private async Task NotifyAndPromptHostConfigIssueAsync(HostConfigIssue issue, WindowsHostStatus st)
    {
        _lastPromptedHostIssue = issue;

        string balloonTitle;
        string balloonText;
        string dlgTitle;
        string dlgSubtitle;
        string dlgDetail;
        string dlgRepairNote;

        if (issue == HostConfigIssue.ForceGuestNlaConflict)
        {
            balloonTitle = "FRDP 检测到 NLA 与共享配置冲突";
            balloonText = "本机「仅来宾」共享 (forceguest=1) 与强制 NLA 冲突，将导致远端连入报 0x80090304，点击查看并一键修复。";
            dlgTitle = "系统共享策略与远程桌面 NLA 发生冲突";
            dlgSubtitle = "本机配置已变动，将影响其他电脑通过 FRDP 远程连入本机";
            dlgDetail = "检测到 Windows LSA 当前处于「仅来宾」局域网共享模式 (forceguest=1)，同时远程桌面开启了强制 NLA (UserAuthentication=1)。在此组合下，其他电脑远程连入本机将直接报错「出现身份验证错误。无法连接到本地安全机构 (0x80090304)」。";
            dlgRepairNote = "点击「立即自动修复」将保留局域网仅来宾免密共享不变，自动关闭 NLA 并保持 TLS 协商与 FRP 端到端加密（不开放公网 3389，不中断后台服务）。";
        }
        else
        {
            balloonTitle = "FRDP 检测到本机远程桌面异常";
            balloonText = !st.RdpEnabled
                ? "本机 Windows 远程桌面已被关闭，其他电脑将无法连入本机，点击立即修复。"
                : "本机 TermService 服务已停止，其他电脑将无法连入本机，点击立即修复。";
            dlgTitle = !st.RdpEnabled ? "本机 Windows 远程桌面已被关闭" : "本机远程桌面服务 (TermService) 已停止";
            dlgSubtitle = "检测到系统配置变动，将导致其他电脑无法通过 FRDP 连入本机";
            dlgDetail = !st.RdpEnabled
                ? "本机已启用 FRDP 被控服务 (FRDPHostService)，但系统远程桌面开关 (fDenyTSConnections) 已被改为关闭状态，远端连接请求将被直接拒绝。"
                : "本机已启用 FRDP 被控服务 (FRDPHostService)，但 Windows 原生远程桌面服务 (TermService) 当前未运行，远端将无法建立桌面会话。";
            dlgRepairNote = "点击「立即自动修复」将重新开启本机 Windows 远程桌面并按当前共享模式自动适配 NLA（不开放公网 3389，不中断后台隧道）。";
        }

        AppendLog("warn", $"[配置监控告警] {dlgTitle}：{dlgDetail}");

        bool mainVisible = IsVisible && WindowState != WindowState.Minimized;
        if (_trayIcon is not null && !mainVisible)
        {
            _balloonAction = TrayBalloonAction.OpenSetup;
            _trayIcon.ShowBalloonTip(6000, balloonTitle, balloonText, Forms.ToolTipIcon.Warning);
        }

        if (!mainVisible) return;

        _hostAlertDialogOpen = true;
        HostConfigAlertAction action;
        try
        {
            var dlg = new HostConfigAlertDialog(
                dlgTitle,
                dlgSubtitle,
                dlgDetail,
                dlgRepairNote,
                EngineClient.IsCurrentProcessAdmin() ? "立即自动修复" : "提权并自动修复")
            {
                Owner = this,
                WindowStartupLocation = WindowStartupLocation.CenterOwner
            };

            dlg.ShowDialog();
            action = dlg.SelectedAction;
        }
        finally
        {
            _hostAlertDialogOpen = false;
        }

        if (action == HostConfigAlertAction.FixNow)
        {
            RestoreFromTray();
            SelectSetupSubTab(showRelayTab: false);
            NavSetup.IsChecked = true;
            await FixHostRdpConfigAsync(showSuccessToast: true);
        }
        else if (action == HostConfigAlertAction.OpenSetup)
        {
            RestoreFromTray();
            SelectSetupSubTab(showRelayTab: false);
            NavSetup.IsChecked = true;
        }
    }

    private async void OnFixHostRdpQuickClick(object sender, RoutedEventArgs e)
    {
        try
        {
            await FixHostRdpConfigAsync(showSuccessToast: false);
        }
        catch (Exception ex)
        {
            AppendLog("error", $"自动修复本机 RDP 配置异常: {ex.Message}");
        }
    }

    private async Task FixHostRdpConfigAsync(bool showSuccessToast)
    {
        if (!EngineClient.IsCurrentProcessAdmin())
        {
            if (EngineClient.RestartElevated("--auto-fix-host-rdp"))
            {
                PrepareForceExit();
                Close();
            }
            return;
        }

        if (_hostConfigMutationInProgress) return;
        _hostConfigMutationInProgress = true;
        BtnFixHostRdpQuick.IsEnabled = false;
        BtnSetupHost.IsEnabled = false;
        TxtHostActionStatus.Visibility = Visibility.Visible;
        TxtHostActionStatus.Text = "正在按当前共享模式自动修复本机 RDP / NLA 配置...";

        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
            var res = await _engine.RunCommandAsync("host-fix-rdp", new
            {
                enableH264 = ChkEnableH264.IsChecked == true,
                enableAvc444 = ChkEnableAvc444.IsChecked == true
            }, ev => RunOnUi(() =>
            {
                if (!string.IsNullOrWhiteSpace(ev.Message))
                {
                    TxtHostActionStatus.Text = ev.Message;
                    AppendLog(string.IsNullOrWhiteSpace(ev.Level) ? "info" : ev.Level, ev.Message);
                }
            }), cts.Token);

            _hostConfigWatcher.SyncBaseline();

            if (res.ExitCode == 0)
            {
                string okMsg = res.ResultEvent?.Message ?? "已自动修复本机远程桌面配置。";
                await RefreshLocalHostStatusAsync(allowConflictPrompt: false);
                TxtHostActionStatus.Text = okMsg;
                if (showSuccessToast && _trayIcon is not null)
                {
                    _balloonAction = TrayBalloonAction.None;
                    _trayIcon.ShowBalloonTip(3500, "FRDP 配置已自动修复", okMsg, Forms.ToolTipIcon.Info);
                }
            }
            else
            {
                string errMsg = res.ErrorEvent?.Message ?? "自动修复失败，请检查管理员权限或查看运行日志。";
                TxtHostActionStatus.Text = errMsg;
                MessageBox.Show(this, errMsg, "自动修复失败", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
        catch (OperationCanceledException)
        {
            TxtHostActionStatus.Text = "自动修复操作超时，请重试或查看运行日志。";
            AppendLog("warn", "host-fix-rdp 操作超时。");
        }
        catch (Exception ex)
        {
            TxtHostActionStatus.Text = $"自动修复异常：{ex.Message}";
            AppendLog("error", $"host-fix-rdp 异常：{ex.Message}");
            MessageBox.Show(this, $"自动修复异常：{ex.Message}", "自动修复失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            _hostConfigWatcher.SyncBaseline();
            _hostConfigMutationInProgress = false;
            BtnFixHostRdpQuick.IsEnabled = true;
            BtnSetupHost.IsEnabled = true;
        }
    }

    private void SetPill(Border pill, TextBlock tb, string text, bool ok)
    {
        tb.Text = text;
        pill.Background = (Brush)FindResource(ok ? "SuccessBg" : "NeutralPillBg");
        tb.Foreground = (Brush)FindResource(ok ? "SuccessText" : "TextSecondary");
    }

    private void SetPillWarning(Border pill, TextBlock tb, string text)
    {
        tb.Text = text;
        pill.Background = (Brush)FindResource("WarningBg");
        tb.Foreground = (Brush)FindResource("WarningText");
    }

    private async void OnRefreshHostStatusClick(object sender, RoutedEventArgs e)
    {
        try
        {
            await RefreshLocalHostStatusAsync();
        }
        catch (Exception ex)
        {
            AppendLog("warn", $"刷新本机状态异常: {ex.Message}");
        }
    }

    private async void OnSetupHostClick(object sender, RoutedEventArgs e)
    {
        if (_activeRelayInfo is null || string.IsNullOrWhiteSpace(_activeRelayInfo.AuthToken))
        {
            MessageBox.Show(this, "请先切换到「公网中转部署」完成部署（或填入已有中转 Token 与 TLS CA 证书）。", "请先配置公网中转", MessageBoxButton.OK, MessageBoxImage.Information);
            SelectSetupSubTab(showRelayTab: true);
            return;
        }
        if (!PemHelper.IsValidCaCertificatePem(_activeRelayInfo.TlsCaCertPem, requireCaConstraint: false, rejectExpired: false))
        {
            MessageBox.Show(this, "当前中转配置缺少有效的中转 TLS CA 证书（FRDP v2.0+ 强制校验 CA）。\n\n请切换到「公网中转部署」重新部署，或从「远程连接」导入新版连接码后点击「复用此中转配置到本机」。", "缺少 TLS CA 证书", MessageBoxButton.OK, MessageBoxImage.Warning);
            SelectSetupSubTab(showRelayTab: true);
            return;
        }

        if (!EngineClient.IsCurrentProcessAdmin())
        {
            if (MessageBox.Show(this, "开启本机远程桌面与安装后台服务需要管理员权限，是否立即以管理员身份重启？",
                    "需要管理员权限", MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes &&
                EngineClient.RestartElevated())
            {
                PrepareForceExit();
                Close();
            }
            return;
        }

        BtnSetupHost.IsEnabled = false;
        BtnFixHostRdpQuick.IsEnabled = false;
        _hostConfigMutationInProgress = true;
        TxtHostActionStatus.Visibility = Visibility.Visible;
        TxtHostActionStatus.Text = "正在配置本机 RDP 并启动后台服务...";

        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(90));
            var res = await _engine.RunCommandAsync("host-setup", new
            {
                relayAddr = _activeRelayInfo.ServerAddr,
                relayPort = _activeRelayInfo.ServerPort,
                authToken = _activeRelayInfo.AuthToken,
                protocol = CmbHostProto.SelectedIndex == 1 ? "tcp" : "quic",
                wireProtocol = "v2",
                tlsCaCertPem = _activeRelayInfo.TlsCaCertPem ?? "",
                stunServer = string.IsNullOrWhiteSpace(_activeRelayInfo.StunServer) ? FrdpConstants.DefaultStunServer : _activeRelayInfo.StunServer,
                hostName = TxtHostDisplayName.Text.Trim(),
                hostId = _localHostInfo?.Id ?? "",
                secretKey = _localHostInfo?.SecretKey ?? "",
                rdpUsername = TxtHostRdpUser.Text.Trim(),
                stcpBandwidthLimit = _activeRelayInfo.StcpBandwidthLimit ?? "",
                configureRdp = ChkEnableRdp.IsChecked == true,
                enableH264 = ChkEnableH264.IsChecked == true,
                enableAvc444 = ChkEnableAvc444.IsChecked == true,
                installService = ChkInstallSvc.IsChecked == true,
                legalNoticeEnabled = ChkLegalNoticeOnRemote.IsChecked == true,
                telemetryEnabled = _data.Preferences?.TelemetryUploadEnabled == true,
                telemetryPort = ResolveTelemetryPortForLocalHost(),
                engineExePath = _engine.EnginePath
            }, ev => RunOnUi(() =>
            {
                TxtHostActionStatus.Text = ev.Message;
                AppendLog(string.IsNullOrWhiteSpace(ev.Level) ? "info" : ev.Level, ev.Message);
            }), cts.Token);

            _hostConfigWatcher.SyncBaseline();

            if (res.ExitCode == 0 && res.ResultEvent?.Data is JsonElement el)
            {
                _localHostInfo = JsonSerializer.Deserialize<HostConnectionInfo>(el.GetRawText(), FrdpConstants.JsonOptions);
                await RefreshLocalHostStatusAsync(allowConflictPrompt: false);
                TxtHostActionStatus.Text = "配置完成！请点击下方「生成加密连接码」分享给其他 Windows 电脑。";
            }
            else
            {
                string msg = res.ErrorEvent?.Message ?? "开启失败";
                TxtHostActionStatus.Text = msg;
                MessageBox.Show(this, msg, "配置失败", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
        catch (OperationCanceledException)
        {
            TxtHostActionStatus.Text = "本机服务配置超时，请检查 Windows 服务状态后重试。";
            AppendLog("warn", "host-setup 执行超时。");
        }
        catch (Exception ex)
        {
            TxtHostActionStatus.Text = $"本机服务配置异常：{ex.Message}";
            AppendLog("error", $"host-setup 异常：{ex.Message}");
            MessageBox.Show(this, $"本机服务配置异常：{ex.Message}", "配置失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            _hostConfigWatcher.SyncBaseline();
            _hostConfigMutationInProgress = false;
            BtnSetupHost.IsEnabled = true;
            BtnFixHostRdpQuick.IsEnabled = true;
        }
    }

    private async void OnUninstallHostClick(object sender, RoutedEventArgs e)
    {
        if (!EngineClient.IsCurrentProcessAdmin())
        {
            if (MessageBox.Show(this, "卸载系统服务需要管理员权限，是否立即以管理员身份重启 FRDP？",
                    "需要管理员权限", MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes &&
                EngineClient.RestartElevated())
            {
                PrepareForceExit();
                Close();
            }
            return;
        }
        if (MessageBox.Show(this, "确认停止并卸载本机后台服务 FRDPHostService？", "确认卸载", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
            return;

        BtnUninstallHost.IsEnabled = false;
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
            var res = await _engine.RunCommandAsync("host-uninstall", null, ev => RunOnUi(() => AppendLog("info", ev.Message)), cts.Token);
            if (res.ExitCode == 0)
            {
                _localHostInfo = null;
                await RefreshLocalHostStatusAsync();
                TxtHostActionStatus.Visibility = Visibility.Visible;
                TxtHostActionStatus.Text = "本机后台服务已卸载。";
            }
            else
            {
                MessageBox.Show(this, res.ErrorEvent?.Message ?? "卸载失败", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
        catch (OperationCanceledException)
        {
            AppendLog("warn", "卸载本机服务超时。");
            MessageBox.Show(this, "卸载本机服务超时，请检查服务管理器状态。", "超时", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        catch (Exception ex)
        {
            AppendLog("error", $"卸载本机服务异常：{ex.Message}");
            MessageBox.Show(this, $"卸载本机服务异常：{ex.Message}", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            BtnUninstallHost.IsEnabled = true;
        }
    }

    private void UpdateShareCard()
    {
        if (_localHostInfo is null)
        {
            CardShareHost.Visibility = Visibility.Collapsed;
            return;
        }
        CardShareHost.Visibility = Visibility.Visible;
        TxtShareSummaryLine.Text = $"主机：{_localHostInfo.Name} · 中转：{_localHostInfo.RelayAddr}:{_localHostInfo.RelayPort} · 代理：{_localHostInfo.XtcpProxyName}";
        TxtLocalHostInfo.Text = BuildLocalHostSummary(_localHostInfo, _showHostSecret);
    }

    private void OnToggleDetailsDrawerClick(object sender, RoutedEventArgs e)
    {
        bool show = PanelHostDetailsDrawer.Visibility != Visibility.Visible;
        PanelHostDetailsDrawer.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        BtnToggleDetailsDrawer.Content = show ? "收起连接信息" : "查看连接信息";
    }

    private void OnToggleHostSecretClick(object sender, RoutedEventArgs e)
    {
        _showHostSecret = !_showHostSecret;
        BtnToggleHostSecret.Content = _showHostSecret ? "隐藏密钥" : "显示完整密钥";
        UpdateShareCard();
        if (_showHostSecret) ScheduleSecretAutoHide();
    }

    private void OnCopyHostInfoClick(object sender, RoutedEventArgs e)
    {
        if (_localHostInfo is null) return;
        TxtHostActionStatus.Visibility = Visibility.Visible;
        bool ok = TrySetClipboardText(BuildLocalHostSummary(_localHostInfo, reveal: true), out _, sensitive: true);
        TxtHostActionStatus.Foreground = (Brush)FindResource(ok ? "SuccessText" : "WarningText");
        TxtHostActionStatus.Text = ok
            ? "已安全复制中转与本机完整连接信息（不入历史/云同步，45 秒后自动清空）。"
            : "剪贴板当前被其他程序占用，请稍后重试或手动选中上方文本框复制。";
    }

    private void OnGenerateShareCodeClick(object sender, RoutedEventArgs e)
    {
        if (_localHostInfo is null) return;
        var dlg = new ShareCodeDialog(_engine, _localHostInfo) { Owner = this };
        dlg.ShowDialog();
    }

    private static string FormatActiveSessionMeta(ActiveRemoteSession s)
    {
        var parts = new List<string>();
        if (!string.IsNullOrWhiteSpace(s.UserName)) parts.Add($"账号：{s.UserName}");
        parts.Add($"方式：{RemoteActivityMonitor.FormatAccessChannel(s.AccessChannel)}");
        if (!string.IsNullOrWhiteSpace(s.PeerAddr)) parts.Add($"来源：{s.PeerAddr}");
        if (DateTimeOffset.TryParse(s.ConnectedAt, out var dt))
        {
            parts.Add($"开始于 {dt.ToLocalTime():HH:mm:ss}");
        }
        return string.Join(" · ", parts);
    }

    private static string FormatSessionTimeRange(string startIso, string endIso)
    {
        string start = DateTimeOffset.TryParse(startIso, out var s)
            ? (s.ToLocalTime().Date == DateTime.Today ? s.ToLocalTime().ToString("HH:mm") : s.ToLocalTime().ToString("MM-dd HH:mm"))
            : "-";
        if (string.IsNullOrWhiteSpace(endIso))
        {
            return $"{start} 至今";
        }
        string end = DateTimeOffset.TryParse(endIso, out var e)
            ? e.ToLocalTime().ToString("HH:mm")
            : "-";
        return $"{start} – {end}";
    }

    private static string FormatDurationCN(long seconds)
    {
        if (seconds < 60) return $"{Math.Max(1, seconds)} 秒";
        long mins = seconds / 60;
        long remSec = seconds % 60;
        if (mins < 60) return remSec > 0 ? $"{mins} 分 {remSec} 秒" : $"{mins} 分钟";
        long hours = mins / 60;
        long remMin = mins % 60;
        return remMin > 0 ? $"{hours} 小时 {remMin} 分" : $"{hours} 小时";
    }

    private sealed class RemoteSessionDisplayItem
    {
        public string PrimaryLine { get; init; } = string.Empty;
        public string DetailLine { get; init; } = string.Empty;
        public string TimeRangeLine { get; init; } = string.Empty;
        public string StatusText { get; init; } = string.Empty;
        public Brush StatusBg { get; init; } = System.Windows.Media.Brushes.Transparent;
        public Brush StatusFg { get; init; } = System.Windows.Media.Brushes.Black;
    }
}
