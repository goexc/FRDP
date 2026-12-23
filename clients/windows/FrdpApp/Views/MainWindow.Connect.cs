using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using FrdpApp.Models;
using FrdpApp.Services;
using Brush = System.Windows.Media.Brush;
using MessageBox = System.Windows.MessageBox;

namespace FrdpApp.Views;

/// <summary>
/// View 1 (Remote Connect): saved host list, search/context-menu, read-only connection info drawer,
/// and concurrent multi-host session rendering powered by TunnelSessionManager.
/// </summary>
public partial class MainWindow
{
    private void OnHostSearchChanged(object sender, TextChangedEventArgs e)
    {
        _hostSearchQuery = TxtHostSearch?.Text ?? string.Empty;
        if (TxtHostSearchPlaceholder is not null)
        {
            TxtHostSearchPlaceholder.Visibility = string.IsNullOrEmpty(_hostSearchQuery) ? Visibility.Visible : Visibility.Collapsed;
        }
        if (BtnClearHostSearch is not null)
        {
            BtnClearHostSearch.Visibility = string.IsNullOrEmpty(_hostSearchQuery) ? Visibility.Collapsed : Visibility.Visible;
        }
        RefreshHostBindings();
    }

    private void OnClearHostSearchClick(object sender, RoutedEventArgs e)
    {
        TxtHostSearch.Text = string.Empty;
        TxtHostSearch.Focus();
    }

    private void OnHostListDoubleClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (LstHosts.SelectedItem is not HostConnectionInfo h) return;
        if (_sessions.IsHostRunning(h.Id))
        {
            if (BtnLaunchMstscNow.IsEnabled)
            {
                OnLaunchMstscNowClick(sender, new RoutedEventArgs());
            }
            return;
        }
        StartSelectedHostTunnel(autoLaunchMstsc: true);
    }

    private void OnHostListKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == System.Windows.Input.Key.Enter && LstHosts.SelectedItem is HostConnectionInfo h)
        {
            e.Handled = true;
            if (_sessions.IsHostRunning(h.Id))
            {
                if (BtnLaunchMstscNow.IsEnabled)
                {
                    OnLaunchMstscNowClick(sender, new RoutedEventArgs());
                }
            }
            else
            {
                StartSelectedHostTunnel(autoLaunchMstsc: true);
            }
        }
    }

    private void OnHostContextMenuOpened(object sender, RoutedEventArgs e)
    {
        if (MenuHostDisconnect is null) return;
        bool active = LstHosts.SelectedItem is HostConnectionInfo h && _sessions.IsHostRunning(h.Id);
        MenuHostDisconnect.Visibility = active ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnDisconnectSelectedHostContextClick(object sender, RoutedEventArgs e)
    {
        if (LstHosts.SelectedItem is not HostConnectionInfo h) return;
        _sessions.DisconnectHost(h.Id, "已断开远程隧道。");
    }

    private void OnHostSelected(object sender, SelectionChangedEventArgs e)
    {
        if (LstHosts.SelectedItem is not HostConnectionInfo h) return;
        _showSelectedHostSecret = false;
        BtnToggleSelectedSecret.Content = "显示密钥";
        TxtSelectedInfoHint.Text = string.Empty;

        TxtSelectedHostTitle.Text = h.Name;
        string userHint = string.IsNullOrWhiteSpace(h.RdpUsername) ? "" : $" · 账号 {h.RdpUsername}";
        string secHint = PemHelper.IsValidCaCertificatePem(h.TlsCaCertPem, requireCaConstraint: false, rejectExpired: false)
            ? " · Wire v2 · TLS CA 强校验"
            : " · ⚠ 缺少 TLS CA（请重新导入新版连接码）";
        TxtSelectedHostMeta.Text = $"中转 {h.RelayAddr}:{h.RelayPort} · {h.Protocol.ToUpperInvariant()}{secHint}{userHint}";

        _syncingHostSelection = true;
        try
        {
            string effectivePreset = string.IsNullOrWhiteSpace(h.PreferredPreset)
                ? (_data.Preferences?.DefaultRdpPreset ?? "p2p_hq")
                : h.PreferredPreset;
            CmbRdpPreset.SelectedIndex = string.Equals(effectivePreset, "relay_lite", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
        }
        finally
        {
            _syncingHostSelection = false;
        }

        RenderSelectedHostInfoCard();
        RefreshSelectedHostConnectionUi();
    }

    private void OnRdpPresetChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_syncingHostSelection || LstHosts.SelectedItem is not HostConnectionInfo h) return;
        string preset = (CmbRdpPreset.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "p2p_hq";
        if (!string.Equals(h.PreferredPreset, preset, StringComparison.OrdinalIgnoreCase))
        {
            h.PreferredPreset = preset;
            _store.Save(_data);
        }
    }

    private string ResolveEffectiveRdpPreset(HostConnectionInfo host)
    {
        if (LstHosts.SelectedItem is HostConnectionInfo selected &&
            string.Equals(selected.Id, host.Id, StringComparison.OrdinalIgnoreCase))
        {
            string? selectedTag = (CmbRdpPreset.SelectedItem as ComboBoxItem)?.Tag?.ToString();
            if (!string.IsNullOrWhiteSpace(selectedTag)) return selectedTag;
        }
        return !string.IsNullOrWhiteSpace(host.PreferredPreset)
            ? host.PreferredPreset
            : (_data.Preferences?.DefaultRdpPreset ?? "p2p_hq");
    }

    private TunnelLaunchPreferences GetTunnelLaunchPreferences() => new(
        RedirectClipboard: _data.Preferences?.RedirectClipboard ?? true,
        RedirectPrinters: _data.Preferences?.RedirectPrinters ?? true,
        AutoDisconnectOnMstscExit: _data.Preferences?.AutoDisconnectOnMstscExit ?? true);

    private void OnTunnelSessionUpdated(string hostId)
    {
        if (LstHosts.SelectedItem is HostConnectionInfo selected &&
            string.Equals(selected.Id, hostId, StringComparison.OrdinalIgnoreCase))
        {
            RefreshSelectedHostConnectionUi();
        }
        SyncHostListSessionIndicators();
    }

    private void OnActiveSessionsChanged()
    {
        SyncHostListSessionIndicators();
        RefreshSelectedHostConnectionUi();
        UpdateSidebarTunnelSummary();
        RebuildTrayActiveSessionsMenu();
        RefreshTrayAppearance();

        int activeCount = _sessions.ActiveSessionCount;
        if (BtnDisconnectAll is not null)
        {
            BtnDisconnectAll.Visibility = activeCount >= 2 ? Visibility.Visible : Visibility.Collapsed;
            BtnDisconnectAll.Content = $"全部断开 ({activeCount})";
        }
    }

    private void SyncHostListSessionIndicators()
    {
        foreach (var h in _data.Hosts)
        {
            var session = _sessions.GetSession(h.Id);
            if (session is not null && session.IsRunning)
            {
                var (label, color) = session.GetListIndicator();
                h.IsSessionActive = true;
                h.ActiveStatusLabel = label;
                h.ActiveDotColor = color;
            }
            else
            {
                h.IsSessionActive = false;
                h.ActiveStatusLabel = string.Empty;
                h.ActiveDotColor = "#94A3B8";
            }
        }
    }

    private void RefreshSelectedHostConnectionUi()
    {
        if (LstHosts.SelectedItem is not HostConnectionInfo selected) return;
        var session = _sessions.GetSession(selected.Id);

        if (session is not null && session.IsRunning)
        {
            BtnConnectMstsc.Visibility = Visibility.Collapsed;
            BtnLaunchMstscNow.Visibility = Visibility.Visible;
            BtnLaunchMstscNow.IsEnabled = session.CanLaunchMstsc;
            UpdateLaunchMstscButtonAppearance(session);
            BtnDisconnect.Content = "断开连接";
            BtnDisconnect.Visibility = Visibility.Visible;
            BtnConnectOnly.IsEnabled = false;

            ApplyTunnelBadge(session.BadgeText, session.BadgeBgKey, session.BadgeFgKey);
            TxtTunnelMessage.Text = session.TunnelMessage;
            TxtLiveLocalAddr.Text = session.LiveLocalAddrText;
            TxtLiveRemoteAddr.Text = session.LiveRemoteAddrText;
            TxtLiveNatType.Text = session.LiveNatTypeText;
            TxtLiveTransport.Text = session.LiveTransportText;
            return;
        }

        // Selected host is not currently running (may be idle or showing its own last disconnected/error status).
        BtnConnectMstsc.Content = "连接远程桌面";
        BtnConnectMstsc.Visibility = Visibility.Visible;
        BtnLaunchMstscNow.Visibility = Visibility.Collapsed;
        BtnDisconnect.Content = "断开连接";
        BtnDisconnect.Visibility = Visibility.Collapsed;
        BtnConnectOnly.IsEnabled = true;

        var otherActive = _sessions.GetActiveSessions();
        if (session is not null && !string.IsNullOrWhiteSpace(session.TunnelMessage) &&
            !string.Equals(session.TunnelMessage, TunnelSession.DefaultIdleMessage, StringComparison.Ordinal))
        {
            ApplyTunnelBadge(session.BadgeText, session.BadgeBgKey, session.BadgeFgKey);
            TxtTunnelMessage.Text = session.TunnelMessage;
        }
        else if (otherActive.Count > 0)
        {
            ApplyTunnelBadge("未连接", "NeutralPillBg", "TextSecondary");
            string activeNames = string.Join("、", otherActive.Select(s => s.Host.Name));
            TxtTunnelMessage.Text = $"支持同时连接多台电脑（当前保持在线：{activeNames}）；点击下方按钮将为「{selected.Name}」建立独立加密隧道。";
        }
        else
        {
            ApplyTunnelBadge("未连接", "NeutralPillBg", "TextSecondary");
            TxtTunnelMessage.Text = TunnelSession.DefaultIdleMessage;
        }

        TxtLiveLocalAddr.Text = "-";
        TxtLiveRemoteAddr.Text = "-";
        TxtLiveNatType.Text = "-";
        TxtLiveTransport.Text = "-";
    }

    private void UpdateLaunchMstscButtonAppearance(TunnelSession session)
    {
        if (session.P2PSwitchInProgress)
        {
            BtnLaunchMstscNow.Content = "正在切换 P2P...";
            BtnLaunchMstscNow.ToolTip = "正在通过 P2P 直连打开新桌面接管当前会话，接管完成后将自动关闭旧中转窗口。";
        }
        else if (session.P2PReadyInBackground)
        {
            BtnLaunchMstscNow.Content = "立即切换 P2P（保留桌面）";
            BtnLaunchMstscNow.ToolTip = "通过已打通的 P2P 通道打开新桌面无缝接管当前会话，并自动关闭旧中转窗口（远端已打开的程序和窗口均保留）。";
        }
        else
        {
            BtnLaunchMstscNow.Content = "再次打开桌面";
            BtnLaunchMstscNow.ToolTip = "重新打开一个指向当前加密隧道的 Windows 远程桌面窗口。";
        }
    }

    private void ApplyTunnelBadge(string text, string bgKey, string fgKey)
    {
        TxtTunnelModeBadge.Text = text;
        BadgeTunnelMode.Background = (Brush)FindResource(bgKey);
        TxtTunnelModeBadge.Foreground = (Brush)FindResource(fgKey);
    }

    private void UpdateSidebarTunnelSummary()
    {
        var active = _sessions.GetActiveSessions();
        if (active.Count == 0)
        {
            SetSidebarTunnel("主动连接：未连接", DotNeutral, targetHostName: null, tooltipOverride: null);
            return;
        }

        if (active.Count == 1)
        {
            var s = active[0];
            SetSidebarTunnel(s.SidebarStatusText, ResolveDotBrush(s.SidebarDotKey), s.Host.Name, tooltipOverride: null);
            return;
        }

        bool anyError = active.Any(s => s.SidebarDotKey == "danger");
        bool anyWarning = active.Any(s => s.SidebarDotKey == "warning");
        bool allP2P = active.All(s => s.SidebarDotKey == "success");
        Brush dot = anyError ? DotDanger : (allP2P ? DotSuccess : (anyWarning ? DotWarning : DotBrand));
        string names = string.Join("、", active.Select(s => s.Host.Name));
        string detailTip = string.Join("\n", active.Select(s => $"• {s.Host.Name}：{s.BadgeText} ({s.LiveLocalAddrText})"));
        SetSidebarTunnel($"主动连接：已连 {active.Count} 台", dot, names, tooltipOverride: detailTip);
    }

    private void SetSidebarTunnel(string statusText, Brush dotBrush, string? targetHostName, string? tooltipOverride)
    {
        TxtSidebarTunnel.Text = statusText;
        DotSidebarTunnel.Fill = dotBrush;
        if (string.IsNullOrWhiteSpace(targetHostName))
        {
            TxtSidebarTarget.Visibility = Visibility.Collapsed;
            TxtSidebarTarget.Text = string.Empty;
            TxtSidebarTarget.ToolTip = null;
        }
        else
        {
            TxtSidebarTarget.Text = $"→ {targetHostName}";
            TxtSidebarTarget.ToolTip = tooltipOverride ?? $"目标主机：{targetHostName}";
            TxtSidebarTarget.Visibility = Visibility.Visible;
        }

        if (_trayIcon is not null)
        {
            _lastTrayBaseTip = string.IsNullOrWhiteSpace(targetHostName)
                ? $"FRDP · {statusText}"
                : $"FRDP · {statusText} → {targetHostName}";
        }
        if (_trayDisconnectItem is not null)
        {
            int count = _sessions.ActiveSessionCount;
            _trayDisconnectItem.Enabled = count > 0;
            _trayDisconnectItem.Text = count > 1 ? $"断开全部隧道 ({count} 台)" : "断开当前隧道";
        }
    }

    private void RenderSelectedHostInfoCard()
    {
        if (LstHosts.SelectedItem is not HostConnectionInfo h) return;
        string stun = string.IsNullOrWhiteSpace(h.StunServer) ? FrdpConstants.DefaultStunServer : h.StunServer;
        string tlsNote = PemHelper.IsValidCaCertificatePem(h.TlsCaCertPem, requireCaConstraint: false, rejectExpired: false)
            ? "TLS CA 强校验"
            : "⚠ 缺少 TLS CA";
        TxtInfoRelayEndpoint.Text = $"{h.RelayAddr}:{h.RelayPort} ({h.Protocol.ToUpperInvariant()} · Wire v2 · {tlsNote} · STUN {stun})";
        TxtInfoAuthToken.Text = _showSelectedHostSecret ? h.AuthToken : FrdpConstants.MaskSecret(h.AuthToken);
        TxtInfoProxies.Text = $"{h.XtcpProxyName} / {h.StcpProxyName}";
        TxtInfoSecretKey.Text = _showSelectedHostSecret ? h.SecretKey : FrdpConstants.MaskSecret(h.SecretKey);
    }

    private void OnToggleSelectedHostInfoClick(object sender, RoutedEventArgs e)
    {
        bool show = PanelSelectedHostInfo.Visibility != Visibility.Visible;
        PanelSelectedHostInfo.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        BtnToggleSelectedInfo.Content = show ? "收起连接信息" : "查看连接信息";
        if (show) RenderSelectedHostInfoCard();
    }

    private void OnToggleSelectedHostSecretClick(object sender, RoutedEventArgs e)
    {
        _showSelectedHostSecret = !_showSelectedHostSecret;
        BtnToggleSelectedSecret.Content = _showSelectedHostSecret ? "隐藏密钥" : "显示密钥";
        RenderSelectedHostInfoCard();
        if (_showSelectedHostSecret) ScheduleSecretAutoHide();
    }

    private void SetSelectedInfoHint(string text, bool isSuccess)
    {
        TxtSelectedInfoHint.Foreground = (Brush)FindResource(isSuccess ? "SuccessText" : "WarningText");
        TxtSelectedInfoHint.Text = text;
    }

    private void OnCopySelectedTokenClick(object sender, RoutedEventArgs e)
    {
        if (LstHosts.SelectedItem is not HostConnectionInfo h || string.IsNullOrWhiteSpace(h.AuthToken)) return;
        bool ok = TrySetClipboardText(h.AuthToken, out _, sensitive: true);
        SetSelectedInfoHint(
            ok ? "已安全复制中转 Token（不入历史/云同步，45 秒后自动清空）" : "剪贴板正被占用，请重试或手动复制。",
            ok);
    }

    private void OnCopySelectedSecretClick(object sender, RoutedEventArgs e)
    {
        if (LstHosts.SelectedItem is not HostConnectionInfo h || string.IsNullOrWhiteSpace(h.SecretKey)) return;
        bool ok = TrySetClipboardText(h.SecretKey, out _, sensitive: true);
        SetSelectedInfoHint(
            ok ? "已安全复制主机访问密钥（不入历史/云同步，45 秒后自动清空）" : "剪贴板正被占用，请重试或手动复制。",
            ok);
    }

    private void OnCopySelectedHostAllClick(object sender, RoutedEventArgs e)
    {
        if (LstHosts.SelectedItem is not HostConnectionInfo h) return;
        bool ok = TrySetClipboardText(BuildLocalHostSummary(h, reveal: true), out _, sensitive: true);
        SetSelectedInfoHint(
            ok ? "已安全复制完整连接信息（不入历史/云同步，45 秒后自动清空）" : "剪贴板正被占用，请重试或手动复制。",
            ok);
    }

    private void OnReuseSelectedRelayClick(object sender, RoutedEventArgs e)
    {
        if (LstHosts.SelectedItem is not HostConnectionInfo h) return;
        if (string.IsNullOrWhiteSpace(h.RelayAddr) || h.RelayPort <= 0 || string.IsNullOrWhiteSpace(h.AuthToken))
        {
            MessageBox.Show(this, "当前主机缺少有效的中转服务器信息。", "无法复用", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        if (!PemHelper.IsValidCaCertificatePem(h.TlsCaCertPem, requireCaConstraint: false, rejectExpired: false))
        {
            MessageBox.Show(this, "当前主机条目缺少中转 TLS CA 证书（FRDP v2.0+ 强制校验 CA），请先重新导入新版加密连接码后再复用。", "缺少 TLS CA 证书", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        string reuseStun = string.IsNullOrWhiteSpace(h.StunServer) ? FrdpConstants.DefaultStunServer : h.StunServer;
        bool reuseSelfHosted = FrdpConstants.IsStunOnRelayHost(h.RelayAddr, reuseStun, out int reuseStunPort);
        var relay = new RelayServerInfo
        {
            Id = $"relay-{h.RelayAddr.Replace('.', '-')}-{h.RelayPort}",
            Name = h.RelayAddr,
            ServerAddr = h.RelayAddr,
            ServerPort = h.RelayPort,
            AuthToken = h.AuthToken,
            Protocol = string.IsNullOrWhiteSpace(h.Protocol) ? "quic" : h.Protocol,
            WireProtocol = "v2",
            TlsCaCertPem = PemHelper.NormalizePem(h.TlsCaCertPem),
            TlsCertFingerprint = PemHelper.ComputeCertSha256Fingerprint(h.TlsCaCertPem),
            StunServer = reuseStun,
            SelfHostedStun = reuseSelfHosted,
            StunPort = reuseStunPort,
            TelemetryEnabled = h.TelemetryEnabled,
            TelemetryPort = h.TelemetryPort,
            StcpBandwidthLimit = h.StcpBandwidthLimit,
            DeployedAt = DateTime.Now.ToString("O")
        };

        _store.UpsertRelay(_data, relay);
        RefreshRelayBindings();
        _activeRelayInfo = relay;
        _editingRelayForm = false;
        SyncHostProtocolFromActiveRelay();
        UpdateRelayStepView();

        SelectSetupSubTab(showRelayTab: false);
        NavSetup.IsChecked = true;
        AppendLog("info", $"已将「{h.Name}」的公网中转配置 ({relay.ServerAddr}:{relay.ServerPort}) 复用到本机");
        MessageBox.Show(this,
            $"已将公网中转服务器 {relay.ServerAddr}:{relay.ServerPort} 与认证 Token 自动配置到本机。\n现在直接点击「一键开启本机远程访问」即可！",
            "已复用中转配置", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void OnImportShareCodeClick(object sender, RoutedEventArgs e)
    {
        var dlg = new ShareCodeDialog(_engine, hostToEncode: null) { Owner = this };
        if (dlg.ShowDialog() == true && dlg.ImportedHost is not null)
        {
            if (dlg.ImportedHost.FallbackTimeoutMs <= 0 || dlg.ImportedHost.FallbackTimeoutMs == 2500)
            {
                dlg.ImportedHost.FallbackTimeoutMs = FrdpConstants.DefaultFallbackTimeoutMs;
            }
            if (string.IsNullOrWhiteSpace(dlg.ImportedHost.PreferredPreset))
            {
                dlg.ImportedHost.PreferredPreset = _data.Preferences?.DefaultRdpPreset ?? "p2p_hq";
            }
            _store.UpsertHost(_data, dlg.ImportedHost);
            RefreshHostBindings();
            LstHosts.SelectedItem = _hosts.FirstOrDefault(h => h.Id == dlg.ImportedHost.Id);
            AppendLog("info", $"已导入远程电脑：{dlg.ImportedHost.Name} ({dlg.ImportedHost.RelayAddr}:{dlg.ImportedHost.RelayPort})");
        }
    }

    private void OnAddHostClick(object sender, RoutedEventArgs e)
    {
        var dlg = new AddHostDialog(existing: null, defaultPreset: _data.Preferences?.DefaultRdpPreset) { Owner = this };
        if (dlg.ShowDialog() == true)
        {
            _store.UpsertHost(_data, dlg.ResultHost);
            RefreshHostBindings();
            LstHosts.SelectedItem = _hosts.FirstOrDefault(h => h.Id == dlg.ResultHost.Id);
        }
    }

    private void OnEditHostClick(object sender, RoutedEventArgs e)
    {
        if (LstHosts.SelectedItem is not HostConnectionInfo h) return;
        var dlg = new AddHostDialog(h) { Owner = this };
        if (dlg.ShowDialog() == true)
        {
            _store.UpsertHost(_data, dlg.ResultHost);
            RefreshHostBindings();
            LstHosts.SelectedItem = _hosts.FirstOrDefault(x => x.Id == dlg.ResultHost.Id);
        }
    }

    private void OnExportSelectedHostClick(object sender, RoutedEventArgs e)
    {
        if (LstHosts.SelectedItem is not HostConnectionInfo h) return;
        var dlg = new ShareCodeDialog(_engine, h) { Owner = this };
        dlg.ShowDialog();
    }

    private void OnDeleteHostClick(object sender, RoutedEventArgs e)
    {
        if (LstHosts.SelectedItem is not HostConnectionInfo h) return;
        if (MessageBox.Show(this, $"确认删除「{h.Name}」？", "确认删除", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes)
            return;

        _sessions.RemoveHostState(h.Id, $"已删除「{h.Name}」并自动断开远程隧道。");
        _store.RemoveHost(_data, h.Id);
        RefreshHostBindings();
    }

    private void OnConnectAndLaunchClick(object sender, RoutedEventArgs e) => StartSelectedHostTunnel(autoLaunchMstsc: true);

    private void OnConnectOnlyClick(object sender, RoutedEventArgs e) => StartSelectedHostTunnel(autoLaunchMstsc: false);

    private void OnLaunchMstscNowClick(object sender, RoutedEventArgs e)
    {
        if (LstHosts.SelectedItem is not HostConnectionInfo h) return;
        _sessions.LaunchMstscNow(h.Id);
    }

    private void OnDisconnectClick(object sender, RoutedEventArgs e)
    {
        if (LstHosts.SelectedItem is HostConnectionInfo selected && _sessions.IsHostRunning(selected.Id))
        {
            _sessions.DisconnectHost(selected.Id, "已断开远程隧道。");
            return;
        }
        _sessions.DisconnectAll("已断开远程隧道。");
    }

    private void OnDisconnectAllClick(object sender, RoutedEventArgs e)
    {
        int count = _sessions.ActiveSessionCount;
        if (count == 0) return;
        if (count > 1 &&
            MessageBox.Show(this, $"确认同时断开全部 {count} 台远程电脑的活动隧道？", "确认全部断开",
                MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes)
        {
            return;
        }
        _sessions.DisconnectAll("已断开全部远程隧道。");
    }

    private async void StartSelectedHostTunnel(bool autoLaunchMstsc)
    {
        try
        {
            if (LstHosts.SelectedItem is not HostConnectionInfo host) return;
            await StartHostTunnelAsync(host, autoLaunchMstsc);
        }
        catch (Exception ex)
        {
            AppendLog("error", $"启动远程连接异常: {ex.Message}");
        }
    }

    private async Task StartHostTunnelAsync(HostConnectionInfo host, bool autoLaunchMstsc)
    {
        if (!PemHelper.IsValidCaCertificatePem(host.TlsCaCertPem, requireCaConstraint: false, rejectExpired: false))
        {
            MessageBox.Show(this,
                $"远程主机「{host.Name}」缺少有效的中转 TLS CA 证书（FRDP v2.0+ 已停用无 CA 兼容模式）。\n\n请由被控端重新生成加密连接码并导入，或点击左下角「编辑」补充 CA 证书。",
                "需要中转 TLS CA 证书",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        int telemPort = ResolveTelemetryPortForHost(host);
        bool telemUpload = (_data.Preferences?.TelemetryUploadEnabled == true) && telemPort > 0;
        bool forceRelay = ChkForceRelay.IsChecked == true;

        await _sessions.StartSessionAsync(
            host,
            autoLaunchMstsc,
            forceRelay,
            telemPort,
            telemUpload,
            _localTunProxyDetected);
    }

    private int ResolveTelemetryPortForHost(HostConnectionInfo host)
    {
        if (host.TelemetryPort is >= 1024 and <= 65535)
        {
            return host.TelemetryPort;
        }
        var matchingRelay = _data.Relays.FirstOrDefault(r =>
            string.Equals(r.ServerAddr, host.RelayAddr, StringComparison.OrdinalIgnoreCase) &&
            r.ServerPort == host.RelayPort &&
            r.TelemetryPort is >= 1024 and <= 65535);
        if (matchingRelay is not null)
        {
            return matchingRelay.TelemetryPort;
        }
        return FrdpConstants.ComputeDefaultTelemetryPort(host.RelayPort > 0 ? host.RelayPort : FrdpConstants.DefaultRelayPort);
    }

    private int ResolveTelemetryPortForLocalHost()
    {
        if (_activeRelayInfo is not null && _activeRelayInfo.TelemetryPort is >= 1024 and <= 65535)
        {
            return _activeRelayInfo.TelemetryPort;
        }
        if (_localHostInfo is not null && _localHostInfo.TelemetryPort is >= 1024 and <= 65535)
        {
            return _localHostInfo.TelemetryPort;
        }
        int relayPort = _activeRelayInfo?.ServerPort > 0
            ? _activeRelayInfo.ServerPort
            : (_localHostInfo?.RelayPort > 0 ? _localHostInfo.RelayPort : FrdpConstants.DefaultRelayPort);
        return FrdpConstants.ComputeDefaultTelemetryPort(relayPort);
    }
}
