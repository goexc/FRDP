using System.IO;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using FrdpApp.Models;
using FrdpApp.Services;
using Brush = System.Windows.Media.Brush;
using MessageBox = System.Windows.MessageBox;
using OpenFileDialog = Microsoft.Win32.OpenFileDialog;

namespace FrdpApp.Views;

/// <summary>
/// View 2 (Relay Deployment Sub-Tab): public Linux frps-rdp + frdp-stun + frdp-telemetry
/// SSH deploy, read-only inspect, TCP/QUIC/STUN probe, TOFU pinning, manual relay config, and undeploy.
/// </summary>
public partial class MainWindow
{
    private void SyncHostProtocolFromActiveRelay()
    {
        if (_activeRelayInfo is null || CmbHostProto is null) return;
        CmbHostProto.SelectedIndex = string.Equals(_activeRelayInfo.Protocol, "tcp", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
    }

    private void UpdateRelayStepView()
    {
        bool hasRelay = _activeRelayInfo is not null && !string.IsNullOrWhiteSpace(_activeRelayInfo.AuthToken);
        if (hasRelay)
        {
            Step1Badge.Background = (Brush)FindResource("SuccessText");
            Step1BadgeText.Text = "✓";
            TxtRelayReadyTitle.Text = $"已就绪 · {_activeRelayInfo!.ServerAddr}:{_activeRelayInfo.ServerPort}";
            string stunLabel = _activeRelayInfo.SelfHostedStun && _activeRelayInfo.StunPort > 0 && _activeRelayInfo.StunAltPort > 0
                ? $"{_activeRelayInfo.StunServer}（独享自建 {_activeRelayInfo.StunPort}/{_activeRelayInfo.StunAltPort} UDP）"
                : (_activeRelayInfo.SelfHostedStun ? $"{_activeRelayInfo.StunServer}（独享自建）" : _activeRelayInfo.StunServer);
            bool hasValidCa = PemHelper.IsValidCaCertificatePem(_activeRelayInfo.TlsCaCertPem, requireCaConstraint: false, rejectExpired: false);
            string tlsTag = hasValidCa
                ? "TLS CA 强校验"
                : "⚠ 缺少 TLS CA（请修改补充或重部署）";
            string telemTag = _activeRelayInfo.TelemetryEnabled && _activeRelayInfo.TelemetryPort > 0
                ? $" · 诊断汇聚 TCP {_activeRelayInfo.TelemetryPort}"
                : string.Empty;
            string subLine = $"协议：{_activeRelayInfo.Protocol.ToUpperInvariant()} · Wire v2（{tlsTag}） · STUN：{stunLabel}{telemTag}";
            TxtRelayReadySub.Text = subLine;
            BtnCancelRelayEdit.Visibility = Visibility.Visible;

            if (BannerSetupRelayLink is not null)
            {
                BannerSetupRelayLink.Background = (Brush)FindResource(hasValidCa ? "SuccessBg" : "WarningBg");
                BannerSetupRelayLink.BorderBrush = (Brush)FindResource(hasValidCa ? "SuccessBorder" : "WarningBorder");
                TxtSetupRelayLinkTitle.Foreground = (Brush)FindResource(hasValidCa ? "SuccessText" : "WarningText");
                TxtSetupRelayLinkTitle.Text = $"当前关联中转 · {_activeRelayInfo.ServerAddr}:{_activeRelayInfo.ServerPort}";
                TxtSetupRelayLinkSub.Text = subLine;
                BtnGoRelayTab.Content = "管理 / 检测中转 →";
            }
        }
        else
        {
            Step1Badge.Background = (Brush)FindResource("BrandPrimary");
            Step1BadgeText.Text = "1";
            BtnCancelRelayEdit.Visibility = Visibility.Collapsed;

            if (BannerSetupRelayLink is not null)
            {
                BannerSetupRelayLink.Background = (Brush)FindResource("WarningBg");
                BannerSetupRelayLink.BorderBrush = (Brush)FindResource("WarningBorder");
                TxtSetupRelayLinkTitle.Foreground = (Brush)FindResource("WarningText");
                TxtSetupRelayLinkTitle.Text = "尚未配置公网中转服务器";
                TxtSetupRelayLinkSub.Text = "请先切换到「公网中转部署」完成第 1 步，或从已有连接码复用中转配置。";
                BtnGoRelayTab.Content = "配置公网中转 →";
            }
        }

        PanelRelayReady.Visibility = (hasRelay && !_editingRelayForm) ? Visibility.Visible : Visibility.Collapsed;
        PanelRelayForm.Visibility = (!hasRelay || _editingRelayForm) ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnExpandRelayFormClick(object sender, RoutedEventArgs e)
    {
        _editingRelayForm = true;
        UpdateRelayStepView();
    }

    private void OnCollapseRelayFormClick(object sender, RoutedEventArgs e)
    {
        _editingRelayForm = false;
        UpdateRelayStepView();
    }

    private void OnRemoveLocalRelayClick(object sender, RoutedEventArgs e)
    {
        if (_activeRelayInfo is null) return;
        string target = $"{_activeRelayInfo.ServerAddr}:{_activeRelayInfo.ServerPort}";
        var confirm = MessageBox.Show(
            this,
            $"确认从本机保存列表中移除中转记录「{target}」？\n\n仅删除本地记录，不会停止或卸载公网服务器上的 frps-rdp 服务。",
            "移除本地中转记录",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes) return;

        _store.RemoveRelay(_data, _activeRelayInfo.ServerAddr, _activeRelayInfo.ServerPort);
        _activeRelayInfo = _data.Relays.Count > 0 ? _data.Relays[0] : null;
        RefreshRelayBindings();
        _editingRelayForm = _activeRelayInfo is null;
        SyncHostProtocolFromActiveRelay();
        UpdateRelayStepView();
        AppendLog("info", $"已从本地列表移除中转记录：{target}。");
    }

    private void OnSavedRelayDeploySelected(object sender, SelectionChangedEventArgs e)
    {
        if (CmbSavedRelaysDeploy.SelectedItem is not RelayServerInfo relay) return;
        _activeRelayInfo = relay;
        TxtDeployHost.Text = relay.ServerAddr;
        int port = relay.ServerPort > 0 ? relay.ServerPort : FrdpConstants.DefaultRelayPort;
        TxtDeployBindPort.Text = port.ToString();
        TxtDeploySshPort.Text = (relay.SshPort > 0 ? relay.SshPort : 22).ToString();
        TxtDeployUser.Text = string.IsNullOrWhiteSpace(relay.SshUsername) ? "root" : relay.SshUsername;
        _pinnedSshHost = relay.ServerAddr;
        _pinnedSshFingerprint = relay.HostFingerprint;
        if (!string.IsNullOrWhiteSpace(relay.StunServer))
        {
            TxtManualRelayStun.Text = relay.StunServer;
        }
        TxtManualRelayPort.Text = port.ToString();
        if (CmbManualRelayProto is not null)
        {
            CmbManualRelayProto.SelectedIndex = string.Equals(relay.Protocol, "tcp", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
        }
        TxtManualRelayCaPem.Text = relay.TlsCaCertPem ?? string.Empty;
        _syncingDeployTelemetryUi = true;
        try
        {
            if (ChkDeployTelemetry is not null)
            {
                ChkDeployTelemetry.IsChecked = relay.TelemetryEnabled;
            }
            if (PanelDeployTelemetryPort is not null)
            {
                PanelDeployTelemetryPort.Visibility = relay.TelemetryEnabled ? Visibility.Visible : Visibility.Collapsed;
            }
            if (TxtDeployTelemetryPort is not null)
            {
                int tp = relay.TelemetryPort is >= 1024 and <= 65535
                    ? relay.TelemetryPort
                    : FrdpConstants.ComputeDefaultTelemetryPort(port);
                TxtDeployTelemetryPort.Text = tp.ToString();
            }
        }
        finally
        {
            _syncingDeployTelemetryUi = false;
        }
        UpdateDeployPortHint(port);
        if (!string.IsNullOrWhiteSpace(relay.SshKeyPath)) TxtKeyPath.Text = relay.SshKeyPath;
        if (string.Equals(relay.SshAuthType, "password", StringComparison.OrdinalIgnoreCase))
            RadAuthPassword.IsChecked = true;
        else
            RadAuthKey.IsChecked = true;

        SyncHostProtocolFromActiveRelay();
        UpdateRelayStepView();
    }

    private int ResolveUiTelemetryPort(int bindPort)
    {
        if (TxtDeployTelemetryPort is not null &&
            int.TryParse(TxtDeployTelemetryPort.Text, out int custom) &&
            custom is >= 1024 and <= 65535)
        {
            return custom;
        }
        return FrdpConstants.ComputeDefaultTelemetryPort(bindPort);
    }

    private void UpdateDeployPortHint(int bindPort)
    {
        if (TxtDeployPortHint is null) return;
        var (p1, p2) = FrdpConstants.ComputeDefaultStunPorts(bindPort);
        if (ChkDeployTelemetry?.IsChecked == true)
        {
            int tp = ResolveUiTelemetryPort(bindPort);
            TxtDeployPortHint.Text = $"将部署中转 {bindPort} (TCP/QUIC) + 自建 STUN ({p1}/{p2} UDP) + 仅写 HTTPS 日志汇聚 ({tp}/TCP，frps debug)，重部署保留原 Token。";
        }
        else
        {
            TxtDeployPortHint.Text = $"将自动部署中转 {bindPort} (TCP/QUIC) + 独享自建 STUN ({p1}/{p2} UDP)，重部署自动保留原 Token。";
        }
    }

    private void OnDeployBindPortChanged(object sender, TextChangedEventArgs e)
    {
        if (int.TryParse(TxtDeployBindPort.Text, out int newBind) && newBind is >= 1024 and <= 65535)
        {
            if (!_syncingDeployTelemetryUi && TxtDeployTelemetryPort is not null && ChkDeployTelemetry?.IsChecked != true)
            {
                TxtDeployTelemetryPort.Text = FrdpConstants.ComputeDefaultTelemetryPort(newBind).ToString();
            }
            UpdateDeployPortHint(newBind);
        }
    }

    private void OnDeployTelemetryOptionChanged(object sender, RoutedEventArgs e)
    {
        if (PanelDeployTelemetryPort is null || ChkDeployTelemetry is null) return;
        bool on = ChkDeployTelemetry.IsChecked == true;
        PanelDeployTelemetryPort.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
        int bindPort = int.TryParse(TxtDeployBindPort?.Text, out int bp) && bp is >= 1024 and <= 65535 ? bp : FrdpConstants.DefaultRelayPort;
        if (on && TxtDeployTelemetryPort is not null && string.IsNullOrWhiteSpace(TxtDeployTelemetryPort.Text))
        {
            TxtDeployTelemetryPort.Text = FrdpConstants.ComputeDefaultTelemetryPort(bindPort).ToString();
        }
        UpdateDeployPortHint(bindPort);
    }

    private void OnDeployTelemetryPortChanged(object sender, TextChangedEventArgs e)
    {
        if (_syncingDeployTelemetryUi) return;
        int bindPort = int.TryParse(TxtDeployBindPort?.Text, out int bp) && bp is >= 1024 and <= 65535 ? bp : FrdpConstants.DefaultRelayPort;
        UpdateDeployPortHint(bindPort);
    }

    private void OnAuthTypeChanged(object sender, RoutedEventArgs e)
    {
        if (PanelAuthKey is null || PanelAuthPassword is null || PanelManualRelay is null) return;
        bool isKey = RadAuthKey.IsChecked == true;
        bool isPwd = RadAuthPassword.IsChecked == true;
        bool isManual = RadUseExistingRelay.IsChecked == true;

        PanelAuthKey.Visibility = isKey ? Visibility.Visible : Visibility.Collapsed;
        PanelAuthPassword.Visibility = isPwd ? Visibility.Visible : Visibility.Collapsed;
        PanelManualRelay.Visibility = isManual ? Visibility.Visible : Visibility.Collapsed;
        if (PanelKeyPassphrase is not null)
        {
            PanelKeyPassphrase.Visibility = isKey ? Visibility.Visible : Visibility.Collapsed;
        }
        if (TxtDeployPortHint is not null)
        {
            TxtDeployPortHint.Visibility = isManual ? Visibility.Collapsed : Visibility.Visible;
        }

        BtnDeployRelay.Visibility = isManual ? Visibility.Collapsed : Visibility.Visible;
        BtnSaveManualRelay.Visibility = isManual ? Visibility.Visible : Visibility.Collapsed;
        ExpDeployAdvanced.Visibility = isManual ? Visibility.Collapsed : Visibility.Visible;
    }

    private void OnBrowseKeyClick(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "选择 OpenSSH 私钥文件 (.pem)",
            Filter = "SSH 私钥 (*.pem;id_*;*)|*.pem;id_*;*.*"
        };
        if (dlg.ShowDialog(this) == true) TxtKeyPath.Text = dlg.FileName;
    }

    private void OnBrowseFrpsCustomSourceClick(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "选择本地 Linux frps 离线包 (.tar.gz) 或二进制",
            Filter = "FRP 离线包 (*.tar.gz;*.tgz;*)|*.tar.gz;*.tgz;*"
        };
        if (dlg.ShowDialog(this) == true) TxtFrpsCustomSource.Text = dlg.FileName;
    }

    private void OnBrowseManualRelayCaClick(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "选择中转服务器 TLS CA 证书 (.crt / .pem)",
            Filter = "TLS CA 证书 (*.crt;*.pem;*.cer)|*.crt;*.pem;*.cer|所有文件 (*.*)|*.*"
        };
        if (dlg.ShowDialog(this) != true) return;
        if (!PemHelper.TryReadPemFile(dlg.FileName, out string pem, out string err))
        {
            MessageBox.Show(this, err, "读取失败", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        TxtManualRelayCaPem.Text = pem;
    }

    private void OnSaveManualRelayClick(object sender, RoutedEventArgs e)
    {
        string addr = TxtDeployHost.Text.Trim();
        if (string.IsNullOrWhiteSpace(addr) ||
            !int.TryParse(TxtManualRelayPort.Text, out int port) || port < 1 || port > 65535 ||
            string.IsNullOrWhiteSpace(PwdManualRelayToken.Password))
        {
            MessageBox.Show(this, "请完整填写中转服务器 IP、有效端口 (1-65535) 和认证 Token。", "参数不完整", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        string caPem = TxtManualRelayCaPem.Text.Trim();
        if (!PemHelper.IsValidCaCertificatePem(caPem))
        {
            MessageBox.Show(this,
                "FRDP v2.0+ 强制校验未过期的中转 TLS CA 证书（严禁粘贴私钥块），请粘贴有效的 PEM CA 证书（服务器 /etc/frp-rdp/ca.crt）或从文件导入。\n\n提示：更简便的方法是先在「远程连接」导入任意一台同中转主机的加密连接码，再点「查看连接信息 → 复用此中转配置到本机」自动带入。",
                "缺少有效 TLS CA 证书",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            return;
        }

        string manualStun = TxtManualRelayStun.Text.Trim();
        if (string.IsNullOrWhiteSpace(manualStun))
        {
            manualStun = FrdpConstants.DefaultStunServer;
        }
        bool looksSelfHosted = FrdpConstants.IsStunOnRelayHost(addr, manualStun, out int parsedStunPort);

        string manualProto = CmbManualRelayProto?.SelectedIndex == 1 ? "tcp" : "quic";
        var relay = new RelayServerInfo
        {
            Id = $"relay-{addr.Replace('.', '-')}-{port}",
            Name = addr,
            ServerAddr = addr,
            ServerPort = port,
            AuthToken = PwdManualRelayToken.Password.Trim(),
            Protocol = manualProto,
            WireProtocol = "v2",
            TlsCaCertPem = PemHelper.NormalizePem(caPem),
            TlsCertFingerprint = PemHelper.ComputeCertSha256Fingerprint(caPem),
            StunServer = manualStun,
            SelfHostedStun = looksSelfHosted,
            StunPort = parsedStunPort,
            DeployedAt = DateTime.Now.ToString("O")
        };
        _store.UpsertRelay(_data, relay);
        RefreshRelayBindings();
        _activeRelayInfo = relay;
        _editingRelayForm = false;
        SyncHostProtocolFromActiveRelay();
        UpdateRelayStepView();
    }

    private object BuildSshPayload(bool trustOnFirstUse)
    {
        string host = TxtDeployHost.Text.Trim();
        int sshPort = int.TryParse(TxtDeploySshPort.Text, out int sp) && sp is >= 1 and <= 65535 ? sp : 22;
        bool isKey = RadAuthKey.IsChecked == true;
        string pinnedFp = string.Equals(host, _pinnedSshHost, StringComparison.OrdinalIgnoreCase)
            ? _pinnedSshFingerprint
            : string.Empty;
        return new
        {
            host,
            port = sshPort,
            username = string.IsNullOrWhiteSpace(TxtDeployUser.Text) ? "root" : TxtDeployUser.Text.Trim(),
            authType = isKey ? "key" : "password",
            password = isKey ? "" : PwdSshPassword.Password,
            privateKeyPath = isKey ? TxtKeyPath.Text.Trim() : "",
            keyPassphrase = isKey ? PwdKeyPassphrase.Password : "",
            expectedFingerprint = pinnedFp,
            trustOnFirstUse
        };
    }

    private CancellationToken BeginDeployOpCts(TimeSpan timeout)
    {
        EndDeployOpCts(cancelFirst: true);
        _deployOpCts = new CancellationTokenSource(timeout);
        return _deployOpCts.Token;
    }

    private void EndDeployOpCts(bool cancelFirst = false)
    {
        var cts = _deployOpCts;
        _deployOpCts = null;
        if (cts is null) return;
        if (cancelFirst)
        {
            try { cts.Cancel(); } catch { }
        }
        try { cts.Dispose(); } catch { }
    }

    private void OnCancelDeployOpClick(object sender, RoutedEventArgs e)
    {
        if (_deployOpCts is null) return;
        TxtDeployStatus.Text = "正在取消当前操作...";
        BtnCancelDeployOp.IsEnabled = false;
        try { _deployOpCts.Cancel(); } catch { }
    }

    private bool ValidateSshInputsBeforeAction(out string error)
    {
        error = string.Empty;
        string host = TxtDeployHost.Text.Trim();
        if (string.IsNullOrWhiteSpace(host))
        {
            error = "请先填写公网服务器 IP 或域名。";
            TxtDeployHost.Focus();
            return false;
        }
        if (string.IsNullOrWhiteSpace(TxtDeployUser.Text))
        {
            error = "请先填写 SSH 登录账号（通常为 root）。";
            TxtDeployUser.Focus();
            return false;
        }
        if (RadAuthKey.IsChecked == true)
        {
            string keyPath = TxtKeyPath.Text.Trim();
            if (string.IsNullOrWhiteSpace(keyPath) || !File.Exists(keyPath))
            {
                error = "请先选择有效的 OpenSSH 私钥文件 (.pem)。";
                TxtKeyPath.Focus();
                return false;
            }
        }
        else if (RadAuthPassword.IsChecked == true && string.IsNullOrEmpty(PwdSshPassword.Password))
        {
            error = "请输入 SSH 登录密码。";
            PwdSshPassword.Focus();
            return false;
        }
        return true;
    }

    private async Task<EngineCommandResult> RunSshCommandWithTofuAsync(string subCmd, Func<bool, object> payloadBuilder, CancellationToken ct)
    {
        var res = await _engine.RunCommandAsync(subCmd, payloadBuilder(false), OnDeployEngineEvent, ct);
        if (res.ExitCode == 10 && res.UntrustedHostKey is not null)
        {
            var dlg = new HostKeyDialog(res.UntrustedHostKey) { Owner = this };
            if (dlg.ShowDialog() == true)
            {
                _pinnedSshHost = TxtDeployHost.Text.Trim();
                _pinnedSshFingerprint = res.UntrustedHostKey.Fingerprint;
                AppendLog("info", $"已确认并钉住 SSH 指纹: {res.UntrustedHostKey.Fingerprint}");
                res = await _engine.RunCommandAsync(subCmd, payloadBuilder(false), OnDeployEngineEvent, ct);
            }
            else
            {
                PrgDeploy.Value = 0;
                TxtDeployStatus.Text = "已取消服务器 SSH 指纹确认。";
                AppendLog("info", "用户取消了 SSH 主机指纹确认。");
            }
        }
        return res;
    }

    private void OnDeployEngineEvent(EngineEvent ev)
    {
        RunOnUi(() =>
        {
            if (ev.Type == "progress")
            {
                PanelDeployFeedback.Visibility = Visibility.Visible;
                PrgDeploy.Value = ev.Percent;
                TxtDeployStatus.Text = ev.Message;
            }
            AppendLog(string.IsNullOrWhiteSpace(ev.Level) ? "info" : ev.Level, ev.Message);
        });
    }

    private void SetDeployBusy(bool busy)
    {
        BtnDeployRelay.IsEnabled = !busy;
        BtnSaveManualRelay.IsEnabled = !busy;
        BtnInspectServer.IsEnabled = !busy;
        BtnProbeRelayQuick.IsEnabled = !busy;
        BtnUndeployRelay.IsEnabled = !busy;
        BtnRemoveLocalRelay.IsEnabled = !busy;
        TxtDeployHost.IsEnabled = !busy;
        TxtDeployUser.IsEnabled = !busy;
        RadAuthKey.IsEnabled = !busy;
        RadAuthPassword.IsEnabled = !busy;
        RadUseExistingRelay.IsEnabled = !busy;
        TxtKeyPath.IsEnabled = !busy;
        PwdSshPassword.IsEnabled = !busy;
        TxtDeployBindPort.IsEnabled = !busy;
        TxtDeploySshPort.IsEnabled = !busy;
        BtnCancelDeployOp.Visibility = busy ? Visibility.Visible : Visibility.Collapsed;
        BtnCancelDeployOp.IsEnabled = busy;
    }

    private async void OnInspectServerClick(object sender, RoutedEventArgs e)
    {
        if (!ValidateSshInputsBeforeAction(out string sshErr))
        {
            MessageBox.Show(this, sshErr, "SSH 参数不完整", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        int bindPort = int.TryParse(TxtDeployBindPort.Text, out int bp) && bp is >= 1024 and <= 65535 ? bp : FrdpConstants.DefaultRelayPort;
        var (stunPort, stunAltPort) = FrdpConstants.ComputeDefaultStunPorts(bindPort);
        bool wantTelemetry = ChkDeployTelemetry?.IsChecked == true;
        int telemetryPort = wantTelemetry ? ResolveUiTelemetryPort(bindPort) : 0;

        var ct = BeginDeployOpCts(TimeSpan.FromSeconds(90));
        SetDeployBusy(true);
        PanelDeployFeedback.Visibility = Visibility.Visible;
        PrgDeploy.Value = 10;
        TxtDeployStatus.Text = "正在只读巡检服务器...";
        try
        {
            var res = await RunSshCommandWithTofuAsync("inspect", tofu => new
            {
                ssh = BuildSshPayload(tofu),
                bindPort,
                deployStun = true,
                deployTelemetry = wantTelemetry,
                telemetryPort
            }, ct);
            if (res.ExitCode == 0 && res.ResultEvent?.Data is JsonElement el)
            {
                var insp = JsonSerializer.Deserialize<ServerInspection>(el.GetRawText(), FrdpConstants.JsonOptions);
                if (insp is not null)
                {
                    TxtInspectSummary.Visibility = Visibility.Visible;
                    TxtInspectSummary.Text = FormatInspection(insp, bindPort, stunPort, stunAltPort, telemetryPort);
                    if (!string.IsNullOrWhiteSpace(insp.HostFingerprint))
                    {
                        _pinnedSshHost = TxtDeployHost.Text.Trim();
                        _pinnedSshFingerprint = insp.HostFingerprint;
                    }
                }
            }
            else if (res.ExitCode != 10)
            {
                string msg = res.ErrorEvent?.Message ?? "巡检失败";
                TxtDeployStatus.Text = msg;
                MessageBox.Show(this, msg, "巡检失败", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
        catch (OperationCanceledException)
        {
            TxtDeployStatus.Text = "服务器巡检已取消或超时。";
            AppendLog("warn", "服务器巡检已取消或超时。");
        }
        catch (Exception ex)
        {
            TxtDeployStatus.Text = $"服务器巡检异常：{ex.Message}";
            AppendLog("error", $"服务器巡检异常：{ex.Message}");
            MessageBox.Show(this, $"服务器巡检异常：{ex.Message}", "巡检失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            EndDeployOpCts();
            SetDeployBusy(false);
        }
    }

    private async void OnDeployRelayClick(object sender, RoutedEventArgs e)
    {
        if (!ValidateSshInputsBeforeAction(out string sshErr))
        {
            MessageBox.Show(this, sshErr, "SSH 参数不完整", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        if (!int.TryParse(TxtDeployBindPort.Text, out int bindPort) || bindPort < 1024 || bindPort > 65535)
        {
            MessageBox.Show(this, "中转端口无效，请输入 1024–65535 范围内的空闲端口（推荐 7100）。", "端口无效", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        string customSource = TxtFrpsCustomSource.Text.Trim();
        string sourceMode = "auto";
        string downloadUrl = string.Empty;
        string localFilePath = string.Empty;
        if (!string.IsNullOrEmpty(customSource))
        {
            if (customSource.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                customSource.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                sourceMode = "download";
                downloadUrl = customSource;
            }
            else
            {
                sourceMode = "sftp_upload";
                localFilePath = customSource;
            }
        }

        string targetHost = TxtDeployHost.Text.Trim();

        string reuseToken = string.Empty;
        if (_activeRelayInfo is not null &&
            !string.IsNullOrWhiteSpace(_activeRelayInfo.AuthToken) &&
            string.Equals(_activeRelayInfo.ServerAddr, targetHost, StringComparison.OrdinalIgnoreCase) &&
            _activeRelayInfo.ServerPort == bindPort)
        {
            reuseToken = _activeRelayInfo.AuthToken;
            AppendLog("info", $"覆盖更新同一中转节点 ({targetHost}:{bindPort})，自动保留原有认证 Token 以免已接入主机掉线。");
        }

        bool wantTelemetry = ChkDeployTelemetry?.IsChecked == true;
        int telemetryPort = 0;
        if (wantTelemetry)
        {
            if (!int.TryParse(TxtDeployTelemetryPort?.Text, out telemetryPort) || telemetryPort < 1024 || telemetryPort > 65535)
            {
                MessageBox.Show(this, "日志汇聚端口无效，请输入 1024–65535 范围内的空闲 TCP 端口（推荐 7103）。", "端口无效", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
        }

        var ct = BeginDeployOpCts(TimeSpan.FromSeconds(300));
        SetDeployBusy(true);
        PanelDeployFeedback.Visibility = Visibility.Visible;
        PrgDeploy.Value = 5;
        TxtDeployStatus.Text = wantTelemetry
            ? "正在巡检并同步部署中转、自建 STUN 与仅写 HTTPS 日志汇聚服务..."
            : "正在巡检并同步部署中转与独享自建 STUN 服务...";
        try
        {
            string targetFrpsVer = string.IsNullOrWhiteSpace(_currentFrpVersion) ? "0.72.0" : _currentFrpVersion;
            var res = await RunSshCommandWithTofuAsync("deploy", tofu => new
            {
                ssh = BuildSshPayload(tofu),
                bindPort,
                authToken = reuseToken,
                frpsSourceMode = sourceMode,
                frpsVersion = targetFrpsVer,
                frpsDownloadUrl = downloadUrl,
                frpsLocalFilePath = localFilePath,
                deployStun = true,
                deployTelemetry = wantTelemetry,
                telemetryPort,
                forceReplace = true
            }, ct);

            if (res.ExitCode == 0 && res.ResultEvent?.Data is JsonElement el)
            {
                var deployRes = JsonSerializer.Deserialize<DeployResult>(el.GetRawText(), FrdpConstants.JsonOptions);
                if (deployRes is not null)
                {
                    deployRes.Relay.SshPort = int.TryParse(TxtDeploySshPort.Text, out int sp) && sp is >= 1 and <= 65535 ? sp : 22;
                    deployRes.Relay.SshUsername = TxtDeployUser.Text.Trim();
                    deployRes.Relay.SshAuthType = RadAuthKey.IsChecked == true ? "key" : "password";
                    deployRes.Relay.SshKeyPath = RadAuthKey.IsChecked == true ? TxtKeyPath.Text.Trim() : "";

                    _store.UpsertRelay(_data, deployRes.Relay);
                    RefreshRelayBindings();
                    _activeRelayInfo = deployRes.Relay;
                    _pinnedSshHost = deployRes.Relay.ServerAddr;
                    _pinnedSshFingerprint = deployRes.Relay.HostFingerprint;
                    _editingRelayForm = false;
                    SyncHostProtocolFromActiveRelay();
                    UpdateRelayStepView();

                    TxtInspectSummary.Visibility = Visibility.Visible;
                    string stunLine = deployRes.StunDeployed
                        ? $"\n已部署独享自建 STUN：{deployRes.StunServer}（UDP {deployRes.StunPort} / {deployRes.StunAltPort}）"
                        : (!string.IsNullOrWhiteSpace(deployRes.StunMessage) ? $"\nSTUN 状态：{deployRes.StunMessage}" : "");
                    string telemLine = !string.IsNullOrWhiteSpace(deployRes.TelemetryMessage)
                        ? $"\n日志汇聚：{deployRes.TelemetryMessage}"
                        : "";
                    string tlsLine = !string.IsNullOrWhiteSpace(deployRes.Relay.TlsCertFingerprint)
                        ? $"\n中转 TLS CA 指纹：{deployRes.Relay.TlsCertFingerprint}"
                        : "";
                    TxtInspectSummary.Text = FormatInspection(deployRes.Inspection, bindPort, deployRes.StunPort, deployRes.StunAltPort, deployRes.TelemetryPort)
                        + "\n--- 外网探测 ---\n" + FormatProbe(deployRes.Probe, bindPort)
                        + $"\n二进制来源：{deployRes.BinarySource}{tlsLine}{stunLine}{telemLine}";

                    bool allOk = (deployRes.Probe.TcpOk || deployRes.Probe.QuicOk) && (!deployRes.StunDeployed || deployRes.Probe.StunOk);
                    MessageBox.Show(this, deployRes.Message, "中转部署完成", MessageBoxButton.OK,
                        allOk ? MessageBoxImage.Information : MessageBoxImage.Warning);
                }
            }
            else if (res.ExitCode != 10)
            {
                string msg = res.ErrorEvent?.Message ?? "部署失败";
                TxtDeployStatus.Text = msg;
                MessageBox.Show(this, msg, "部署失败", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
        catch (OperationCanceledException)
        {
            TxtDeployStatus.Text = "部署操作已取消或超时。";
            AppendLog("warn", "中转服务器部署已取消或超时。");
        }
        catch (Exception ex)
        {
            TxtDeployStatus.Text = $"部署过程异常：{ex.Message}";
            AppendLog("error", $"中转服务器部署异常：{ex.Message}");
            MessageBox.Show(this, $"部署过程异常：{ex.Message}", "部署失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            EndDeployOpCts();
            SetDeployBusy(false);
        }
    }

    private async void OnProbeRelayClick(object sender, RoutedEventArgs e)
    {
        if (_activeRelayInfo is null || string.IsNullOrWhiteSpace(_activeRelayInfo.AuthToken))
        {
            MessageBox.Show(this, "请先完成第 1 步部署或填入中转服务器信息。", "提示", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        if (!PemHelper.IsValidCaCertificatePem(_activeRelayInfo.TlsCaCertPem, requireCaConstraint: false, rejectExpired: false))
        {
            MessageBox.Show(this, "当前中转配置缺少中转 TLS CA 证书（FRDP v2.0+ 强制校验 CA），请先点击「修改 / 重部署」重新部署或补充导入 CA 证书。", "缺少 TLS CA 证书", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        var ct = BeginDeployOpCts(TimeSpan.FromSeconds(30));
        SetDeployBusy(true);
        PanelDeployFeedback.Visibility = Visibility.Visible;
        PrgDeploy.Value = 30;
        TxtDeployStatus.Text = $"正在并行实测 {_activeRelayInfo.ServerAddr}:{_activeRelayInfo.ServerPort} 连通性...";
        try
        {
            var res = await _engine.RunCommandAsync("probe", new
            {
                serverAddr = _activeRelayInfo.ServerAddr,
                serverPort = _activeRelayInfo.ServerPort,
                authToken = _activeRelayInfo.AuthToken,
                wireProtocol = "v2",
                tlsCaCertPem = _activeRelayInfo.TlsCaCertPem ?? "",
                stunServer = _activeRelayInfo.StunServer,
                timeoutSec = 5
            }, OnDeployEngineEvent, ct);

            if (res.ExitCode == 0 && res.ResultEvent?.Data is JsonElement el)
            {
                var probe = JsonSerializer.Deserialize<ProbeResult>(el.GetRawText(), FrdpConstants.JsonOptions);
                if (probe is not null)
                {
                    bool relayChanged = false;
                    string syncNote = string.Empty;
                    if (!probe.QuicOk && probe.TcpOk && !string.Equals(_activeRelayInfo.Protocol, "tcp", StringComparison.OrdinalIgnoreCase))
                    {
                        _activeRelayInfo.Protocol = "tcp";
                        relayChanged = true;
                        syncNote = "\n\n注：检测到当前网络 QUIC (UDP) 不通而 TCP 已通，已自动将本机默认控制面协议同步为 TCP（运行期亦支持 QUIC → TCP 自动无感回退）。";
                    }
                    if (!string.IsNullOrWhiteSpace(probe.WireProtocol) && string.IsNullOrWhiteSpace(_activeRelayInfo.WireProtocol))
                    {
                        _activeRelayInfo.WireProtocol = probe.WireProtocol;
                        relayChanged = true;
                    }
                    if (relayChanged)
                    {
                        _store.UpsertRelay(_data, _activeRelayInfo);
                        RefreshRelayBindings();
                        SyncHostProtocolFromActiveRelay();
                        UpdateRelayStepView();
                    }

                    bool allOk = (probe.TcpOk || probe.QuicOk) && (!probe.StunTested || probe.StunOk);
                    MessageBox.Show(this,
                        $"目标：{_activeRelayInfo.ServerAddr}:{_activeRelayInfo.ServerPort}\n\n" + FormatProbe(probe, _activeRelayInfo.ServerPort) + syncNote,
                        "外网连通性检测结果",
                        MessageBoxButton.OK,
                        allOk ? MessageBoxImage.Information : MessageBoxImage.Warning);
                }
            }
            else if (res.ExitCode != 0)
            {
                string msg = res.ErrorEvent?.Message ?? "连通性检测失败";
                TxtDeployStatus.Text = msg;
                MessageBox.Show(this, msg, "检测失败", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
        catch (OperationCanceledException)
        {
            TxtDeployStatus.Text = "连通性检测已取消或超时。";
            AppendLog("warn", "中转连通性检测已取消或超时。");
        }
        catch (Exception ex)
        {
            TxtDeployStatus.Text = $"连通性检测异常：{ex.Message}";
            AppendLog("error", $"中转连通性检测异常：{ex.Message}");
            MessageBox.Show(this, $"连通性检测异常：{ex.Message}", "检测失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            EndDeployOpCts();
            SetDeployBusy(false);
        }
    }

    private async void OnUndeployRelayClick(object sender, RoutedEventArgs e)
    {
        if (!ValidateSshInputsBeforeAction(out string sshErr))
        {
            MessageBox.Show(this, sshErr, "SSH 参数不完整", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        if (!int.TryParse(TxtDeployBindPort.Text, out int bindPort) || bindPort < 1024 || bindPort > 65535)
        {
            MessageBox.Show(this, "中转端口无效，请输入 1024–65535 范围内的已部署端口。", "端口无效", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        var (defaultStunPort, defaultStunAltPort) = FrdpConstants.ComputeDefaultStunPorts(bindPort);
        string targetHost = TxtDeployHost.Text.Trim();
        bool matchesActive = _activeRelayInfo is not null &&
            string.Equals(_activeRelayInfo.ServerAddr, targetHost, StringComparison.OrdinalIgnoreCase);
        int stunPort = matchesActive && _activeRelayInfo!.StunPort > 0 ? _activeRelayInfo.StunPort : defaultStunPort;
        int stunAltPort = matchesActive && _activeRelayInfo!.StunAltPort > 0 ? _activeRelayInfo.StunAltPort : defaultStunAltPort;
        int telemetryPort = matchesActive && _activeRelayInfo!.TelemetryPort > 0 ? _activeRelayInfo.TelemetryPort : ResolveUiTelemetryPort(bindPort);

        if (MessageBox.Show(this,
                $"确认清理 {targetHost} 上的 frps-rdp、独享 frdp-stun 与日志汇聚隔离服务及对应防火墙规则？\n\n仅清理 FRDP 专属资源，不会影响服务器其他现网业务。",
                "确认卸载", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
            return;

        var ct = BeginDeployOpCts(TimeSpan.FromSeconds(90));
        SetDeployBusy(true);
        PanelDeployFeedback.Visibility = Visibility.Visible;
        PrgDeploy.Value = 15;
        TxtDeployStatus.Text = $"正在卸载 {targetHost} 上的 frps-rdp 服务...";
        try
        {
            var res = await RunSshCommandWithTofuAsync("undeploy", tofu => new
            {
                ssh = BuildSshPayload(tofu),
                bindPort,
                stunPort,
                stunAltPort,
                telemetryPort
            }, ct);
            if (res.ExitCode == 0)
            {
                UndeployResult? undeployRes = null;
                if (res.ResultEvent?.Data is JsonElement uel)
                {
                    try { undeployRes = JsonSerializer.Deserialize<UndeployResult>(uel.GetRawText(), FrdpConstants.JsonOptions); } catch { }
                }
                _store.RemoveRelay(_data, targetHost, bindPort);
                RefreshRelayBindings();
                _activeRelayInfo = _relays.Count > 0 ? _relays[0] : null;
                _editingRelayForm = _activeRelayInfo is null;
                SyncHostProtocolFromActiveRelay();
                UpdateRelayStepView();

                string msg = !string.IsNullOrWhiteSpace(undeployRes?.Message)
                    ? undeployRes.Message
                    : "已彻底清理远端 frps-rdp 与独享 frdp-stun 服务及防火墙规则（现网其他服务未受影响）。";
                MessageBox.Show(this, msg, "完成", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            else if (res.ExitCode != 10)
            {
                MessageBox.Show(this, res.ErrorEvent?.Message ?? "卸载失败", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }
        catch (OperationCanceledException)
        {
            TxtDeployStatus.Text = "卸载操作已取消或超时。";
            AppendLog("warn", "卸载远端服务已取消或超时。");
        }
        catch (Exception ex)
        {
            TxtDeployStatus.Text = $"卸载过程异常：{ex.Message}";
            AppendLog("error", $"卸载远端服务异常：{ex.Message}");
            MessageBox.Show(this, $"卸载过程异常：{ex.Message}", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            EndDeployOpCts();
            SetDeployBusy(false);
        }
    }

    private static string FormatInspection(ServerInspection insp, int port, int stunPort = 0, int stunAltPort = 0, int telemetryPort = 0)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"系统：{insp.OsPrettyName} ({insp.Arch}) | 可用内存 {insp.MemAvailableMb}/{insp.MemTotalMb} MB | 剩余磁盘 {insp.DiskAvailableGb}");
        sb.AppendLine($"内核：{insp.CongestionControl} + {insp.DefaultQdisc} | 防火墙：{insp.FirewallType}");
        string frpsLogLv = string.IsNullOrWhiteSpace(insp.FrpsRdpLogLevel) ? "-" : insp.FrpsRdpLogLevel;
        sb.AppendLine($"现有系统 frps：{(!string.IsNullOrWhiteSpace(insp.ExistingFrpsPath) ? $"{insp.ExistingFrpsPath} (v{insp.ExistingFrpsVersion})" : "未检测到")} | frps-rdp 日志级别：{frpsLogLv}");
        string pyInfo = !string.IsNullOrWhiteSpace(insp.Python3Path)
            ? $"{insp.Python3Path} ({insp.Python3Version})"
            : "未检测到（将回退外部 STUN）";
        string stunSvc;
        if (insp.FrdpStunActive)
        {
            stunSvc = $"frdp-stun 运行中（PID {insp.FrdpStunPid}，UDP {insp.FrdpStunPort}/{insp.FrdpStunAltPort}）";
        }
        else if (insp.FrdpStunInstalled)
        {
            stunSvc = $"frdp-stun 已安装未运行（UDP {insp.FrdpStunPort}/{insp.FrdpStunAltPort}）";
        }
        else
        {
            stunSvc = "未部署";
        }
        string telemSvc;
        if (insp.FrdpTelemetryActive)
        {
            telemSvc = $"运行中（PID {insp.FrdpTelemetryPid}，TCP {insp.FrdpTelemetryPort}）";
        }
        else if (insp.FrdpTelemetryInstalled)
        {
            telemSvc = $"已安装未运行（TCP {insp.FrdpTelemetryPort}）";
        }
        else
        {
            telemSvc = "未开启";
        }
        sb.AppendLine($"Python3：{pyInfo} | STUN 服务：{stunSvc}");
        sb.AppendLine($"服务端日志汇聚 (frdp-telemetry)：{telemSvc}");
        sb.AppendLine($"控制端口 {port} 冲突：{(insp.PortConflicts.Count > 0 ? string.Join("; ", insp.PortConflicts) : "无冲突")}");
        if (stunPort > 0 && stunAltPort > 0)
        {
            sb.AppendLine($"STUN 端口 {stunPort}/{stunAltPort} (UDP) 冲突：{(insp.StunPortConflicts.Count > 0 ? string.Join("; ", insp.StunPortConflicts) : "无冲突")}");
        }
        if (telemetryPort > 0)
        {
            sb.AppendLine($"日志汇聚端口 {telemetryPort} (TCP) 冲突：{(insp.TelemetryPortConflicts.Count > 0 ? string.Join("; ", insp.TelemetryPortConflicts) : "无冲突")}");
        }
        return sb.ToString();
    }

    private static string FormatProbe(ProbeResult p, int port)
    {
        string tcp = p.TcpOk ? $"✓ 通过 ({p.TcpLatencyMs} ms)" : "✗ 不通";
        string quic = p.QuicOk ? $"✓ 通过 ({p.QuicLatencyMs} ms)" : "✗ 不通";
        var sb = new StringBuilder();
        sb.AppendLine($"TCP  {port}：{tcp}");
        sb.AppendLine($"QUIC {port}：{quic}");
        if (!string.IsNullOrWhiteSpace(p.WireProtocol) || p.TlsVerified)
        {
            string wireText = string.IsNullOrWhiteSpace(p.WireProtocol) ? "Wire v2" : $"Wire {p.WireProtocol}";
            string tlsText = p.TlsVerified ? "TLS CA 强校验" : "TLS CA 未配置/校验失败";
            sb.AppendLine($"安全协商：{wireText} · {tlsText}");
        }
        if (p.StunTested)
        {
            string stun = p.StunOk
                ? $"✓ 双端口通过 ({p.StunLatencyMs} ms，辅端口 {p.StunOtherAddr})"
                : $"✗ 不通（{p.StunError}）";
            sb.AppendLine($"STUN {p.StunServer}：{stun}");
        }
        sb.Append($"结论：{p.Summary}");
        return sb.ToString();
    }
}
