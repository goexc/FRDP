using System.Windows;
using FrdpApp.Models;
using MessageBox = System.Windows.MessageBox;

namespace FrdpApp.Views;

public partial class AddHostDialog : Window
{
    public HostConnectionInfo ResultHost { get; private set; }

    public AddHostDialog(HostConnectionInfo? existing = null, string? defaultPreset = null)
    {
        InitializeComponent();
        ResultHost = existing is not null
            ? new HostConnectionInfo
            {
                Id = existing.Id,
                Name = existing.Name,
                HostName = existing.HostName,
                RelayAddr = existing.RelayAddr,
                RelayPort = existing.RelayPort,
                AuthToken = existing.AuthToken,
                Protocol = existing.Protocol,
                StunServer = existing.StunServer,
                XtcpProxyName = existing.XtcpProxyName,
                StcpProxyName = existing.StcpProxyName,
                SecretKey = existing.SecretKey,
                RdpUsername = existing.RdpUsername,
                RdpPort = existing.RdpPort,
                KeepTunnelOpen = existing.KeepTunnelOpen,
                FallbackTimeoutMs = existing.FallbackTimeoutMs,
                PreferredPreset = existing.PreferredPreset,
                StcpBandwidthLimit = existing.StcpBandwidthLimit
            }
            : new HostConnectionInfo
            {
                PreferredPreset = string.Equals(defaultPreset, "relay_lite", StringComparison.OrdinalIgnoreCase)
                    ? "relay_lite"
                    : "p2p_hq"
            };

        TxtName.Text = ResultHost.Name;
        TxtRelayAddr.Text = ResultHost.RelayAddr;
        TxtRelayPort.Text = ResultHost.RelayPort.ToString();
        TxtAuthToken.Text = ResultHost.AuthToken;
        TxtXtcpName.Text = ResultHost.XtcpProxyName;
        TxtStcpName.Text = ResultHost.StcpProxyName;
        TxtSecretKey.Text = ResultHost.SecretKey;
        TxtRdpUser.Text = ResultHost.RdpUsername;
        CmbProto.SelectedIndex = string.Equals(ResultHost.Protocol, "tcp", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
        TxtStun.Text = string.IsNullOrWhiteSpace(ResultHost.StunServer) ? "stun.miwifi.com:3478" : ResultHost.StunServer;
        TxtFallbackMs.Text = ResultHost.FallbackTimeoutMs.ToString();
        ChkKeepOpen.IsChecked = ResultHost.KeepTunnelOpen;
    }

    private void OnSave(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(TxtRelayAddr.Text) ||
            !int.TryParse(TxtRelayPort.Text, out int port) || port < 1 || port > 65535 ||
            string.IsNullOrWhiteSpace(TxtAuthToken.Text) ||
            string.IsNullOrWhiteSpace(TxtXtcpName.Text) ||
            string.IsNullOrWhiteSpace(TxtStcpName.Text) ||
            string.IsNullOrWhiteSpace(TxtSecretKey.Text))
        {
            MessageBox.Show(this, "请完整填写中转服务器地址、有效端口 (1-65535)、Token、xtcp/stcp 代理名与 SecretKey。", "参数不完整", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (!int.TryParse(TxtFallbackMs.Text, out int fallbackMs) || fallbackMs < 500)
        {
            fallbackMs = 5000;
        }

        ResultHost.Name = string.IsNullOrWhiteSpace(TxtName.Text) ? TxtXtcpName.Text.Trim() : TxtName.Text.Trim();
        if (string.IsNullOrWhiteSpace(ResultHost.HostName))
        {
            ResultHost.HostName = ResultHost.Name;
        }
        ResultHost.RelayAddr = TxtRelayAddr.Text.Trim();
        ResultHost.RelayPort = port;
        ResultHost.AuthToken = TxtAuthToken.Text.Trim();
        ResultHost.XtcpProxyName = TxtXtcpName.Text.Trim();
        ResultHost.StcpProxyName = TxtStcpName.Text.Trim();
        ResultHost.SecretKey = TxtSecretKey.Text.Trim();
        ResultHost.RdpUsername = TxtRdpUser.Text.Trim();
        ResultHost.Protocol = CmbProto.SelectedIndex == 1 ? "tcp" : "quic";
        ResultHost.StunServer = TxtStun.Text.Trim();
        ResultHost.FallbackTimeoutMs = fallbackMs;
        ResultHost.KeepTunnelOpen = ChkKeepOpen.IsChecked == true;

        DialogResult = true;
        Close();
    }

    private void OnCancel(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
