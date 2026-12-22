using System.IO;
using System.Security.Cryptography.X509Certificates;
using System.Windows;
using FrdpApp.Models;
using MessageBox = System.Windows.MessageBox;
using OpenFileDialog = Microsoft.Win32.OpenFileDialog;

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
                WireProtocol = existing.WireProtocol,
                TlsCaCertPem = existing.TlsCaCertPem,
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
        TxtTlsCaPem.Text = ResultHost.TlsCaCertPem;
        TxtXtcpName.Text = ResultHost.XtcpProxyName;
        TxtStcpName.Text = ResultHost.StcpProxyName;
        TxtSecretKey.Text = ResultHost.SecretKey;
        TxtRdpUser.Text = ResultHost.RdpUsername;
        CmbProto.SelectedIndex = string.Equals(ResultHost.Protocol, "tcp", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
        TxtStun.Text = string.IsNullOrWhiteSpace(ResultHost.StunServer) ? "stun.miwifi.com:3478" : ResultHost.StunServer;
        TxtFallbackMs.Text = ResultHost.FallbackTimeoutMs.ToString();
        ChkKeepOpen.IsChecked = ResultHost.KeepTunnelOpen;
    }

    private void OnBrowseCaCertClick(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "选择中转服务器 TLS CA 证书 (.crt / .pem)",
            Filter = "TLS CA 证书 (*.crt;*.pem;*.cer)|*.crt;*.pem;*.cer|所有文件 (*.*)|*.*"
        };
        if (dlg.ShowDialog(this) != true) return;
        try
        {
            var fi = new FileInfo(dlg.FileName);
            if (fi.Length == 0 || fi.Length > 64 * 1024)
            {
                MessageBox.Show(this, "证书文件为空或体积超过 64 KB，请选择正确的 PEM 证书文件。", "文件无效", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }
            TxtTlsCaPem.Text = File.ReadAllText(dlg.FileName).Trim();
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"读取证书文件失败：{ex.Message}", "读取失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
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

        string caPem = TxtTlsCaPem.Text.Trim();
        if (!IsValidCaPem(caPem))
        {
            MessageBox.Show(this, "FRDP v2.0+ 强制校验中转 TLS CA 证书，请粘贴有效的 PEM 证书（含 BEGIN/END CERTIFICATE），或优先使用「导入加密连接码」。", "缺少有效 TLS CA 证书", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (!int.TryParse(TxtFallbackMs.Text, out int fallbackMs))
        {
            fallbackMs = 5000;
        }
        fallbackMs = Math.Clamp(fallbackMs, 500, 30000);

        ResultHost.Name = string.IsNullOrWhiteSpace(TxtName.Text) ? TxtXtcpName.Text.Trim() : TxtName.Text.Trim();
        if (string.IsNullOrWhiteSpace(ResultHost.HostName))
        {
            ResultHost.HostName = ResultHost.Name;
        }
        ResultHost.RelayAddr = TxtRelayAddr.Text.Trim();
        ResultHost.RelayPort = port;
        ResultHost.AuthToken = TxtAuthToken.Text.Trim();
        ResultHost.TlsCaCertPem = caPem + "\n";
        ResultHost.WireProtocol = "v2";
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

    private static bool IsValidCaPem(string pem)
    {
        if (string.IsNullOrWhiteSpace(pem) ||
            !pem.Contains("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal) ||
            !pem.Contains("-----END CERTIFICATE-----", StringComparison.Ordinal))
        {
            return false;
        }
        try
        {
            using var cert = X509Certificate2.CreateFromPem(pem);
            return cert.RawData.Length > 0;
        }
        catch
        {
            return false;
        }
    }

    private void OnCancel(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
