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
    private bool _showAuthToken;
    private bool _showSecretKey;

    public AddHostDialog(HostConnectionInfo? existing = null, string? defaultPreset = null)
    {
        InitializeComponent();
        double maxWorkHeight = Math.Max(420, SystemParameters.WorkArea.Height - 40);
        MaxHeight = maxWorkHeight;
        Height = Math.Min(580, maxWorkHeight);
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
                StcpBandwidthLimit = existing.StcpBandwidthLimit,
                TelemetryEnabled = existing.TelemetryEnabled,
                TelemetryPort = existing.TelemetryPort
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
        PwdAuthToken.Password = ResultHost.AuthToken;
        TxtAuthToken.Text = ResultHost.AuthToken;
        TxtTlsCaPem.Text = ResultHost.TlsCaCertPem;
        TxtXtcpName.Text = ResultHost.XtcpProxyName;
        TxtStcpName.Text = ResultHost.StcpProxyName;
        PwdSecretKey.Password = ResultHost.SecretKey;
        TxtSecretKey.Text = ResultHost.SecretKey;
        TxtRdpUser.Text = ResultHost.RdpUsername;
        CmbProto.SelectedIndex = string.Equals(ResultHost.Protocol, "tcp", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
        TxtStun.Text = string.IsNullOrWhiteSpace(ResultHost.StunServer) ? "stun.miwifi.com:3478" : ResultHost.StunServer;
        TxtFallbackMs.Text = ResultHost.FallbackTimeoutMs.ToString();
        ChkKeepOpen.IsChecked = ResultHost.KeepTunnelOpen;
    }

    private string CurrentAuthToken => (_showAuthToken ? TxtAuthToken.Text : PwdAuthToken.Password).Trim();
    private string CurrentSecretKey => (_showSecretKey ? TxtSecretKey.Text : PwdSecretKey.Password).Trim();

    private void OnToggleAuthTokenClick(object sender, RoutedEventArgs e)
    {
        if (!_showAuthToken)
        {
            TxtAuthToken.Text = PwdAuthToken.Password;
            PwdAuthToken.Visibility = Visibility.Collapsed;
            TxtAuthToken.Visibility = Visibility.Visible;
            BtnToggleAuthToken.Content = "隐藏";
            _showAuthToken = true;
        }
        else
        {
            PwdAuthToken.Password = TxtAuthToken.Text;
            TxtAuthToken.Visibility = Visibility.Collapsed;
            PwdAuthToken.Visibility = Visibility.Visible;
            BtnToggleAuthToken.Content = "显示";
            _showAuthToken = false;
        }
    }

    private void OnToggleSecretKeyClick(object sender, RoutedEventArgs e)
    {
        if (!_showSecretKey)
        {
            TxtSecretKey.Text = PwdSecretKey.Password;
            PwdSecretKey.Visibility = Visibility.Collapsed;
            TxtSecretKey.Visibility = Visibility.Visible;
            BtnToggleSecretKey.Content = "隐藏";
            _showSecretKey = true;
        }
        else
        {
            PwdSecretKey.Password = TxtSecretKey.Text;
            TxtSecretKey.Visibility = Visibility.Collapsed;
            PwdSecretKey.Visibility = Visibility.Visible;
            BtnToggleSecretKey.Content = "显示";
            _showSecretKey = false;
        }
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
        string authToken = CurrentAuthToken;
        string secretKey = CurrentSecretKey;

        if (string.IsNullOrWhiteSpace(TxtRelayAddr.Text) ||
            !int.TryParse(TxtRelayPort.Text, out int port) || port < 1 || port > 65535 ||
            string.IsNullOrWhiteSpace(authToken) ||
            string.IsNullOrWhiteSpace(TxtXtcpName.Text) ||
            string.IsNullOrWhiteSpace(TxtStcpName.Text) ||
            string.IsNullOrWhiteSpace(secretKey))
        {
            MessageBox.Show(this, "请完整填写中转服务器地址、有效端口 (1-65535)、Token、xtcp/stcp 代理名与 SecretKey。", "参数不完整", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        string name = string.IsNullOrWhiteSpace(TxtName.Text) ? TxtXtcpName.Text.Trim() : TxtName.Text.Trim();
        string relayAddr = TxtRelayAddr.Text.Trim();
        string xtcpName = TxtXtcpName.Text.Trim();
        string stcpName = TxtStcpName.Text.Trim();
        string rdpUser = TxtRdpUser.Text.Trim();
        string stunServer = TxtStun.Text.Trim();

        if (ContainsControlChar(name) || ContainsControlChar(relayAddr) || ContainsControlChar(authToken) ||
            ContainsControlChar(xtcpName) || ContainsControlChar(stcpName) || ContainsControlChar(secretKey) ||
            ContainsControlChar(rdpUser) || ContainsControlChar(stunServer))
        {
            MessageBox.Show(this, "主机参数（含登录用户名、代理名与密钥）不能包含换行符或不可见控制字符。", "参数无效", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        string caPem = TxtTlsCaPem.Text.Trim();
        if (!IsValidCaPem(caPem))
        {
            MessageBox.Show(this, "FRDP v2.0+ 强制校验未过期的中转 TLS CA 证书（严禁粘贴私钥块），请粘贴有效的 PEM CA 证书或优先使用「导入加密连接码」。", "缺少有效 TLS CA 证书", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        if (!int.TryParse(TxtFallbackMs.Text, out int fallbackMs))
        {
            fallbackMs = 5000;
        }
        fallbackMs = Math.Clamp(fallbackMs, 500, 30000);

        ResultHost.Name = name;
        if (string.IsNullOrWhiteSpace(ResultHost.HostName))
        {
            ResultHost.HostName = ResultHost.Name;
        }
        ResultHost.RelayAddr = relayAddr;
        ResultHost.RelayPort = port;
        ResultHost.AuthToken = authToken;
        ResultHost.TlsCaCertPem = caPem + "\n";
        ResultHost.WireProtocol = "v2";
        ResultHost.XtcpProxyName = xtcpName;
        ResultHost.StcpProxyName = stcpName;
        ResultHost.SecretKey = secretKey;
        ResultHost.RdpUsername = rdpUser;
        ResultHost.Protocol = CmbProto.SelectedIndex == 1 ? "tcp" : "quic";
        ResultHost.StunServer = stunServer;
        ResultHost.FallbackTimeoutMs = fallbackMs;
        ResultHost.KeepTunnelOpen = ChkKeepOpen.IsChecked == true;

        DialogResult = true;
        Close();
    }

    private static bool ContainsControlChar(string? s)
    {
        if (string.IsNullOrEmpty(s)) return false;
        foreach (char c in s)
        {
            if (c < 0x20 || c == 0x7F) return true;
        }
        return false;
    }

    private static bool IsValidCaPem(string pem)
    {
        if (string.IsNullOrWhiteSpace(pem) ||
            pem.Contains("PRIVATE KEY", StringComparison.OrdinalIgnoreCase) ||
            !pem.Contains("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal) ||
            !pem.Contains("-----END CERTIFICATE-----", StringComparison.Ordinal))
        {
            return false;
        }
        try
        {
            using var cert = X509Certificate2.CreateFromPem(pem);
            if (cert.RawData.Length == 0 || DateTime.UtcNow >= cert.NotAfter.ToUniversalTime())
            {
                return false;
            }
            foreach (var ext in cert.Extensions)
            {
                if (ext is X509BasicConstraintsExtension bc)
                {
                    return bc.CertificateAuthority;
                }
            }
            return false;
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
