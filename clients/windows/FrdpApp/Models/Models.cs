using System.Text.Json;
using System.Text.Json.Serialization;

namespace FrdpApp.Models;

public sealed class RelayServerInfo
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("serverAddr")]
    public string ServerAddr { get; set; } = string.Empty;

    [JsonPropertyName("serverPort")]
    public int ServerPort { get; set; } = 7100;

    [JsonPropertyName("authToken")]
    public string AuthToken { get; set; } = string.Empty;

    [JsonPropertyName("protocol")]
    public string Protocol { get; set; } = "quic";

    [JsonPropertyName("wireProtocol")]
    public string WireProtocol { get; set; } = "v2";

    [JsonPropertyName("tlsCaCertPem")]
    public string TlsCaCertPem { get; set; } = string.Empty;

    [JsonPropertyName("tlsCertFingerprint")]
    public string TlsCertFingerprint { get; set; } = string.Empty;

    [JsonPropertyName("stunServer")]
    public string StunServer { get; set; } = "stun.miwifi.com:3478";

    [JsonPropertyName("selfHostedStun")]
    public bool SelfHostedStun { get; set; }

    [JsonPropertyName("stunPort")]
    public int StunPort { get; set; }

    [JsonPropertyName("stunAltPort")]
    public int StunAltPort { get; set; }

    [JsonPropertyName("telemetryEnabled")]
    public bool TelemetryEnabled { get; set; }

    [JsonPropertyName("telemetryPort")]
    public int TelemetryPort { get; set; }

    [JsonPropertyName("frpsLogLevel")]
    public string FrpsLogLevel { get; set; } = string.Empty;

    [JsonPropertyName("hostFingerprint")]
    public string HostFingerprint { get; set; } = string.Empty;

    [JsonPropertyName("stcpBandwidthLimit")]
    public string StcpBandwidthLimit { get; set; } = string.Empty;

    [JsonPropertyName("deployedAt")]
    public string DeployedAt { get; set; } = string.Empty;

    // Optional remembered SSH metadata (password/passphrase are NEVER persisted to disk)
    [JsonPropertyName("sshPort")]
    public int SshPort { get; set; } = 22;

    [JsonPropertyName("sshUsername")]
    public string SshUsername { get; set; } = "root";

    [JsonPropertyName("sshAuthType")]
    public string SshAuthType { get; set; } = "key";

    [JsonPropertyName("sshKeyPath")]
    public string SshKeyPath { get; set; } = string.Empty;

    [JsonIgnore]
    public string DisplayTitle => string.IsNullOrWhiteSpace(Name)
        ? $"{ServerAddr}:{ServerPort}"
        : $"{Name} ({ServerAddr}:{ServerPort})";
}

public sealed class HostConnectionInfo : System.ComponentModel.INotifyPropertyChanged
{
    public event System.ComponentModel.PropertyChangedEventHandler? PropertyChanged;

    private bool _isSessionActive;
    private string _activeStatusLabel = string.Empty;
    private string _activeDotColor = "#047857";

    [JsonIgnore]
    public bool IsSessionActive
    {
        get => _isSessionActive;
        set
        {
            if (_isSessionActive == value) return;
            _isSessionActive = value;
            PropertyChanged?.Invoke(this, new System.ComponentModel.PropertyChangedEventArgs(nameof(IsSessionActive)));
        }
    }

    [JsonIgnore]
    public string ActiveStatusLabel
    {
        get => _activeStatusLabel;
        set
        {
            if (_activeStatusLabel == value) return;
            _activeStatusLabel = value;
            PropertyChanged?.Invoke(this, new System.ComponentModel.PropertyChangedEventArgs(nameof(ActiveStatusLabel)));
        }
    }

    [JsonIgnore]
    public string ActiveDotColor
    {
        get => _activeDotColor;
        set
        {
            if (_activeDotColor == value) return;
            _activeDotColor = value;
            PropertyChanged?.Invoke(this, new System.ComponentModel.PropertyChangedEventArgs(nameof(ActiveDotColor)));
        }
    }

    [JsonPropertyName("id")]
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..10];

    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    [JsonPropertyName("hostName")]
    public string HostName { get; set; } = string.Empty;

    [JsonPropertyName("relayAddr")]
    public string RelayAddr { get; set; } = string.Empty;

    [JsonPropertyName("relayPort")]
    public int RelayPort { get; set; } = 7100;

    [JsonPropertyName("authToken")]
    public string AuthToken { get; set; } = string.Empty;

    [JsonPropertyName("protocol")]
    public string Protocol { get; set; } = "quic";

    [JsonPropertyName("wireProtocol")]
    public string WireProtocol { get; set; } = "v2";

    [JsonPropertyName("tlsCaCertPem")]
    public string TlsCaCertPem { get; set; } = string.Empty;

    [JsonPropertyName("stunServer")]
    public string StunServer { get; set; } = "stun.miwifi.com:3478";

    [JsonPropertyName("xtcpProxyName")]
    public string XtcpProxyName { get; set; } = string.Empty;

    [JsonPropertyName("stcpProxyName")]
    public string StcpProxyName { get; set; } = string.Empty;

    [JsonPropertyName("secretKey")]
    public string SecretKey { get; set; } = string.Empty;

    [JsonPropertyName("rdpUsername")]
    public string RdpUsername { get; set; } = string.Empty;

    [JsonPropertyName("rdpPort")]
    public int RdpPort { get; set; } = 3389;

    [JsonPropertyName("keepTunnelOpen")]
    public bool KeepTunnelOpen { get; set; } = true;

    [JsonPropertyName("fallbackTimeoutMs")]
    public int FallbackTimeoutMs { get; set; } = 5000;

    [JsonPropertyName("preferredPreset")]
    public string PreferredPreset { get; set; } = "p2p_hq";

    [JsonPropertyName("stcpBandwidthLimit")]
    public string StcpBandwidthLimit { get; set; } = string.Empty;

    [JsonPropertyName("telemetryEnabled")]
    public bool TelemetryEnabled { get; set; }

    [JsonPropertyName("telemetryPort")]
    public int TelemetryPort { get; set; }

    public HostConnectionInfo Clone() => new()
    {
        Id = Id,
        Name = Name,
        HostName = HostName,
        RelayAddr = RelayAddr,
        RelayPort = RelayPort,
        AuthToken = AuthToken,
        Protocol = Protocol,
        WireProtocol = WireProtocol,
        TlsCaCertPem = TlsCaCertPem,
        StunServer = StunServer,
        XtcpProxyName = XtcpProxyName,
        StcpProxyName = StcpProxyName,
        SecretKey = SecretKey,
        RdpUsername = RdpUsername,
        RdpPort = RdpPort,
        KeepTunnelOpen = KeepTunnelOpen,
        FallbackTimeoutMs = FallbackTimeoutMs,
        PreferredPreset = PreferredPreset,
        StcpBandwidthLimit = StcpBandwidthLimit,
        TelemetryEnabled = TelemetryEnabled,
        TelemetryPort = TelemetryPort
    };

    [JsonIgnore]
    public string DisplaySubtitle => $"{RelayAddr}:{RelayPort} · {XtcpProxyName}";

    [JsonIgnore]
    public string DisplayProtocol => string.IsNullOrWhiteSpace(Protocol) ? "QUIC" : Protocol.ToUpperInvariant();

    [JsonIgnore]
    public string DisplayRelay => string.IsNullOrWhiteSpace(RelayAddr) ? "-" : $"{RelayAddr}:{RelayPort}";

    [JsonIgnore]
    public string DisplayProxy => !string.IsNullOrWhiteSpace(XtcpProxyName) ? XtcpProxyName : StcpProxyName;

    [JsonIgnore]
    public string DisplayTooltip
    {
        get
        {
            var lines = new List<string>();
            if (!string.IsNullOrWhiteSpace(Name))
                lines.Add(Name);
            if (!string.IsNullOrWhiteSpace(RelayAddr))
            {
                string sec = !string.IsNullOrWhiteSpace(TlsCaCertPem) ? " · Wire v2 · TLS CA 强校验" : " · ⚠ 缺少 TLS CA";
                lines.Add($"中转：{RelayAddr}:{RelayPort} ({DisplayProtocol}{sec})");
            }
            if (!string.IsNullOrWhiteSpace(DisplayProxy))
                lines.Add($"代理：{DisplayProxy}");
            if (!string.IsNullOrWhiteSpace(RdpUsername))
                lines.Add($"账号：{RdpUsername}");
            return string.Join("\n", lines);
        }
    }
}

public sealed class AppPreferences
{
    [JsonPropertyName("minimizeToTrayOnClose")]
    public bool MinimizeToTrayOnClose { get; set; } = true;

    [JsonPropertyName("startMinimizedOnBoot")]
    public bool StartMinimizedOnBoot { get; set; } = true;

    [JsonPropertyName("defaultRdpPreset")]
    public string DefaultRdpPreset { get; set; } = "p2p_hq";

    [JsonPropertyName("autoDisconnectOnMstscExit")]
    public bool AutoDisconnectOnMstscExit { get; set; } = true;

    [JsonPropertyName("redirectClipboard")]
    public bool RedirectClipboard { get; set; } = true;

    [JsonPropertyName("redirectPrinters")]
    public bool RedirectPrinters { get; set; } = true;

    [JsonPropertyName("notifyRemoteControlOnUnlock")]
    public bool NotifyRemoteControlOnUnlock { get; set; } = true;

    [JsonPropertyName("lastSeenRemoteRecordId")]
    public string LastSeenRemoteRecordId { get; set; } = string.Empty;

    [JsonPropertyName("telemetryUploadEnabled")]
    public bool TelemetryUploadEnabled { get; set; }

    [JsonPropertyName("lastTelemetryPromptVersion")]
    public string LastTelemetryPromptVersion { get; set; } = string.Empty;
}

public sealed class AppStoreData
{
    [JsonPropertyName("version")]
    public int Version { get; set; } = 3;

    [JsonPropertyName("relays")]
    public List<RelayServerInfo> Relays { get; set; } = [];

    [JsonPropertyName("hosts")]
    public List<HostConnectionInfo> Hosts { get; set; } = [];

    [JsonPropertyName("preferences")]
    public AppPreferences Preferences { get; set; } = new();
}

public sealed class EngineEvent
{
    [JsonPropertyName("ts")]
    public string Timestamp { get; set; } = string.Empty;

    [JsonPropertyName("type")]
    public string Type { get; set; } = string.Empty;

    [JsonPropertyName("level")]
    public string Level { get; set; } = string.Empty;

    [JsonPropertyName("step")]
    public string Step { get; set; } = string.Empty;

    [JsonPropertyName("percent")]
    public int Percent { get; set; }

    [JsonPropertyName("state")]
    public string State { get; set; } = string.Empty;

    [JsonPropertyName("localAddr")]
    public string LocalAddr { get; set; } = string.Empty;

    [JsonPropertyName("remoteAddr")]
    public string RemoteAddr { get; set; } = string.Empty;

    [JsonPropertyName("natType")]
    public string NatType { get; set; } = string.Empty;

    [JsonPropertyName("protocol")]
    public string Protocol { get; set; } = string.Empty;

    [JsonPropertyName("wireProtocol")]
    public string WireProtocol { get; set; } = string.Empty;

    [JsonPropertyName("tlsVerified")]
    public bool TlsVerified { get; set; }

    [JsonPropertyName("message")]
    public string Message { get; set; } = string.Empty;

    [JsonPropertyName("data")]
    public JsonElement? Data { get; set; }
}

public sealed class HostKeyUntrustedInfo
{
    [JsonPropertyName("host")]
    public string Host { get; set; } = string.Empty;

    [JsonPropertyName("keyType")]
    public string KeyType { get; set; } = string.Empty;

    [JsonPropertyName("fingerprint")]
    public string Fingerprint { get; set; } = string.Empty;
}

public sealed class ServerInspection
{
    [JsonPropertyName("host")]
    public string Host { get; set; } = string.Empty;

    [JsonPropertyName("hostFingerprint")]
    public string HostFingerprint { get; set; } = string.Empty;

    [JsonPropertyName("osPrettyName")]
    public string OsPrettyName { get; set; } = string.Empty;

    [JsonPropertyName("kernel")]
    public string Kernel { get; set; } = string.Empty;

    [JsonPropertyName("arch")]
    public string Arch { get; set; } = string.Empty;

    [JsonPropertyName("memTotalMb")]
    public long MemTotalMb { get; set; }

    [JsonPropertyName("memAvailableMb")]
    public long MemAvailableMb { get; set; }

    [JsonPropertyName("diskAvailableGb")]
    public string DiskAvailableGb { get; set; } = string.Empty;

    [JsonPropertyName("congestionControl")]
    public string CongestionControl { get; set; } = string.Empty;

    [JsonPropertyName("defaultQdisc")]
    public string DefaultQdisc { get; set; } = string.Empty;

    [JsonPropertyName("tcpWmem")]
    public string TcpWmem { get; set; } = string.Empty;

    [JsonPropertyName("firewallType")]
    public string FirewallType { get; set; } = string.Empty;

    [JsonPropertyName("firewallPorts")]
    public string FirewallPorts { get; set; } = string.Empty;

    [JsonPropertyName("frpsRdpInstalled")]
    public bool FrpsRdpInstalled { get; set; }

    [JsonPropertyName("frpsRdpActive")]
    public bool FrpsRdpActive { get; set; }

    [JsonPropertyName("frpsRdpPid")]
    public int FrpsRdpPid { get; set; }

    [JsonPropertyName("frpsRdpVersion")]
    public string FrpsRdpVersion { get; set; } = string.Empty;

    [JsonPropertyName("frpsRdpLogLevel")]
    public string FrpsRdpLogLevel { get; set; } = string.Empty;

    [JsonPropertyName("existingFrpsPath")]
    public string ExistingFrpsPath { get; set; } = string.Empty;

    [JsonPropertyName("existingFrpsVersion")]
    public string ExistingFrpsVersion { get; set; } = string.Empty;

    [JsonPropertyName("python3Path")]
    public string Python3Path { get; set; } = string.Empty;

    [JsonPropertyName("python3Version")]
    public string Python3Version { get; set; } = string.Empty;

    [JsonPropertyName("frdpStunInstalled")]
    public bool FrdpStunInstalled { get; set; }

    [JsonPropertyName("frdpStunActive")]
    public bool FrdpStunActive { get; set; }

    [JsonPropertyName("frdpStunPid")]
    public int FrdpStunPid { get; set; }

    [JsonPropertyName("frdpStunPort")]
    public int FrdpStunPort { get; set; }

    [JsonPropertyName("frdpStunAltPort")]
    public int FrdpStunAltPort { get; set; }

    [JsonPropertyName("frdpTelemetryInstalled")]
    public bool FrdpTelemetryInstalled { get; set; }

    [JsonPropertyName("frdpTelemetryActive")]
    public bool FrdpTelemetryActive { get; set; }

    [JsonPropertyName("frdpTelemetryPid")]
    public int FrdpTelemetryPid { get; set; }

    [JsonPropertyName("frdpTelemetryPort")]
    public int FrdpTelemetryPort { get; set; }

    [JsonPropertyName("listeningPorts")]
    public List<int> ListeningPorts { get; set; } = [];

    [JsonPropertyName("existingServices")]
    public List<string> ExistingServices { get; set; } = [];

    [JsonPropertyName("portConflicts")]
    public List<string> PortConflicts { get; set; } = [];

    [JsonPropertyName("stunPortConflicts")]
    public List<string> StunPortConflicts { get; set; } = [];

    [JsonPropertyName("telemetryPortConflicts")]
    public List<string> TelemetryPortConflicts { get; set; } = [];
}

public sealed class ProbeResult
{
    [JsonPropertyName("tcpOk")]
    public bool TcpOk { get; set; }

    [JsonPropertyName("tcpLatencyMs")]
    public long TcpLatencyMs { get; set; }

    [JsonPropertyName("tcpError")]
    public string TcpError { get; set; } = string.Empty;

    [JsonPropertyName("quicOk")]
    public bool QuicOk { get; set; }

    [JsonPropertyName("quicLatencyMs")]
    public long QuicLatencyMs { get; set; }

    [JsonPropertyName("quicError")]
    public string QuicError { get; set; } = string.Empty;

    [JsonPropertyName("wireProtocol")]
    public string WireProtocol { get; set; } = string.Empty;

    [JsonPropertyName("tlsVerified")]
    public bool TlsVerified { get; set; }

    [JsonPropertyName("stunTested")]
    public bool StunTested { get; set; }

    [JsonPropertyName("stunOk")]
    public bool StunOk { get; set; }

    [JsonPropertyName("stunLatencyMs")]
    public long StunLatencyMs { get; set; }

    [JsonPropertyName("stunServer")]
    public string StunServer { get; set; } = string.Empty;

    [JsonPropertyName("stunMappedAddr")]
    public string StunMappedAddr { get; set; } = string.Empty;

    [JsonPropertyName("stunOtherAddr")]
    public string StunOtherAddr { get; set; } = string.Empty;

    [JsonPropertyName("stunError")]
    public string StunError { get; set; } = string.Empty;

    [JsonPropertyName("summary")]
    public string Summary { get; set; } = string.Empty;
}

public sealed class DeployResult
{
    [JsonPropertyName("success")]
    public bool Success { get; set; }

    [JsonPropertyName("inspection")]
    public ServerInspection Inspection { get; set; } = new();

    [JsonPropertyName("relay")]
    public RelayServerInfo Relay { get; set; } = new();

    [JsonPropertyName("probe")]
    public ProbeResult Probe { get; set; } = new();

    [JsonPropertyName("binaryPath")]
    public string BinaryPath { get; set; } = string.Empty;

    [JsonPropertyName("binarySource")]
    public string BinarySource { get; set; } = string.Empty;

    [JsonPropertyName("binarySha256")]
    public string BinarySha256 { get; set; } = string.Empty;

    [JsonPropertyName("stunDeployed")]
    public bool StunDeployed { get; set; }

    [JsonPropertyName("stunServer")]
    public string StunServer { get; set; } = string.Empty;

    [JsonPropertyName("stunPort")]
    public int StunPort { get; set; }

    [JsonPropertyName("stunAltPort")]
    public int StunAltPort { get; set; }

    [JsonPropertyName("stunMessage")]
    public string StunMessage { get; set; } = string.Empty;

    [JsonPropertyName("telemetryDeployed")]
    public bool TelemetryDeployed { get; set; }

    [JsonPropertyName("telemetryPort")]
    public int TelemetryPort { get; set; }

    [JsonPropertyName("telemetryMessage")]
    public string TelemetryMessage { get; set; } = string.Empty;

    [JsonPropertyName("message")]
    public string Message { get; set; } = string.Empty;
}

public sealed class UndeployResult
{
    [JsonPropertyName("cleaned")]
    public bool Cleaned { get; set; }

    [JsonPropertyName("message")]
    public string Message { get; set; } = string.Empty;
}

public sealed class WindowsHostStatus
{
    [JsonPropertyName("isAdmin")]
    public bool IsAdmin { get; set; }

    [JsonPropertyName("machineName")]
    public string MachineName { get; set; } = string.Empty;

    [JsonPropertyName("currentUser")]
    public string CurrentUser { get; set; } = string.Empty;

    [JsonPropertyName("rdpEnabled")]
    public bool RdpEnabled { get; set; }

    [JsonPropertyName("nlaEnabled")]
    public bool NlaEnabled { get; set; }

    [JsonPropertyName("forceGuestEnabled")]
    public bool ForceGuestEnabled { get; set; }

    [JsonPropertyName("h264HardwareEnabled")]
    public bool H264HardwareEnabled { get; set; }

    [JsonPropertyName("avc444Enabled")]
    public bool Avc444Enabled { get; set; }

    [JsonPropertyName("termServiceRunning")]
    public bool TermServiceRunning { get; set; }

    [JsonPropertyName("lockoutThreshold")]
    public int LockoutThreshold { get; set; }

    [JsonPropertyName("serviceInstalled")]
    public bool ServiceInstalled { get; set; }

    [JsonPropertyName("serviceRunning")]
    public bool ServiceRunning { get; set; }

    [JsonPropertyName("legalNoticeEnabled")]
    public bool LegalNoticeEnabled { get; set; }

    [JsonPropertyName("tunProxyDetected")]
    public bool TunProxyDetected { get; set; }

    [JsonPropertyName("tunProxyAdapters")]
    public List<string> TunProxyAdapters { get; set; } = [];

    [JsonPropertyName("configuredHost")]
    public HostConnectionInfo? ConfiguredHost { get; set; }

    [JsonPropertyName("localIps")]
    public List<string> LocalIps { get; set; } = [];

    [JsonPropertyName("remoteActivity")]
    public RemoteActivitySnapshot? RemoteActivity { get; set; }
}

public sealed class ActiveRemoteSession
{
    [JsonPropertyName("sessionId")]
    public uint SessionId { get; set; }

    [JsonPropertyName("clientName")]
    public string ClientName { get; set; } = string.Empty;

    [JsonPropertyName("userName")]
    public string UserName { get; set; } = string.Empty;

    [JsonPropertyName("clientAddr")]
    public string ClientAddr { get; set; } = string.Empty;

    [JsonPropertyName("accessChannel")]
    public string AccessChannel { get; set; } = string.Empty;

    [JsonPropertyName("peerAddr")]
    public string PeerAddr { get; set; } = string.Empty;

    [JsonPropertyName("connectedAt")]
    public string ConnectedAt { get; set; } = string.Empty;

    [JsonPropertyName("viaFrdp")]
    public bool ViaFrdp { get; set; }
}

public sealed class RemoteSessionRecord
{
    [JsonPropertyName("id")]
    public string Id { get; set; } = string.Empty;

    [JsonPropertyName("sessionId")]
    public uint SessionId { get; set; }

    [JsonPropertyName("clientName")]
    public string ClientName { get; set; } = string.Empty;

    [JsonPropertyName("userName")]
    public string UserName { get; set; } = string.Empty;

    [JsonPropertyName("clientAddr")]
    public string ClientAddr { get; set; } = string.Empty;

    [JsonPropertyName("accessChannel")]
    public string AccessChannel { get; set; } = string.Empty;

    [JsonPropertyName("peerAddr")]
    public string PeerAddr { get; set; } = string.Empty;

    [JsonPropertyName("connectedAt")]
    public string ConnectedAt { get; set; } = string.Empty;

    [JsonPropertyName("disconnectedAt")]
    public string DisconnectedAt { get; set; } = string.Empty;

    [JsonPropertyName("durationSec")]
    public long DurationSec { get; set; }

    [JsonPropertyName("endReason")]
    public string EndReason { get; set; } = string.Empty;

    [JsonPropertyName("viaFrdp")]
    public bool ViaFrdp { get; set; }
}

public sealed class RemoteActivitySnapshot
{
    [JsonPropertyName("version")]
    public int Version { get; set; } = 1;

    [JsonPropertyName("updatedAt")]
    public string UpdatedAt { get; set; } = string.Empty;

    [JsonPropertyName("serviceRunning")]
    public bool ServiceRunning { get; set; }

    [JsonPropertyName("tunnelOnline")]
    public bool TunnelOnline { get; set; }

    [JsonPropertyName("tunnelState")]
    public string TunnelState { get; set; } = string.Empty;

    [JsonPropertyName("tunnelProtocol")]
    public string TunnelProtocol { get; set; } = string.Empty;

    [JsonPropertyName("tunnelWireProtocol")]
    public string TunnelWireProtocol { get; set; } = string.Empty;

    [JsonPropertyName("tunnelTlsVerified")]
    public bool TunnelTlsVerified { get; set; }

    [JsonPropertyName("tunnelLastError")]
    public string TunnelLastError { get; set; } = string.Empty;

    [JsonPropertyName("tunnelConnectedAt")]
    public string TunnelConnectedAt { get; set; } = string.Empty;

    [JsonPropertyName("legalNoticeEnabled")]
    public bool LegalNoticeEnabled { get; set; }

    [JsonPropertyName("legalNoticeActive")]
    public bool LegalNoticeActive { get; set; }

    [JsonPropertyName("activeSessions")]
    public List<ActiveRemoteSession> ActiveSessions { get; set; } = [];

    [JsonPropertyName("recentSessions")]
    public List<RemoteSessionRecord> RecentSessions { get; set; } = [];
}

public sealed class HostFixRdpResult
{
    [JsonPropertyName("forceGuestEnabled")]
    public bool ForceGuestEnabled { get; set; }

    [JsonPropertyName("nlaEnforced")]
    public bool NlaEnforced { get; set; }

    [JsonPropertyName("message")]
    public string Message { get; set; } = string.Empty;
}

public sealed class ShareEncodeResponse
{
    [JsonPropertyName("code")]
    public string Code { get; set; } = string.Empty;
}

public sealed class ShareBundle
{
    [JsonPropertyName("version")]
    public int Version { get; set; }

    [JsonPropertyName("createdAt")]
    public string CreatedAt { get; set; } = string.Empty;

    [JsonPropertyName("host")]
    public HostConnectionInfo Host { get; set; } = new();
}

public sealed class ShareDecodeResponse
{
    [JsonPropertyName("bundle")]
    public ShareBundle Bundle { get; set; } = new();
}

public sealed class UpdateInspectResult
{
    [JsonPropertyName("zipPath")]
    public string ZipPath { get; set; } = string.Empty;

    [JsonPropertyName("stagingDir")]
    public string StagingDir { get; set; } = string.Empty;

    [JsonPropertyName("payloadDir")]
    public string PayloadDir { get; set; } = string.Empty;

    [JsonPropertyName("engineVersion")]
    public string EngineVersion { get; set; } = string.Empty;

    [JsonPropertyName("frpVersion")]
    public string FrpVersion { get; set; } = string.Empty;

    [JsonPropertyName("fileCount")]
    public int FileCount { get; set; }

    [JsonPropertyName("totalBytes")]
    public long TotalBytes { get; set; }

    [JsonPropertyName("files")]
    public List<string> Files { get; set; } = [];

    [JsonPropertyName("fileSha256")]
    public Dictionary<string, string> FileSha256 { get; set; } = [];

    [JsonPropertyName("manifestVerified")]
    public bool ManifestVerified { get; set; }

    [JsonPropertyName("stagedEngineSha256")]
    public string StagedEngineSha256 { get; set; } = string.Empty;

    [JsonPropertyName("currentServiceEngineSha256")]
    public string CurrentServiceEngineSha256 { get; set; } = string.Empty;

    [JsonPropertyName("serviceInstalled")]
    public bool ServiceInstalled { get; set; }

    [JsonPropertyName("serviceRunning")]
    public bool ServiceRunning { get; set; }

    [JsonPropertyName("willSyncService")]
    public bool WillSyncService { get; set; }

    [JsonPropertyName("installDirWritable")]
    public bool InstallDirWritable { get; set; }

    [JsonPropertyName("isAdmin")]
    public bool IsAdmin { get; set; }

    [JsonPropertyName("requiresAdmin")]
    public bool RequiresAdmin { get; set; }

    [JsonPropertyName("summary")]
    public string Summary { get; set; } = string.Empty;
}

public sealed class SelfUpdatePlan
{
    [JsonPropertyName("planId")]
    public string PlanId { get; set; } = string.Empty;

    [JsonPropertyName("stagingDir")]
    public string StagingDir { get; set; } = string.Empty;

    [JsonPropertyName("payloadDir")]
    public string PayloadDir { get; set; } = string.Empty;

    [JsonPropertyName("installDir")]
    public string InstallDir { get; set; } = string.Empty;

    [JsonPropertyName("appExeName")]
    public string AppExeName { get; set; } = "FRDP.exe";

    [JsonPropertyName("parentPid")]
    public int ParentPid { get; set; }

    [JsonPropertyName("parentStartTimeUnixNano")]
    public long ParentStartTimeUnixNano { get; set; }

    [JsonPropertyName("parentExePath")]
    public string ParentExePath { get; set; } = string.Empty;

    [JsonPropertyName("relaunchMinimized")]
    public bool RelaunchMinimized { get; set; }

    [JsonPropertyName("syncHostService")]
    public bool SyncHostService { get; set; }

    [JsonPropertyName("expectedEngineSha256")]
    public string ExpectedEngineSha256 { get; set; } = string.Empty;

    [JsonPropertyName("expectedFileSha256")]
    public Dictionary<string, string> ExpectedFileSha256 { get; set; } = [];

    [JsonPropertyName("targetEngineVersion")]
    public string TargetEngineVersion { get; set; } = string.Empty;

    [JsonPropertyName("targetFrpVersion")]
    public string TargetFrpVersion { get; set; } = string.Empty;

    [JsonPropertyName("statusFilePath")]
    public string StatusFilePath { get; set; } = string.Empty;

    [JsonPropertyName("logFilePath")]
    public string LogFilePath { get; set; } = string.Empty;
}

public sealed class SelfUpdateStatus
{
    [JsonPropertyName("planId")]
    public string PlanId { get; set; } = string.Empty;

    [JsonPropertyName("state")]
    public string State { get; set; } = string.Empty;

    [JsonPropertyName("timestamp")]
    public string Timestamp { get; set; } = string.Empty;

    [JsonPropertyName("targetEngineVersion")]
    public string TargetEngineVersion { get; set; } = string.Empty;

    [JsonPropertyName("targetFrpVersion")]
    public string TargetFrpVersion { get; set; } = string.Empty;

    [JsonPropertyName("serviceSynced")]
    public bool ServiceSynced { get; set; }

    [JsonPropertyName("serviceRunning")]
    public bool ServiceRunning { get; set; }

    [JsonPropertyName("message")]
    public string Message { get; set; } = string.Empty;

    [JsonPropertyName("errorDetail")]
    public string ErrorDetail { get; set; } = string.Empty;

    [JsonPropertyName("logFilePath")]
    public string LogFilePath { get; set; } = string.Empty;

    [JsonPropertyName("acknowledged")]
    public bool Acknowledged { get; set; }
}

public sealed class HostTelemetryResult
{
    [JsonPropertyName("enabled")]
    public bool Enabled { get; set; }

    [JsonPropertyName("telemetryPort")]
    public int TelemetryPort { get; set; }

    [JsonPropertyName("serviceSynced")]
    public bool ServiceSynced { get; set; }

    [JsonPropertyName("message")]
    public string Message { get; set; } = string.Empty;
}
