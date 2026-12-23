package schema

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	SchemaVersion       = 1
	DefaultBindPort     = 7100
	DefaultSSHPort      = 22
	DefaultRDPPort      = 3389
	DefaultStunServer   = "stun.miwifi.com:3478"
	DefaultProtocol     = "quic"
	DefaultWireProtocol = "v2"
	DefaultFallbackMs   = 5000
	DefaultServiceName  = "FRDPHostService"
)

// RelayServerInfo describes a deployed FRDP relay server (frps-rdp).
type RelayServerInfo struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	ServerAddr         string `json:"serverAddr"`
	ServerPort         int    `json:"serverPort"`
	AuthToken          string `json:"authToken"`
	Protocol           string `json:"protocol"` // "quic" or "tcp"
	WireProtocol       string `json:"wireProtocol,omitempty"`
	TlsCaCertPem       string `json:"tlsCaCertPem,omitempty"`
	TlsCertFingerprint string `json:"tlsCertFingerprint,omitempty"`
	StunServer         string `json:"stunServer"`
	SelfHostedStun     bool   `json:"selfHostedStun,omitempty"`
	StunPort           int    `json:"stunPort,omitempty"`
	StunAltPort        int    `json:"stunAltPort,omitempty"`
	TelemetryEnabled   bool   `json:"telemetryEnabled,omitempty"`
	TelemetryPort      int    `json:"telemetryPort,omitempty"`
	FrpsLogLevel       string `json:"frpsLogLevel,omitempty"`
	HostFingerprint    string `json:"hostFingerprint,omitempty"`
	StcpLimit          string `json:"stcpBandwidthLimit,omitempty"`
	DeployedAt         string `json:"deployedAt,omitempty"`
}

// HostConnectionInfo describes one remote Windows host behind a relay server.
type HostConnectionInfo struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	HostName          string `json:"hostName"`
	RelayAddr         string `json:"relayAddr"`
	RelayPort         int    `json:"relayPort"`
	AuthToken         string `json:"authToken"`
	Protocol          string `json:"protocol"` // "quic" or "tcp"
	WireProtocol      string `json:"wireProtocol,omitempty"`
	TlsCaCertPem      string `json:"tlsCaCertPem,omitempty"`
	StunServer        string `json:"stunServer"`
	XtcpProxyName     string `json:"xtcpProxyName"`
	StcpProxyName     string `json:"stcpProxyName"`
	SecretKey         string `json:"secretKey"`
	RdpUsername       string `json:"rdpUsername,omitempty"`
	RdpPort           int    `json:"rdpPort,omitempty"`
	KeepTunnelOpen    bool   `json:"keepTunnelOpen"`
	FallbackTimeoutMs int    `json:"fallbackTimeoutMs"`
	PreferredPreset   string `json:"preferredPreset,omitempty"` // "p2p_hq" or "relay_lite"
	StcpLimit         string `json:"stcpBandwidthLimit,omitempty"`
	TelemetryEnabled  bool   `json:"telemetryEnabled,omitempty"`
	TelemetryPort     int    `json:"telemetryPort,omitempty"`
}

// ShareBundle is the versioned payload serialized inside an encrypted frdp://v1.<payload> share code.
type ShareBundle struct {
	Version   int                `json:"version"`
	CreatedAt string             `json:"createdAt"`
	Host      HostConnectionInfo `json:"host"`
}

// LocalHostServiceConfig is stored DPAPI-encrypted (LocalMachine) for FRDPHostService.
type LocalHostServiceConfig struct {
	Version            int    `json:"version"`
	HostID             string `json:"hostId"`
	HostName           string `json:"hostName"`
	RelayAddr          string `json:"relayAddr"`
	RelayPort          int    `json:"relayPort"`
	AuthToken          string `json:"authToken"`
	Protocol           string `json:"protocol"` // "quic" or "tcp"
	WireProtocol       string `json:"wireProtocol,omitempty"`
	TlsCaCertPem       string `json:"tlsCaCertPem,omitempty"`
	StunServer         string `json:"stunServer"`
	XtcpProxyName      string `json:"xtcpProxyName"`
	StcpProxyName      string `json:"stcpProxyName"`
	SecretKey          string `json:"secretKey"`
	LocalRDPPort       int    `json:"localRdpPort"`
	StcpLimit          string `json:"stcpBandwidthLimit,omitempty"`
	RdpUsername        string `json:"rdpUsername,omitempty"`
	LegalNoticeEnabled bool   `json:"legalNoticeEnabled,omitempty"`
	TelemetryEnabled   bool   `json:"telemetryEnabled,omitempty"`
	TelemetryPort      int    `json:"telemetryPort,omitempty"`
	UpdatedAt          string `json:"updatedAt,omitempty"`
}

// SSHCredentials holds SSH authentication inputs passed via stdin (never logged or saved to Git).
type SSHCredentials struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Username            string `json:"username"`
	AuthType            string `json:"authType"` // "key" or "password"
	Password            string `json:"password,omitempty"`
	PrivateKeyPath      string `json:"privateKeyPath,omitempty"`
	PrivateKeyPEM       string `json:"privateKeyPem,omitempty"`
	KeyPassphrase       string `json:"keyPassphrase,omitempty"`
	ExpectedFingerprint string `json:"expectedFingerprint,omitempty"`
	TrustOnFirstUse     bool   `json:"trustOnFirstUse,omitempty"`
}

// DeployRequest configures an isolated frps-rdp deployment via SSH.
type DeployRequest struct {
	SSH                SSHCredentials `json:"ssh"`
	BindPort           int            `json:"bindPort"`
	AuthToken          string         `json:"authToken,omitempty"`          // generated if empty
	FrpsSourceMode     string         `json:"frpsSourceMode,omitempty"`     // "auto" (default), "reuse", "download", "sftp_upload"
	FrpsVersion        string         `json:"frpsVersion,omitempty"`        // default "0.72.0"
	FrpsDownloadURL    string         `json:"frpsDownloadUrl,omitempty"`    // optional custom mirror or direct URL
	FrpsExpectedSHA256 string         `json:"frpsExpectedSha256,omitempty"` // optional SHA-256 verification for download
	FrpsLocalFilePath  string         `json:"frpsLocalFilePath,omitempty"`  // optional user-chosen local .tar.gz or frps for SFTP upload
	StunServer         string         `json:"stunServer,omitempty"`
	DeployStun         *bool          `json:"deployStun,omitempty"`  // nil/true = deploy lightweight self-hosted STUN alongside frps-rdp
	StunPort           int            `json:"stunPort,omitempty"`    // primary UDP STUN port (0 = bindPort+1)
	StunAltPort        int            `json:"stunAltPort,omitempty"` // secondary UDP STUN port for OTHER-ADDRESS (0 = stunPort+1)
	DeployTelemetry    *bool          `json:"deployTelemetry,omitempty"`
	TelemetryPort      int            `json:"telemetryPort,omitempty"` // optional HTTPS write-only telemetry ingest TCP port (0 = auto)
	FrpsLogLevel       string         `json:"frpsLogLevel,omitempty"`  // "info" (default) or "debug" (default when deployTelemetry=true)
	StcpLimit          string         `json:"stcpBandwidthLimit,omitempty"`
	ServerName         string         `json:"serverName,omitempty"`
	ForceReplace       bool           `json:"forceReplace,omitempty"`
}

// UndeployRequest cleanly removes frps-rdp and dedicated frdp-stun from a remote server.
type UndeployRequest struct {
	SSH           SSHCredentials `json:"ssh"`
	BindPort      int            `json:"bindPort"`
	StunPort      int            `json:"stunPort,omitempty"`
	StunAltPort   int            `json:"stunAltPort,omitempty"`
	TelemetryPort int            `json:"telemetryPort,omitempty"`
}

// UndeployResult reports the cleanup outcome for isolated frps-rdp and frdp-stun assets.
type UndeployResult struct {
	Cleaned bool   `json:"cleaned"`
	Message string `json:"message,omitempty"`
}

// ProbeRequest tests external TCP and QUIC reachability + token authentication against frps-rdp,
// and optionally performs a two-step RFC 5780 STUN reachability check.
type ProbeRequest struct {
	ServerAddr   string `json:"serverAddr"`
	ServerPort   int    `json:"serverPort"`
	AuthToken    string `json:"authToken"`
	WireProtocol string `json:"wireProtocol,omitempty"`
	TlsCaCertPem string `json:"tlsCaCertPem,omitempty"`
	StunServer   string `json:"stunServer,omitempty"`
	TimeoutSec   int    `json:"timeoutSec,omitempty"`
}

// ProbeResult reports reachability of TCP, QUIC, and optional two-step STUN discovery.
type ProbeResult struct {
	TCPOK          bool   `json:"tcpOk"`
	TCPLatency     int64  `json:"tcpLatencyMs"`
	TCPError       string `json:"tcpError,omitempty"`
	QUICOK         bool   `json:"quicOk"`
	QUICLatency    int64  `json:"quicLatencyMs"`
	QUICError      string `json:"quicError,omitempty"`
	WireProtocol   string `json:"wireProtocol,omitempty"`
	TlsVerified    bool   `json:"tlsVerified,omitempty"`
	StunTested     bool   `json:"stunTested,omitempty"`
	StunOK         bool   `json:"stunOk,omitempty"`
	StunLatency    int64  `json:"stunLatencyMs,omitempty"`
	StunServer     string `json:"stunServer,omitempty"`
	StunMappedAddr string `json:"stunMappedAddr,omitempty"`
	StunOtherAddr  string `json:"stunOtherAddr,omitempty"`
	StunError      string `json:"stunError,omitempty"`
	Summary        string `json:"summary"`
}

// ServerInspection captures read-only remote server pre-flight status.
type ServerInspection struct {
	Host                string   `json:"host"`
	HostFingerprint     string   `json:"hostFingerprint"`
	OSPrettyName        string   `json:"osPrettyName"`
	Kernel              string   `json:"kernel"`
	Arch                string   `json:"arch"` // "amd64" or "arm64"
	MemTotalMB          int64    `json:"memTotalMb"`
	MemAvailableMB      int64    `json:"memAvailableMb"`
	DiskAvailableGB     string   `json:"diskAvailableGb"`
	CongestionControl   string   `json:"congestionControl"`
	DefaultQdisc        string   `json:"defaultQdisc"`
	TCPWmem             string   `json:"tcpWmem"`
	FirewallType        string   `json:"firewallType"` // "firewalld", "ufw", "none"
	FirewallPorts       string   `json:"firewallPorts"`
	FrpsRdpInstalled    bool     `json:"frpsRdpInstalled"`
	FrpsRdpActive       bool     `json:"frpsRdpActive"`
	FrpsRdpPID             int      `json:"frpsRdpPid,omitempty"`
	FrpsRdpVersion         string   `json:"frpsRdpVersion,omitempty"`
	FrpsRdpLogLevel        string   `json:"frpsRdpLogLevel,omitempty"`
	ExistingFrpsPath       string   `json:"existingFrpsPath,omitempty"`
	ExistingFrpsVersion    string   `json:"existingFrpsVersion,omitempty"`
	Python3Path            string   `json:"python3Path,omitempty"`
	Python3Version         string   `json:"python3Version,omitempty"`
	FrdpStunInstalled      bool     `json:"frdpStunInstalled,omitempty"`
	FrdpStunActive         bool     `json:"frdpStunActive,omitempty"`
	FrdpStunPID            int      `json:"frdpStunPid,omitempty"`
	FrdpStunPort           int      `json:"frdpStunPort,omitempty"`
	FrdpStunAltPort        int      `json:"frdpStunAltPort,omitempty"`
	FrdpTelemetryInstalled bool     `json:"frdpTelemetryInstalled,omitempty"`
	FrdpTelemetryActive    bool     `json:"frdpTelemetryActive,omitempty"`
	FrdpTelemetryPID       int      `json:"frdpTelemetryPid,omitempty"`
	FrdpTelemetryPort      int      `json:"frdpTelemetryPort,omitempty"`
	ListeningPorts         []int    `json:"listeningPorts,omitempty"`
	ExistingServices       []string `json:"existingServices,omitempty"`
	PortConflicts          []string `json:"portConflicts,omitempty"`
	StunPortConflicts      []string `json:"stunPortConflicts,omitempty"`
	TelemetryPortConflicts []string `json:"telemetryPortConflicts,omitempty"`
}

// DeployResult returns deployment outcome + connection details for the relay server.
type DeployResult struct {
	Success      bool             `json:"success"`
	Inspection   ServerInspection `json:"inspection"`
	Relay        RelayServerInfo  `json:"relay"`
	Probe        ProbeResult      `json:"probe"`
	BinaryPath   string           `json:"binaryPath"`
	BinarySource string           `json:"binarySource"`
	BinarySHA    string           `json:"binarySha256"`
	StunDeployed bool             `json:"stunDeployed,omitempty"`
	StunServer   string           `json:"stunServer,omitempty"`
	StunPort     int              `json:"stunPort,omitempty"`
	StunAltPort       int              `json:"stunAltPort,omitempty"`
	StunMessage       string           `json:"stunMessage,omitempty"`
	TelemetryDeployed bool             `json:"telemetryDeployed,omitempty"`
	TelemetryPort     int              `json:"telemetryPort,omitempty"`
	TelemetryMessage  string           `json:"telemetryMessage,omitempty"`
	Message           string           `json:"message"`
}

// VisitorRequest starts an on-demand local visitor tunnel via stdin JSON.
type VisitorRequest struct {
	Host             HostConnectionInfo `json:"host"`
	LocalBindAddr    string             `json:"localBindAddr,omitempty"`
	LocalBindPort    int                `json:"localBindPort,omitempty"` // 0 = auto pick free port
	ForceRelayOnly   bool               `json:"forceRelayOnly,omitempty"`
	PrewarmTimeoutS  int                `json:"prewarmTimeoutSec,omitempty"`
	SessionID        string             `json:"sessionId,omitempty"`
	TelemetryEnabled bool               `json:"telemetryEnabled,omitempty"`
	TelemetryPort    int                `json:"telemetryPort,omitempty"`
	RdpPreset        string             `json:"rdpPreset,omitempty"`
	TunDetected      bool               `json:"tunDetected,omitempty"`
}

// HostSetupRequest configures Windows RDP settings and installs/updates FRDPHostService.
type HostSetupRequest struct {
	RelayAddr          string `json:"relayAddr"`
	RelayPort          int    `json:"relayPort"`
	AuthToken          string `json:"authToken"`
	Protocol           string `json:"protocol"`
	WireProtocol       string `json:"wireProtocol,omitempty"`
	TlsCaCertPem       string `json:"tlsCaCertPem,omitempty"`
	StunServer         string `json:"stunServer"`
	HostName           string `json:"hostName,omitempty"`
	HostID             string `json:"hostId,omitempty"`
	SecretKey          string `json:"secretKey,omitempty"`         // generated if empty (preserved on update unless RotateCredentials is true)
	RotateCredentials  bool   `json:"rotateCredentials,omitempty"` // explicitly regenerate HostID/proxy names/SecretKey
	RdpUsername        string `json:"rdpUsername,omitempty"`
	LocalRdpPort       int    `json:"localRdpPort,omitempty"`
	StcpLimit          string `json:"stcpBandwidthLimit,omitempty"`
	ConfigureRDP       bool   `json:"configureRdp"`
	EnableH264         bool   `json:"enableH264"`
	EnableAVC444       bool   `json:"enableAvc444"`
	InstallService     bool   `json:"installService"`
	LegalNoticeEnabled *bool  `json:"legalNoticeEnabled,omitempty"`
	TelemetryEnabled   *bool  `json:"telemetryEnabled,omitempty"`
	TelemetryPort      int    `json:"telemetryPort,omitempty"`
	EngineExePath      string `json:"engineExePath,omitempty"`
}

// HostFixRdpRequest re-applies Windows RDP/NLA adaptive settings without restarting FRDPHostService.
type HostFixRdpRequest struct {
	EnableH264   bool `json:"enableH264"`
	EnableAVC444 bool `json:"enableAvc444"`
}

// HostFixRdpResult reports the resulting RDP/NLA compatibility state after repair.
type HostFixRdpResult struct {
	ForceGuestEnabled bool   `json:"forceGuestEnabled"`
	NLAEnforced       bool   `json:"nlaEnforced"`
	Message           string `json:"message"`
}

// HostLegalNoticeRequest toggles dynamic LegalNoticeText protection on the local host without dropping tunnels.
type HostLegalNoticeRequest struct {
	Enabled bool `json:"enabled"`
}

// HostTelemetryRequest toggles FRDPHostService diagnostic upload without dropping active tunnels.
type HostTelemetryRequest struct {
	Enabled       bool `json:"enabled"`
	TelemetryPort int  `json:"telemetryPort,omitempty"`
}

// HostTelemetryResult reports the updated host-service telemetry state after hot-reload.
type HostTelemetryResult struct {
	Enabled       bool   `json:"enabled"`
	TelemetryPort int    `json:"telemetryPort"`
	ServiceSynced bool   `json:"serviceSynced"`
	Message       string `json:"message"`
}

// ActiveRemoteSession describes an active inbound RDP session currently controlling this Windows host.
type ActiveRemoteSession struct {
	SessionID     uint32 `json:"sessionId"`
	ClientName    string `json:"clientName"`
	UserName      string `json:"userName"`
	ClientAddr    string `json:"clientAddr,omitempty"`
	AccessChannel string `json:"accessChannel"` // "frdp_p2p", "frdp_relay", "frdp_tunnel", "direct_rdp"
	PeerAddr      string `json:"peerAddr,omitempty"`
	ConnectedAt   string `json:"connectedAt"`
	ViaFrdp       bool   `json:"viaFrdp"`
}

// RemoteSessionRecord records one remote control session (active or completed) for user transparency & audit.
type RemoteSessionRecord struct {
	ID             string `json:"id"`
	SessionID      uint32 `json:"sessionId"`
	ClientName     string `json:"clientName"`
	UserName       string `json:"userName"`
	ClientAddr     string `json:"clientAddr,omitempty"`
	AccessChannel  string `json:"accessChannel"`
	PeerAddr       string `json:"peerAddr,omitempty"`
	ConnectedAt    string `json:"connectedAt"`
	DisconnectedAt string `json:"disconnectedAt,omitempty"`
	DurationSec    int64  `json:"durationSec,omitempty"`
	EndReason      string `json:"endReason,omitempty"` // "remote_disconnect", "local_takeover", "logoff", "service_stop"
	ViaFrdp        bool   `json:"viaFrdp"`
}

// RemoteActivitySnapshot is the non-sensitive, read-only runtime status written by FRDPHostService.
type RemoteActivitySnapshot struct {
	Version            int                   `json:"version"`
	UpdatedAt          string                `json:"updatedAt"`
	ServiceRunning     bool                  `json:"serviceRunning"`
	TunnelOnline       bool                  `json:"tunnelOnline"`
	TunnelState        string                `json:"tunnelState,omitempty"` // "online", "connecting", "error", "stopped"
	TunnelProtocol     string                `json:"tunnelProtocol,omitempty"`
	TunnelWireProtocol string                `json:"tunnelWireProtocol,omitempty"`
	TunnelTlsVerified  bool                  `json:"tunnelTlsVerified,omitempty"`
	TunnelLastError    string                `json:"tunnelLastError,omitempty"`
	TunnelConnectedAt  string                `json:"tunnelConnectedAt,omitempty"`
	LegalNoticeEnabled bool                  `json:"legalNoticeEnabled"`
	LegalNoticeActive  bool                  `json:"legalNoticeActive"`
	ActiveSessions     []ActiveRemoteSession `json:"activeSessions,omitempty"`
	RecentSessions     []RemoteSessionRecord `json:"recentSessions,omitempty"`
}

// WindowsHostStatus reports live Windows RDP + FRDPHostService + TUN + remote-activity status.
type WindowsHostStatus struct {
	IsAdmin             bool                    `json:"isAdmin"`
	MachineName         string                  `json:"machineName"`
	CurrentUser         string                  `json:"currentUser"`
	RDPEnabled          bool                    `json:"rdpEnabled"`
	NLAEnabled          bool                    `json:"nlaEnabled"`
	ForceGuestEnabled   bool                    `json:"forceGuestEnabled"`
	H264HardwareEnabled bool                    `json:"h264HardwareEnabled"`
	AVC444Enabled       bool                    `json:"avc444Enabled"`
	TermServiceRunning  bool                    `json:"termServiceRunning"`
	LockoutThreshold    int                     `json:"lockoutThreshold"`
	ServiceInstalled    bool                    `json:"serviceInstalled"`
	ServiceRunning      bool                    `json:"serviceRunning"`
	LegalNoticeEnabled  bool                    `json:"legalNoticeEnabled"`
	TunProxyDetected    bool                    `json:"tunProxyDetected"`
	TunProxyAdapters    []string                `json:"tunProxyAdapters,omitempty"`
	ConfiguredHost      *HostConnectionInfo     `json:"configuredHost,omitempty"`
	LocalIPs            []string                `json:"localIps,omitempty"`
	RemoteActivity      *RemoteActivitySnapshot `json:"remoteActivity,omitempty"`
}

// ShareEncodeRequest / ShareDecodeRequest handle encrypted frdp://v1.<payload> codes via stdin.
type ShareEncodeRequest struct {
	Passphrase string             `json:"passphrase"`
	Host       HostConnectionInfo `json:"host"`
}

type ShareEncodeResponse struct {
	Code string `json:"code"`
}

type ShareDecodeRequest struct {
	Passphrase string `json:"passphrase"`
	Code       string `json:"code"`
}

type ShareDecodeResponse struct {
	Bundle ShareBundle `json:"bundle"`
}

// UpdateInspectRequest validates and stages a user-selected offline .zip upgrade package.
type UpdateInspectRequest struct {
	ZipPath    string `json:"zipPath"`
	StagingDir string `json:"stagingDir"`
	InstallDir string `json:"installDir"`
}

// UpdateInspectResult summarizes pre-flight validation of a staged upgrade package.
type UpdateInspectResult struct {
	ZipPath                    string   `json:"zipPath"`
	StagingDir                 string   `json:"stagingDir"`
	PayloadDir                 string   `json:"payloadDir"`
	EngineVersion              string   `json:"engineVersion"`
	FrpVersion                 string   `json:"frpVersion"`
	FileCount                  int      `json:"fileCount"`
	TotalBytes                 int64    `json:"totalBytes"`
	Files                      []string          `json:"files,omitempty"`
	FileSha256                 map[string]string `json:"fileSha256,omitempty"`
	ManifestVerified           bool              `json:"manifestVerified,omitempty"`
	StagedEngineSha256         string            `json:"stagedEngineSha256"`
	CurrentServiceEngineSha256 string   `json:"currentServiceEngineSha256,omitempty"`
	ServiceInstalled           bool     `json:"serviceInstalled"`
	ServiceRunning             bool     `json:"serviceRunning"`
	WillSyncService            bool     `json:"willSyncService"`
	InstallDirWritable         bool     `json:"installDirWritable"`
	IsAdmin                    bool     `json:"isAdmin"`
	RequiresAdmin              bool     `json:"requiresAdmin"`
	Summary                    string   `json:"summary"`
}

// SelfUpdatePlan is written to a local plan file (contains zero credentials) for the detached updater worker.
type SelfUpdatePlan struct {
	PlanID               string `json:"planId"`
	StagingDir           string `json:"stagingDir"`
	PayloadDir           string `json:"payloadDir"`
	InstallDir           string `json:"installDir"`
	AppExeName           string `json:"appExeName"`
	ParentPID               int               `json:"parentPid"`
	ParentStartTimeUnixNano int64             `json:"parentStartTimeUnixNano,omitempty"`
	ParentExePath           string            `json:"parentExePath,omitempty"`
	RelaunchMinimized       bool              `json:"relaunchMinimized"`
	SyncHostService         bool              `json:"syncHostService"`
	ExpectedEngineSha256    string            `json:"expectedEngineSha256"`
	ExpectedFileSha256      map[string]string `json:"expectedFileSha256,omitempty"`
	TargetEngineVersion  string `json:"targetEngineVersion"`
	TargetFrpVersion     string `json:"targetFrpVersion"`
	StatusFilePath       string `json:"statusFilePath"`
	LogFilePath          string `json:"logFilePath"`
}

// SelfUpdateStatus persists the final outcome of an unattended self-update for the restarted app to display.
type SelfUpdateStatus struct {
	PlanID              string `json:"planId"`
	State               string `json:"state"` // "in_progress", "succeeded", "rolled_back", "failed"
	Timestamp           string `json:"timestamp"`
	TargetEngineVersion string `json:"targetEngineVersion,omitempty"`
	TargetFrpVersion    string `json:"targetFrpVersion,omitempty"`
	ServiceSynced       bool   `json:"serviceSynced"`
	ServiceRunning      bool   `json:"serviceRunning"`
	Message             string `json:"message"`
	ErrorDetail         string `json:"errorDetail,omitempty"`
	LogFilePath         string `json:"logFilePath,omitempty"`
	Acknowledged        bool   `json:"acknowledged"`
}

// EngineEvent is a structured single-line JSON message written to stdout for the WPF UI.
type EngineEvent struct {
	Timestamp    string `json:"ts"`
	Type         string `json:"type"` // "progress", "state", "log", "result", "error", "hostkey"
	Level        string `json:"level,omitempty"`
	Step         string `json:"step,omitempty"`
	Percent      int    `json:"percent,omitempty"`
	State        string `json:"state,omitempty"` // "connecting", "ready", "p2p_xtcp", "p2p_lost", "relay_stcp", "error", "stopped"
	LocalAddr    string `json:"localAddr,omitempty"`
	Remote       string `json:"remoteAddr,omitempty"`
	NatType      string `json:"natType,omitempty"`
	Protocol     string `json:"protocol,omitempty"`
	WireProtocol string `json:"wireProtocol,omitempty"`
	TlsVerified  bool   `json:"tlsVerified,omitempty"`
	Message      string `json:"message,omitempty"`
	Data         any    `json:"data,omitempty"`
}

// EventEmitter writes thread-safe NDJSON events to an io.Writer (typically os.Stdout).
type EventEmitter struct {
	mu      sync.Mutex
	w       io.Writer
	secrets []string
}

func NewEventEmitter(w io.Writer, secrets ...string) *EventEmitter {
	e := &EventEmitter{w: w}
	for _, s := range secrets {
		e.AddSecret(s)
	}
	return e
}

func expandSecretVariants(s string) []string {
	if len(strings.TrimSpace(s)) < 4 {
		return nil
	}
	seen := make(map[string]struct{}, 4)
	out := make([]string, 0, 4)
	add := func(cand string) {
		if len(cand) < 4 {
			return
		}
		if _, ok := seen[cand]; ok {
			return
		}
		seen[cand] = struct{}{}
		out = append(out, cand)
		if jb, err := json.Marshal(cand); err == nil && len(jb) >= 2 {
			esc := string(jb[1 : len(jb)-1])
			if esc != cand && len(esc) >= 4 {
				if _, ok := seen[esc]; !ok {
					seen[esc] = struct{}{}
					out = append(out, esc)
				}
			}
		}
	}

	add(s)
	if strings.ContainsAny(s, "\r\n") {
		for _, rawLine := range strings.Split(s, "\n") {
			line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
			if len(line) >= 12 && !strings.HasPrefix(line, "-----") {
				add(line)
			}
		}
	}
	return out
}

func (e *EventEmitter) AddSecret(s string) {
	variants := expandSecretVariants(s)
	if len(variants) == 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	changed := false
	for _, v := range variants {
		exists := false
		for _, existing := range e.secrets {
			if existing == v {
				exists = true
				break
			}
		}
		if !exists {
			e.secrets = append(e.secrets, v)
			changed = true
		}
	}
	if changed {
		sort.SliceStable(e.secrets, func(i, j int) bool {
			return len(e.secrets[i]) > len(e.secrets[j])
		})
	}
}

func redactWithSecrets(msg string, secrets []string) string {
	out := msg
	for _, s := range secrets {
		if s != "" && strings.Contains(out, s) {
			out = strings.ReplaceAll(out, s, "***REDACTED***")
		}
	}
	return out
}

func redactAnyRecursive(v any, secrets []string) any {
	switch val := v.(type) {
	case string:
		return redactWithSecrets(val, secrets)
	case map[string]any:
		cp := make(map[string]any, len(val))
		for k, item := range val {
			cp[k] = redactAnyRecursive(item, secrets)
		}
		return cp
	case []any:
		cp := make([]any, len(val))
		for i, item := range val {
			cp[i] = redactAnyRecursive(item, secrets)
		}
		return cp
	default:
		return v
	}
}

func (e *EventEmitter) Redact(msg string) string {
	e.mu.Lock()
	secrets := append([]string(nil), e.secrets...)
	e.mu.Unlock()
	return redactWithSecrets(msg, secrets)
}

func (e *EventEmitter) Emit(ev EngineEvent) {
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().Format(time.RFC3339Nano)
	}
	e.mu.Lock()
	secrets := append([]string(nil), e.secrets...)
	e.mu.Unlock()

	if len(secrets) > 0 {
		if ev.Message != "" {
			ev.Message = redactWithSecrets(ev.Message, secrets)
		}
		if ev.LocalAddr != "" {
			ev.LocalAddr = redactWithSecrets(ev.LocalAddr, secrets)
		}
		if ev.Remote != "" {
			ev.Remote = redactWithSecrets(ev.Remote, secrets)
		}
		if ev.NatType != "" {
			ev.NatType = redactWithSecrets(ev.NatType, secrets)
		}
		// Never redact structured "result" payloads (e.g., deploy/host-setup/share-decode intentionally
		// return generated/decrypted credentials over the private stdout IPC pipe), while redacting
		// Data on every diagnostic/error/log/progress/state/hostkey event.
		if ev.Type != "result" && ev.Data != nil {
			if rawData, err := json.Marshal(ev.Data); err == nil {
				var parsed any
				if json.Unmarshal(rawData, &parsed) == nil {
					ev.Data = redactAnyRecursive(parsed, secrets)
				} else {
					ev.Data = redactWithSecrets(string(rawData), secrets)
				}
			}
		}
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	_, _ = fmt.Fprintf(e.w, "%s\n", b)
}

func (e *EventEmitter) Progress(step string, percent int, msg string) {
	e.Emit(EngineEvent{
		Type:    "progress",
		Step:    step,
		Percent: percent,
		Message: msg,
	})
}

func (e *EventEmitter) Log(level, msg string) {
	e.Emit(EngineEvent{
		Type:    "log",
		Level:   level,
		Message: msg,
	})
}

func (e *EventEmitter) State(state, localAddr, remoteAddr, natType, msg string) {
	e.Emit(EngineEvent{
		Type:      "state",
		State:     state,
		LocalAddr: localAddr,
		Remote:    remoteAddr,
		NatType:   natType,
		Message:   msg,
	})
}

func (e *EventEmitter) StateWithTransport(state, step, localAddr, remoteAddr, natType, protocol, wireProtocol string, tlsVerified bool, msg string) {
	e.Emit(EngineEvent{
		Type:         "state",
		Step:         step,
		State:        state,
		LocalAddr:    localAddr,
		Remote:       remoteAddr,
		NatType:      natType,
		Protocol:     protocol,
		WireProtocol: wireProtocol,
		TlsVerified:  tlsVerified,
		Message:      msg,
	})
}

func (e *EventEmitter) Result(data any, msg string) {
	e.Emit(EngineEvent{
		Type:    "result",
		Message: msg,
		Data:    data,
	})
}

func (e *EventEmitter) Error(msg string, data any) {
	e.Emit(EngineEvent{
		Type:    "error",
		Level:   "error",
		Message: msg,
		Data:    data,
	})
}
