package deploy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/frdp/core/internal/schema"
	"github.com/frdp/core/internal/telemetry"
	"github.com/frdp/core/internal/tunnel"
)

const (
	RemoteFrpsDir        = "/opt/frp-rdp"
	RemoteFrpsBin        = "/opt/frp-rdp/frps"
	RemoteFrpsTmpBin     = "/opt/frp-rdp/frps.tmp"
	RemoteConfigDir      = "/etc/frp-rdp"
	RemoteConfigFile     = "/etc/frp-rdp/frps.toml"
	RemoteCACertFile     = "/etc/frp-rdp/ca.crt"
	RemoteServerCertFile = "/etc/frp-rdp/server.crt"
	RemoteServerKeyFile  = "/etc/frp-rdp/server.key"
	RemoteSystemdUnit    = "/etc/systemd/system/frps-rdp.service"
	RemoteSystemUser     = "frp-rdp"
	DefaultFrpsVer       = "0.72.0"
)

// ReservedPorts protects critical production/system ports from accidental collision.
var ReservedPorts = map[int]string{
	22:   "SSH",
	80:   "HTTP",
	443:  "HTTPS/HTTP3",
	1443: "Caddy/HTTPS",
	3389: "RDP (严禁公网暴露)",
	8080: "Web",
	8443: "HTTPS-Alt",
	8444: "HTTPS-Alt",
}

var (
	reSemver = regexp.MustCompile(`(\d+)\.(\d+)(?:\.(\d+))?`)
	reHex64  = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

	// OfficialFrpsSHA256 pins the official fatedier/frp release archive SHA-256 digests
	// (from GitHub release frp_sha256_checksums.txt) so server-side downloads verify integrity by default.
	OfficialFrpsSHA256 = map[string]string{
		"0.72.0/amd64": "daf719b32ca2778770bb92955e231a07414d754378b9af328aa2642862479804",
		"0.72.0/arm64": "02180b857480302fd934e9ddbd50fe2f73229f99062f88756abc6de9df5e95cf",
	}
)

// DefaultReleaseSHA256 returns the pinned official SHA-256 digest for (version, arch) if known.
func DefaultReleaseSHA256(version, arch string) string {
	v := strings.TrimPrefix(strings.TrimSpace(version), "v")
	if v == "" {
		v = DefaultFrpsVer
	}
	return OfficialFrpsSHA256[v+"/"+strings.ToLower(strings.TrimSpace(arch))]
}

// GenerateRandomHex returns a cryptographically random hex string of byteLen bytes (2*byteLen hex chars).
func GenerateRandomHex(byteLen int) (string, error) {
	b := make([]byte, byteLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// IsCompatibleFrpsVersion checks whether a detected frps version string is >= 0.72.0
// (required by FRDP v2.0+ for TOML config, xtcp + fallbackTo, quicBindPort, and strict WireProtocol v2).
func IsCompatibleFrpsVersion(ver string) bool {
	m := reSemver.FindStringSubmatch(strings.TrimSpace(ver))
	if len(m) < 3 {
		return false
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	return major > 0 || (major == 0 && minor >= 72)
}

// IsWireV2CompatibleFrpsVersion reports whether a detected frps version is >= 0.72.0
// and therefore natively accepts FRP WireProtocol v2 (AEAD + transcript hash).
func IsWireV2CompatibleFrpsVersion(ver string) bool {
	return IsCompatibleFrpsVersion(ver)
}

// DefaultReleaseURL builds the official GitHub release archive URL for Linux frps.
func DefaultReleaseURL(version, arch string) string {
	v := strings.TrimPrefix(strings.TrimSpace(version), "v")
	if v == "" {
		v = DefaultFrpsVer
	}
	return fmt.Sprintf("https://github.com/fatedier/frp/releases/download/v%s/frp_%s_linux_%s.tar.gz", v, v, arch)
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func validateDownloadURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return "", fmt.Errorf("无效的下载 URL: %q（出于安全要求仅支持 https:// 地址）", raw)
	}
	return raw, nil
}

// RenderFrpsToml generates the hardened isolated /etc/frp-rdp/frps.toml config.
func RenderFrpsToml(bindPort int, authToken string) string {
	return RenderFrpsTomlWithTLS(bindPort, authToken, "", "")
}

// RenderFrpsTomlWithTLS generates /etc/frp-rdp/frps.toml with optional pinned TLS cert/key files.
func RenderFrpsTomlWithTLS(bindPort int, authToken, certFile, keyFile string) string {
	return RenderFrpsTomlWithOptions(bindPort, authToken, certFile, keyFile, "info")
}

// RenderFrpsTomlWithOptions generates /etc/frp-rdp/frps.toml with pinned TLS and configurable log level ("info" or "debug").
func RenderFrpsTomlWithOptions(bindPort int, authToken, certFile, keyFile, logLevel string) string {
	level := NormalizeFrpsLogLevel(logLevel, false)
	tlsLines := "transport.tls.force = true\n"
	if strings.TrimSpace(certFile) != "" && strings.TrimSpace(keyFile) != "" {
		tlsLines += fmt.Sprintf("transport.tls.certFile = %q\ntransport.tls.keyFile = %q\n", strings.TrimSpace(certFile), strings.TrimSpace(keyFile))
	}
	return fmt.Sprintf(`bindAddr = "0.0.0.0"
bindPort = %d
quicBindPort = %d

auth.method = "token"
auth.token = %q

%stransport.maxPoolCount = 16

log.to = "console"
log.level = %q
`, bindPort, bindPort, authToken, tlsLines, level)
}

// RenderSystemdUnit generates a hardened systemd service unit isolated to frp-rdp user and /opt/frp-rdp.
func RenderSystemdUnit() string {
	return `[Unit]
Description=FRDP Relay Server (FRP xtcp/stcp)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=frp-rdp
Group=frp-rdp
ExecStart=/opt/frp-rdp/frps -c /etc/frp-rdp/frps.toml
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536
OOMScoreAdjust=-500
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadOnlyPaths=/etc/frp-rdp /opt/frp-rdp

[Install]
WantedBy=multi-user.target
`
}

// ValidateBindPort enforces non-privileged port range and protects critical reserved ports.
func ValidateBindPort(port int) error {
	if port < 1024 || port > 65535 {
		return fmt.Errorf("控制端口 %d 无效（请选择 1024–65535 范围内的空闲端口）", port)
	}
	if desc, reserved := ReservedPorts[port]; reserved {
		return fmt.Errorf("端口 %d 属于保留/避让端口（%s），请选择其他端口（推荐 7100）", port, desc)
	}
	return nil
}

// conflictOwnedByPID returns true if conflict contains an exact integer match for pid=<pid>.
func conflictOwnedByPID(conflict string, pid int) bool {
	if pid <= 0 {
		return false
	}
	pidToken := fmt.Sprintf("pid=%d", pid)
	search := conflict
	for {
		idx := strings.Index(search, pidToken)
		if idx < 0 {
			return false
		}
		end := idx + len(pidToken)
		if end >= len(search) || search[end] < '0' || search[end] > '9' {
			return true
		}
		search = search[end:]
	}
}

// allConflictsOwnedByPIDs returns true only if at least one valid PID is provided
// and EVERY conflict line belongs to one of those exact PIDs.
func allConflictsOwnedByPIDs(conflicts []string, pids ...int) bool {
	if len(conflicts) == 0 {
		return false
	}
	var validPIDs []int
	for _, pid := range pids {
		if pid > 0 {
			validPIDs = append(validPIDs, pid)
		}
	}
	if len(validPIDs) == 0 {
		return false
	}
	for _, c := range conflicts {
		matched := false
		for _, pid := range validPIDs {
			if conflictOwnedByPID(c, pid) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// allConflictsOwnedByFrpsRdp returns true only if frps-rdp is active with a known PID
// and EVERY conflict on the target port belongs to that exact frps-rdp process.
func allConflictsOwnedByFrpsRdp(insp schema.ServerInspection) bool {
	if !insp.FrpsRdpActive {
		return false
	}
	return allConflictsOwnedByPIDs(insp.PortConflicts, insp.FrpsRdpPID)
}

// allStunConflictsOwnedByFrdpStun returns true only if frdp-stun is active with a known PID
// and EVERY UDP STUN conflict belongs to that exact frdp-stun process.
func allStunConflictsOwnedByFrdpStun(insp schema.ServerInspection) bool {
	if !insp.FrdpStunActive {
		return false
	}
	return allConflictsOwnedByPIDs(insp.StunPortConflicts, insp.FrdpStunPID)
}

// allTelemetryConflictsOwnedByFrdpTelemetry returns true only if frdp-telemetry is active with a known PID
// and EVERY TCP conflict on the telemetry port belongs to that exact process.
func allTelemetryConflictsOwnedByFrdpTelemetry(insp schema.ServerInspection) bool {
	if !insp.FrdpTelemetryActive {
		return false
	}
	return allConflictsOwnedByPIDs(insp.TelemetryPortConflicts, insp.FrdpTelemetryPID)
}

// DeployRelay executes the full isolated deployment of frps-rdp (and dedicated frdp-stun)
// on a Linux server using the 3-tier frps acquisition strategy.
func DeployRelay(req schema.DeployRequest, emitter *schema.EventEmitter) (schema.DeployResult, error) {
	var res schema.DeployResult

	bindPort := req.BindPort
	if bindPort <= 0 {
		bindPort = schema.DefaultBindPort
	}
	if err := ValidateBindPort(bindPort); err != nil {
		return res, err
	}

	wantStun := ShouldDeployStun(req)
	var stunPort, stunAltPort int
	if wantStun {
		stunPort, stunAltPort = ResolveStunPorts(bindPort, req.StunPort, req.StunAltPort)
		if err := ValidateStunPorts(bindPort, stunPort, stunAltPort); err != nil {
			return res, err
		}
	}

	wantTelemetry := ShouldDeployTelemetry(req)
	frpsLogLevel := NormalizeFrpsLogLevel(req.FrpsLogLevel, wantTelemetry)
	var telemetryPort int
	if wantTelemetry {
		telemetryPort = ResolveTelemetryPort(bindPort, stunPort, stunAltPort, req.TelemetryPort)
		if err := ValidateTelemetryPort(bindPort, stunPort, stunAltPort, telemetryPort); err != nil {
			return res, err
		}
	}

	mode := strings.ToLower(strings.TrimSpace(req.FrpsSourceMode))
	if mode == "" {
		mode = "auto"
	}
	if mode != "auto" && mode != "reuse" && mode != "download" && mode != "sftp_upload" {
		return res, fmt.Errorf("不支持的 frps 获取策略: %s", mode)
	}
	if exp := strings.TrimSpace(req.FrpsExpectedSHA256); exp != "" && !reHex64.MatchString(exp) {
		return res, fmt.Errorf("SHA-256 校验值格式无效（应为 64 位十六进制字符串）")
	}

	emitter.Progress("ssh_connect", 5, fmt.Sprintf("正在通过 SSH 连接 %s:%d ...", req.SSH.Host, maxInt(req.SSH.Port, 22)))
	sess, err := DialSSH(req.SSH)
	if err != nil {
		return res, err
	}
	defer sess.Close()
	emitter.Progress("inspect", 15, "SSH 连接与主机指纹校验通过，正在执行只读环境巡检...")

	var stunPortsToCheck []int
	if wantStun {
		stunPortsToCheck = []int{stunPort, stunAltPort}
	}
	insp, err := InspectServerWithTelemetry(sess, req.SSH.Host, bindPort, stunPortsToCheck, telemetryPort)
	if err != nil {
		return res, err
	}
	res.Inspection = insp

	if len(insp.PortConflicts) > 0 && !(req.ForceReplace && allConflictsOwnedByFrpsRdp(insp)) {
		return res, fmt.Errorf("端口 %d 已被其他服务占用：%s；请更换空闲端口（严禁覆盖现网其他业务端口）", bindPort, strings.Join(insp.PortConflicts, "; "))
	}
	if wantStun && len(insp.StunPortConflicts) > 0 && !(req.ForceReplace && allStunConflictsOwnedByFrdpStun(insp)) {
		return res, fmt.Errorf("自建 STUN 端口 %d/%d 已被其他 UDP 服务占用：%s；请在高级部署选项中更换空闲 UDP 端口，或关闭自建 STUN", stunPort, stunAltPort, strings.Join(insp.StunPortConflicts, "; "))
	}
	if wantTelemetry && len(insp.TelemetryPortConflicts) > 0 && !(req.ForceReplace && allTelemetryConflictsOwnedByFrdpTelemetry(insp)) {
		return res, fmt.Errorf("日志汇聚端口 %d 已被其他 TCP 服务占用：%s；请在高级部署选项中更换空闲端口，或关闭日志汇聚", telemetryPort, strings.Join(insp.TelemetryPortConflicts, "; "))
	}

	if insp.Arch != "amd64" && insp.Arch != "arm64" {
		return res, fmt.Errorf("暂不支持的目标服务器 CPU 架构: %s（当前支持 linux/amd64、linux/arm64）", insp.Arch)
	}

	emitter.Progress("prepare", 25, fmt.Sprintf("目标系统 %s (%s)，准备创建隔离账户 %s 与目录...", insp.OSPrettyName, insp.Arch, RemoteSystemUser))
	prepScript := fmt.Sprintf(`
set -eu
if [ "$(id -u)" -ne 0 ]; then
  echo "deploy requires root privileges" >&2
  exit 1
fi
if ! id -u %s >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /sbin/nologin %s 2>/dev/null || adduser --system --group --no-create-home --disabled-login %s
fi
install -d -o root -g %s -m 0750 %s
install -d -o root -g %s -m 0750 %s
`, RemoteSystemUser, RemoteSystemUser, RemoteSystemUser, RemoteSystemUser, RemoteFrpsDir, RemoteSystemUser, RemoteConfigDir)

	if _, stderr, err := sess.RunScript(prepScript); err != nil {
		return res, fmt.Errorf("准备远端隔离目录失败: %w (%s)", err, strings.TrimSpace(stderr))
	}

	// Acquire and install isolated /opt/frp-rdp/frps via 3-tier server-side strategy.
	binSource, binSHA, binVer, err := installFrpsBinary(sess, insp, req, mode, emitter)
	if err != nil {
		return res, err
	}
	res.BinaryPath = RemoteFrpsBin
	res.BinarySource = binSource
	res.BinarySHA = binSHA
	emitter.Log("info", fmt.Sprintf("远端隔离 frps 就绪：%s（版本 %s，来源 %s，SHA-256 %s...）", RemoteFrpsBin, binVer, binSource, binSHA[:minInt(16, len(binSHA))]))

	token := strings.TrimSpace(req.AuthToken)
	if token == "" {
		token, err = GenerateRandomHex(32)
		if err != nil {
			return res, fmt.Errorf("生成随机 Token 失败: %w", err)
		}
	} else {
		if len(token) < 8 {
			return res, fmt.Errorf("自定义中转 AuthToken 长度至少需要 8 位")
		}
		for i := 0; i < len(token); i++ {
			if token[i] < 0x20 || token[i] == 0x7f {
				return res, fmt.Errorf("自定义中转 AuthToken 不能包含换行或控制字符")
			}
		}
	}
	emitter.AddSecret(token)

	emitter.Progress("write_config", 72, "正在签发/核验中转专用 ECDSA TLS 证书并写入受控配置...")
	publicIPForCert, _ := ResolvePublicIPv4(req.SSH.Host, sess)
	caCertPEM := ""
	caFingerprint := ""
	reusedCert := false

	if insp.FrpsRdpInstalled {
		existingCA, caErr := sess.ReadBytesSFTP(RemoteCACertFile, 64*1024)
		existingSrv, srvErr := sess.ReadBytesSFTP(RemoteServerCertFile, 64*1024)
		existingKey, keyErr := sess.ReadBytesSFTP(RemoteServerKeyFile, 64*1024)
		if caErr == nil && srvErr == nil && keyErr == nil &&
			ValidateRelayCertBundleWithKey(string(existingCA), string(existingSrv), string(existingKey), req.SSH.Host, publicIPForCert) {
			caCertPEM = strings.TrimSpace(string(existingCA)) + "\n"
			caFingerprint = CertSHA256Fingerprint(caCertPEM)
			reusedCert = true
			emitter.Log("info", fmt.Sprintf("已复用现有中转 TLS CA 证书（指纹 %s，公私钥与 SAN 校验通过），已配对被控端无需重新导入证书。", caFingerprint))
		}
	}

	if !reusedCert {
		var srvCertPEM, srvKeyPEM string
		caCertPEM, srvCertPEM, srvKeyPEM, caFingerprint, err = GenerateRelayTLSBundle(req.SSH.Host, publicIPForCert)
		if err != nil {
			return res, err
		}
		if err := sess.WriteBytesSFTP([]byte(caCertPEM), RemoteCACertFile, 0o644); err != nil {
			return res, err
		}
		if err := sess.WriteBytesSFTP([]byte(srvCertPEM), RemoteServerCertFile, 0o644); err != nil {
			return res, err
		}
		if err := sess.WriteBytesSFTP([]byte(srvKeyPEM), RemoteServerKeyFile, 0o600); err != nil {
			return res, err
		}
		emitter.Log("info", fmt.Sprintf("已签发中转专用 ECDSA P-256 TLS 证书链（CA 指纹 %s），客户端将严格校验证书身份。", caFingerprint))
	}

	emitter.Progress("write_config", 76, fmt.Sprintf("正在通过 SFTP 写入受控配置 /etc/frp-rdp/frps.toml (0600, log.level=%s) 与 systemd 单元...", frpsLogLevel))
	tomlContent := RenderFrpsTomlWithOptions(bindPort, token, RemoteServerCertFile, RemoteServerKeyFile, frpsLogLevel)
	if err := sess.WriteBytesSFTP([]byte(tomlContent), RemoteConfigFile, 0o600); err != nil {
		return res, err
	}
	if err := sess.WriteBytesSFTP([]byte(RenderSystemdUnit()), RemoteSystemdUnit, 0o644); err != nil {
		return res, err
	}

	emitter.Progress("start_service", 82, "正在校验配置语法、启动 frps-rdp.service 并配置系统防火墙...")
	activateScript := fmt.Sprintf(`
set -eu
chown %s:%s %s %s %s %s
chmod 0600 %s %s
chmod 0644 %s %s
su -s /bin/sh %s -c '%s verify -c %s'
systemctl daemon-reload
systemctl enable frps-rdp.service
systemctl restart frps-rdp.service
sleep 1
systemctl is-active frps-rdp.service
if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port=%d/tcp --add-port=%d/udp >/dev/null
  firewall-cmd --reload >/dev/null
elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
  ufw allow %d/tcp >/dev/null
  ufw allow %d/udp >/dev/null
fi
ss -tulpn | grep ':%d' || true
`, RemoteSystemUser, RemoteSystemUser, RemoteConfigFile, RemoteServerKeyFile, RemoteServerCertFile, RemoteCACertFile,
		RemoteConfigFile, RemoteServerKeyFile,
		RemoteServerCertFile, RemoteCACertFile,
		RemoteSystemUser, RemoteFrpsBin, RemoteConfigFile,
		bindPort, bindPort, bindPort, bindPort, bindPort)

	actOut, stderr, err := sess.RunScript(activateScript)
	if err != nil {
		return res, fmt.Errorf("启动 frps-rdp 服务或配置防火墙失败: %w (%s)", err, strings.TrimSpace(stderr))
	}
	emitter.Log("info", "服务端启动与监听校验:\n"+strings.TrimSpace(actOut))

	if wantStun {
		deploySelfHostedStun(sess, insp, req.SSH.Host, stunPort, stunAltPort, &res, emitter)
	} else if insp.FrdpStunInstalled {
		disableSelfHostedStun(sess, insp.FrdpStunPort, insp.FrdpStunAltPort, &res, emitter)
	}
	if wantTelemetry {
		deploySelfHostedTelemetry(sess, insp, req.SSH.Host, telemetryPort, token, caCertPEM, &res, emitter)
	} else if insp.FrdpTelemetryInstalled {
		disableSelfHostedTelemetry(sess, insp.FrdpTelemetryPort, &res, emitter)
	}

	effectiveStun := strings.TrimSpace(req.StunServer)
	if res.StunDeployed && strings.TrimSpace(res.StunServer) != "" {
		effectiveStun = res.StunServer
	}
	if effectiveStun == "" {
		effectiveStun = schema.DefaultStunServer
	}

	preferredWire := schema.DefaultWireProtocol

	emitter.Progress("probe", 92, fmt.Sprintf("正在并行实测外网连通性与 TLS 证书强校验 (%s:%d TCP/QUIC + STUN %s)...", req.SSH.Host, bindPort, effectiveStun))
	probe := ProbeRelay(schema.ProbeRequest{
		ServerAddr:   req.SSH.Host,
		ServerPort:   bindPort,
		AuthToken:    token,
		WireProtocol: preferredWire,
		TlsCaCertPem: caCertPEM,
		StunServer:   effectiveStun,
		TimeoutSec:   5,
	})
	res.Probe = probe

	srvName := strings.TrimSpace(req.ServerName)
	if srvName == "" {
		srvName = req.SSH.Host
	}
	proto := schema.DefaultProtocol
	if !probe.QUICOK && probe.TCPOK {
		proto = "tcp"
	}
	effectiveWire := schema.DefaultWireProtocol

	res.Relay = schema.RelayServerInfo{
		ID:                 fmt.Sprintf("relay-%s-%d", strings.ReplaceAll(req.SSH.Host, ".", "-"), bindPort),
		Name:               srvName,
		ServerAddr:         req.SSH.Host,
		ServerPort:         bindPort,
		AuthToken:          token,
		Protocol:           proto,
		WireProtocol:       effectiveWire,
		TlsCaCertPem:       caCertPEM,
		TlsCertFingerprint: caFingerprint,
		StunServer:         effectiveStun,
		SelfHostedStun:     res.StunDeployed,
		StunPort:           res.StunPort,
		StunAltPort:        res.StunAltPort,
		TelemetryEnabled:   res.TelemetryDeployed,
		TelemetryPort:      res.TelemetryPort,
		FrpsLogLevel:       frpsLogLevel,
		HostFingerprint:    sess.Fingerprint,
		StcpLimit:          strings.TrimSpace(req.StcpLimit),
		DeployedAt:         time.Now().Format(time.RFC3339),
	}
	res.Success = true
	res.Message = buildDeploySummaryMessage(binSource, bindPort, res, probe)

	emitter.Progress("done", 100, res.Message)
	return res, nil
}

func deploySelfHostedStun(
	sess *SSHSession,
	insp schema.ServerInspection,
	sshHost string,
	stunPort, stunAltPort int,
	res *schema.DeployResult,
	emitter *schema.EventEmitter,
) {
	if strings.TrimSpace(insp.Python3Path) == "" {
		res.StunMessage = "目标服务器未检测到 python3，已跳过自建 STUN 并沿用外部 STUN"
		emitter.Log("warn", res.StunMessage)
		return
	}
	publicIP, err := ResolvePublicIPv4(sshHost, sess)
	if err != nil {
		res.StunMessage = "已跳过自建 STUN：" + err.Error()
		emitter.Log("warn", res.StunMessage)
		return
	}

	unitContent, err := RenderStunSystemdUnit(insp.Python3Path, publicIP, stunPort, stunAltPort)
	if err != nil {
		res.StunMessage = "生成自建 STUN 单元失败，已沿用外部 STUN：" + err.Error()
		emitter.Log("warn", res.StunMessage)
		return
	}

	emitter.Progress("deploy_stun", 87, fmt.Sprintf("正在部署 FRDP 独享自建 STUN 服务 frdp-stun（UDP %d / %d）...", stunPort, stunAltPort))
	if err := sess.WriteBytesSFTP([]byte(RenderStunScript()), RemoteStunScript, 0o750); err != nil {
		res.StunMessage = "写入自建 STUN 脚本失败，已沿用外部 STUN：" + err.Error()
		emitter.Log("warn", res.StunMessage)
		return
	}
	if err := sess.WriteBytesSFTP([]byte(unitContent), RemoteStunSystemdUnit, 0o644); err != nil {
		res.StunMessage = "写入 frdp-stun.service 失败，已沿用外部 STUN：" + err.Error()
		emitter.Log("warn", res.StunMessage)
		return
	}

	py, pyErr := ValidateRemotePython3Path(insp.Python3Path)
	if pyErr != nil {
		res.StunMessage = "python3 路径未通过安全校验，已沿用外部 STUN：" + pyErr.Error()
		emitter.Log("warn", res.StunMessage)
		return
	}
	stunActivateScript := fmt.Sprintf(`
set -eu
chown root:%s %s
chmod 0750 %s
su -s /bin/sh %s -c 'exec "$@"' -- %s %s --self-test --public-ip %s --port %d --alt-port %d
systemctl daemon-reload
systemctl enable %s
systemctl restart %s
sleep 1
systemctl is-active %s
if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port=%d/udp --add-port=%d/udp >/dev/null
  firewall-cmd --reload >/dev/null
elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
  ufw allow %d/udp >/dev/null
  ufw allow %d/udp >/dev/null
fi
ss -ulpn | grep -E ':(%d|%d)([[:space:]]|$)' || true
`, RemoteSystemUser, RemoteStunScript, RemoteStunScript,
		RemoteSystemUser, shellQuote(py), shellQuote(RemoteStunScript), shellQuote(publicIP), stunPort, stunAltPort,
		RemoteStunServiceName, RemoteStunServiceName, RemoteStunServiceName,
		stunPort, stunAltPort, stunPort, stunAltPort, stunPort, stunAltPort)

	stunOut, stunErr, err := sess.RunScript(stunActivateScript)
	if err != nil {
		res.StunMessage = fmt.Sprintf("启动自建 STUN 服务失败，已沿用外部 STUN：%v (%s)", err, strings.TrimSpace(stunErr))
		emitter.Log("warn", res.StunMessage)
		return
	}

	res.StunDeployed = true
	res.StunPort = stunPort
	res.StunAltPort = stunAltPort
	res.StunServer = net.JoinHostPort(strings.TrimSpace(sshHost), strconv.Itoa(stunPort))
	res.StunMessage = fmt.Sprintf("已部署独享自建 STUN：%s（UDP %d / %d）", res.StunServer, stunPort, stunAltPort)
	emitter.Log("info", res.StunMessage+"\n"+strings.TrimSpace(stunOut))
}

func deploySelfHostedTelemetry(
	sess *SSHSession,
	insp schema.ServerInspection,
	sshHost string,
	telemetryPort int,
	authToken string,
	caCertPEM string,
	res *schema.DeployResult,
	emitter *schema.EventEmitter,
) {
	if strings.TrimSpace(insp.Python3Path) == "" {
		res.TelemetryMessage = "目标服务器未检测到 python3，已跳过服务端日志汇聚部署"
		emitter.Log("warn", res.TelemetryMessage)
		return
	}
	unitContent, err := RenderTelemetrySystemdUnit(insp.Python3Path, telemetryPort)
	if err != nil {
		res.TelemetryMessage = "生成 frdp-telemetry.service 失败：" + err.Error()
		emitter.Log("warn", res.TelemetryMessage)
		return
	}

	emitter.Progress("deploy_telemetry", 89, fmt.Sprintf("正在部署 FRDP 仅写 HTTPS 日志汇聚服务 frdp-telemetry（TCP %d）...", telemetryPort))
	if err := sess.WriteBytesSFTP([]byte(RenderTelemetryScript()), RemoteTelemetryScript, 0o750); err != nil {
		res.TelemetryMessage = "写入日志汇聚脚本失败：" + err.Error()
		emitter.Log("warn", res.TelemetryMessage)
		return
	}
	if err := sess.WriteBytesSFTP([]byte(unitContent), RemoteTelemetrySystemdUnit, 0o644); err != nil {
		res.TelemetryMessage = "写入 frdp-telemetry.service 失败：" + err.Error()
		emitter.Log("warn", res.TelemetryMessage)
		return
	}

	py, pyErr := ValidateRemotePython3Path(insp.Python3Path)
	if pyErr != nil {
		res.TelemetryMessage = "python3 路径未通过安全校验，已跳过日志汇聚部署：" + pyErr.Error()
		emitter.Log("warn", res.TelemetryMessage)
		return
	}
	activateScript := fmt.Sprintf(`
set -eu
chown root:%s %s
chmod 0750 %s
su -s /bin/sh %s -c 'exec "$@"' -- %s %s --self-test
systemctl daemon-reload
systemctl enable %s
systemctl restart %s
sleep 1
systemctl is-active %s
if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port=%d/tcp >/dev/null
  firewall-cmd --reload >/dev/null
elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
  ufw allow %d/tcp >/dev/null
fi
ss -tlpn | grep -E ':%d([[:space:]]|$)' || true
`, RemoteSystemUser, RemoteTelemetryScript, RemoteTelemetryScript,
		RemoteSystemUser, shellQuote(py), shellQuote(RemoteTelemetryScript),
		RemoteTelemetryServiceName, RemoteTelemetryServiceName, RemoteTelemetryServiceName,
		telemetryPort, telemetryPort, telemetryPort)

	tOut, tErr, err := sess.RunScript(activateScript)
	if err != nil {
		res.TelemetryMessage = fmt.Sprintf("启动日志汇聚服务失败：%v (%s)", err, strings.TrimSpace(tErr))
		emitter.Log("warn", res.TelemetryMessage)
		return
	}

	res.TelemetryDeployed = true
	res.TelemetryPort = telemetryPort
	ok, latMs, probeErr := telemetry.ProbeIngestEndpoint(context.Background(), sshHost, telemetryPort, authToken, caCertPEM, 4*time.Second)
	if ok {
		res.TelemetryMessage = fmt.Sprintf("已开启仅写 HTTPS 日志汇聚（TCP %d，外网探测通过 %dms）", telemetryPort, latMs)
	} else {
		res.TelemetryMessage = fmt.Sprintf("已启动日志汇聚服务（TCP %d），但外网探测未通（请在云安全组放行 %d/tcp：%s）", telemetryPort, telemetryPort, probeErr)
	}
	emitter.Log("info", res.TelemetryMessage+"\n"+strings.TrimSpace(tOut))
}

func disableSelfHostedStun(sess *SSHSession, oldPort, oldAltPort int, res *schema.DeployResult, emitter *schema.EventEmitter) {
	emitter.Progress("disable_stun", 87, "检测到已关闭自建 STUN 开关，正在停用 frdp-stun.service 并回收 UDP 防火墙规则...")
	p1, p2 := 0, 0
	if oldPort >= 1024 && oldPort <= 65535 && ValidateBindPort(oldPort) == nil {
		p1 = oldPort
	}
	if oldAltPort >= 1024 && oldAltPort <= 65535 && ValidateBindPort(oldAltPort) == nil {
		p2 = oldAltPort
	}
	script := fmt.Sprintf(`
set -u
systemctl disable --now %s 2>/dev/null || true
rm -f %s %s
systemctl daemon-reload
P1=%d
P2=%d
if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1; then
  if [ "$P1" -ge 1024 ] 2>/dev/null; then firewall-cmd --permanent --remove-port="${P1}/udp" 2>/dev/null || true; fi
  if [ "$P2" -ge 1024 ] 2>/dev/null; then firewall-cmd --permanent --remove-port="${P2}/udp" 2>/dev/null || true; fi
  firewall-cmd --reload 2>/dev/null || true
elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
  if [ "$P1" -ge 1024 ] 2>/dev/null; then ufw delete allow "${P1}/udp" 2>/dev/null || true; fi
  if [ "$P2" -ge 1024 ] 2>/dev/null; then ufw delete allow "${P2}/udp" 2>/dev/null || true; fi
fi
echo "STUN_DISABLED_OK"
`, RemoteStunServiceName, RemoteStunSystemdUnit, RemoteStunScript, p1, p2)
	_, _, _ = sess.RunScript(script)
	res.StunDeployed = false
	res.StunPort = 0
	res.StunAltPort = 0
	res.StunMessage = "已关闭自建 STUN 并回收旧 frdp-stun.service 与 UDP 端口规则"
	emitter.Log("info", res.StunMessage)
}

func disableSelfHostedTelemetry(sess *SSHSession, oldPort int, res *schema.DeployResult, emitter *schema.EventEmitter) {
	emitter.Progress("disable_telemetry", 89, "检测到已关闭日志汇聚开关，正在停用 frdp-telemetry.service 并回收端口规则（保留历史日志直至卸载）...")
	fwPort := 0
	if oldPort >= 1024 && oldPort <= 65535 && ValidateBindPort(oldPort) == nil {
		fwPort = oldPort
	}
	script := fmt.Sprintf(`
set -u
systemctl disable --now %s 2>/dev/null || true
rm -f %s %s
systemctl daemon-reload
FW_PORT=%d
if [ "$FW_PORT" -ge 1024 ] 2>/dev/null; then
  if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1; then
    firewall-cmd --permanent --remove-port="${FW_PORT}/tcp" 2>/dev/null || true
    firewall-cmd --reload 2>/dev/null || true
  elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
    ufw delete allow "${FW_PORT}/tcp" 2>/dev/null || true
  fi
fi
echo "TELEM_DISABLED_OK"
`, RemoteTelemetryServiceName, RemoteTelemetrySystemdUnit, RemoteTelemetryScript, fwPort)
	_, _, _ = sess.RunScript(script)
	res.TelemetryDeployed = false
	res.TelemetryPort = 0
	res.TelemetryMessage = "已关闭服务端日志汇聚并回收端口（历史文件仍保留在 /var/lib/frp-rdp/telemetry/，卸载服务时统一清理）"
	emitter.Log("info", res.TelemetryMessage)
}

func buildDeploySummaryMessage(binSource string, bindPort int, res schema.DeployResult, probe schema.ProbeResult) string {
	var parts []string
	secTag := ""
	if probe.TlsVerified {
		wireTag := probe.WireProtocol
		if wireTag == "" {
			wireTag = res.Relay.WireProtocol
		}
		if wireTag != "" {
			secTag = fmt.Sprintf("，TLS 证书已强校验 / Wire %s", wireTag)
		} else {
			secTag = "，TLS 证书已强校验"
		}
	}

	if probe.TCPOK && probe.QUICOK {
		parts = append(parts, fmt.Sprintf("frps-rdp 部署成功（来源：%s），外网 TCP/QUIC (%d) 均已联通%s", binSource, bindPort, secTag))
	} else if probe.TCPOK || probe.QUICOK {
		parts = append(parts, fmt.Sprintf("frps-rdp 已部署运行（来源：%s），部分协议未联通%s，请核对云安全组 %d/tcp 与 %d/udp", binSource, secTag, bindPort, bindPort))
	} else {
		parts = append(parts, fmt.Sprintf("frps-rdp 已在公网机隔离启动（来源：%s），但外网端口 %d/tcp 与 %d/udp 探测超时，请在云厂商安全组放行 %d/tcp 和 %d/udp", binSource, bindPort, bindPort, bindPort, bindPort))
	}

	if res.StunDeployed {
		if probe.StunTested && probe.StunOK {
			parts = append(parts, fmt.Sprintf("已部署独享 STUN (%s，双端口 %d/%d UDP) 探测通过 (%dms)", res.StunServer, res.StunPort, res.StunAltPort, probe.StunLatency))
		} else {
			parts = append(parts, fmt.Sprintf("已部署独享 STUN (%s)，但外网探测超时（放行 %d/%d UDP 前运行时将自动回退公共 STUN）", res.StunServer, res.StunPort, res.StunAltPort))
		}
	} else if res.StunMessage != "" {
		parts = append(parts, res.StunMessage)
	}
	if res.TelemetryMessage != "" {
		parts = append(parts, res.TelemetryMessage)
	}
	return strings.Join(parts, "；") + "。"
}

func installFrpsBinary(
	sess *SSHSession,
	insp schema.ServerInspection,
	req schema.DeployRequest,
	mode string,
	emitter *schema.EventEmitter,
) (source string, sha256Hex string, version string, err error) {
	// Tier 3 (explicit): User manually chose a local offline file (.tar.gz or frps) to push via SFTP.
	if mode == "sftp_upload" {
		localPath := strings.TrimSpace(req.FrpsLocalFilePath)
		if localPath == "" {
			return "", "", "", fmt.Errorf("已选择手动 SFTP 上传模式，请先选择本地离线包 (.tar.gz) 或 Linux frps 文件")
		}
		return installViaSFTPUpload(sess, localPath, emitter)
	}

	// Tier 1: Reuse existing compatible frps on the remote server by making an isolated read-only copy.
	canReuse := insp.ExistingFrpsPath != "" && IsCompatibleFrpsVersion(insp.ExistingFrpsVersion)
	if (mode == "auto" || mode == "reuse") && canReuse {
		return installViaRemoteReuse(sess, insp.ExistingFrpsPath, insp.ExistingFrpsVersion, emitter)
	}
	if mode == "reuse" {
		return "", "", "", fmt.Errorf("目标服务器未检测到兼容版本的现有 frps（FRDP v2.0+ 强制要求 v0.72+ 以支持 Wire v2，当前检测到：%q %q），请改用「自动」或「服务端在线拉取」模式", insp.ExistingFrpsPath, insp.ExistingFrpsVersion)
	}

	// Tier 2: Server-side download from official GitHub Release (with pinned official SHA-256)
	// or user-provided HTTPS mirror URL (+ optional SHA-256).
	dlURL := strings.TrimSpace(req.FrpsDownloadURL)
	expectedSHA := strings.TrimSpace(req.FrpsExpectedSHA256)
	if dlURL == "" {
		dlURL = DefaultReleaseURL(req.FrpsVersion, insp.Arch)
		if expectedSHA == "" {
			expectedSHA = DefaultReleaseSHA256(req.FrpsVersion, insp.Arch)
		}
	}
	return installViaRemoteDownload(sess, dlURL, expectedSHA, emitter)
}

func installViaRemoteReuse(sess *SSHSession, existingPath, existingVer string, emitter *schema.EventEmitter) (string, string, string, error) {
	emitter.Progress("install_frps", 45, fmt.Sprintf("检测到服务器已有兼容版 frps (%s @ %s)，正在只读复制为隔离副本 %s ...", existingVer, existingPath, RemoteFrpsBin))
	script := fmt.Sprintf(`
set -eu
SRC=%s
TMPBIN=%s
DSTBIN=%s
trap 'rm -f "$TMPBIN"' EXIT
if [ "$SRC" != "$DSTBIN" ]; then
  cp -f "$SRC" "$TMPBIN"
  chown root:%s "$TMPBIN"
  chmod 0750 "$TMPBIN"
  VER=$(su -s /bin/sh %s -c 'exec "$1" --version' -- "$TMPBIN" | head -n1)
  if [ -z "$VER" ]; then
    echo "copied frps binary failed version verification" >&2
    exit 1
  fi
  mv -f "$TMPBIN" "$DSTBIN"
else
  chown root:%s "$DSTBIN"
  chmod 0750 "$DSTBIN"
  VER=$(su -s /bin/sh %s -c 'exec "$1" --version' -- "$DSTBIN" | head -n1)
fi
SHA=$(sha256sum "$DSTBIN" | awk '{print $1}')
echo "RESULT_SHA=$SHA"
echo "RESULT_VER=$VER"
`, shellQuote(existingPath), shellQuote(RemoteFrpsTmpBin), shellQuote(RemoteFrpsBin),
		RemoteSystemUser, RemoteSystemUser,
		RemoteSystemUser, RemoteSystemUser)

	stdout, stderr, err := sess.RunScript(script)
	if err != nil {
		return "", "", "", fmt.Errorf("复制服务器现有 frps 失败: %w (%s)", err, strings.TrimSpace(stderr))
	}
	sha, ver := parseResultKV(stdout)
	if sha == "" || !IsCompatibleFrpsVersion(ver) {
		return "", "", "", fmt.Errorf("隔离副本校验失败（version=%q）", ver)
	}
	emitter.Progress("install_frps", 68, "隔离副本复制与校验完成（原文件未作任何修改）")
	return "reuse:" + existingPath, sha, ver, nil
}

func installViaRemoteDownload(sess *SSHSession, rawURL, expectedSHA string, emitter *schema.EventEmitter) (string, string, string, error) {
	dlURL, err := validateDownloadURL(rawURL)
	if err != nil {
		return "", "", "", err
	}
	emitter.Progress("install_frps", 38, "正在由公网 Linux 服务器直接拉取 frps："+dlURL)

	tmpWork := RemoteFrpsDir + "/dl_work"
	isArchive := strings.HasSuffix(strings.ToLower(dlURL), ".tar.gz") || strings.HasSuffix(strings.ToLower(dlURL), ".tgz")
	dlFile := tmpWork + "/payload"
	isArchiveFlag := "0"
	if isArchive {
		dlFile = tmpWork + "/frp.tar.gz"
		isArchiveFlag = "1"
	}

	script := fmt.Sprintf(`
set -eu
WORK=%s
DLFILE=%s
URL=%s
EXP_SHA=%s
IS_ARCHIVE=%s
TMPBIN=%s
DSTBIN=%s
rm -rf "$WORK" "$TMPBIN"
mkdir -p "$WORK"
trap 'rm -rf "$WORK" "$TMPBIN"' EXIT

if command -v curl >/dev/null 2>&1; then
  curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 180 -o "$DLFILE" "$URL"
elif command -v wget >/dev/null 2>&1; then
  wget -q --tries=3 --timeout=20 -O "$DLFILE" "$URL"
else
  echo "neither curl nor wget is installed on target server" >&2
  exit 1
fi

if [ -n "$EXP_SHA" ]; then
  ACTUAL_SHA=$(sha256sum "$DLFILE" | awk '{print tolower($1)}')
  WANT_SHA=$(printf '%%s' "$EXP_SHA" | tr 'A-Z' 'a-z')
  if [ "$ACTUAL_SHA" != "$WANT_SHA" ]; then
    echo "download sha256 mismatch: expected $WANT_SHA got $ACTUAL_SHA" >&2
    exit 1
  fi
fi

if [ "$IS_ARCHIVE" = "1" ] || tar -tzf "$DLFILE" >/dev/null 2>&1; then
  if ! tar -tzf "$DLFILE" >/dev/null 2>&1; then
    echo "downloaded .tar.gz archive is corrupted or invalid" >&2
    exit 1
  fi
  FRPS_ENTRY=$(tar -tvzf "$DLFILE" | awk '$1 ~ /^-/ { p=$NF; n=split(p, a, "/"); if (a[n]=="frps" && p !~ /^\// && p !~ /(^|\/)\.\.(\/|$)/) { print p; exit } }')
  if [ -z "$FRPS_ENTRY" ]; then
    echo "tar.gz archive does not contain a safe regular frps binary" >&2
    exit 1
  fi
  tar -xzOf "$DLFILE" "$FRPS_ENTRY" > "$TMPBIN"
else
  cp -f "$DLFILE" "$TMPBIN"
fi

chown root:%s "$TMPBIN"
chmod 0750 "$TMPBIN"
VER=$(su -s /bin/sh %s -c 'exec "$1" --version' -- "$TMPBIN" | head -n1)
if [ -z "$VER" ]; then
  echo "downloaded frps binary failed version check" >&2
  exit 1
fi
MAJOR=$(printf '%%s' "$VER" | sed -nE 's/^[^0-9]*([0-9]+)\.([0-9]+).*/\1/p')
MINOR=$(printf '%%s' "$VER" | sed -nE 's/^[^0-9]*([0-9]+)\.([0-9]+).*/\2/p')
if [ -z "$MAJOR" ] || [ -z "$MINOR" ] || { [ "$MAJOR" -eq 0 ] && [ "$MINOR" -lt 72 ]; }; then
  echo "incompatible frps version before swap: $VER (require >= 0.72.0)" >&2
  exit 1
fi
mv -f "$TMPBIN" "$DSTBIN"
SHA=$(sha256sum "$DSTBIN" | awk '{print $1}')
echo "RESULT_SHA=$SHA"
echo "RESULT_VER=$VER"
`, shellQuote(tmpWork), shellQuote(dlFile), shellQuote(dlURL), shellQuote(expectedSHA), shellQuote(isArchiveFlag),
		shellQuote(RemoteFrpsTmpBin), shellQuote(RemoteFrpsBin),
		RemoteSystemUser, RemoteSystemUser)

	stdout, stderr, err := sess.RunScriptWithTimeout(script, 210*time.Second)
	if err != nil {
		return "", "", "", fmt.Errorf("公网机下载或解压 frps 失败（如无法直连 GitHub，请填入国内镜像 HTTPS URL 或改用手动 SFTP 上传离线包）: %w (%s)", err, strings.TrimSpace(stderr))
	}
	sha, ver := parseResultKV(stdout)
	if sha == "" || !IsCompatibleFrpsVersion(ver) {
		return "", "", "", fmt.Errorf("下载的 frps 版本不兼容或损坏（FRDP v2.0+ 要求 v0.72+，实际=%q）", ver)
	}
	emitter.Progress("install_frps", 68, "服务端拉取、校验与隔离安装完成")
	return "download:" + dlURL, sha, ver, nil
}

func installViaSFTPUpload(sess *SSHSession, localPath string, emitter *schema.EventEmitter) (string, string, string, error) {
	st, err := os.Stat(localPath)
	if err != nil || st.IsDir() {
		return "", "", "", fmt.Errorf("本地离线文件无效: %s", localPath)
	}
	remoteTmp := RemoteFrpsDir + "/sftp_upload.tmp"
	emitter.Progress("sftp_upload", 35, fmt.Sprintf("正在通过 SFTP 上传 %s 到目标服务器...", filepath.Base(localPath)))
	localSHA, err := sess.UploadFileSFTP(localPath, remoteTmp, 0o640, func(written, total int64) {
		if total > 0 {
			pct := 35 + int(float64(written)/float64(total)*30.0)
			emitter.Progress("sftp_upload", pct, fmt.Sprintf("SFTP 上传进度: %.1f / %.1f MB", float64(written)/(1024*1024), float64(total)/(1024*1024)))
		}
	})
	if err != nil {
		return "", "", "", err
	}

	isArchive := strings.HasSuffix(strings.ToLower(localPath), ".tar.gz") || strings.HasSuffix(strings.ToLower(localPath), ".tgz")
	isArchiveFlag := "0"
	if isArchive {
		isArchiveFlag = "1"
	}

	emitter.Progress("verify_bin", 68, "SFTP 上传完成，正在校验 SHA-256 并安装到隔离路径 /opt/frp-rdp/frps ...")
	script := fmt.Sprintf(`
set -eu
UP=%s
IS_ARCHIVE=%s
TMPBIN=%s
DSTBIN=%s
rm -f "$TMPBIN"
trap 'rm -f "$UP" "$TMPBIN"' EXIT

REMOTE_SHA=$(sha256sum "$UP" | awk '{print $1}')
if [ "$REMOTE_SHA" != %s ]; then
  echo "sftp sha256 mismatch: expected %s got $REMOTE_SHA" >&2
  exit 1
fi

if [ "$IS_ARCHIVE" = "1" ] || tar -tzf "$UP" >/dev/null 2>&1; then
  if ! tar -tzf "$UP" >/dev/null 2>&1; then
    echo "uploaded .tar.gz archive is corrupted or invalid" >&2
    exit 1
  fi
  FRPS_ENTRY=$(tar -tvzf "$UP" | awk '$1 ~ /^-/ { p=$NF; n=split(p, a, "/"); if (a[n]=="frps" && p !~ /^\// && p !~ /(^|\/)\.\.(\/|$)/) { print p; exit } }')
  if [ -z "$FRPS_ENTRY" ]; then
    echo "uploaded archive does not contain a safe regular frps binary" >&2
    exit 1
  fi
  tar -xzOf "$UP" "$FRPS_ENTRY" > "$TMPBIN"
else
  cp -f "$UP" "$TMPBIN"
fi

chown root:%s "$TMPBIN"
chmod 0750 "$TMPBIN"
VER=$(su -s /bin/sh %s -c 'exec "$1" --version' -- "$TMPBIN" | head -n1)
if [ -z "$VER" ]; then
  echo "uploaded frps binary failed version check" >&2
  exit 1
fi
MAJOR=$(printf '%%s' "$VER" | sed -nE 's/^[^0-9]*([0-9]+)\.([0-9]+).*/\1/p')
MINOR=$(printf '%%s' "$VER" | sed -nE 's/^[^0-9]*([0-9]+)\.([0-9]+).*/\2/p')
if [ -z "$MAJOR" ] || [ -z "$MINOR" ] || { [ "$MAJOR" -eq 0 ] && [ "$MINOR" -lt 72 ]; }; then
  echo "incompatible frps version before swap: $VER (require >= 0.72.0)" >&2
  exit 1
fi
mv -f "$TMPBIN" "$DSTBIN"
SHA=$(sha256sum "$DSTBIN" | awk '{print $1}')
echo "RESULT_SHA=$SHA"
echo "RESULT_VER=$VER"
`, shellQuote(remoteTmp), shellQuote(isArchiveFlag), shellQuote(RemoteFrpsTmpBin), shellQuote(RemoteFrpsBin),
		shellQuote(localSHA), localSHA, RemoteSystemUser, RemoteSystemUser)

	stdout, stderr, err := sess.RunScript(script)
	if err != nil {
		return "", "", "", fmt.Errorf("远端校验/解压 SFTP 文件失败: %w (%s)", err, strings.TrimSpace(stderr))
	}
	sha, ver := parseResultKV(stdout)
	if sha == "" || !IsCompatibleFrpsVersion(ver) {
		return "", "", "", fmt.Errorf("上传的 frps 版本不兼容或非当前架构可执行文件（FRDP v2.0+ 要求 v0.72+，实际=%q）", ver)
	}
	return "sftp:" + filepath.Base(localPath), sha, ver, nil
}

func parseResultKV(stdout string) (sha string, ver string) {
	for _, raw := range strings.Split(stdout, "\n") {
		line := strings.TrimSpace(raw)
		if v, ok := strings.CutPrefix(line, "RESULT_SHA="); ok {
			sha = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "RESULT_VER="); ok {
			ver = strings.TrimSpace(v)
		}
	}
	return sha, ver
}

// RenderUndeployScript generates the POSIX sh cleanup script for UndeployRelay.
// It cleanly removes ONLY FRDP's isolated frps-rdp, frdp-stun & frdp-telemetry services, directories, frp-rdp user,
// and their firewall rules without touching any other services on the server.
func RenderUndeployScript(bindPort, hintStunPort, hintStunAltPort int, hintTelemetryPort ...int) string {
	telemHint := 0
	if len(hintTelemetryPort) > 0 && hintTelemetryPort[0] > 0 {
		telemHint = hintTelemetryPort[0]
	}
	return fmt.Sprintf(`
set -u
if [ "$(id -u)" -ne 0 ]; then
  echo "undeploy requires root privileges" >&2
  exit 1
fi
FW_PORT=%d
STUN_PORT=%d
STUN_ALT_PORT=%d
TELEM_PORT=%d
FRPS_HAD_ASSETS=0
if [ -f %s ] || [ -f %s ] || [ -f %s ]; then
  FRPS_HAD_ASSETS=1
fi
if [ -f %s ]; then
  CFG_PORT=$(grep -E '^[[:space:]]*bindPort[[:space:]]*=' %s 2>/dev/null | head -n1 | sed -E 's/.*=[[:space:]]*([0-9]+).*/\1/' || true)
  case "$CFG_PORT" in
    ''|*[!0-9]*) ;;
    *)
      if [ "$CFG_PORT" -ge 1024 ] && [ "$CFG_PORT" -le 65535 ]; then
        case "$CFG_PORT" in
          1443|3389|8080|8443|8444) ;;
          *) FW_PORT="$CFG_PORT" ;;
        esac
      fi
      ;;
  esac
fi

STUN_HAD_ASSETS=0
if [ -f %s ] || [ -f %s ]; then
  STUN_HAD_ASSETS=1
fi
if [ -f %s ]; then
  UNIT_P1=$(grep -E '^ExecStart=' %s 2>/dev/null | head -n1 | sed -nE 's/.*--port[[:space:]=]+([0-9]+).*/\1/p' || true)
  UNIT_P2=$(grep -E '^ExecStart=' %s 2>/dev/null | head -n1 | sed -nE 's/.*--alt-port[[:space:]=]+([0-9]+).*/\1/p' || true)
  case "$UNIT_P1" in
    ''|*[!0-9]*) ;;
    *)
      if [ "$UNIT_P1" -ge 1024 ] && [ "$UNIT_P1" -le 65535 ]; then
        case "$UNIT_P1" in
          1443|3389|8080|8443|8444) ;;
          *) STUN_PORT="$UNIT_P1" ;;
        esac
      fi
      ;;
  esac
  case "$UNIT_P2" in
    ''|*[!0-9]*) ;;
    *)
      if [ "$UNIT_P2" -ge 1024 ] && [ "$UNIT_P2" -le 65535 ]; then
        case "$UNIT_P2" in
          1443|3389|8080|8443|8444) ;;
          *) STUN_ALT_PORT="$UNIT_P2" ;;
        esac
      fi
      ;;
  esac
fi

TELEM_HAD_ASSETS=0
if [ -f %s ] || [ -f %s ] || [ -d %s ]; then
  TELEM_HAD_ASSETS=1
fi
if [ -f %s ]; then
  UNIT_TP=$(grep -E '^ExecStart=' %s 2>/dev/null | head -n1 | sed -nE 's/.*--port[[:space:]=]+([0-9]+).*/\1/p' || true)
  case "$UNIT_TP" in
    ''|*[!0-9]*) ;;
    *)
      if [ "$UNIT_TP" -ge 1024 ] && [ "$UNIT_TP" -le 65535 ]; then
        case "$UNIT_TP" in
          1443|3389|8080|8443|8444) ;;
          *) TELEM_PORT="$UNIT_TP" ;;
        esac
      fi
      ;;
  esac
fi

systemctl disable --now frps-rdp.service 2>/dev/null || true
systemctl disable --now %s 2>/dev/null || true
systemctl disable --now %s 2>/dev/null || true
rm -f %s %s
rm -f %s
systemctl daemon-reload
rm -rf %s %s
rm -rf %s
if id -u %s >/dev/null 2>&1; then
  userdel %s 2>/dev/null || true
fi
if getent group %s >/dev/null 2>&1; then
  groupdel %s 2>/dev/null || true
fi

if [ -e %s ] || [ -e %s ]; then
  echo "failed to remove isolated directories %s / %s" >&2
  exit 1
fi

if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1; then
  if [ "$FRPS_HAD_ASSETS" -eq 1 ]; then
    firewall-cmd --permanent --remove-port="${FW_PORT}/tcp" --remove-port="${FW_PORT}/udp" 2>/dev/null || true
  fi
  if [ "$STUN_HAD_ASSETS" -eq 1 ]; then
    if [ "$STUN_PORT" -ge 1024 ] 2>/dev/null; then
      firewall-cmd --permanent --remove-port="${STUN_PORT}/udp" 2>/dev/null || true
    fi
    if [ "$STUN_ALT_PORT" -ge 1024 ] 2>/dev/null; then
      firewall-cmd --permanent --remove-port="${STUN_ALT_PORT}/udp" 2>/dev/null || true
    fi
  fi
  if [ "$TELEM_HAD_ASSETS" -eq 1 ] && [ "$TELEM_PORT" -ge 1024 ] 2>/dev/null; then
    firewall-cmd --permanent --remove-port="${TELEM_PORT}/tcp" 2>/dev/null || true
  fi
  firewall-cmd --reload 2>/dev/null || true
elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
  if [ "$FRPS_HAD_ASSETS" -eq 1 ]; then
    ufw delete allow "${FW_PORT}/tcp" 2>/dev/null || true
    ufw delete allow "${FW_PORT}/udp" 2>/dev/null || true
  fi
  if [ "$STUN_HAD_ASSETS" -eq 1 ]; then
    if [ "$STUN_PORT" -ge 1024 ] 2>/dev/null; then
      ufw delete allow "${STUN_PORT}/udp" 2>/dev/null || true
    fi
    if [ "$STUN_ALT_PORT" -ge 1024 ] 2>/dev/null; then
      ufw delete allow "${STUN_ALT_PORT}/udp" 2>/dev/null || true
    fi
  fi
  if [ "$TELEM_HAD_ASSETS" -eq 1 ] && [ "$TELEM_PORT" -ge 1024 ] 2>/dev/null; then
    ufw delete allow "${TELEM_PORT}/tcp" 2>/dev/null || true
  fi
fi
echo "CLEANED_OK"
`, bindPort, hintStunPort, hintStunAltPort, telemHint,
		RemoteConfigFile, RemoteSystemdUnit, RemoteFrpsBin,
		RemoteConfigFile, RemoteConfigFile,
		RemoteStunSystemdUnit, RemoteStunScript,
		RemoteStunSystemdUnit, RemoteStunSystemdUnit, RemoteStunSystemdUnit,
		RemoteTelemetrySystemdUnit, RemoteTelemetryScript, RemoteTelemetryStateDir,
		RemoteTelemetrySystemdUnit, RemoteTelemetrySystemdUnit,
		RemoteStunServiceName, RemoteTelemetryServiceName,
		RemoteSystemdUnit, RemoteStunSystemdUnit,
		RemoteTelemetrySystemdUnit,
		RemoteConfigDir, RemoteFrpsDir,
		RemoteTelemetryStateDir,
		RemoteSystemUser, RemoteSystemUser,
		RemoteSystemUser, RemoteSystemUser,
		RemoteConfigDir, RemoteFrpsDir,
		RemoteConfigDir, RemoteFrpsDir)
}

// UndeployRelay cleanly removes frps-rdp, frdp-stun, frdp-telemetry, /opt/frp-rdp, /etc/frp-rdp, /var/lib/frp-rdp,
// frp-rdp user, and firewall rules without touching /usr/local/bin/frps, /etc/frp, or any other server workloads.
func UndeployRelay(req schema.UndeployRequest, emitter *schema.EventEmitter) (schema.UndeployResult, error) {
	var res schema.UndeployResult

	bindPort := req.BindPort
	if bindPort <= 0 {
		bindPort = schema.DefaultBindPort
	}
	if err := ValidateBindPort(bindPort); err != nil {
		return res, fmt.Errorf("拒绝卸载受保护或无效端口的防火墙规则: %w", err)
	}
	hintStunPort := 0
	hintStunAltPort := 0
	hintTelemetryPort := 0
	if req.StunPort > 0 && ValidateBindPort(req.StunPort) == nil {
		hintStunPort = req.StunPort
	}
	if req.StunAltPort > 0 && ValidateBindPort(req.StunAltPort) == nil {
		hintStunAltPort = req.StunAltPort
	}
	if req.TelemetryPort > 0 && ValidateBindPort(req.TelemetryPort) == nil {
		hintTelemetryPort = req.TelemetryPort
	}

	emitter.Progress("ssh_connect", 10, fmt.Sprintf("正在连接 %s 执行隔离清理...", req.SSH.Host))
	sess, err := DialSSH(req.SSH)
	if err != nil {
		return res, err
	}
	defer sess.Close()

	emitter.Progress("cleanup", 50, "正在停止 frps-rdp、frdp-stun 与 frdp-telemetry 服务并清理隔离目录与防火墙规则...")
	script := RenderUndeployScript(bindPort, hintStunPort, hintStunAltPort, hintTelemetryPort)

	stdout, stderr, err := sess.RunScript(script)
	if err != nil || !strings.Contains(stdout, "CLEANED_OK") {
		return res, fmt.Errorf("清理远端 frps-rdp 失败: %w (%s)", err, strings.TrimSpace(stderr))
	}
	res = schema.UndeployResult{
		Cleaned: true,
		Message: "远端 frps-rdp、独享 frdp-stun 与日志汇聚服务及防火墙规则已彻底清理（现网其他服务未受影响）。",
	}
	emitter.Progress("done", 100, res.Message)
	return res, nil
}

// ProbeRelay tests genuine FRP TLS + WireProtocol + Token login over both TCP and QUIC in parallel
// (without touching FRP's global logger), plus optional two-step STUN discovery when req.StunServer is set.
func ProbeRelay(req schema.ProbeRequest) schema.ProbeResult {
	timeoutSec := req.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 5
	}
	timeout := time.Duration(timeoutSec) * time.Second
	_, caErr := tunnel.ParsePinnedCAPool(req.TlsCaCertPem)
	var out schema.ProbeResult

	var (
		tcpWire      string
		quicWire     string
		tcpVerified  bool
		quicVerified bool
		wg           sync.WaitGroup
	)

	wg.Add(2)
	go func() {
		defer wg.Done()
		out.TCPOK, out.TCPLatency, tcpWire, tcpVerified, out.TCPError = tunnel.ProbeFRPHandshake(
			context.Background(),
			req.ServerAddr,
			req.ServerPort,
			req.AuthToken,
			"tcp",
			req.WireProtocol,
			req.TlsCaCertPem,
			timeout,
		)
	}()
	go func() {
		defer wg.Done()
		out.QUICOK, out.QUICLatency, quicWire, quicVerified, out.QUICError = tunnel.ProbeFRPHandshake(
			context.Background(),
			req.ServerAddr,
			req.ServerPort,
			req.AuthToken,
			"quic",
			req.WireProtocol,
			req.TlsCaCertPem,
			timeout,
		)
	}()

	if stunAddr := strings.TrimSpace(req.StunServer); stunAddr != "" {
		out.StunTested = true
		out.StunServer = stunAddr
		stunTimeout := time.Duration(minInt(timeoutSec, 4)) * time.Second
		wg.Add(1)
		go func() {
			defer wg.Done()
			out.StunOK, out.StunLatency, out.StunMappedAddr, out.StunOtherAddr, out.StunError = ProbeStun(stunAddr, stunTimeout)
		}()
	}

	wg.Wait()

	out.TlsVerified = (out.TCPOK && tcpVerified) || (out.QUICOK && quicVerified)

	if quicWire != "" {
		out.WireProtocol = quicWire
	} else if tcpWire != "" {
		out.WireProtocol = tcpWire
	}

	protoExtra := ""
	if out.WireProtocol != "" || out.TlsVerified {
		var tags []string
		if out.WireProtocol != "" {
			tags = append(tags, "Wire "+out.WireProtocol)
		}
		if out.TlsVerified {
			tags = append(tags, "TLS 证书已校验")
		}
		protoExtra = " [" + strings.Join(tags, " · ") + "]"
	}

	var baseSummary string
	switch {
	case out.TCPOK && out.QUICOK:
		baseSummary = fmt.Sprintf("TCP (%dms) 与 QUIC (%dms) 均认证通过%s", out.TCPLatency, out.QUICLatency, protoExtra)
	case out.TCPOK:
		baseSummary = fmt.Sprintf("TCP (%dms) 已通%s，QUIC UDP 不通（请检查云安全组 UDP %d 或运营商 UDP 策略）", out.TCPLatency, protoExtra, req.ServerPort)
	case out.QUICOK:
		baseSummary = fmt.Sprintf("QUIC (%dms) 已通%s，TCP 不通（请检查云安全组 TCP %d）", out.QUICLatency, protoExtra, req.ServerPort)
	case caErr != nil:
		baseSummary = caErr.Error()
	default:
		baseSummary = fmt.Sprintf("TCP 与 QUIC 均不可达（请确认云安全组已放行 %d/tcp 与 %d/udp，且中转证书与 frps v0.72+ 匹配）", req.ServerPort, req.ServerPort)
	}

	if out.StunTested {
		if out.StunOK {
			out.Summary = fmt.Sprintf("%s；STUN 双端口探测通过 (%dms)", baseSummary, out.StunLatency)
		} else {
			out.Summary = fmt.Sprintf("%s；STUN (%s) 不通：%s", baseSummary, out.StunServer, out.StunError)
		}
	} else {
		out.Summary = baseSummary
	}
	return out
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
