package deploy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fatedier/frp/client"
	"github.com/fatedier/frp/pkg/config/source"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/policy/security"
	frplog "github.com/fatedier/frp/pkg/util/log"
	goliblog "github.com/fatedier/golib/log"

	"github.com/frdp/core/internal/schema"
)

const (
	RemoteFrpsDir     = "/opt/frp-rdp"
	RemoteFrpsBin     = "/opt/frp-rdp/frps"
	RemoteFrpsTmpBin  = "/opt/frp-rdp/frps.tmp"
	RemoteConfigDir   = "/etc/frp-rdp"
	RemoteConfigFile  = "/etc/frp-rdp/frps.toml"
	RemoteSystemdUnit = "/etc/systemd/system/frps-rdp.service"
	RemoteSystemUser  = "frp-rdp"
	DefaultFrpsVer    = "0.72.0"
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
)

// GenerateRandomHex returns a cryptographically random hex string of byteLen bytes (2*byteLen hex chars).
func GenerateRandomHex(byteLen int) (string, error) {
	b := make([]byte, byteLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// IsCompatibleFrpsVersion checks whether a detected frps version string is >= 0.58.0
// (required for TOML config, xtcp + fallbackTo, and quicBindPort).
func IsCompatibleFrpsVersion(ver string) bool {
	m := reSemver.FindStringSubmatch(strings.TrimSpace(ver))
	if len(m) < 3 {
		return false
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	return major > 0 || (major == 0 && minor >= 58)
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
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", fmt.Errorf("无效的下载 URL: %q（仅支持 https:// 或 http:// 地址）", raw)
	}
	return raw, nil
}

// RenderFrpsToml generates the hardened isolated /etc/frp-rdp/frps.toml config.
func RenderFrpsToml(bindPort int, authToken string) string {
	return fmt.Sprintf(`bindAddr = "0.0.0.0"
bindPort = %d
quicBindPort = %d

auth.method = "token"
auth.token = %q

transport.tls.force = true
transport.maxPoolCount = 16

log.to = "console"
log.level = "info"
`, bindPort, bindPort, authToken)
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

// allConflictsOwnedByFrpsRdp returns true only if frps-rdp is active with a known PID
// and EVERY conflict on the target port belongs to that exact frps-rdp process.
func allConflictsOwnedByFrpsRdp(insp schema.ServerInspection) bool {
	if !insp.FrpsRdpActive || insp.FrpsRdpPID <= 0 || len(insp.PortConflicts) == 0 {
		return false
	}
	pidToken := fmt.Sprintf("pid=%d", insp.FrpsRdpPID)
	for _, c := range insp.PortConflicts {
		// Ensure exact integer match (e.g. pid=123 must not match pid=1234).
		idx := strings.Index(c, pidToken)
		if idx < 0 {
			return false
		}
		end := idx + len(pidToken)
		if end < len(c) && c[end] >= '0' && c[end] <= '9' {
			return false
		}
	}
	return true
}

// DeployRelay executes the full isolated deployment of frps-rdp on a Linux server using the
// 3-tier acquisition strategy (reuse existing compatible frps -> server-side download -> optional SFTP upload).
func DeployRelay(req schema.DeployRequest, emitter *schema.EventEmitter) (schema.DeployResult, error) {
	var res schema.DeployResult

	bindPort := req.BindPort
	if bindPort <= 0 {
		bindPort = schema.DefaultBindPort
	}
	if err := ValidateBindPort(bindPort); err != nil {
		return res, err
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

	insp, err := InspectServer(sess, req.SSH.Host, bindPort)
	if err != nil {
		return res, err
	}
	res.Inspection = insp

	if len(insp.PortConflicts) > 0 && !(req.ForceReplace && allConflictsOwnedByFrpsRdp(insp)) {
		return res, fmt.Errorf("端口 %d 已被其他服务占用：%s；请更换空闲端口（严禁覆盖现网其他业务端口）", bindPort, strings.Join(insp.PortConflicts, "; "))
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
  useradd --system --no-create-home --shell /sbin/nologin %s 2>/dev/null || adduser --system --no-create-home --disabled-login %s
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
	}
	emitter.AddSecret(token)

	emitter.Progress("write_config", 75, "正在通过 SFTP 写入受控配置 /etc/frp-rdp/frps.toml (0600) 与 systemd 单元...")
	tomlContent := RenderFrpsToml(bindPort, token)
	if err := sess.WriteBytesSFTP([]byte(tomlContent), RemoteConfigFile, 0o600); err != nil {
		return res, err
	}
	if err := sess.WriteBytesSFTP([]byte(RenderSystemdUnit()), RemoteSystemdUnit, 0o644); err != nil {
		return res, err
	}

	emitter.Progress("start_service", 82, "正在校验配置语法、启动 frps-rdp.service 并配置系统防火墙...")
	activateScript := fmt.Sprintf(`
set -eu
chown %s:%s %s
chmod 0600 %s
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
`, RemoteSystemUser, RemoteSystemUser, RemoteConfigFile, RemoteConfigFile,
		RemoteSystemUser, RemoteFrpsBin, RemoteConfigFile,
		bindPort, bindPort, bindPort, bindPort, bindPort)

	actOut, stderr, err := sess.RunScript(activateScript)
	if err != nil {
		return res, fmt.Errorf("启动 frps-rdp 服务或配置防火墙失败: %w (%s)", err, strings.TrimSpace(stderr))
	}
	emitter.Log("info", "服务端启动与监听校验:\n"+strings.TrimSpace(actOut))

	emitter.Progress("probe", 92, fmt.Sprintf("正在从本机实测外网连通性 (%s:%d TCP + QUIC)...", req.SSH.Host, bindPort))
	probe := ProbeRelay(schema.ProbeRequest{
		ServerAddr: req.SSH.Host,
		ServerPort: bindPort,
		AuthToken:  token,
		TimeoutSec: 5,
	})
	res.Probe = probe

	stun := strings.TrimSpace(req.StunServer)
	if stun == "" {
		stun = schema.DefaultStunServer
	}
	srvName := strings.TrimSpace(req.ServerName)
	if srvName == "" {
		srvName = req.SSH.Host
	}
	proto := schema.DefaultProtocol
	if !probe.QUICOK && probe.TCPOK {
		proto = "tcp"
	}

	res.Relay = schema.RelayServerInfo{
		ID:              fmt.Sprintf("relay-%s-%d", strings.ReplaceAll(req.SSH.Host, ".", "-"), bindPort),
		Name:            srvName,
		ServerAddr:      req.SSH.Host,
		ServerPort:      bindPort,
		AuthToken:       token,
		Protocol:        proto,
		StunServer:      stun,
		HostFingerprint: sess.Fingerprint,
		StcpLimit:       strings.TrimSpace(req.StcpLimit),
		DeployedAt:      time.Now().Format(time.RFC3339),
	}
	res.Success = true
	if probe.TCPOK && probe.QUICOK {
		res.Message = fmt.Sprintf("frps-rdp 部署成功（来源：%s），且外网 TCP/QUIC (%d) 均已联通！", binSource, bindPort)
	} else if probe.TCPOK || probe.QUICOK {
		res.Message = fmt.Sprintf("frps-rdp 已部署运行（来源：%s）；部分协议未联通（%s），请核对云安全组 %d/tcp 与 %d/udp", binSource, probe.Summary, bindPort, bindPort)
	} else {
		res.Message = fmt.Sprintf("frps-rdp 已在公网机隔离启动（来源：%s），但外网端口 %d/tcp 与 %d/udp 探测超时，请在云厂商安全组放行 %d/tcp 和 %d/udp 后重试自检", binSource, bindPort, bindPort, bindPort, bindPort)
	}

	emitter.Progress("done", 100, res.Message)
	return res, nil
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
		return "", "", "", fmt.Errorf("目标服务器未检测到兼容版本的现有 frps（需 v0.58+，当前检测到：%q %q），请改用「自动」或「服务端在线拉取」模式", insp.ExistingFrpsPath, insp.ExistingFrpsVersion)
	}

	// Tier 2: Server-side download from official GitHub Release or user-provided mirror URL (+ optional SHA-256).
	dlURL := strings.TrimSpace(req.FrpsDownloadURL)
	if dlURL == "" {
		dlURL = DefaultReleaseURL(req.FrpsVersion, insp.Arch)
	}
	return installViaRemoteDownload(sess, dlURL, strings.TrimSpace(req.FrpsExpectedSHA256), emitter)
}

func installViaRemoteReuse(sess *SSHSession, existingPath, existingVer string, emitter *schema.EventEmitter) (string, string, string, error) {
	emitter.Progress("install_frps", 45, fmt.Sprintf("检测到服务器已有兼容版 frps (%s @ %s)，正在只读复制为隔离副本 %s ...", existingVer, existingPath, RemoteFrpsBin))
	script := fmt.Sprintf(`
set -eu
SRC=%s
if [ "$SRC" != %s ]; then
  cp -f "$SRC" %s
  chown root:%s %s
  chmod 0750 %s
  mv -f %s %s
else
  chown root:%s %s
  chmod 0750 %s
fi
SHA=$(sha256sum %s | awk '{print $1}')
VER=$(%s --version | head -n1)
echo "RESULT_SHA=$SHA"
echo "RESULT_VER=$VER"
`, shellQuote(existingPath), shellQuote(RemoteFrpsBin),
		shellQuote(RemoteFrpsTmpBin), RemoteSystemUser, shellQuote(RemoteFrpsTmpBin), shellQuote(RemoteFrpsTmpBin),
		shellQuote(RemoteFrpsTmpBin), shellQuote(RemoteFrpsBin),
		RemoteSystemUser, shellQuote(RemoteFrpsBin), shellQuote(RemoteFrpsBin),
		shellQuote(RemoteFrpsBin), shellQuote(RemoteFrpsBin))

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
	if isArchive {
		dlFile = tmpWork + "/frp.tar.gz"
	}

	script := fmt.Sprintf(`
set -eu
WORK=%s
DLFILE=%s
URL=%s
EXP_SHA=%s
rm -rf "$WORK"
mkdir -p "$WORK"
trap 'rm -rf "$WORK"' EXIT

if command -v curl >/dev/null 2>&1; then
  curl -fsSL --connect-timeout 15 --max-time 180 -o "$DLFILE" "$URL"
elif command -v wget >/dev/null 2>&1; then
  wget -q --timeout=20 -O "$DLFILE" "$URL"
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

if tar -tzf "$DLFILE" >/dev/null 2>&1; then
  tar -xzf "$DLFILE" -C "$WORK"
  BIN=$(find "$WORK" -type f -name frps | head -n1)
  if [ -z "$BIN" ]; then
    echo "tar.gz archive does not contain frps binary" >&2
    exit 1
  fi
  cp -f "$BIN" %s
else
  cp -f "$DLFILE" %s
fi

chown root:%s %s
chmod 0750 %s
mv -f %s %s
SHA=$(sha256sum %s | awk '{print $1}')
VER=$(%s --version | head -n1)
echo "RESULT_SHA=$SHA"
echo "RESULT_VER=$VER"
`, shellQuote(tmpWork), shellQuote(dlFile), shellQuote(dlURL), shellQuote(expectedSHA),
		shellQuote(RemoteFrpsTmpBin), shellQuote(RemoteFrpsTmpBin),
		RemoteSystemUser, shellQuote(RemoteFrpsTmpBin), shellQuote(RemoteFrpsTmpBin),
		shellQuote(RemoteFrpsTmpBin), shellQuote(RemoteFrpsBin),
		shellQuote(RemoteFrpsBin), shellQuote(RemoteFrpsBin))

	stdout, stderr, err := sess.RunScript(script)
	if err != nil {
		return "", "", "", fmt.Errorf("公网机下载或解压 frps 失败（如无法直连 GitHub，请填入国内镜像 URL 或改用手动 SFTP 上传离线包）: %w (%s)", err, strings.TrimSpace(stderr))
	}
	sha, ver := parseResultKV(stdout)
	if sha == "" || !IsCompatibleFrpsVersion(ver) {
		return "", "", "", fmt.Errorf("下载的 frps 版本不兼容或损坏（需要 v0.58+，实际=%q）", ver)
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

	emitter.Progress("verify_bin", 68, "SFTP 上传完成，正在校验 SHA-256 并安装到隔离路径 /opt/frp-rdp/frps ...")
	workDir := RemoteFrpsDir + "/sftp_work"
	script := fmt.Sprintf(`
set -eu
UP=%s
WORK=%s
rm -rf "$WORK"
mkdir -p "$WORK"
trap 'rm -rf "$WORK" "$UP"' EXIT

REMOTE_SHA=$(sha256sum "$UP" | awk '{print $1}')
if [ "$REMOTE_SHA" != %s ]; then
  echo "sftp sha256 mismatch: expected %s got $REMOTE_SHA" >&2
  exit 1
fi

if tar -tzf "$UP" >/dev/null 2>&1; then
  tar -xzf "$UP" -C "$WORK"
  BIN=$(find "$WORK" -type f -name frps | head -n1)
  if [ -z "$BIN" ]; then
    echo "uploaded archive does not contain frps binary" >&2
    exit 1
  fi
  cp -f "$BIN" %s
else
  cp -f "$UP" %s
fi

chown root:%s %s
chmod 0750 %s
mv -f %s %s
SHA=$(sha256sum %s | awk '{print $1}')
VER=$(%s --version | head -n1)
echo "RESULT_SHA=$SHA"
echo "RESULT_VER=$VER"
`, shellQuote(remoteTmp), shellQuote(workDir), shellQuote(localSHA), localSHA,
		shellQuote(RemoteFrpsTmpBin), shellQuote(RemoteFrpsTmpBin),
		RemoteSystemUser, shellQuote(RemoteFrpsTmpBin), shellQuote(RemoteFrpsTmpBin),
		shellQuote(RemoteFrpsTmpBin), shellQuote(RemoteFrpsBin),
		shellQuote(RemoteFrpsBin), shellQuote(RemoteFrpsBin))

	stdout, stderr, err := sess.RunScript(script)
	if err != nil {
		return "", "", "", fmt.Errorf("远端校验/解压 SFTP 文件失败: %w (%s)", err, strings.TrimSpace(stderr))
	}
	sha, ver := parseResultKV(stdout)
	if sha == "" || !IsCompatibleFrpsVersion(ver) {
		return "", "", "", fmt.Errorf("上传的 frps 版本不兼容或非当前架构可执行文件（version=%q）", ver)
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

// UndeployRelay cleanly removes frps-rdp, /opt/frp-rdp, /etc/frp-rdp, frp-rdp user, and firewall rules
// without touching /usr/local/bin/frps, /etc/frp, or any other server workloads.
func UndeployRelay(req schema.UndeployRequest, emitter *schema.EventEmitter) error {
	bindPort := req.BindPort
	if bindPort <= 0 {
		bindPort = schema.DefaultBindPort
	}
	if err := ValidateBindPort(bindPort); err != nil {
		return fmt.Errorf("拒绝卸载受保护或无效端口的防火墙规则: %w", err)
	}
	emitter.Progress("ssh_connect", 10, fmt.Sprintf("正在连接 %s 执行隔离清理...", req.SSH.Host))
	sess, err := DialSSH(req.SSH)
	if err != nil {
		return err
	}
	defer sess.Close()

	emitter.Progress("cleanup", 50, "正在停止 frps-rdp.service 并清理隔离目录与防火墙规则...")
	script := fmt.Sprintf(`
set -u
FW_PORT=%d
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
systemctl disable --now frps-rdp.service 2>/dev/null || true
rm -f %s
systemctl daemon-reload
rm -rf %s %s
if id -u %s >/dev/null 2>&1; then
  userdel %s 2>/dev/null || true
fi
if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1; then
  firewall-cmd --permanent --remove-port="${FW_PORT}/tcp" --remove-port="${FW_PORT}/udp" 2>/dev/null || true
  firewall-cmd --reload 2>/dev/null || true
elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
  ufw delete allow "${FW_PORT}/tcp" 2>/dev/null || true
  ufw delete allow "${FW_PORT}/udp" 2>/dev/null || true
fi
echo "CLEANED_OK"
`, bindPort, RemoteConfigFile, RemoteConfigFile, RemoteSystemdUnit, RemoteConfigDir, RemoteFrpsDir, RemoteSystemUser, RemoteSystemUser)

	stdout, stderr, err := sess.RunScript(script)
	if err != nil || !strings.Contains(stdout, "CLEANED_OK") {
		return fmt.Errorf("清理远端 frps-rdp 失败: %w (%s)", err, strings.TrimSpace(stderr))
	}
	emitter.Progress("done", 100, "远端 frps-rdp 已彻底清理（现网其他服务未受影响）")
	return nil
}

// ProbeRelay tests genuine FRP TLS+Token login over both TCP and QUIC from this host.
func ProbeRelay(req schema.ProbeRequest) schema.ProbeResult {
	timeoutSec := req.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 5
	}
	var out schema.ProbeResult

	out.TCPOK, out.TCPLatency, out.TCPError = probeProtocol(req.ServerAddr, req.ServerPort, req.AuthToken, "tcp", timeoutSec)
	out.QUICOK, out.QUICLatency, out.QUICError = probeProtocol(req.ServerAddr, req.ServerPort, req.AuthToken, "quic", timeoutSec)

	switch {
	case out.TCPOK && out.QUICOK:
		out.Summary = fmt.Sprintf("TCP (%dms) 与 QUIC (%dms) 均认证通过", out.TCPLatency, out.QUICLatency)
	case out.TCPOK:
		out.Summary = fmt.Sprintf("TCP (%dms) 已通，QUIC UDP 不通（请检查云安全组 UDP %d 或运营商 UDP 策略）", out.TCPLatency, req.ServerPort)
	case out.QUICOK:
		out.Summary = fmt.Sprintf("QUIC (%dms) 已通，TCP 不通（请检查云安全组 TCP %d）", out.QUICLatency, req.ServerPort)
	default:
		out.Summary = fmt.Sprintf("TCP 与 QUIC 均不可达（请确认云安全组已放行 %d/tcp 与 %d/udp）", req.ServerPort, req.ServerPort)
	}
	return out
}

type probeLogWriter struct {
	successCh chan struct{}
	once      sync.Once
}

func (w *probeLogWriter) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "login to server success") {
		w.once.Do(func() {
			close(w.successCh)
		})
	}
	return len(p), nil
}

func probeProtocol(addr string, port int, token, proto string, timeoutSec int) (bool, int64, string) {
	loginFailExit := true
	tlsEnable := true
	common := &v1.ClientCommonConfig{
		ServerAddr:    addr,
		ServerPort:    port,
		LoginFailExit: &loginFailExit,
		Auth: v1.AuthClientConfig{
			Method: v1.AuthMethodToken,
			Token:  token,
		},
		Transport: v1.ClientTransportConfig{
			Protocol:          proto,
			DialServerTimeout: int64(timeoutSec),
			TLS: v1.TLSClientConfig{
				Enable: &tlsEnable,
			},
		},
		Log: v1.LogConfig{
			To:                "console",
			Level:             "info",
			DisablePrintColor: true,
		},
	}
	if err := common.Complete(); err != nil {
		return false, 0, err.Error()
	}

	pw := &probeLogWriter{successCh: make(chan struct{})}
	prevLogger := frplog.Logger
	frplog.Logger = frplog.Logger.WithOptions(
		goliblog.WithOutput(goliblog.NewConsoleWriter(goliblog.ConsoleConfig{Colorful: false}, pw)),
		goliblog.WithLevel(goliblog.InfoLevel),
	)
	defer func() {
		frplog.Logger = prevLogger
	}()

	cfgSource := source.NewConfigSource()
	aggregator := source.NewAggregator(cfgSource)
	svr, err := client.NewService(client.ServiceOptions{
		Common:                 common,
		ConfigSourceAggregator: aggregator,
		UnsafeFeatures:         security.NewUnsafeFeatures(nil),
	})
	if err != nil {
		return false, 0, err.Error()
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec+2)*time.Second)
	defer cancel()

	start := time.Now()
	errCh := make(chan error, 1)
	go func() {
		errCh <- svr.Run(ctx)
	}()

	select {
	case <-pw.successCh:
		elapsed := time.Since(start).Milliseconds()
		cancel()
		svr.Close()
		return true, elapsed, ""
	case err = <-errCh:
		elapsed := time.Since(start).Milliseconds()
		svr.Close()
		if err == nil {
			return true, elapsed, ""
		}
		return false, elapsed, err.Error()
	case <-ctx.Done():
		elapsed := time.Since(start).Milliseconds()
		svr.Close()
		return false, elapsed, "连接超时（云安全组或网络可能拦截了该端口）"
	}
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
