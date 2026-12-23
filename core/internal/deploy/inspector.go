package deploy

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/frdp/core/internal/schema"
)

const inspectScript = `
set -u
echo "KEY:OS=$(grep -E '^PRETTY_NAME=' /etc/os-release 2>/dev/null | head -n1 | cut -d= -f2- | tr -d '"')"
echo "KEY:KERNEL=$(uname -r)"
echo "KEY:ARCH=$(uname -m)"
echo "KEY:MEM=$(free -m 2>/dev/null | awk '/^Mem:/ {print $2","$7}')"
echo "KEY:DISK=$(df -P -k / 2>/dev/null | awk 'NR==2 {printf "%dG", int($4/1048576)}')"
echo "KEY:BBR=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || true)"
echo "KEY:QDISC=$(sysctl -n net.core.default_qdisc 2>/dev/null || true)"
echo "KEY:WMEM=$(sysctl -n net.ipv4.tcp_wmem 2>/dev/null || true)"
if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active firewalld >/dev/null 2>&1; then
  echo "KEY:FWTYPE=firewalld"
  echo "KEY:FWPORTS=$(firewall-cmd --list-ports 2>/dev/null || true)"
elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
  echo "KEY:FWTYPE=ufw"
  echo "KEY:FWPORTS=$(ufw status 2>/dev/null | tr '\n' ';' | sed 's/;$//')"
else
  echo "KEY:FWTYPE=none"
  echo "KEY:FWPORTS="
fi
if [ -f /etc/systemd/system/frps-rdp.service ]; then
  echo "KEY:FRPSRDP_INSTALLED=1"
else
  echo "KEY:FRPSRDP_INSTALLED=0"
fi
if systemctl is-active frps-rdp.service >/dev/null 2>&1; then
  echo "KEY:FRPSRDP_ACTIVE=1"
  echo "KEY:FRPSRDP_PID=$(systemctl show -p MainPID --value frps-rdp.service 2>/dev/null || true)"
else
  echo "KEY:FRPSRDP_ACTIVE=0"
  echo "KEY:FRPSRDP_PID=0"
fi
if [ -x /opt/frp-rdp/frps ]; then
  echo "KEY:FRPSRDP_VER=$(/opt/frp-rdp/frps --version 2>/dev/null || true)"
else
  echo "KEY:FRPSRDP_VER="
fi
if [ -f /etc/frp-rdp/frps.toml ]; then
  echo "KEY:FRPSRDP_LOG_LEVEL=$(grep -E '^[[:space:]]*log\.level[[:space:]]*=' /etc/frp-rdp/frps.toml 2>/dev/null | head -n1 | sed -nE 's/.*=[[:space:]]*"?([a-zA-Z]+)"?.*/\1/p' || true)"
else
  echo "KEY:FRPSRDP_LOG_LEVEL="
fi
EXISTING_FRPS=""
EXISTING_FRPS_VER=""
FALLBACK_FRPS=""
FALLBACK_FRPS_VER=""
for cand in /opt/frp-rdp/frps /usr/local/bin/frps /usr/bin/frps $(command -v frps 2>/dev/null || true); do
  if [ -n "$cand" ] && [ -x "$cand" ]; then
    CVER=$("$cand" --version 2>/dev/null | head -n1 || true)
    if [ -z "$FALLBACK_FRPS" ]; then
      FALLBACK_FRPS="$cand"
      FALLBACK_FRPS_VER="$CVER"
    fi
    CMAJOR=$(printf '%s' "$CVER" | sed -nE 's/^[^0-9]*([0-9]+)\.([0-9]+).*/\1/p')
    CMINOR=$(printf '%s' "$CVER" | sed -nE 's/^[^0-9]*([0-9]+)\.([0-9]+).*/\2/p')
    if [ -n "$CMAJOR" ] && [ -n "$CMINOR" ] && { [ "$CMAJOR" -gt 0 ] || [ "$CMINOR" -ge 72 ]; }; then
      EXISTING_FRPS="$cand"
      EXISTING_FRPS_VER="$CVER"
      break
    fi
  fi
done
if [ -z "$EXISTING_FRPS" ]; then
  EXISTING_FRPS="$FALLBACK_FRPS"
  EXISTING_FRPS_VER="$FALLBACK_FRPS_VER"
fi
echo "KEY:EXISTING_FRPS_PATH=$EXISTING_FRPS"
echo "KEY:EXISTING_FRPS_VER=$EXISTING_FRPS_VER"
PY3_PATH=$(command -v python3 2>/dev/null || true)
echo "KEY:PYTHON3_PATH=$PY3_PATH"
if [ -n "$PY3_PATH" ]; then
  echo "KEY:PYTHON3_VER=$("$PY3_PATH" --version 2>&1 | head -n1 || true)"
else
  echo "KEY:PYTHON3_VER="
fi
if [ -f /etc/systemd/system/frdp-stun.service ]; then
  echo "KEY:FRDPSTUN_INSTALLED=1"
  echo "KEY:FRDPSTUN_PORT=$(grep -E '^ExecStart=' /etc/systemd/system/frdp-stun.service 2>/dev/null | head -n1 | sed -nE 's/.*--port[[:space:]=]+([0-9]+).*/\1/p' || true)"
  echo "KEY:FRDPSTUN_ALT_PORT=$(grep -E '^ExecStart=' /etc/systemd/system/frdp-stun.service 2>/dev/null | head -n1 | sed -nE 's/.*--alt-port[[:space:]=]+([0-9]+).*/\1/p' || true)"
else
  echo "KEY:FRDPSTUN_INSTALLED=0"
  echo "KEY:FRDPSTUN_PORT=0"
  echo "KEY:FRDPSTUN_ALT_PORT=0"
fi
if systemctl is-active frdp-stun.service >/dev/null 2>&1; then
  echo "KEY:FRDPSTUN_ACTIVE=1"
  echo "KEY:FRDPSTUN_PID=$(systemctl show -p MainPID --value frdp-stun.service 2>/dev/null || true)"
else
  echo "KEY:FRDPSTUN_ACTIVE=0"
  echo "KEY:FRDPSTUN_PID=0"
fi
if [ -f /etc/systemd/system/frdp-telemetry.service ]; then
  echo "KEY:FRDPTELEM_INSTALLED=1"
  echo "KEY:FRDPTELEM_PORT=$(grep -E '^ExecStart=' /etc/systemd/system/frdp-telemetry.service 2>/dev/null | head -n1 | sed -nE 's/.*--port[[:space:]=]+([0-9]+).*/\1/p' || true)"
else
  echo "KEY:FRDPTELEM_INSTALLED=0"
  echo "KEY:FRDPTELEM_PORT=0"
fi
if systemctl is-active frdp-telemetry.service >/dev/null 2>&1; then
  echo "KEY:FRDPTELEM_ACTIVE=1"
  echo "KEY:FRDPTELEM_PID=$(systemctl show -p MainPID --value frdp-telemetry.service 2>/dev/null || true)"
else
  echo "KEY:FRDPTELEM_ACTIVE=0"
  echo "KEY:FRDPTELEM_PID=0"
fi
echo "SECTION:PORTS"
ss -tulpn 2>/dev/null || true
echo "SECTION:SERVICES"
systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null | awk '{print $1}' | grep -iE 'frp|stun|telemetry|photo|caddy|nginx|mongo|redis|mysql|postgres|docker' || true
echo "SECTION:END"
`

// InspectServer performs a strictly read-only preflight audit of the remote Linux server.
// Optional stunPorts checks UDP port conflicts for dedicated self-hosted FRDP STUN deployment.
func InspectServer(sess *SSHSession, host string, desiredPort int, stunPorts ...int) (schema.ServerInspection, error) {
	insp, _, err := inspectServerWithPortLines(sess, host, desiredPort, stunPorts, 0)
	return insp, err
}

// InspectServerWithTelemetry extends InspectServer to also check TCP port conflicts for frdp-telemetry.service.
func InspectServerWithTelemetry(sess *SSHSession, host string, desiredPort int, stunPorts []int, telemetryPort int) (schema.ServerInspection, error) {
	insp, _, err := inspectServerWithPortLines(sess, host, desiredPort, stunPorts, telemetryPort)
	return insp, err
}

func inspectServerWithPortLines(sess *SSHSession, host string, desiredPort int, stunPorts []int, telemetryPort int) (schema.ServerInspection, []string, error) {
	stdout, stderr, err := sess.RunScript(inspectScript)
	if err != nil {
		return schema.ServerInspection{
			Host:            host,
			HostFingerprint: sess.Fingerprint,
		}, nil, fmt.Errorf("远程巡检脚本执行失败: %w (%s)", err, strings.TrimSpace(stderr))
	}
	insp, portLines := parseInspectOutputFull(stdout, host, sess.Fingerprint, desiredPort, stunPorts, telemetryPort)
	return insp, portLines, nil
}

func parseInspectOutput(stdout, host, fingerprint string, desiredPort int, stunPorts ...int) (schema.ServerInspection, []string) {
	return parseInspectOutputFull(stdout, host, fingerprint, desiredPort, stunPorts, 0)
}

func parseInspectOutputFull(stdout, host, fingerprint string, desiredPort int, stunPorts []int, telemetryPort int) (schema.ServerInspection, []string) {
	insp := schema.ServerInspection{
		Host:            host,
		HostFingerprint: fingerprint,
	}

	var portLines []string
	var serviceLines []string
	section := ""
	for _, raw := range strings.Split(stdout, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "SECTION:") {
			section = strings.TrimPrefix(line, "SECTION:")
			continue
		}
		if section == "PORTS" {
			portLines = append(portLines, line)
			continue
		}
		if section == "SERVICES" {
			serviceLines = append(serviceLines, line)
			continue
		}
		if strings.HasPrefix(line, "KEY:") {
			kv := strings.TrimPrefix(line, "KEY:")
			parts := strings.SplitN(kv, "=", 2)
			if len(parts) != 2 {
				continue
			}
			k, v := parts[0], strings.TrimSpace(parts[1])
			switch k {
			case "OS":
				insp.OSPrettyName = v
			case "KERNEL":
				insp.Kernel = v
			case "ARCH":
				insp.Arch = normalizeArch(v)
			case "MEM":
				mp := strings.Split(v, ",")
				if len(mp) == 2 {
					insp.MemTotalMB, _ = strconv.ParseInt(mp[0], 10, 64)
					insp.MemAvailableMB, _ = strconv.ParseInt(mp[1], 10, 64)
				}
			case "DISK":
				insp.DiskAvailableGB = v
			case "BBR":
				insp.CongestionControl = v
			case "QDISC":
				insp.DefaultQdisc = v
			case "WMEM":
				insp.TCPWmem = v
			case "FWTYPE":
				insp.FirewallType = v
			case "FWPORTS":
				insp.FirewallPorts = v
			case "FRPSRDP_INSTALLED":
				insp.FrpsRdpInstalled = (v == "1")
			case "FRPSRDP_ACTIVE":
				insp.FrpsRdpActive = (v == "1")
			case "FRPSRDP_PID":
				insp.FrpsRdpPID, _ = strconv.Atoi(v)
			case "FRPSRDP_VER":
				insp.FrpsRdpVersion = v
			case "FRPSRDP_LOG_LEVEL":
				insp.FrpsRdpLogLevel = strings.ToLower(v)
			case "EXISTING_FRPS_PATH":
				insp.ExistingFrpsPath = v
			case "EXISTING_FRPS_VER":
				insp.ExistingFrpsVersion = v
			case "PYTHON3_PATH":
				insp.Python3Path = v
			case "PYTHON3_VER":
				insp.Python3Version = v
			case "FRDPSTUN_INSTALLED":
				insp.FrdpStunInstalled = (v == "1")
			case "FRDPSTUN_ACTIVE":
				insp.FrdpStunActive = (v == "1")
			case "FRDPSTUN_PID":
				insp.FrdpStunPID, _ = strconv.Atoi(v)
			case "FRDPSTUN_PORT":
				insp.FrdpStunPort, _ = strconv.Atoi(v)
			case "FRDPSTUN_ALT_PORT":
				insp.FrdpStunAltPort, _ = strconv.Atoi(v)
			case "FRDPTELEM_INSTALLED":
				insp.FrdpTelemetryInstalled = (v == "1")
			case "FRDPTELEM_ACTIVE":
				insp.FrdpTelemetryActive = (v == "1")
			case "FRDPTELEM_PID":
				insp.FrdpTelemetryPID, _ = strconv.Atoi(v)
			case "FRDPTELEM_PORT":
				insp.FrdpTelemetryPort, _ = strconv.Atoi(v)
			}
		}
	}

	insp.ExistingServices = serviceLines
	insp.ListeningPorts, insp.PortConflicts = parseSSPorts(portLines, desiredPort)
	if len(stunPorts) > 0 {
		insp.StunPortConflicts = parseSSUDPConflicts(portLines, stunPorts...)
	}
	if telemetryPort > 0 {
		insp.TelemetryPortConflicts = parseSSTCPConflicts(portLines, telemetryPort)
	}
	return insp, portLines
}

func normalizeArch(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	default:
		return raw
	}
}

func parseSSPorts(lines []string, desiredPort int) (ports []int, conflicts []string) {
	seen := make(map[int]bool)
	for _, line := range lines {
		if strings.HasPrefix(line, "Netid") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		localAddr := fields[4]
		idx := strings.LastIndex(localAddr, ":")
		if idx < 0 || idx+1 >= len(localAddr) {
			continue
		}
		p, err := strconv.Atoi(localAddr[idx+1:])
		if err != nil || p <= 0 {
			continue
		}
		if !seen[p] {
			seen[p] = true
			ports = append(ports, p)
		}
		if desiredPort > 0 && p == desiredPort {
			// Distinguish conflict with other services vs existing frps-rdp.
			conflicts = append(conflicts, fmt.Sprintf("%s %s (%s)", fields[0], localAddr, strings.Join(fields[5:], " ")))
		}
	}
	sort.Ints(ports)
	return ports, conflicts
}

func parseSSUDPConflicts(lines []string, targetPorts ...int) []string {
	targets := make(map[int]bool, len(targetPorts))
	for _, tp := range targetPorts {
		if tp > 0 {
			targets[tp] = true
		}
	}
	if len(targets) == 0 {
		return nil
	}
	var conflicts []string
	for _, line := range lines {
		if strings.HasPrefix(line, "Netid") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		if !strings.HasPrefix(strings.ToLower(fields[0]), "udp") {
			continue
		}
		localAddr := fields[4]
		idx := strings.LastIndex(localAddr, ":")
		if idx < 0 || idx+1 >= len(localAddr) {
			continue
		}
		p, err := strconv.Atoi(localAddr[idx+1:])
		if err != nil || !targets[p] {
			continue
		}
		conflicts = append(conflicts, fmt.Sprintf("%s %s (%s)", fields[0], localAddr, strings.Join(fields[5:], " ")))
	}
	return conflicts
}

func parseSSTCPConflicts(lines []string, targetPorts ...int) []string {
	targets := make(map[int]bool, len(targetPorts))
	for _, tp := range targetPorts {
		if tp > 0 {
			targets[tp] = true
		}
	}
	if len(targets) == 0 {
		return nil
	}
	var conflicts []string
	for _, line := range lines {
		if strings.HasPrefix(line, "Netid") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		if !strings.HasPrefix(strings.ToLower(fields[0]), "tcp") {
			continue
		}
		localAddr := fields[4]
		idx := strings.LastIndex(localAddr, ":")
		if idx < 0 || idx+1 >= len(localAddr) {
			continue
		}
		p, err := strconv.Atoi(localAddr[idx+1:])
		if err != nil || !targets[p] {
			continue
		}
		conflicts = append(conflicts, fmt.Sprintf("%s %s (%s)", fields[0], localAddr, strings.Join(fields[5:], " ")))
	}
	return conflicts
}
