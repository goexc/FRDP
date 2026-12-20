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
echo "KEY:DISK=$(df -BG / 2>/dev/null | awk 'NR==2 {print $4}')"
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
EXISTING_FRPS=""
for cand in /opt/frp-rdp/frps /usr/local/bin/frps /usr/bin/frps $(command -v frps 2>/dev/null || true); do
  if [ -n "$cand" ] && [ -x "$cand" ]; then
    EXISTING_FRPS="$cand"
    break
  fi
done
echo "KEY:EXISTING_FRPS_PATH=$EXISTING_FRPS"
if [ -n "$EXISTING_FRPS" ]; then
  echo "KEY:EXISTING_FRPS_VER=$("$EXISTING_FRPS" --version 2>/dev/null | head -n1 || true)"
else
  echo "KEY:EXISTING_FRPS_VER="
fi
echo "SECTION:PORTS"
ss -tulpn 2>/dev/null || true
echo "SECTION:SERVICES"
systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null | awk '{print $1}' | grep -iE 'frp|photo|caddy|nginx|mongo|redis|mysql|postgres|docker' || true
echo "SECTION:END"
`

// InspectServer performs a strictly read-only preflight audit of the remote Linux server.
func InspectServer(sess *SSHSession, host string, desiredPort int) (schema.ServerInspection, error) {
	insp := schema.ServerInspection{
		Host:            host,
		HostFingerprint: sess.Fingerprint,
	}

	stdout, stderr, err := sess.RunScript(inspectScript)
	if err != nil {
		return insp, fmt.Errorf("远程巡检脚本执行失败: %w (%s)", err, strings.TrimSpace(stderr))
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
			case "EXISTING_FRPS_PATH":
				insp.ExistingFrpsPath = v
			case "EXISTING_FRPS_VER":
				insp.ExistingFrpsVersion = v
			}
		}
	}

	insp.ExistingServices = serviceLines
	insp.ListeningPorts, insp.PortConflicts = parseSSPorts(portLines, desiredPort)
	return insp, nil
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
