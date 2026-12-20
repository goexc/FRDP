package deploy

import (
	"strings"
	"testing"

	"github.com/frdp/core/internal/schema"
)

func TestRenderFrpsTomlAndSystemd(t *testing.T) {
	toml := RenderFrpsToml(7100, "abc123token")
	for _, want := range []string{
		`bindAddr = "0.0.0.0"`,
		`bindPort = 7100`,
		`quicBindPort = 7100`,
		`auth.method = "token"`,
		`auth.token = "abc123token"`,
		`transport.tls.force = true`,
	} {
		if !strings.Contains(toml, want) {
			t.Fatalf("missing %q in frps.toml:\n%s", want, toml)
		}
	}

	unit := RenderSystemdUnit()
	for _, want := range []string{
		"User=frp-rdp",
		"ExecStart=/opt/frp-rdp/frps -c /etc/frp-rdp/frps.toml",
		"OOMScoreAdjust=-500",
		"ProtectSystem=strict",
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("missing %q in systemd unit:\n%s", want, unit)
		}
	}
}

func TestParseSSPortsAndConflicts(t *testing.T) {
	lines := []string{
		`Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process`,
		`tcp   LISTEN 0      128    0.0.0.0:22         0.0.0.0:*        users:(("sshd",pid=1))`,
		`tcp   LISTEN 0      2048   *:443              *:*              users:(("caddy",pid=2))`,
		`udp   UNCONN 0      0      *:7100             *:*              users:(("frps",pid=3))`,
	}
	ports, conflicts := parseSSPorts(lines, 7100)
	if len(ports) != 3 || ports[0] != 22 || ports[1] != 443 || ports[2] != 7100 {
		t.Fatalf("unexpected ports: %v", ports)
	}
	if len(conflicts) != 1 {
		t.Fatalf("expected 1 conflict on 7100, got %v", conflicts)
	}

	_, noConflicts := parseSSPorts(lines, 7200)
	if len(noConflicts) != 0 {
		t.Fatalf("expected 0 conflicts on 7200, got %v", noConflicts)
	}
}

func TestFrpsVersionCompatibilityAndURL(t *testing.T) {
	cases := []struct {
		ver  string
		want bool
	}{
		{"0.72.0", true},
		{"v0.58.0", true},
		{"1.0.0", true},
		{"0.57.9", false},
		{"0.51.3", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := IsCompatibleFrpsVersion(tc.ver); got != tc.want {
			t.Fatalf("IsCompatibleFrpsVersion(%q) = %v, want %v", tc.ver, got, tc.want)
		}
	}

	url := DefaultReleaseURL("0.72.0", "amd64")
	wantURL := "https://github.com/fatedier/frp/releases/download/v0.72.0/frp_0.72.0_linux_amd64.tar.gz"
	if url != wantURL {
		t.Fatalf("DefaultReleaseURL mismatch: got %q, want %q", url, wantURL)
	}

	if _, err := validateDownloadURL("https://mirror.example.com/frp.tar.gz"); err != nil {
		t.Fatalf("valid https URL rejected: %v", err)
	}
	if _, err := validateDownloadURL("file:///etc/passwd"); err == nil {
		t.Fatalf("file:// URL should be rejected")
	}
}

func TestValidateBindPortAndConflictOwnership(t *testing.T) {
	if err := ValidateBindPort(7100); err != nil {
		t.Fatalf("expected port 7100 valid, got %v", err)
	}
	for _, bad := range []int{0, 22, 80, 443, 1443, 3389, 8080, 8443, 8444, 70000} {
		if err := ValidateBindPort(bad); err == nil {
			t.Fatalf("expected reserved/invalid port %d to be rejected", bad)
		}
	}

	// Conflict owned strictly by active frps-rdp PID -> safe to ForceReplace.
	own := schema.ServerInspection{
		FrpsRdpActive: true,
		FrpsRdpPID:    123,
		PortConflicts: []string{
			`tcp 0.0.0.0:7100 (0.0.0.0:* users:(("frps",pid=123,fd=7)))`,
			`udp *:7100 (*:* users:(("frps",pid=123,fd=8)))`,
		},
	}
	if !allConflictsOwnedByFrpsRdp(own) {
		t.Fatalf("expected conflicts owned by frps-rdp pid=123 to be recognized")
	}

	// Substring PID trap (pid=1234 != pid=123) -> MUST NOT bypass conflict check.
	subTrap := schema.ServerInspection{
		FrpsRdpActive: true,
		FrpsRdpPID:    123,
		PortConflicts: []string{
			`tcp 0.0.0.0:7100 (0.0.0.0:* users:(("frps-prod",pid=1234,fd=7)))`,
		},
	}
	if allConflictsOwnedByFrpsRdp(subTrap) {
		t.Fatalf("pid=1234 must not match frps-rdp pid=123")
	}

	// Foreign service on desired port while frps-rdp is active elsewhere -> MUST NOT bypass.
	foreign := schema.ServerInspection{
		FrpsRdpActive: true,
		FrpsRdpPID:    123,
		PortConflicts: []string{
			`tcp 0.0.0.0:9000 (0.0.0.0:* users:(("caddy",pid=555,fd=9)))`,
		},
	}
	if allConflictsOwnedByFrpsRdp(foreign) {
		t.Fatalf("foreign service conflict must not be considered owned by frps-rdp")
	}
}
