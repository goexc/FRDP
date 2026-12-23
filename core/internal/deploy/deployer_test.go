package deploy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/nathole"
	"github.com/fatedier/frp/server"

	"github.com/frdp/core/internal/schema"
	"github.com/frdp/core/internal/telemetry"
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
		{"v0.72.1", true},
		{"1.0.0", true},
		{"v0.71.9", false},
		{"v0.58.0", false},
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

func TestResolveAndValidateStunPorts(t *testing.T) {
	p1, p2 := ResolveStunPorts(7100, 0, 0)
	if p1 != 7101 || p2 != 7102 {
		t.Fatalf("expected (7101, 7102) for bindPort=7100, got (%d, %d)", p1, p2)
	}
	if err := ValidateStunPorts(7100, p1, p2); err != nil {
		t.Fatalf("expected valid STUN ports, got %v", err)
	}

	// Must automatically skip reserved port 8080.
	p1, p2 = ResolveStunPorts(8079, 0, 0)
	if p1 == 8080 || p2 == 8080 || p1 == p2 || p1 == 8079 || p2 == 8079 {
		t.Fatalf("ResolveStunPorts(8079) failed to skip reserved port: got (%d, %d)", p1, p2)
	}
	if err := ValidateStunPorts(8079, p1, p2); err != nil {
		t.Fatalf("resolved ports for 8079 should be valid, got %v", err)
	}

	// Upper boundary near 65535 should wrap below safely.
	p1, p2 = ResolveStunPorts(65534, 0, 0)
	if err := ValidateStunPorts(65534, p1, p2); err != nil {
		t.Fatalf("resolved ports near 65535 should be valid, got (%d, %d): %v", p1, p2, err)
	}

	// Invalid cases: reserved, equal to bindPort, equal to each other, out of range.
	for _, tc := range []struct {
		bind, s1, s2 int
	}{
		{7100, 7100, 7102},
		{7100, 7101, 7100},
		{7100, 7101, 7101},
		{7100, 8080, 7102},
		{7100, 7101, 3389},
		{7100, 500, 7102},
		{7100, 7101, 70000},
	} {
		if err := ValidateStunPorts(tc.bind, tc.s1, tc.s2); err == nil {
			t.Fatalf("expected ValidateStunPorts(%d, %d, %d) to fail", tc.bind, tc.s1, tc.s2)
		}
	}

	// ShouldDeployStun defaults to true when nil.
	if !ShouldDeployStun(schema.DeployRequest{}) {
		t.Fatalf("expected ShouldDeployStun default true when nil")
	}
	f := false
	if ShouldDeployStun(schema.DeployRequest{DeployStun: &f}) {
		t.Fatalf("expected ShouldDeployStun false when explicitly false")
	}
}

func TestRenderStunScriptAndSystemdUnit(t *testing.T) {
	script := RenderStunScript()
	for _, want := range []string{
		"#!/usr/bin/env python3",
		"from typing import Optional, Set, Tuple",
		"class StunWindowStats:",
		"stun_window",
		"MAGIC_COOKIE = 0x2112A442",
		"ATTR_XOR_MAPPED_ADDRESS = 0x0020",
		"ATTR_OTHER_ADDRESS = 0x802C",
		"ATTR_CHANGED_ADDRESS = 0x0005",
		"class PerIPRateLimiter:",
		"DEFAULT_RATE_PER_SEC = 5.0",
		"DEFAULT_BURST = 20.0",
		"DEFAULT_MAX_IPS = 4096",
		"--self-test",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("missing %q in frdp-stun.py", want)
		}
	}
	if strings.Contains(script, "bytes | None") {
		t.Fatalf("frdp-stun.py must remain compatible with Python < 3.10 (avoid PEP 604 union)")
	}

	unit, err := RenderStunSystemdUnit("/usr/bin/python3", "203.0.113.10", 7101, 7102)
	if err != nil {
		t.Fatalf("RenderStunSystemdUnit failed: %v", err)
	}
	for _, want := range []string{
		"User=frp-rdp",
		"Group=frp-rdp",
		"ExecStart=/usr/bin/python3 -u /opt/frp-rdp/frdp-stun.py --public-ip 203.0.113.10 --port 7101 --alt-port 7102",
		"OOMScoreAdjust=-500",
		"NoNewPrivileges=true",
		"PrivateTmp=true",
		"ProtectSystem=strict",
		"ProtectHome=true",
		"ReadOnlyPaths=/opt/frp-rdp",
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("missing %q in frdp-stun.service:\n%s", want, unit)
		}
	}

	// Reject shell injection in python3Path and invalid IPs/ports.
	if _, err := RenderStunSystemdUnit("/usr/bin/python3; id", "203.0.113.10", 7101, 7102); err == nil {
		t.Fatalf("expected shell metacharacter in python3Path to be rejected")
	}
	if _, err := RenderStunSystemdUnit("/usr/bin/python3", "not-an-ip", 7101, 7102); err == nil {
		t.Fatalf("expected invalid IPv4 to be rejected")
	}
	if _, err := RenderStunSystemdUnit("/usr/bin/python3", "203.0.113.10", 7101, 7101); err == nil {
		t.Fatalf("expected identical STUN ports to be rejected")
	}
}

func TestParseSSUDPConflictsAndStunOwnership(t *testing.T) {
	lines := []string{
		`Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process`,
		`tcp   LISTEN 0      128    0.0.0.0:7101       0.0.0.0:*        users:(("some-tcp-svc",pid=99))`,
		`udp   UNCONN 0      0      0.0.0.0:7101       0.0.0.0:*        users:(("python3",pid=456,fd=4))`,
		`udp   UNCONN 0      0      0.0.0.0:7102       0.0.0.0:*        users:(("python3",pid=456,fd=5))`,
	}
	conflicts := parseSSUDPConflicts(lines, 7101, 7102)
	if len(conflicts) != 2 {
		t.Fatalf("expected 2 UDP conflicts (ignoring tcp:7101), got %v", conflicts)
	}

	// Dedicated frdp-stun PID ownership -> recognized for ForceReplace.
	own := schema.ServerInspection{
		FrdpStunInstalled: true,
		FrdpStunActive:    true,
		FrdpStunPID:       456,
		FrdpStunPort:      7101,
		FrdpStunAltPort:   7102,
		StunPortConflicts: conflicts,
	}
	if !allStunConflictsOwnedByFrdpStun(own) {
		t.Fatalf("expected UDP conflicts owned by frdp-stun pid=456")
	}

	// Substring/prefix PID trap (pid=45 must NEVER match pid=456).
	prefixTrap := schema.ServerInspection{
		FrdpStunActive:    true,
		FrdpStunPID:       45,
		StunPortConflicts: conflicts,
	}
	if allStunConflictsOwnedByFrdpStun(prefixTrap) {
		t.Fatalf("pid=456 must not match frdp-stun pid=45")
	}

	// Mixed own + foreign conflict -> MUST be rejected.
	mixedConflicts := []string{
		`udp 0.0.0.0:7101 (0.0.0.0:* users:(("python3",pid=456,fd=4)))`,
		`udp 0.0.0.0:7102 (0.0.0.0:* users:(("other-app",pid=999,fd=5)))`,
	}
	mixed := schema.ServerInspection{
		FrdpStunActive:    true,
		FrdpStunPID:       456,
		StunPortConflicts: mixedConflicts,
	}
	if allStunConflictsOwnedByFrdpStun(mixed) {
		t.Fatalf("mixed own + foreign UDP conflicts must be rejected")
	}
}

func TestParseInspectOutputDedicatedStun(t *testing.T) {
	stdout := strings.Join([]string{
		"KEY:OS=Ubuntu 22.04 LTS",
		"KEY:KERNEL=6.1.0",
		"KEY:ARCH=x86_64",
		"KEY:MEM=2048,1024",
		"KEY:DISK=20G",
		"KEY:BBR=bbr",
		"KEY:QDISC=fq",
		"KEY:FWTYPE=ufw",
		"KEY:PYTHON3_PATH=/usr/bin/python3",
		"KEY:PYTHON3_VER=Python 3.10.12",
		"KEY:FRDPSTUN_INSTALLED=1",
		"KEY:FRDPSTUN_ACTIVE=1",
		"KEY:FRDPSTUN_PID=789",
		"KEY:FRDPSTUN_PORT=7101",
		"KEY:FRDPSTUN_ALT_PORT=7102",
		"SECTION:PORTS",
		`Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process`,
		`udp   UNCONN 0      0      0.0.0.0:7101       0.0.0.0:*        users:(("python3",pid=789,fd=4))`,
		`udp   UNCONN 0      0      0.0.0.0:7102       0.0.0.0:*        users:(("python3",pid=789,fd=5))`,
		"SECTION:SERVICES",
		"frdp-stun.service",
		"SECTION:END",
	}, "\n")

	insp, _ := parseInspectOutput(stdout, "203.0.113.10", "SHA256:test", 7100, 7101, 7102)
	if !insp.FrdpStunInstalled || !insp.FrdpStunActive || insp.FrdpStunPID != 789 {
		t.Fatalf("unexpected dedicated frdp-stun state: %+v", insp)
	}
	if insp.FrdpStunPort != 7101 || insp.FrdpStunAltPort != 7102 {
		t.Fatalf("unexpected frdp-stun ports: %d/%d", insp.FrdpStunPort, insp.FrdpStunAltPort)
	}
	if !allStunConflictsOwnedByFrdpStun(insp) {
		t.Fatalf("expected inspect UDP conflicts on 7101/7102 to match frdp-stun pid=789")
	}
}

func TestUndeployScriptDedicatedIsolation(t *testing.T) {
	script := RenderUndeployScript(7100, 7101, 7102)
	for _, want := range []string{
		"systemctl disable --now frps-rdp.service",
		"systemctl disable --now frdp-stun.service",
		"rm -f /etc/systemd/system/frps-rdp.service /etc/systemd/system/frdp-stun.service",
		"rm -rf /etc/frp-rdp /opt/frp-rdp",
		"userdel frp-rdp",
		`remove-port="${STUN_PORT}/udp"`,
		`remove-port="${STUN_ALT_PORT}/udp"`,
		"CLEANED_OK",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("undeploy script missing %q:\n%s", want, script)
		}
	}
	for _, forbidden := range []string{
		"relay-stun",
		"/opt/relay-stun",
		"/etc/relay-stun",
		"consumers.d",
	} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("dedicated undeploy script must NOT touch %q:\n%s", forbidden, script)
		}
	}
}

func startLocalTestStunServer(t *testing.T, includeOther bool) (primaryAddr string, altAddr string, stop func()) {
	t.Helper()
	c1, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp1: %v", err)
	}
	c2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		c1.Close()
		t.Fatalf("listen udp2: %v", err)
	}
	p1 := c1.LocalAddr().(*net.UDPAddr).Port
	p2 := c2.LocalAddr().(*net.UDPAddr).Port

	packAttr := func(typ uint16, ip net.IP, port int, xor bool) []byte {
		v4 := ip.To4()
		b := make([]byte, 12)
		binary.BigEndian.PutUint16(b[0:2], typ)
		binary.BigEndian.PutUint16(b[2:4], 8)
		b[4] = 0
		b[5] = 1
		p := uint16(port)
		if xor {
			p ^= 0x2112
		}
		binary.BigEndian.PutUint16(b[6:8], p)
		copy(b[8:12], v4)
		if xor {
			cookie := [4]byte{0x21, 0x12, 0xa4, 0x42}
			for i := 0; i < 4; i++ {
				b[8+i] ^= cookie[i]
			}
		}
		return b
	}

	serve := func(conn *net.UDPConn, otherPort int) {
		buf := make([]byte, 2048)
		for {
			n, raddr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 20 || binary.BigEndian.Uint16(buf[0:2]) != 0x0001 || binary.BigEndian.Uint32(buf[4:8]) != 0x2112a442 {
				continue
			}
			attrs := make([]byte, 0, 48)
			attrs = append(attrs, packAttr(0x0020, raddr.IP, raddr.Port, true)...)
			attrs = append(attrs, packAttr(0x0001, raddr.IP, raddr.Port, false)...)
			if includeOther {
				attrs = append(attrs, packAttr(0x802c, net.IPv4(127, 0, 0, 1), otherPort, false)...)
				attrs = append(attrs, packAttr(0x0005, net.IPv4(127, 0, 0, 1), otherPort, false)...)
			}
			resp := make([]byte, 20+len(attrs))
			binary.BigEndian.PutUint16(resp[0:2], 0x0101)
			binary.BigEndian.PutUint16(resp[2:4], uint16(len(attrs)))
			binary.BigEndian.PutUint32(resp[4:8], 0x2112a442)
			copy(resp[8:20], buf[8:20])
			copy(resp[20:], attrs)
			_, _ = conn.WriteToUDP(resp, raddr)
		}
	}
	go serve(c1, p2)
	go serve(c2, p1)

	return fmt.Sprintf("127.0.0.1:%d", p1), fmt.Sprintf("127.0.0.1:%d", p2), func() {
		_ = c1.Close()
		_ = c2.Close()
	}
}

func TestProbeStunAndFrpNatHoleDiscoverLoopback(t *testing.T) {
	primary, alt, stop := startLocalTestStunServer(t, true)
	defer stop()

	ok, _, mapped, other, errMsg := ProbeStun(primary, 2*time.Second)
	if !ok {
		t.Fatalf("ProbeStun(%s) failed: %s", primary, errMsg)
	}
	if mapped == "" || other != alt {
		t.Fatalf("unexpected ProbeStun result: mapped=%q other=%q wantOther=%q", mapped, other, alt)
	}

	// Verify real FRP v0.72.0 nathole.Discover + ClassifyNATFeature compatibility!
	addrs, _, err := nathole.Discover([]string{primary}, "")
	if err != nil {
		t.Fatalf("FRP nathole.Discover(%s) failed: %v", primary, err)
	}
	if len(addrs) != 2 {
		t.Fatalf("expected 2 addresses from nathole.Discover, got %v", addrs)
	}
	feat, err := nathole.ClassifyNATFeature(addrs, nil)
	if err != nil {
		t.Fatalf("ClassifyNATFeature(%v) failed: %v", addrs, err)
	}
	if feat.NatType != nathole.EasyNAT || feat.Behavior != nathole.BehaviorNoChange {
		t.Fatalf("unexpected NAT classification on loopback: %+v", feat)
	}

	// Server without OTHER-ADDRESS must be flagged by ProbeStun.
	noOtherPrimary, _, stopNoOther := startLocalTestStunServer(t, false)
	defer stopNoOther()
	ok2, _, _, _, errMsg2 := ProbeStun(noOtherPrimary, 2*time.Second)
	if ok2 || !strings.Contains(errMsg2, "OTHER-ADDRESS") {
		t.Fatalf("expected ProbeStun without OTHER-ADDRESS to fail clearly, got ok=%v err=%q", ok2, errMsg2)
	}
}

func TestPythonStunScriptSelfTestAndLiveInterop(t *testing.T) {
	pyBin := ""
	for _, cand := range []string{"python3", "python"} {
		if p, err := exec.LookPath(cand); err == nil {
			out, vErr := exec.Command(p, "--version").CombinedOutput()
			if vErr == nil && strings.Contains(string(out), "Python 3.") {
				pyBin = p
				break
			}
		}
	}
	if pyBin == "" {
		t.Skip("python3 not installed on build host; skipping live Python script execution test")
	}

	scriptPath := filepath.Join(t.TempDir(), "frdp-stun.py")
	if err := os.WriteFile(scriptPath, []byte(RenderStunScript()), 0o700); err != nil {
		t.Fatalf("write script: %v", err)
	}

	// 1. Verify built-in --self-test passes (packet codec, malformed drop, and token-bucket rate limiter).
	out, err := exec.Command(pyBin, scriptPath, "--self-test", "--public-ip", "127.0.0.1", "--port", "7101", "--alt-port", "7102").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "SELF_TEST_OK") {
		t.Fatalf("frdp-stun.py --self-test failed: err=%v out=%s", err, string(out))
	}

	// 2. Pick two free local UDP ports, launch actual frdp-stun.py, and verify real FRP nathole.Discover against it!
	pickFreeUDP := func() int {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("pickFreeUDP: %v", err)
		}
		port := c.LocalAddr().(*net.UDPAddr).Port
		_ = c.Close()
		return port
	}
	p1 := pickFreeUDP()
	p2 := pickFreeUDP()
	if p1 == p2 {
		p2 = pickFreeUDP()
	}

	cmd := exec.Command(pyBin, "-u", scriptPath, "--listen", "127.0.0.1", "--public-ip", "127.0.0.1", "--port", strconv.Itoa(p1), "--alt-port", strconv.Itoa(p2))
	if err := cmd.Start(); err != nil {
		t.Fatalf("start frdp-stun.py: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	primary := fmt.Sprintf("127.0.0.1:%d", p1)
	alt := fmt.Sprintf("127.0.0.1:%d", p2)

	// Wait up to 2s for python process to bind UDP sockets.
	var lastErr string
	ready := false
	for i := 0; i < 20; i++ {
		ok, _, _, other, errMsg := ProbeStun(primary, 300*time.Millisecond)
		if ok && other == alt {
			ready = true
			break
		}
		lastErr = errMsg
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("live frdp-stun.py did not respond properly to ProbeStun: %s", lastErr)
	}

	addrs, _, err := nathole.Discover([]string{primary}, "")
	if err != nil {
		t.Fatalf("FRP nathole.Discover against live frdp-stun.py failed: %v", err)
	}
	if len(addrs) != 2 {
		t.Fatalf("expected 2 addresses from live frdp-stun.py, got %v", addrs)
	}

	// 3. Verify live per-IP UDP burst/rate limiting drops excess rapid requests.
	rp1 := pickFreeUDP()
	rp2 := pickFreeUDP()
	if rp1 == rp2 {
		rp2 = pickFreeUDP()
	}
	rlCmd := exec.Command(pyBin, "-u", scriptPath, "--listen", "127.0.0.1", "--public-ip", "127.0.0.1", "--port", strconv.Itoa(rp1), "--alt-port", strconv.Itoa(rp2), "--rate", "0.5", "--burst", "3")
	if err := rlCmd.Start(); err != nil {
		t.Fatalf("start rate-limited frdp-stun.py: %v", err)
	}
	defer func() {
		_ = rlCmd.Process.Kill()
		_, _ = rlCmd.Process.Wait()
	}()

	rAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: rp1}
	probeConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp for rate test: %v", err)
	}
	defer probeConn.Close()

	reqPkt := make([]byte, 20)
	binary.BigEndian.PutUint16(reqPkt[0:2], 0x0001)
	binary.BigEndian.PutUint16(reqPkt[2:4], 0)
	binary.BigEndian.PutUint32(reqPkt[4:8], 0x2112a442)

	// Wait for rate-limited server socket to come up using one packet (consumes 1 of 3 burst tokens).
	buf := make([]byte, 512)
	started := false
	for i := 0; i < 20; i++ {
		reqPkt[19] = byte(i)
		_, _ = probeConn.WriteToUDP(reqPkt, rAddr)
		_ = probeConn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if n, _, rerr := probeConn.ReadFromUDP(buf); rerr == nil && n == 68 {
			started = true
			break
		}
	}
	if !started {
		t.Fatalf("rate-limited frdp-stun.py did not start responding")
	}

	// Send 6 rapid requests immediately: at most 2 more should pass (total 3 burst), remainder must be dropped.
	replies := 0
	for i := 0; i < 6; i++ {
		reqPkt[18] = byte(i + 1)
		_, _ = probeConn.WriteToUDP(reqPkt, rAddr)
	}
	for {
		_ = probeConn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		n, _, rerr := probeConn.ReadFromUDP(buf)
		if rerr != nil {
			break
		}
		if n == 68 {
			replies++
		}
	}
	if replies > 3 {
		t.Fatalf("expected live rate limiter (burst=3) to drop excess packets, got %d extra replies", replies)
	}
}

func TestRelayTLSCertBundleAndWireV2VersionCheck(t *testing.T) {
	caPEM, srvPEM, srvKeyPEM, fp, err := GenerateRelayTLSBundle("relay.example.com", "203.0.113.10")
	if err != nil {
		t.Fatalf("GenerateRelayTLSBundle failed: %v", err)
	}
	if !strings.Contains(caPEM, "BEGIN CERTIFICATE") || !strings.Contains(srvPEM, "BEGIN CERTIFICATE") || !strings.Contains(srvKeyPEM, "BEGIN PRIVATE KEY") {
		t.Fatalf("unexpected PEM bundle format")
	}
	if !strings.HasPrefix(fp, "SHA256:") || fp != CertSHA256Fingerprint(caPEM) {
		t.Fatalf("fingerprint mismatch: got %q want %q", fp, CertSHA256Fingerprint(caPEM))
	}
	if !ValidateRelayCertBundleForHost(caPEM, srvPEM, "relay.example.com", "203.0.113.10") {
		t.Fatalf("expected cert bundle valid for relay.example.com")
	}
	if !ValidateRelayCertBundleForHost(caPEM, srvPEM, "203.0.113.10", "") {
		t.Fatalf("expected cert bundle valid for public IP SAN 203.0.113.10")
	}
	if ValidateRelayCertBundleForHost(caPEM, srvPEM, "evil.example.net", "") {
		t.Fatalf("expected cert bundle to fail validation for unrelated hostname")
	}

	tomlTLS := RenderFrpsTomlWithTLS(7100, "tok", RemoteServerCertFile, RemoteServerKeyFile)
	for _, want := range []string{
		`transport.tls.force = true`,
		`transport.tls.certFile = "/etc/frp-rdp/server.crt"`,
		`transport.tls.keyFile = "/etc/frp-rdp/server.key"`,
	} {
		if !strings.Contains(tomlTLS, want) {
			t.Fatalf("missing %q in RenderFrpsTomlWithTLS:\n%s", want, tomlTLS)
		}
	}

	if !IsWireV2CompatibleFrpsVersion("0.72.0") || !IsWireV2CompatibleFrpsVersion("v1.0.0") {
		t.Fatalf("expected >=0.72.0 compatible with Wire v2")
	}
	if IsWireV2CompatibleFrpsVersion("0.71.9") || IsWireV2CompatibleFrpsVersion("0.65.0") {
		t.Fatalf("expected <0.72.0 incompatible with Wire v2")
	}
}

func TestParallelProbeRelayWithPinnedTLSAndSTUN(t *testing.T) {
	caPEM, srvPEM, srvKeyPEM, _, err := GenerateRelayTLSBundle("127.0.0.1", "127.0.0.1")
	if err != nil {
		t.Fatalf("GenerateRelayTLSBundle: %v", err)
	}
	wrongCA, _, _, _, err := GenerateRelayTLSBundle("127.0.0.1", "127.0.0.1")
	if err != nil {
		t.Fatalf("GenerateRelayTLSBundle wrongCA: %v", err)
	}

	dir := t.TempDir()
	certFile := filepath.Join(dir, "server.crt")
	keyFile := filepath.Join(dir, "server.key")
	if err := os.WriteFile(certFile, []byte(srvPEM), 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyFile, []byte(srvKeyPEM), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pick port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	token := "probe-parallel-token-0123456789"
	srvCfg := &v1.ServerConfig{
		BindAddr:     "127.0.0.1",
		BindPort:     port,
		QUICBindPort: port,
		Auth: v1.AuthServerConfig{
			Method: v1.AuthMethodToken,
			Token:  token,
		},
		Transport: v1.ServerTransportConfig{
			TLS: v1.TLSServerConfig{
				Force: true,
				TLSConfig: v1.TLSConfig{
					CertFile: certFile,
					KeyFile:  keyFile,
				},
			},
		},
		Log: v1.LogConfig{
			To:    "console",
			Level: "error",
		},
	}
	if err := srvCfg.Complete(); err != nil {
		t.Fatalf("srvCfg.Complete: %v", err)
	}
	frpsSvc, err := server.NewService(srvCfg)
	if err != nil {
		t.Fatalf("server.NewService: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go frpsSvc.Run(ctx)
	defer frpsSvc.Close()
	time.Sleep(250 * time.Millisecond)

	stunPrimary, _, stopStun := startLocalTestStunServer(t, true)
	defer stopStun()

	res := ProbeRelay(schema.ProbeRequest{
		ServerAddr:   "127.0.0.1",
		ServerPort:   port,
		AuthToken:    token,
		WireProtocol: "v2",
		TlsCaCertPem: caPEM,
		StunServer:   stunPrimary,
		TimeoutSec:   4,
	})
	if !res.TCPOK || !res.QUICOK || !res.StunOK || res.WireProtocol != "v2" || !res.TlsVerified {
		t.Fatalf("expected parallel ProbeRelay TCP+QUIC+STUN+Wire v2+TLS verified to pass, got %+v", res)
	}

	badRes := ProbeRelay(schema.ProbeRequest{
		ServerAddr:   "127.0.0.1",
		ServerPort:   port,
		AuthToken:    token,
		WireProtocol: "v2",
		TlsCaCertPem: wrongCA,
		TimeoutSec:   3,
	})
	if badRes.TCPOK || badRes.QUICOK {
		t.Fatalf("expected ProbeRelay with mismatched pinned CA to fail both TCP and QUIC, got %+v", badRes)
	}

	noCARes := ProbeRelay(schema.ProbeRequest{
		ServerAddr:   "127.0.0.1",
		ServerPort:   port,
		AuthToken:    token,
		WireProtocol: "v2",
		TlsCaCertPem: "",
		TimeoutSec:   2,
	})
	if noCARes.TCPOK || noCARes.QUICOK || noCARes.TlsVerified || !strings.Contains(noCARes.Summary, "TLS CA") {
		t.Fatalf("expected ProbeRelay without CA to fail cleanly with TLS CA error, got %+v", noCARes)
	}
}

func TestResolveValidateAndRenderTelemetryService(t *testing.T) {
	if ShouldDeployTelemetry(schema.DeployRequest{}) {
		t.Fatalf("ShouldDeployTelemetry must default to false when nil")
	}
	yes := true
	if !ShouldDeployTelemetry(schema.DeployRequest{DeployTelemetry: &yes}) {
		t.Fatalf("ShouldDeployTelemetry must be true when explicitly enabled")
	}
	if got := NormalizeFrpsLogLevel("", true); got != "debug" {
		t.Fatalf("expected debug default when telemetry enabled, got %q", got)
	}
	if got := NormalizeFrpsLogLevel("", false); got != "info" {
		t.Fatalf("expected info default when telemetry disabled, got %q", got)
	}
	if got := NormalizeFrpsLogLevel("info", true); got != "info" {
		t.Fatalf("explicit info must be respected, got %q", got)
	}

	tp := ResolveTelemetryPort(7100, 7101, 7102, 0)
	if tp != 7103 {
		t.Fatalf("expected default telemetry port 7103, got %d", tp)
	}
	if err := ValidateTelemetryPort(7100, 7101, 7102, tp); err != nil {
		t.Fatalf("expected valid telemetry port 7103, got %v", err)
	}
	for _, bad := range []int{7100, 7101, 7102, 8080, 443, 3389, 80, 70000} {
		if err := ValidateTelemetryPort(7100, 7101, 7102, bad); err == nil {
			t.Fatalf("expected telemetry port %d to be rejected", bad)
		}
	}

	tomlDebug := RenderFrpsTomlWithOptions(7100, "tok", RemoteServerCertFile, RemoteServerKeyFile, "debug")
	if !strings.Contains(tomlDebug, `log.level = "debug"`) {
		t.Fatalf("expected log.level = debug in frps.toml:\n%s", tomlDebug)
	}

	script := RenderTelemetryScript()
	if strings.Contains(script, "bytes | None") || strings.Contains(script, "str | None") {
		t.Fatalf("frdp-telemetry.py must stay compatible with Python 3.8+")
	}
	for _, want := range []string{"/v1/ingest", "X-FRDP-Signature", "X-FRDP-Timestamp", "write-only endpoint", "--self-test"} {
		if !strings.Contains(script, want) {
			t.Fatalf("frdp-telemetry.py missing %q", want)
		}
	}

	unit, err := RenderTelemetrySystemdUnit("/usr/bin/python3", 7103)
	if err != nil {
		t.Fatalf("RenderTelemetrySystemdUnit failed: %v", err)
	}
	for _, want := range []string{
		"User=frp-rdp",
		"StateDirectory=frp-rdp",
		"ProtectSystem=strict",
		"ReadOnlyPaths=/etc/frp-rdp /opt/frp-rdp",
		"TasksMax=64",
		"MemoryMax=128M",
		"OOMScoreAdjust=100",
		"--port 7103",
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("frdp-telemetry.service missing %q:\n%s", want, unit)
		}
	}

	// Verify Sprint 1 security helpers (HTTPS-only download URL, pinned official frps SHA-256, python3 path allowlist).
	if _, err := validateDownloadURL("http://example.com/frp.tar.gz"); err == nil {
		t.Fatalf("validateDownloadURL must reject plain http:// URLs")
	}
	if _, err := validateDownloadURL("https://example.com/frp.tar.gz"); err != nil {
		t.Fatalf("validateDownloadURL should accept https:// URL: %v", err)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		d := DefaultReleaseSHA256("0.72.0", arch)
		if !reHex64.MatchString(d) {
			t.Fatalf("expected pinned 64-hex SHA-256 for 0.72.0/%s, got %q", arch, d)
		}
	}
	for _, goodPy := range []string{"/usr/bin/python3", "/usr/local/bin/python3.11"} {
		if _, err := ValidateRemotePython3Path(goodPy); err != nil {
			t.Fatalf("expected valid python3 path %q, got %v", goodPy, err)
		}
	}
	for _, badPy := range []string{"/usr/bin/python3;id", "/usr/bin/python3|sh", "/usr/bin/../bin/python3", "/usr/bin/python3%n", "python3"} {
		if _, err := ValidateRemotePython3Path(badPy); err == nil {
			t.Fatalf("expected unsafe python3 path %q to be rejected", badPy)
		}
	}
	stunUnit, err := RenderStunSystemdUnit("/usr/bin/python3", "203.0.113.10", 7101, 7102)
	if err != nil {
		t.Fatalf("RenderStunSystemdUnit failed: %v", err)
	}
	for _, want := range []string{"TasksMax=16", "MemoryMax=64M"} {
		if !strings.Contains(stunUnit, want) {
			t.Fatalf("frdp-stun.service missing %q:\n%s", want, stunUnit)
		}
	}

	// Verify Sprint 2 cert keypair + SAN reuse validation and POSIX inspect/undeploy guards.
	ca1, srv1, key1, _, err := GenerateRelayTLSBundle("relay.example.com", "203.0.113.10")
	if err != nil {
		t.Fatalf("GenerateRelayTLSBundle: %v", err)
	}
	_, _, key2, _, _ := GenerateRelayTLSBundle("relay.example.com", "203.0.113.10")
	if !ValidateRelayCertBundleWithKey(ca1, srv1, key1, "relay.example.com", "203.0.113.10") {
		t.Fatalf("expected matching cert+key+SANs to validate")
	}
	if ValidateRelayCertBundleWithKey(ca1, srv1, key2, "relay.example.com", "203.0.113.10") {
		t.Fatalf("expected mismatched server key to be rejected")
	}
	if ValidateRelayCertBundleWithKey(ca1, srv1, key1, "relay.example.com", "198.51.100.99") {
		t.Fatalf("expected changed publicIP missing from SAN to be rejected")
	}
	if !strings.Contains(inspectScript, "df -P -k /") || !strings.Contains(inspectScript, "CMINOR") {
		t.Fatalf("inspectScript missing POSIX df or version-aware frps candidate search")
	}
	undeployCheck := RenderUndeployScript(7100, 7101, 7102, 7103)
	for _, want := range []string{`id -u`, "groupdel frp-rdp", "FRPS_HAD_ASSETS"} {
		if !strings.Contains(undeployCheck, want) {
			t.Fatalf("RenderUndeployScript missing %q", want)
		}
	}

	// Verify undeploy cleans telemetry unit/state/firewall rule too.
	undeploy := RenderUndeployScript(7100, 7101, 7102, 7103)
	for _, want := range []string{
		"systemctl disable --now frdp-telemetry.service",
		"rm -rf /var/lib/frp-rdp",
		`remove-port="${TELEM_PORT}/tcp"`,
	} {
		if !strings.Contains(undeploy, want) {
			t.Fatalf("undeploy missing %q:\n%s", want, undeploy)
		}
	}
}

func TestPythonTelemetryScriptSelfTestAndLiveIngest(t *testing.T) {
	pyBin := ""
	for _, cand := range []string{"python3", "python"} {
		if p, err := exec.LookPath(cand); err == nil {
			out, vErr := exec.Command(p, "--version").CombinedOutput()
			if vErr == nil && strings.Contains(string(out), "Python 3.") {
				pyBin = p
				break
			}
		}
	}
	if pyBin == "" {
		t.Skip("python3 not installed on build host; skipping live telemetry python test")
	}

	tmp := t.TempDir()
	scriptPath := filepath.Join(tmp, "frdp-telemetry.py")
	if err := os.WriteFile(scriptPath, []byte(RenderTelemetryScript()), 0o700); err != nil {
		t.Fatalf("write script: %v", err)
	}

	// 1. Run built-in --self-test.
	out, err := exec.Command(pyBin, scriptPath, "--self-test").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "SELF_TEST_OK") {
		t.Fatalf("frdp-telemetry.py --self-test failed: err=%v out=%s", err, string(out))
	}

	// 2. Launch live HTTPS frdp-telemetry.py with generated ECDSA cert + frps.toml token.
	caPEM, srvPEM, srvKeyPEM, _, err := GenerateRelayTLSBundle("127.0.0.1", "127.0.0.1")
	if err != nil {
		t.Fatalf("GenerateRelayTLSBundle: %v", err)
	}
	wrongCA, _, _, _, _ := GenerateRelayTLSBundle("127.0.0.1", "127.0.0.1")

	certPath := filepath.Join(tmp, "server.crt")
	keyPath := filepath.Join(tmp, "server.key")
	tomlPath := filepath.Join(tmp, "frps.toml")
	dataDir := filepath.Join(tmp, "data")
	token := "live-telemetry-test-token-0123456789abcdef"

	_ = os.WriteFile(certPath, []byte(srvPEM), 0o644)
	_ = os.WriteFile(keyPath, []byte(srvKeyPEM), 0o600)
	_ = os.WriteFile(tomlPath, []byte(RenderFrpsTomlWithOptions(7100, token, certPath, keyPath, "debug")), 0o600)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pick port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	cmd := exec.Command(pyBin, "-u", scriptPath,
		"--listen", "127.0.0.1",
		"--port", strconv.Itoa(port),
		"--cert", certPath,
		"--key", keyPath,
		"--frps-config", tomlPath,
		"--data-dir", dataDir,
		"--max-total-mb", "2",
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start frdp-telemetry.py: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	// Wait until live HTTPS endpoint responds to signed probe.
	ready := false
	var lastErr string
	for i := 0; i < 30; i++ {
		ok, _, errMsg := telemetry.ProbeIngestEndpoint(context.Background(), "127.0.0.1", port, token, caPEM, 500*time.Millisecond)
		if ok {
			ready = true
			break
		}
		lastErr = errMsg
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("live frdp-telemetry.py did not become ready: %s", lastErr)
	}

	// Slow-TLS-stall DoS regression check (P0-5): open raw TCP sockets that NEVER send a TLS ClientHello
	// and verify a legitimate HTTPS probe still succeeds immediately without head-of-line blocking.
	var stallConns []net.Conn
	for i := 0; i < 3; i++ {
		c, dialErr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		if dialErr != nil {
			t.Fatalf("open stall socket %d: %v", i, dialErr)
		}
		stallConns = append(stallConns, c)
	}
	defer func() {
		for _, c := range stallConns {
			_ = c.Close()
		}
	}()
	okDuringStall, _, stallErr := telemetry.ProbeIngestEndpoint(context.Background(), "127.0.0.1", port, token, caPEM, 1500*time.Millisecond)
	if !okDuringStall {
		t.Fatalf("TLS stall DoS regression! Legitimate HTTPS request blocked by idle TCP sockets: %s", stallErr)
	}

	// Wrong pinned CA must fail.
	if okWrong, _, _ := telemetry.ProbeIngestEndpoint(context.Background(), "127.0.0.1", port, token, wrongCA, time.Second); okWrong {
		t.Fatalf("expected wrong CA to be rejected")
	}

	// Wrong token must be rejected with 401.
	if okBadTok, _, _ := telemetry.ProbeIngestEndpoint(context.Background(), "127.0.0.1", port, "wrong-token-value", caPEM, time.Second); okBadTok {
		t.Fatalf("expected wrong token to be rejected")
	}

	// Write-only check: GET /v1/ingest MUST return 405.
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(caPEM))
	hc := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12},
		},
	}
	getResp, err := hc.Get(fmt.Sprintf("https://127.0.0.1:%d/v1/ingest", port))
	if err != nil {
		t.Fatalf("GET check failed: %v", err)
	}
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected GET /v1/ingest to return 405 write-only, got %d", getResp.StatusCode)
	}

	// Real Go telemetry.Recorder Flush -> persisted JSONL on disk with serverReceivedAt and ZERO token leak!
	rec := telemetry.NewRecorder(telemetry.Config{
		Role:          "visitor",
		NodeID:        "win-dev-01",
		AppVersion:    "2.1.0",
		SessionID:     "s-live-1",
		FilePath:      filepath.Join(tmp, "local-vis.jsonl"),
		UploadEnabled: true,
		RelayAddr:     "127.0.0.1",
		TelemetryPort: port,
		AuthToken:     token,
		TlsCaCertPem:  caPEM,
		Secrets:       []string{token},
	})
	rec.SetRunID("run-live-42")
	rec.SetSID("sid-live-99")
	rec.Record(telemetry.Event{
		Event:  "data_path",
		Path:   "stcp",
		Stage:  "fallback_stcp",
		Reason: "xtcp_fallback_timeout",
		Error:  "secret leak guard " + token,
	})
	if err := rec.Flush(context.Background()); err != nil {
		t.Fatalf("Recorder.Flush to live frdp-telemetry.py failed: %v", err)
	}
	rec.Close(time.Second)

	files, err := filepath.Glob(filepath.Join(dataDir, "visitor-win-dev-01-*.jsonl"))
	if err != nil || len(files) != 1 {
		t.Fatalf("expected 1 persisted server telemetry file, got %v (err=%v)", files, err)
	}
	saved, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatalf("read saved file: %v", err)
	}
	savedStr := string(saved)
	if !strings.Contains(savedStr, `"sid":"sid-live-99"`) || !strings.Contains(savedStr, `"serverReceivedAt"`) {
		t.Fatalf("expected enriched jsonl content, got:\n%s", savedStr)
	}
	if strings.Contains(savedStr, token) {
		t.Fatalf("token leaked into server telemetry file!")
	}
}
