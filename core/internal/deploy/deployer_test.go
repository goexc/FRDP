package deploy

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fatedier/frp/pkg/nathole"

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
		"from typing import Optional",
		"MAGIC_COOKIE = 0x2112A442",
		"ATTR_XOR_MAPPED_ADDRESS = 0x0020",
		"ATTR_OTHER_ADDRESS = 0x802C",
		"ATTR_CHANGED_ADDRESS = 0x0005",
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
		"NoNewPrivileges=true",
		"ProtectSystem=strict",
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

	own := schema.ServerInspection{
		FrdpStunActive:    true,
		FrdpStunPID:       456,
		StunPortConflicts: conflicts,
	}
	if !allStunConflictsOwnedByFrdpStun(own) {
		t.Fatalf("expected UDP conflicts owned by frdp-stun pid=456")
	}

	foreign := schema.ServerInspection{
		FrdpStunActive:    true,
		FrdpStunPID:       45,
		StunPortConflicts: conflicts,
	}
	if allStunConflictsOwnedByFrdpStun(foreign) {
		t.Fatalf("pid=456 must not match frdp-stun pid=45")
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

	// 1. Verify built-in --self-test passes.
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
}
