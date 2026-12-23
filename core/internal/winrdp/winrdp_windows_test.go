//go:build windows

package winrdp

import (
	"net"
	"strings"
	"testing"
)

func TestParseNetAccountsLockoutBilingual(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want int
	}{
		{"EnglishNumber", "Force user logoff how long after time expires?:       Never\nLockout threshold:                                    5\n", 5},
		{"EnglishNever", "Lockout threshold: Never\n", 0},
		{"ChineseNumber", "锁定阈值: 10\n", 10},
		{"ChineseFullWidthColonNever", "锁定阈值： 从不\n", 0},
		{"MissingLine", "Minimum password age (days): 0\n", -1},
	}
	for _, tc := range cases {
		if got := parseNetAccountsLockout([]byte(tc.raw)); got != tc.want {
			t.Fatalf("%s: parseNetAccountsLockout = %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestVirtualTunAdapterAndIPv4Classification(t *testing.T) {
	for _, name := range []string{"Meta", "Clash Meta", "mihomo-tun", "Wintun Userspace Tunnel", "sing-box", "flclash", "v2rayN"} {
		if !isVirtualTunInterfaceName(name) {
			t.Fatalf("expected %q to be detected as virtual TUN adapter", name)
		}
	}
	for _, name := range []string{"Ethernet", "WLAN", "以太网", "vEthernet (Default Switch)"} {
		if isVirtualTunInterfaceName(name) {
			t.Fatalf("did not expect %q to be flagged as virtual TUN adapter", name)
		}
	}

	ipCases := []struct {
		ip       string
		wantTun  bool
		wantFake bool
	}{
		{"198.18.0.1", true, true},
		{"198.19.12.34", true, true},
		{"172.19.0.1", true, false},
		{"192.168.1.50", false, false},
		{"10.0.0.12", false, false},
	}
	for _, tc := range ipCases {
		gotTun, gotFake := classifyInterfaceIPv4(net.ParseIP(tc.ip))
		if gotTun != tc.wantTun || gotFake != tc.wantFake {
			t.Fatalf("classifyInterfaceIPv4(%s) = (%v,%v), want (%v,%v)", tc.ip, gotTun, gotFake, tc.wantTun, tc.wantFake)
		}
	}
}

func TestInspectAndReadOnlyServiceQuery(t *testing.T) {
	port := QueryRDPPort()
	if port < 1 || port > 65535 {
		t.Fatalf("QueryRDPPort returned out-of-range port: %d", port)
	}
	if isServiceRunning("FRDP_NonExistent_Service_XYZ_999") {
		t.Fatalf("non-existent service must report false")
	}

	st := Inspect()
	if strings.TrimSpace(st.MachineName) == "" {
		t.Fatalf("Inspect() returned empty MachineName")
	}
	if st.LockoutThreshold < -1 {
		t.Fatalf("unexpected LockoutThreshold: %d", st.LockoutThreshold)
	}
	for _, ipEntry := range st.LocalIPs {
		if strings.HasPrefix(ipEntry, "198.18.") || strings.HasPrefix(ipEntry, "198.19.") {
			t.Fatalf("fake TUN IP leaked into LocalIPs: %q", ipEntry)
		}
	}
}
