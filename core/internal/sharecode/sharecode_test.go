package sharecode

import (
	"errors"
	"strings"
	"testing"

	"github.com/frdp/core/internal/schema"
)

func sampleHost() schema.HostConnectionInfo {
	return schema.HostConnectionInfo{
		ID:                "host-01",
		Name:              "办公室工作站",
		HostName:          "WIN-DEV-01",
		RelayAddr:         "203.0.113.10",
		RelayPort:         7100,
		AuthToken:         "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Protocol:          "quic",
		StunServer:        "stun.miwifi.com:3478",
		XtcpProxyName:     "frdp-win-dev-01-xtcp",
		StcpProxyName:     "frdp-win-dev-01-stcp",
		SecretKey:         "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
		RdpUsername:       "Administrator",
		RdpPort:           3389,
		KeepTunnelOpen:    true,
		FallbackTimeoutMs: 2500,
		PreferredPreset:   "p2p_hq",
	}
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	host := sampleHost()
	code, err := Encode(host, "StrongPass!2026")
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	if !strings.HasPrefix(code, CodePrefix) {
		t.Fatalf("unexpected prefix: %s", code)
	}
	// Ensure no plaintext secrets leak into the encoded string.
	if strings.Contains(code, host.AuthToken) || strings.Contains(code, host.SecretKey) || strings.Contains(code, host.RelayAddr) {
		t.Fatalf("plaintext leaked into share code")
	}

	bundle, err := Decode(code, "StrongPass!2026")
	if err != nil {
		t.Fatalf("Decode failed: %v", err)
	}
	if bundle.Host.RelayAddr != host.RelayAddr ||
		bundle.Host.AuthToken != host.AuthToken ||
		bundle.Host.SecretKey != host.SecretKey ||
		bundle.Host.XtcpProxyName != host.XtcpProxyName ||
		bundle.Host.StcpProxyName != host.StcpProxyName ||
		bundle.Host.Name != host.Name {
		t.Fatalf("decoded mismatch: got %+v, want %+v", bundle.Host, host)
	}
}

func TestDecodeWrongPassphrase(t *testing.T) {
	code, err := Encode(sampleHost(), "CorrectPass")
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	_, err = Decode(code, "WrongPass")
	if !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed, got: %v", err)
	}
}

func TestDecodeTamperedCode(t *testing.T) {
	code, err := Encode(sampleHost(), "CorrectPass")
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	// Flip the last character
	b := []byte(code)
	if b[len(b)-1] == 'A' {
		b[len(b)-1] = 'B'
	} else {
		b[len(b)-1] = 'A'
	}
	_, err = Decode(string(b), "CorrectPass")
	if err == nil {
		t.Fatalf("expected tamper failure, got nil")
	}
}
