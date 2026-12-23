package main

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/frdp/core/internal/deploy"
	"github.com/frdp/core/internal/schema"
)

func withMockStdin(t *testing.T, input []byte, fn func()) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	orig := os.Stdin
	os.Stdin = r
	defer func() {
		os.Stdin = orig
		_ = r.Close()
	}()
	if _, err := w.Write(input); err != nil {
		_ = w.Close()
		t.Fatalf("pipe write: %v", err)
	}
	_ = w.Close()
	fn()
}

func TestEngineVersionFormat(t *testing.T) {
	re := regexp.MustCompile(`^\d+\.\d+\.\d+$`)
	if !re.MatchString(EngineVersion) {
		t.Fatalf("EngineVersion %q does not match MAJOR.MINOR.PATCH", EngineVersion)
	}
}

func TestReadStdinJSONStripsBOMAndRejectsInvalid(t *testing.T) {
	type sample struct {
		Name string `json:"name"`
		Port int    `json:"port"`
	}

	bomPayload := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`  {"name":"office","port":7100}  `)...)
	withMockStdin(t, bomPayload, func() {
		var dst sample
		if err := readStdinJSON(&dst); err != nil {
			t.Fatalf("readStdinJSON with BOM failed: %v", err)
		}
		if dst.Name != "office" || dst.Port != 7100 {
			t.Fatalf("unexpected decoded sample: %+v", dst)
		}
	})

	withMockStdin(t, []byte("   \n\t  "), func() {
		var dst sample
		if err := readStdinJSON(&dst); err == nil {
			t.Fatalf("expected error on empty stdin")
		}
	})

	withMockStdin(t, []byte(`{"name":`), func() {
		var dst sample
		if err := readStdinJSON(&dst); err == nil {
			t.Fatalf("expected error on truncated JSON")
		}
	})
}

func TestShareEncodeDecodeCommandsRoundTrip(t *testing.T) {
	caPEM, _, _, _, err := deploy.GenerateRelayTLSBundle("203.0.113.10", "203.0.113.10")
	if err != nil {
		t.Fatalf("GenerateRelayTLSBundle: %v", err)
	}

	host := schema.HostConnectionInfo{
		ID:            "host-ipc-1",
		Name:          "Lab Desktop",
		RelayAddr:     "203.0.113.10",
		RelayPort:     7100,
		AuthToken:     "tok-ipc-roundtrip-123456",
		Protocol:      "quic",
		WireProtocol:  "v2",
		TlsCaCertPem:  caPEM,
		StunServer:    "203.0.113.10:7101",
		XtcpProxyName: "rdp-xtcp-lab",
		StcpProxyName: "rdp-stcp-lab",
		SecretKey:     "sk-ipc-roundtrip-abcdef",
		RdpUsername:   "labuser",
		RdpPort:       3389,
	}

	encReq, _ := json.Marshal(schema.ShareEncodeRequest{
		Host:       host,
		Passphrase: "strong-passphrase-99",
	})

	var encOut bytes.Buffer
	withMockStdin(t, encReq, func() {
		if err := cmdShareEncode(schema.NewEventEmitter(&encOut)); err != nil {
			t.Fatalf("cmdShareEncode failed: %v", err)
		}
	})

	var encEv struct {
		Type string                    `json:"type"`
		Data schema.ShareEncodeResponse `json:"data"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(encOut.Bytes()), &encEv); err != nil {
		t.Fatalf("unmarshal encode event: %v (raw=%s)", err, encOut.String())
	}
	if encEv.Type != "result" || !strings.HasPrefix(encEv.Data.Code, "frdp://v1.") {
		t.Fatalf("unexpected encode response: %+v", encEv)
	}

	decReq, _ := json.Marshal(schema.ShareDecodeRequest{
		Code:       encEv.Data.Code,
		Passphrase: "strong-passphrase-99",
	})
	var decOut bytes.Buffer
	withMockStdin(t, decReq, func() {
		if err := cmdShareDecode(schema.NewEventEmitter(&decOut)); err != nil {
			t.Fatalf("cmdShareDecode failed: %v", err)
		}
	})
	var decEv struct {
		Type string                    `json:"type"`
		Data schema.ShareDecodeResponse `json:"data"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(decOut.Bytes()), &decEv); err != nil {
		t.Fatalf("unmarshal decode event: %v", err)
	}
	if decEv.Type != "result" || decEv.Data.Bundle.Host.Name != "Lab Desktop" ||
		decEv.Data.Bundle.Host.XtcpProxyName != "rdp-xtcp-lab" ||
		decEv.Data.Bundle.Host.RelayPort != 7100 {
		t.Fatalf("unexpected decoded host: %+v", decEv.Data.Bundle.Host)
	}
}
