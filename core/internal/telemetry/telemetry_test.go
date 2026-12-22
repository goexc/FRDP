package telemetry

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRecorderRotationAndStrictRedaction(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "events.jsonl")
	createdCalls := 0

	rec := NewRecorder(Config{
		Role:         "host",
		NodeID:       "Test Host #1!",
		AppVersion:   "2.1.0",
		FilePath:     logPath,
		MaxFileBytes: 420,
		MaxBackups:   2,
		OnFileCreated: func(path string) error {
			createdCalls++
			return nil
		},
		Secrets: []string{"super-secret-token-xyz", "host-secret-key-999"},
	})
	rec.SetSessionID("s-test-1")
	rec.SetRunID("run-abc")
	rec.SetSID("sid-123")

	for i := 0; i < 8; i++ {
		rec.Record(Event{
			Event:  "ctrl_switch",
			Level:  "warn",
			Proto:  "tcp",
			Reason: "dial_fail token=super-secret-token-xyz",
			Error:  "bad secret host-secret-key-999",
			Fields: map[string]any{"idx": i, "raw": "super-secret-token-xyz"},
		})
	}
	rec.Close(time.Second)

	// Verify active log + rotated backups exist and stay bounded to MaxBackups.
	if _, err := os.Stat(logPath); err != nil {
		t.Fatalf("expected active jsonl file: %v", err)
	}
	if _, err := os.Stat(logPath + ".1"); err != nil {
		t.Fatalf("expected rotated .1 backup: %v", err)
	}
	if _, err := os.Stat(logPath + ".3"); err == nil {
		t.Fatalf("rotation exceeded MaxBackups=2 (.3 should not exist)")
	}
	if createdCalls == 0 {
		t.Fatalf("expected OnFileCreated hook to be invoked")
	}

	// Verify every file is valid JSONL and contains ZERO leaked secrets.
	matches, _ := filepath.Glob(logPath + "*")
	totalLines := 0
	for _, m := range matches {
		data, err := os.ReadFile(m)
		if err != nil {
			t.Fatalf("read %s: %v", m, err)
		}
		text := string(data)
		if strings.Contains(text, "super-secret-token-xyz") || strings.Contains(text, "host-secret-key-999") {
			t.Fatalf("secret leaked in %s:\n%s", m, text)
		}
		for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
			if line == "" {
				continue
			}
			var ev Event
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				t.Fatalf("invalid jsonl line in %s: %q err=%v", m, line, err)
			}
			if ev.RunID != "run-abc" || ev.SID != "sid-123" || ev.SessionID != "s-test-1" || ev.NodeID != "Test-Host-1" {
				t.Fatalf("unexpected metadata on event: %+v", ev)
			}
			totalLines++
		}
	}
	if totalLines == 0 {
		t.Fatalf("expected recorded events across files")
	}
}

func generateLoopbackTLS(t *testing.T) (caPEM string, cert tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Telemetry CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("ca cert: %v", err)
	}
	caParsed, _ := x509.ParseCertificate(caDER)

	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caParsed, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("srv cert: %v", err)
	}
	srvKeyDER, _ := x509.MarshalPKCS8PrivateKey(srvKey)
	srvPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: srvKeyDER})
	pair, err := tls.X509KeyPair(srvPEM, keyPEM)
	if err != nil {
		t.Fatalf("key pair: %v", err)
	}
	caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	return caPEM, pair
}

func TestPinnedTLSUploadAndHMACVerification(t *testing.T) {
	caPEM, srvCert := generateLoopbackTLS(t)
	wrongCAPEM, _ := generateLoopbackTLS(t)
	token := "telemetry-auth-token-abcdef123456"

	var receivedBody string
	var receivedRole string
	var receivedNode string

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/ingest" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		body, _ := io.ReadAll(r.Body)
		ts := r.Header.Get("X-FRDP-Timestamp")
		sig := r.Header.Get("X-FRDP-Signature")
		if sig != SignPayload(token, ts, body) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		receivedRole = r.Header.Get("X-FRDP-Role")
		receivedNode = r.Header.Get("X-FRDP-Node")
		receivedBody = string(body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"accepted":1}`))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()

	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	// 1. Valid CA + valid HMAC succeeds.
	ok, _, errMsg := ProbeIngestEndpoint(context.Background(), "127.0.0.1", port, token, caPEM, 2*time.Second)
	if !ok {
		t.Fatalf("expected ProbeIngestEndpoint to pass with pinned CA, got err=%q", errMsg)
	}

	// 2. Mismatched CA MUST be rejected.
	okWrong, _, _ := ProbeIngestEndpoint(context.Background(), "127.0.0.1", port, token, wrongCAPEM, 2*time.Second)
	if okWrong {
		t.Fatalf("expected ProbeIngestEndpoint to reject mismatched pinned CA")
	}

	// 3. Recorder batches, signs, and uploads redacted JSONL cleanly.
	rec := NewRecorder(Config{
		Role:          "visitor",
		NodeID:        "pc-main",
		FilePath:      filepath.Join(t.TempDir(), "vis.jsonl"),
		UploadEnabled: true,
		RelayAddr:     "127.0.0.1",
		TelemetryPort: port,
		AuthToken:     token,
		TlsCaCertPem:  caPEM,
	})
	rec.Record(Event{Event: "p2p_attempt", Stage: "makehole", OK: BoolPtr(true), CostMs: 412, Error: token})
	if err := rec.Flush(context.Background()); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}
	if receivedRole != "visitor" || receivedNode != "pc-main" || !strings.Contains(receivedBody, `"event":"p2p_attempt"`) {
		t.Fatalf("unexpected uploaded batch: role=%q node=%q body=%q", receivedRole, receivedNode, receivedBody)
	}
	if strings.Contains(receivedBody, token) {
		t.Fatalf("authToken leaked in uploaded telemetry payload!")
	}
}

func TestSanitizeNodeIDNonASCIIStability(t *testing.T) {
	if got := SanitizeNodeID("DESKTOP-71ILPVP"); got != "DESKTOP-71ILPVP" {
		t.Fatalf("unexpected ASCII nodeId: %q", got)
	}
	cjk1 := SanitizeNodeID("工作机一号")
	cjk2 := SanitizeNodeID("家用机二号")
	if !strings.HasPrefix(cjk1, "node-") || len(cjk1) != len("node-")+8 {
		t.Fatalf("expected deterministic node-<8hex> for CJK hostname, got %q", cjk1)
	}
	if cjk1 != SanitizeNodeID("工作机一号") {
		t.Fatalf("expected SanitizeNodeID to be deterministic across calls")
	}
	if cjk1 == cjk2 {
		t.Fatalf("expected distinct CJK hostnames to produce distinct nodeIds: %q == %q", cjk1, cjk2)
	}
}
