package telemetry

import (
	"bytes"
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
	"sync"
	"sync/atomic"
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

func TestRecorderRedactsJSONEscapedAndMultilinePEM(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "escaped.jsonl")
	specialSecret := `sec"ret\path<&>val`
	pemSecret := "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\nLINE2SECRETBODY1234567890ABCDEFGH\n-----END PRIVATE KEY-----"

	rec := NewRecorder(Config{
		Role:       "visitor",
		NodeID:     "node-escape",
		AppVersion: "2.2.0",
		FilePath:   logPath,
		Secrets:    []string{`sec"ret`, specialSecret, pemSecret},
	})
	rec.Record(Event{
		Event:  "err_test",
		Stage:  "stage-" + specialSecret,
		Reason: "reason-" + specialSecret,
		Error:  "err " + specialSecret + " " + pemSecret,
		Fields: map[string]any{
			"nested": map[string]any{
				"raw":  specialSecret,
				"list": []any{"body LINE2SECRETBODY1234567890ABCDEFGH"},
			},
		},
	})
	rec.Close(time.Second)

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	text := string(data)
	for _, forbidden := range []string{
		specialSecret,
		`sec\"ret\\path`,
		`path<&>val`,
		"MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ",
		"LINE2SECRETBODY1234567890ABCDEFGH",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("secret fragment %q leaked in telemetry JSONL:\n%s", forbidden, text)
		}
	}
	var ev Event
	if err := json.Unmarshal(bytes.TrimSpace(data), &ev); err != nil {
		t.Fatalf("redacted JSONL must stay valid JSON: %v\n%s", err, text)
	}
}

func TestRecorderSeqPruningPoisonPillAndMultiBatchClose(t *testing.T) {
	caPEM, srvCert := generateLoopbackTLS(t)
	token := "telemetry-seq-test-token-0123456789"

	var (
		mu             sync.Mutex
		receivedLines  []string
		rejectNext413  atomic.Bool
		blockFirstReq  = make(chan struct{})
		inFirstReq     = make(chan struct{})
		firstReqSeen   atomic.Bool
	)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if firstReqSeen.CompareAndSwap(false, true) {
			close(inFirstReq)
			<-blockFirstReq
		}
		if rejectNext413.Swap(false) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		mu.Lock()
		for _, line := range strings.Split(strings.TrimSpace(string(body)), "\n") {
			if line != "" {
				receivedLines = append(receivedLines, line)
			}
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()

	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	rec := NewRecorder(Config{
		Role:           "visitor",
		NodeID:         "seq-node",
		FilePath:       filepath.Join(t.TempDir(), "seq.jsonl"),
		UploadEnabled:  true,
		RelayAddr:      "127.0.0.1",
		TelemetryPort:  port,
		AuthToken:      token,
		TlsCaCertPem:   caPEM,
		FlushBatchSize: 1000, // manual flush control
	})

	// 1. Oversized single event (> MaxSingleEventBytes) is capped safely.
	rec.Record(Event{
		Event: "oversized",
		Error: strings.Repeat("E", 25000),
		Fields: map[string]any{
			"blob": strings.Repeat("X", 25000),
		},
	})

	// 2. Trigger first Flush, pause inside HTTP handler, and concurrently overwrite ring buffer (>256 new events).
	flushDone := make(chan error, 1)
	go func() { flushDone <- rec.Flush(context.Background()) }()
	<-inFirstReq

	for i := 0; i < MaxPendingQueue+10; i++ {
		rec.Record(Event{Event: "ring_ev", Stage: "s", Fields: map[string]any{"idx": i}})
	}
	close(blockFirstReq)
	if err := <-flushDone; err != nil {
		t.Fatalf("first Flush failed: %v", err)
	}

	// All newly recorded events in the ring buffer (seq > maxSentSeq) MUST survive pruning and upload on Flush!
	if err := rec.Flush(context.Background()); err != nil {
		t.Fatalf("second Flush failed: %v", err)
	}
	mu.Lock()
	foundLatest := false
	for _, line := range receivedLines {
		if strings.Contains(line, `"idx":265`) {
			foundLatest = true
		}
		if len(line) > MaxSingleEventBytes {
			mu.Unlock()
			t.Fatalf("event exceeded MaxSingleEventBytes (%d > %d)", len(line), MaxSingleEventBytes)
		}
	}
	mu.Unlock()
	if !foundLatest {
		t.Fatalf("expected latest concurrent ring-buffer event idx=265 to survive seq-based pruning")
	}

	// 3. Permanent HTTP 413 poison-pill batch is dropped so subsequent valid event still uploads cleanly.
	rejectNext413.Store(true)
	rec.Record(Event{Event: "poison_ev"})
	if err := rec.Flush(context.Background()); err == nil {
		t.Fatalf("expected 413 error from Flush")
	}
	rec.Record(Event{Event: "after_poison_ok"})
	if err := rec.Flush(context.Background()); err != nil {
		t.Fatalf("expected subsequent event after poison pill to upload cleanly: %v", err)
	}
	mu.Lock()
	foundAfterPoison := false
	for _, line := range receivedLines {
		if strings.Contains(line, `"event":"after_poison_ok"`) {
			foundAfterPoison = true
		}
	}
	mu.Unlock()
	if !foundAfterPoison {
		t.Fatalf("expected after_poison_ok event to be uploaded once poison batch was dropped")
	}

	// 4. Close() must drain MULTIPLE batches exceeding 100 KiB total.
	bigPad := strings.Repeat("P", 12000)
	for i := 0; i < 12; i++ {
		rec.Record(Event{Event: "close_batch", Fields: map[string]any{"n": i, "pad": bigPad}})
	}
	rec.Close(3 * time.Second)
	mu.Lock()
	closeBatchCount := 0
	for _, line := range receivedLines {
		if strings.Contains(line, `"event":"close_batch"`) {
			closeBatchCount++
		}
	}
	mu.Unlock()
	if closeBatchCount != 12 {
		t.Fatalf("expected Close() to drain all 12 multi-batch events (>140 KiB), got %d", closeBatchCount)
	}
	dropped, errs := rec.Stats()
	if dropped == 0 || errs == 0 {
		t.Fatalf("expected non-zero diagnostic stats (dropped=%d, uploadErrors=%d)", dropped, errs)
	}
}
