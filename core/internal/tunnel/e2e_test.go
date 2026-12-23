package tunnel

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/server"

	"github.com/frdp/core/internal/schema"
)

func TestEndToEndXTCPFallbackToSTCPDataPlane(t *testing.T) {
	// 1. Start a local TCP echo server simulating Windows RDP (127.0.0.1:3389).
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo failed: %v", err)
	}
	defer echoLn.Close()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// 2. Start an isolated in-process frps v0.72.0 with TLS forced + pinned ECDSA cert + token auth on loopback.
	caPEM, certPath, keyPath := generateTestLoopbackCertPair(t)
	frpsPort, err := PickFreeLoopbackPort()
	if err != nil {
		t.Fatalf("pick frps port failed: %v", err)
	}
	srvCfg := &v1.ServerConfig{
		BindAddr:     "127.0.0.1",
		BindPort:     frpsPort,
		QUICBindPort: frpsPort,
		Auth: v1.AuthServerConfig{
			Method: v1.AuthMethodToken,
			Token:  "e2e-test-auth-token-0123456789abcdef",
		},
		Transport: v1.ServerTransportConfig{
			TLS: v1.TLSServerConfig{
				Force: true,
				TLSConfig: v1.TLSConfig{
					CertFile: certPath,
					KeyFile:  keyPath,
				},
			},
		},
		Log: v1.LogConfig{
			To:    "console",
			Level: "error",
		},
	}
	if err := srvCfg.Complete(); err != nil {
		t.Fatalf("srvCfg.Complete failed: %v", err)
	}
	frpsSvc, err := server.NewService(srvCfg)
	if err != nil {
		t.Fatalf("server.NewService failed: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	go frpsSvc.Run(ctx)
	defer frpsSvc.Close()

	// Wait for frps port to listen.
	time.Sleep(300 * time.Millisecond)

	// 3. Start embedded host registering xtcp + stcp to our echo backend.
	hostCfg := schema.LocalHostServiceConfig{
		Version:       1,
		HostID:        "e2e-win",
		HostName:      "E2E-WIN",
		RelayAddr:     "127.0.0.1",
		RelayPort:     frpsPort,
		AuthToken:     srvCfg.Auth.Token,
		Protocol:      "quic",
		WireProtocol:  "v2",
		TlsCaCertPem:  caPEM,
		StunServer:    "127.0.0.1:1", // Force STUN failure so xtcp deterministically falls back to stcp!
		XtcpProxyName: "frdp-e2e-xtcp",
		StcpProxyName: "frdp-e2e-stcp",
		SecretKey:     "e2e-secret-key-fedcba9876543210",
		LocalRDPPort:  echoPort,
	}

	hostCtx, hostCancel := context.WithCancel(ctx)
	var hostMu sync.Mutex
	var hostEvents bytes.Buffer
	hostEmitter := schema.NewEventEmitter(&syncWriter{mu: &hostMu, buf: &hostEvents}, hostCfg.AuthToken, hostCfg.SecretKey)
	hostDone := make(chan struct{})
	go func() {
		defer close(hostDone)
		_ = RunHost(hostCtx, hostCfg, hostEmitter)
	}()
	defer func() {
		hostCancel()
		<-hostDone
	}()

	// Wait deterministically for host stcp+xtcp proxies to finish registering on frps.
	regDeadline := time.Now().Add(8 * time.Second)
	hostRegistered := false
	for time.Now().Before(regDeadline) {
		hostMu.Lock()
		s := hostEvents.String()
		hostMu.Unlock()
		if strings.Contains(s, "被控代理已上线: frdp-e2e-stcp") && strings.Contains(s, "被控代理已上线: frdp-e2e-xtcp") {
			hostRegistered = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !hostRegistered {
		hostMu.Lock()
		hDump := hostEvents.String()
		hostMu.Unlock()
		t.Fatalf("host proxies did not register in time; host events:\n%s", hDump)
	}

	// 4. Start embedded visitor (xtcp with fallbackTo stcp + 700ms timeout).
	visPort, err := PickFreeLoopbackPort()
	if err != nil {
		t.Fatalf("pick visitor port failed: %v", err)
	}
	visReq := schema.VisitorRequest{
		Host: schema.HostConnectionInfo{
			ID:                "e2e-win",
			Name:              "E2E-WIN",
			RelayAddr:         "127.0.0.1",
			RelayPort:         frpsPort,
			AuthToken:         srvCfg.Auth.Token,
			Protocol:          "quic",
			WireProtocol:      "v2",
			TlsCaCertPem:      caPEM,
			StunServer:        "127.0.0.1:1",
			XtcpProxyName:     "frdp-e2e-xtcp",
			StcpProxyName:     "frdp-e2e-stcp",
			SecretKey:         hostCfg.SecretKey,
			KeepTunnelOpen:    false,
			FallbackTimeoutMs: 700,
		},
		LocalBindAddr: "127.0.0.1",
		LocalBindPort: visPort,
	}

	visCtx, visCancel := context.WithCancel(ctx)
	var visMu sync.Mutex
	var visEvents bytes.Buffer
	visEmitter := schema.NewEventEmitter(&syncWriter{mu: &visMu, buf: &visEvents}, hostCfg.AuthToken, hostCfg.SecretKey)
	visDone := make(chan struct{})
	go func() {
		defer close(visDone)
		_ = RunVisitor(visCtx, visReq, visEmitter)
	}()
	defer func() {
		visCancel()
		<-visDone
	}()

	// Wait for visitor "ready" event first so we never connect to ResolveLoopbackBindPort's transient probe socket.
	localAddr := net.JoinHostPort("127.0.0.1", itoa(visPort))
	readyDeadline := time.Now().Add(6 * time.Second)
	visReady := false
	for time.Now().Before(readyDeadline) {
		visMu.Lock()
		vs := visEvents.String()
		visMu.Unlock()
		if strings.Contains(vs, `"state":"ready"`) {
			visReady = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !visReady {
		visMu.Lock()
		evDump := visEvents.String()
		visMu.Unlock()
		t.Fatalf("visitor did not become ready on %s; events:\n%s", localAddr, evDump)
	}

	conn, err := net.DialTimeout("tcp", localAddr, 2*time.Second)
	if err != nil {
		visMu.Lock()
		evDump := visEvents.String()
		visMu.Unlock()
		t.Fatalf("visitor dial failed on %s: %v; events:\n%s", localAddr, err, evDump)
	}
	defer conn.Close()

	// 5. Send encrypted payload through xtcp -> automatic fallbackTo stcp -> host -> echo backend!
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	payload := []byte("FRDP-RDP-TLS-XTCP-FALLBACK-STCP-E2E-OK")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("write through tunnel failed: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		visMu.Lock()
		evDump := visEvents.String()
		visMu.Unlock()
		t.Fatalf("read echoed payload through tunnel failed: %v\nvisitor events:\n%s", err, evDump)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %q, want %q", got, payload)
	}

	// Confirm secret redaction and relay_stcp fallback state emission!
	visMu.Lock()
	evStr := visEvents.String()
	visMu.Unlock()
	if strings.Contains(evStr, hostCfg.AuthToken) || strings.Contains(evStr, hostCfg.SecretKey) {
		t.Fatalf("secret leaked into visitor event stream!")
	}
	if !strings.Contains(evStr, `"state":"relay_stcp"`) {
		t.Fatalf("expected relay_stcp fallback state event, got:\n%s", evStr)
	}
}

func generateTestLoopbackCertPair(t *testing.T) (caPEM, certPath, keyPath string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen ca key: %v", err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "FRDP E2E Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ca cert: %v", err)
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen srv key: %v", err)
	}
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
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create srv cert: %v", err)
	}
	srvKeyDER, err := x509.MarshalPKCS8PrivateKey(srvKey)
	if err != nil {
		t.Fatalf("marshal srv key: %v", err)
	}

	dir := t.TempDir()
	certPath = filepath.Join(dir, "server.crt")
	keyPath = filepath.Join(dir, "server.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}), 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: srvKeyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	return caPEM, certPath, keyPath
}

func TestEndToEndPlanAQuicFallbackToTCPAndTLSPinning(t *testing.T) {
	// 1. Start local echo backend simulating RDP.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo failed: %v", err)
	}
	defer echoLn.Close()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// 2. Start TCP-only frps (QUICBindPort=0 to simulate UDP-blocked networks!) with pinned ECDSA TLS cert.
	caPEM, certPath, keyPath := generateTestLoopbackCertPair(t)
	wrongCAPEM, _, _ := generateTestLoopbackCertPair(t)

	frpsPort, err := PickFreeLoopbackPort()
	if err != nil {
		t.Fatalf("pick frps port: %v", err)
	}
	token := "e2e-plan-a-tls-pin-token-9876543210"
	srvCfg := &v1.ServerConfig{
		BindAddr:     "127.0.0.1",
		BindPort:     frpsPort,
		QUICBindPort: 0, // Intentionally disabled to force Plan A QUIC -> TCP fallback!
		Auth: v1.AuthServerConfig{
			Method: v1.AuthMethodToken,
			Token:  token,
		},
		Transport: v1.ServerTransportConfig{
			TLS: v1.TLSServerConfig{
				Force: true,
				TLSConfig: v1.TLSConfig{
					CertFile: certPath,
					KeyFile:  keyPath,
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
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	go frpsSvc.Run(ctx)
	defer frpsSvc.Close()
	time.Sleep(300 * time.Millisecond)

	// 3. Verify wrong pinned CA is strictly rejected by ProbeFRPHandshake (MITM protection!).
	okWrong, _, _, verifiedWrong, errWrong := ProbeFRPHandshake(ctx, "127.0.0.1", frpsPort, token, "tcp", "v2", wrongCAPEM, 3*time.Second)
	if okWrong || verifiedWrong || (!strings.Contains(strings.ToLower(errWrong), "x509") && !strings.Contains(strings.ToLower(errWrong), "certificate")) {
		t.Fatalf("expected wrong pinned CA to be rejected with TLS cert error (verified=false), got ok=%v verified=%v err=%q", okWrong, verifiedWrong, errWrong)
	}

	// Verify correct pinned CA succeeds over TCP + Wire v2 while QUIC fails cleanly.
	okRight, _, wireRight, verifiedRight, errRight := ProbeFRPHandshake(ctx, "127.0.0.1", frpsPort, token, "tcp", "v2", caPEM, 3*time.Second)
	if !okRight || wireRight != "v2" || !verifiedRight {
		t.Fatalf("expected valid pinned CA TCP Wire v2 probe success, got ok=%v wire=%q verified=%v err=%q", okRight, wireRight, verifiedRight, errRight)
	}

	// 4. Start Host configured with Protocol="quic" + TlsCaCertPem -> must auto-fallback to TCP + Wire v2!
	hostCfg := schema.LocalHostServiceConfig{
		Version:       1,
		HostID:        "e2e-plana",
		HostName:      "E2E-PLANA",
		RelayAddr:     "127.0.0.1",
		RelayPort:     frpsPort,
		AuthToken:     token,
		Protocol:      "quic",
		WireProtocol:  "v2",
		TlsCaCertPem:  caPEM,
		StunServer:    "127.0.0.1:1",
		XtcpProxyName: "frdp-plana-xtcp",
		StcpProxyName: "frdp-plana-stcp",
		SecretKey:     "e2e-plana-secret-key-1234567890",
		LocalRDPPort:  echoPort,
	}

	var (
		hostMu        sync.Mutex
		hostBuf       bytes.Buffer
		hostOnline    bool
		hostProto     string
		hostWire      string
		hostTlsVerif  bool
		hostOnlineSig = make(chan struct{}, 1)
	)
	hostEmitter := schema.NewEventEmitter(&syncWriter{mu: &hostMu, buf: &hostBuf}, token, hostCfg.SecretKey)
	hostCtx, hostCancel := context.WithCancel(ctx)
	hostDone := make(chan struct{})
	go func() {
		defer close(hostDone)
		_ = RunHostWithHooks(hostCtx, hostCfg, hostEmitter, HostRuntimeHooks{
			OnTunnelState: func(online bool, _, proto, wp string, tlsVerif bool, _ string) {
				hostMu.Lock()
				if online {
					hostOnline = true
					hostProto = proto
					hostWire = wp
					hostTlsVerif = tlsVerif
					select {
					case hostOnlineSig <- struct{}{}:
					default:
					}
				}
				hostMu.Unlock()
			},
		})
	}()
	defer func() {
		hostCancel()
		<-hostDone
	}()

	select {
	case <-hostOnlineSig:
	case <-time.After(14 * time.Second):
		t.Fatalf("host did not auto-fallback from QUIC to TCP within 14s")
	}

	hostMu.Lock()
	if !hostOnline || hostProto != "tcp" || hostWire != "v2" || !hostTlsVerif {
		t.Fatalf("unexpected host Plan A telemetry: online=%v proto=%q wire=%q tls=%v", hostOnline, hostProto, hostWire, hostTlsVerif)
	}
	hostMu.Unlock()

	// Wait deterministically for both xtcp and stcp proxies to finish registering on frps before starting visitor.
	regDeadline := time.Now().Add(8 * time.Second)
	hostRegistered := false
	for time.Now().Before(regDeadline) {
		hostMu.Lock()
		hs := hostBuf.String()
		hostMu.Unlock()
		if strings.Contains(hs, "被控代理已上线: frdp-plana-stcp") && strings.Contains(hs, "被控代理已上线: frdp-plana-xtcp") {
			hostRegistered = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !hostRegistered {
		hostMu.Lock()
		hDump := hostBuf.String()
		hostMu.Unlock()
		t.Fatalf("host Plan A proxies did not register in time; host events:\n%s", hDump)
	}

	// 5. Start Visitor configured with Protocol="quic" + TlsCaCertPem -> must also auto-fallback to TCP + Wire v2!
	visPort, err := PickFreeLoopbackPort()
	if err != nil {
		t.Fatalf("pick visitor port: %v", err)
	}
	visReq := schema.VisitorRequest{
		Host: schema.HostConnectionInfo{
			ID:                "e2e-plana",
			Name:              "E2E-PLANA",
			RelayAddr:         "127.0.0.1",
			RelayPort:         frpsPort,
			AuthToken:         token,
			Protocol:          "quic",
			WireProtocol:      "v2",
			TlsCaCertPem:      caPEM,
			StunServer:        "127.0.0.1:1",
			XtcpProxyName:     "frdp-plana-xtcp",
			StcpProxyName:     "frdp-plana-stcp",
			SecretKey:         hostCfg.SecretKey,
			KeepTunnelOpen:    false,
			FallbackTimeoutMs: 700,
		},
		LocalBindAddr: "127.0.0.1",
		LocalBindPort: visPort,
	}

	var visMu sync.Mutex
	var visBuf bytes.Buffer
	visEmitter := schema.NewEventEmitter(&syncWriter{mu: &visMu, buf: &visBuf}, token, hostCfg.SecretKey)
	visCtx, visCancel := context.WithCancel(ctx)
	visDone := make(chan struct{})
	go func() {
		defer close(visDone)
		_ = RunVisitor(visCtx, visReq, visEmitter)
	}()
	defer func() {
		visCancel()
		<-visDone
	}()

	// Wait for visitor "ready" event first so we never connect to ResolveLoopbackBindPort's transient probe socket.
	localAddr := net.JoinHostPort("127.0.0.1", itoa(visPort))
	readyDeadline := time.Now().Add(14 * time.Second)
	visReady := false
	for time.Now().Before(readyDeadline) {
		visMu.Lock()
		vs := visBuf.String()
		visMu.Unlock()
		if strings.Contains(vs, `"state":"ready"`) {
			visReady = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !visReady {
		visMu.Lock()
		evDump := visBuf.String()
		visMu.Unlock()
		t.Fatalf("visitor did not auto-fallback to TCP and become ready on %s; events:\n%s", localAddr, evDump)
	}

	conn, err := net.DialTimeout("tcp", localAddr, 2*time.Second)
	if err != nil {
		visMu.Lock()
		evDump := visBuf.String()
		visMu.Unlock()
		t.Fatalf("visitor dial failed on %s: %v; events:\n%s", localAddr, err, evDump)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	payload := []byte("FRDP-PLAN-A-QUIC-TO-TCP-TLS-PIN-V2-OK")
	if _, err := conn.Write(payload); err != nil {
		hostMu.Lock()
		hDump := hostBuf.String()
		hostMu.Unlock()
		visMu.Lock()
		vDump := visBuf.String()
		visMu.Unlock()
		t.Fatalf("write failed: %v\nhost events:\n%s\nvisitor events:\n%s", err, hDump, vDump)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read echoed payload failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %q want %q", got, payload)
	}

	visMu.Lock()
	evStr := visBuf.String()
	visMu.Unlock()
	if !strings.Contains(evStr, `"step":"proto_fallback_tcp"`) ||
		!strings.Contains(evStr, `"protocol":"tcp"`) ||
		!strings.Contains(evStr, `"wireProtocol":"v2"`) ||
		!strings.Contains(evStr, `"tlsVerified":true`) {
		t.Fatalf("expected Plan A TCP fallback + Wire v2 + TLS verified events, got:\n%s", evStr)
	}
}

func TestStrictTLSCARequiredAndWireV1Rejected(t *testing.T) {
	caPEM, _, _ := generateTestLoopbackCertPair(t)

	// 1. ParsePinnedCAPool and BuildClientTLSConfig must strictly reject empty or malformed PEM.
	if _, err := ParsePinnedCAPool(""); err == nil {
		t.Fatalf("expected empty CA PEM to be rejected in v2.0+")
	}
	if _, err := ParsePinnedCAPool("not-a-valid-pem"); err == nil {
		t.Fatalf("expected invalid CA PEM to be rejected")
	}
	if _, _, err := BuildClientTLSConfig("127.0.0.1", "", nil); err == nil {
		t.Fatalf("expected BuildClientTLSConfig to reject empty CA (no InsecureSkipVerify fallback)")
	}
	tlsCfg, verified, err := BuildClientTLSConfig("127.0.0.1", caPEM, []string{"frp"})
	if err != nil || !verified || tlsCfg.InsecureSkipVerify || tlsCfg.RootCAs == nil {
		t.Fatalf("expected strict verified TLS config, got cfg=%+v verified=%v err=%v", tlsCfg, verified, err)
	}

	// 2. NormalizeWireProtocol must strictly reject legacy "v1" and unknown values.
	if wp, err := NormalizeWireProtocol(""); err != nil || wp != "v2" {
		t.Fatalf("expected empty wire protocol to normalize to v2, got %q err=%v", wp, err)
	}
	if wp, err := NormalizeWireProtocol("v2"); err != nil || wp != "v2" {
		t.Fatalf("expected v2 accepted, got %q err=%v", wp, err)
	}
	if _, err := NormalizeWireProtocol("v1"); err == nil {
		t.Fatalf("expected legacy Wire v1 to be rejected in v2.0+")
	}

	// 3. BuildHostFRPConfigs and BuildVisitorFRPConfigs must reject missing CA or Wire v1.
	baseHost := schema.LocalHostServiceConfig{
		RelayAddr:     "127.0.0.1",
		RelayPort:     7100,
		AuthToken:     "tok-123456",
		SecretKey:     "sec-123456",
		XtcpProxyName: "frdp-test-xtcp",
		StcpProxyName: "frdp-test-stcp",
		Protocol:      "quic",
		WireProtocol:  "v2",
		TlsCaCertPem:  caPEM,
	}
	if _, _, err := BuildHostFRPConfigs(baseHost); err != nil {
		t.Fatalf("expected valid strict host config to pass, got: %v", err)
	}
	noCAHost := baseHost
	noCAHost.TlsCaCertPem = ""
	if _, _, err := BuildHostFRPConfigs(noCAHost); err == nil {
		t.Fatalf("expected BuildHostFRPConfigs without TLS CA to fail")
	}
	v1Host := baseHost
	v1Host.WireProtocol = "v1"
	if _, _, err := BuildHostFRPConfigs(v1Host); err == nil {
		t.Fatalf("expected BuildHostFRPConfigs with Wire v1 to fail")
	}

	baseVis := schema.VisitorRequest{
		Host: schema.HostConnectionInfo{
			RelayAddr:     "127.0.0.1",
			RelayPort:     7100,
			AuthToken:     "tok-123456",
			SecretKey:     "sec-123456",
			XtcpProxyName: "frdp-test-xtcp",
			StcpProxyName: "frdp-test-stcp",
			Protocol:      "quic",
			WireProtocol:  "v2",
			TlsCaCertPem:  caPEM,
		},
	}
	if _, _, err := BuildVisitorFRPConfigs(baseVis, "127.0.0.1", 23456); err != nil {
		t.Fatalf("expected valid strict visitor config to pass, got: %v", err)
	}
	noCAVis := baseVis
	noCAVis.Host.TlsCaCertPem = ""
	if _, _, err := BuildVisitorFRPConfigs(noCAVis, "127.0.0.1", 23456); err == nil {
		t.Fatalf("expected BuildVisitorFRPConfigs without TLS CA to fail")
	}
	v1Vis := baseVis
	v1Vis.Host.WireProtocol = "v1"
	if _, _, err := BuildVisitorFRPConfigs(v1Vis, "127.0.0.1", 23456); err == nil {
		t.Fatalf("expected BuildVisitorFRPConfigs with Wire v1 to fail")
	}

	// 4. ProbeFRPHandshake must fail immediately without dialing when CA is empty or Wire v1 is requested.
	okNoCA, _, _, verifiedNoCA, errNoCA := ProbeFRPHandshake(context.Background(), "127.0.0.1", 7100, "tok", "tcp", "v2", "", time.Second)
	if okNoCA || verifiedNoCA || !strings.Contains(errNoCA, "TLS CA") {
		t.Fatalf("expected ProbeFRPHandshake without CA to fail cleanly, got ok=%v verified=%v err=%q", okNoCA, verifiedNoCA, errNoCA)
	}
	okV1, _, _, _, errV1 := ProbeFRPHandshake(context.Background(), "127.0.0.1", 7100, "tok", "tcp", "v1", caPEM, time.Second)
	if okV1 || !strings.Contains(errV1, "Wire v1") {
		t.Fatalf("expected ProbeFRPHandshake with Wire v1 to fail cleanly, got ok=%v err=%q", okV1, errV1)
	}
}

func itoa(v int) string {
	const digits = "0123456789"
	if v == 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = digits[v%10]
		v /= 10
	}
	return string(buf[i:])
}
