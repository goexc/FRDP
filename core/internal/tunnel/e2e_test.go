package tunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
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

	// 2. Start an isolated in-process frps v0.72.0 with TLS forced + token auth on loopback.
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
		StunServer:    "127.0.0.1:1", // Force STUN failure so xtcp deterministically falls back to stcp!
		XtcpProxyName: "frdp-e2e-xtcp",
		StcpProxyName: "frdp-e2e-stcp",
		SecretKey:     "e2e-secret-key-fedcba9876543210",
		LocalRDPPort:  echoPort,
	}

	hostCtx, hostCancel := context.WithCancel(ctx)
	defer hostCancel()
	var hostEvents bytes.Buffer
	hostEmitter := schema.NewEventEmitter(&hostEvents, hostCfg.AuthToken, hostCfg.SecretKey)
	go func() {
		_ = RunHost(hostCtx, hostCfg, hostEmitter)
	}()

	// Wait briefly for host proxies to register.
	time.Sleep(1200 * time.Millisecond)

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
	defer visCancel()
	var visEvents bytes.Buffer
	visEmitter := schema.NewEventEmitter(&visEvents, hostCfg.AuthToken, hostCfg.SecretKey)
	go func() {
		_ = RunVisitor(visCtx, visReq, visEmitter)
	}()

	// Wait for visitor loopback listener to come up.
	localAddr := net.JoinHostPort("127.0.0.1", itoa(visPort))
	var conn net.Conn
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		c, derr := net.DialTimeout("tcp", localAddr, 500*time.Millisecond)
		if derr == nil {
			conn = c
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if conn == nil {
		t.Fatalf("visitor did not listen on %s; events:\n%s", localAddr, visEvents.String())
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
		t.Fatalf("read echoed payload through tunnel failed: %v\nvisitor events:\n%s", err, visEvents.String())
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch: got %q, want %q", got, payload)
	}

	// Confirm secret redaction and relay_stcp fallback state emission!
	evStr := visEvents.String()
	if strings.Contains(evStr, hostCfg.AuthToken) || strings.Contains(evStr, hostCfg.SecretKey) {
		t.Fatalf("secret leaked into visitor event stream!")
	}
	if !strings.Contains(evStr, `"state":"relay_stcp"`) {
		t.Fatalf("expected relay_stcp fallback state event, got:\n%s", evStr)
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
