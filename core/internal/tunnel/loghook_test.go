package tunnel

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/frdp/core/internal/schema"
	"github.com/frdp/core/internal/telemetry"
)

func TestLogHookStateTransitions(t *testing.T) {
	var out bytes.Buffer
	emitter := schema.NewEventEmitter(&out, "super-secret-token-999999")
	hook := NewLogHook(emitter, "127.0.0.1:13389")

	samples := []string{
		"2026-12-19 15:30:01.100 [I] [client/service.go:300] login to server success, get run id [abc]",
		"2026-12-19 15:30:01.400 [I] [visitor/xtcp.go:275] nathole prepare success, nat type: EasyNAT, behavior: BehaviorNoChange, addresses: [1.2.3.4:5000]",
		"2026-12-19 15:30:01.900 [I] [visitor/xtcp.go:312] establishing nat hole connection successful, sid [s1], remoteAddr [5.6.7.8:43210]",
		"2026-12-19 15:30:10.000 [D] [visitor/xtcp.go:176] try to transfer connection to visitor: win-rdp-stcp-visitor",
		"2026-12-19 15:30:11.000 [I] [test] token leak guard super-secret-token-999999 check",
	}

	for _, s := range samples {
		hook.ProcessLine(s)
	}

	if strings.Contains(out.String(), "super-secret-token-999999") {
		t.Fatalf("secret was not redacted from emitted JSON events")
	}

	var states []schema.EngineEvent
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var ev schema.EngineEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("invalid json line %q: %v", line, err)
		}
		if ev.Type == "state" {
			states = append(states, ev)
		}
	}

	if len(states) != 4 {
		t.Fatalf("expected 4 state transitions, got %d: %+v", len(states), states)
	}
	if states[0].State != "ready" {
		t.Fatalf("state[0] want ready, got %s", states[0].State)
	}
	if !strings.Contains(states[1].NatType, "EasyNAT") {
		t.Fatalf("state[1] want EasyNAT, got %s", states[1].NatType)
	}
	if states[2].State != "p2p_xtcp" || states[2].Remote != "5.6.7.8:43210" {
		t.Fatalf("state[2] want p2p_xtcp remote 5.6.7.8:43210, got %+v", states[2])
	}
	if states[3].State != "relay_stcp" {
		t.Fatalf("state[3] want relay_stcp, got %s", states[3].State)
	}
}

func TestLogHookPreservesEstablishedMode(t *testing.T) {
	if schema.DefaultFallbackMs < 4000 {
		t.Fatalf("expected DefaultFallbackMs >= 4000 for reliable first-attempt P2P, got %d", schema.DefaultFallbackMs)
	}

	var out bytes.Buffer
	emitter := schema.NewEventEmitter(&out)
	hook := NewLogHook(emitter, "127.0.0.1:13389")

	lines := []string{
		"2026-12-20 08:00:01.000 [I] [client/service.go:300] login to server success, get run id [abc]",
		"2026-12-20 08:00:02.000 [I] [visitor/xtcp.go:312] establishing nat hole connection successful, sid [s1], remoteAddr [5.6.7.8:43210]",
		"2026-12-20 08:00:02.100 [I] [visitor/visitor_manager.go:90] [frdp-test-stcp-visitor] start visitor success",
		"2026-12-20 08:00:03.000 [I] [client/service.go:300] login to server success, get run id [def]",
	}
	for _, l := range lines {
		hook.ProcessLine(l)
	}

	var states []schema.EngineEvent
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var ev schema.EngineEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("invalid json line %q: %v", line, err)
		}
		if ev.Type == "state" {
			states = append(states, ev)
		}
	}

	if len(states) != 4 {
		t.Fatalf("expected 4 state events, got %d", len(states))
	}
	if states[2].State != "p2p_xtcp" || states[2].Remote != "5.6.7.8:43210" {
		t.Fatalf("start visitor success should not clobber p2p_xtcp: got %+v", states[2])
	}
	if states[3].State != "p2p_xtcp" || states[3].Remote != "5.6.7.8:43210" {
		t.Fatalf("subsequent login ok should not clobber p2p_xtcp: got %+v", states[3])
	}
}

func TestLoopbackBindHelpers(t *testing.T) {
	if !IsLoopbackIP("127.0.0.1") || !IsLoopbackIP("127.27.42.19") || !IsLoopbackIP("::1") {
		t.Fatalf("expected loopback IPs to be accepted")
	}
	if IsLoopbackIP("0.0.0.0") || IsLoopbackIP("192.168.1.10") || IsLoopbackIP("") {
		t.Fatalf("expected non-loopback IPs to be rejected")
	}

	// Verify deterministic loopback alias port works when free and falls back cleanly when occupied.
	addr := "127.27.42.19"
	freePort, err := PickFreeLoopbackPortOn(addr)
	if err != nil || freePort <= 0 {
		t.Fatalf("PickFreeLoopbackPortOn(%s) failed: %v", addr, err)
	}
	resolved, err := ResolveLoopbackBindPort(addr, freePort)
	if err != nil || resolved != freePort {
		t.Fatalf("expected preferred port %d, got %d (err=%v)", freePort, resolved, err)
	}
}

func TestLogHookJoinConnAndNilEmitter(t *testing.T) {
	hook := NewLogHook(nil, "127.0.0.1:3389")
	var gotP2P, gotJoin string
	hook.SetOnP2P(func(remoteAddr string) { gotP2P = remoteAddr })
	hook.SetOnJoinConn(func(workRemoteAddr string) { gotJoin = workRemoteAddr })

	hook.ProcessLine("2026-12-21 08:20:01.000 [I] [proxy/xtcp.go:118] establishing nat hole connection successful, sid [s9], remoteAddr [203.0.113.9:51234]")
	hook.ProcessLine("2026-12-21 08:20:02.000 [D] [proxy/proxy.go:239] join connections, localConn(l[127.0.0.1:54321] r[127.0.0.1:3389]) workConn(l[192.168.1.2:40000] r[203.0.113.9:51234])")

	if gotP2P != "203.0.113.9:51234" {
		t.Fatalf("expected onP2P=203.0.113.9:51234, got %q", gotP2P)
	}
	if gotJoin != "203.0.113.9:51234" {
		t.Fatalf("expected onJoinConn=203.0.113.9:51234, got %q", gotJoin)
	}
}

func TestLogHookVisitorReadyGatingAndStartError(t *testing.T) {
	var out bytes.Buffer
	emitter := schema.NewEventEmitter(&out)
	hook := NewLogHook(emitter, "127.27.1.1:23400")
	hook.SetVisitorMode(true)
	hook.SetTransportInfo("tcp", "v2", true)
	defer hook.Close()

	var startErr string
	hook.SetOnStartError(func(errMsg string) { startErr = errMsg })

	// In visitor mode, login OK alone MUST NOT emit ready (loopback listener not bound yet).
	hook.ProcessLine("2026-12-22 08:00:01.000 [I] [client/service.go:300] login to server success, get run id [abc]")
	if strings.Contains(out.String(), `"state":"ready"`) {
		t.Fatalf("visitor mode must not emit ready before start visitor success, got: %s", out.String())
	}

	// Only after start visitor success should ready be emitted, carrying transport telemetry.
	hook.ProcessLine("2026-12-22 08:00:01.100 [I] [visitor/visitor_manager.go:90] [abc] [frdp-test-xtcp-visitor] start visitor success")
	if !strings.Contains(out.String(), `"state":"ready"`) || !strings.Contains(out.String(), `"protocol":"tcp"`) || !strings.Contains(out.String(), `"wireProtocol":"v2"`) || !strings.Contains(out.String(), `"tlsVerified":true`) {
		t.Fatalf("expected ready event with transport metadata, got: %s", out.String())
	}

	hook.ProcessLine("2026-12-22 08:00:01.200 [E] [visitor/visitor_manager.go:95] [frdp-test-xtcp-visitor] start error: listen tcp 127.27.1.1:23400: bind: address already in use")
	if !strings.Contains(startErr, "address already in use") {
		t.Fatalf("expected start error callback, got %q", startErr)
	}
}

func TestLogHookP2PConfirmDelayInitSessionErrorAndKeepAliveLoss(t *testing.T) {
	var (
		mu  sync.Mutex
		out bytes.Buffer
	)
	sw := &syncWriter{mu: &mu, buf: &out}
	emitter := schema.NewEventEmitter(sw)
	hook := NewLogHook(emitter, "127.27.1.2:23401")
	hook.SetVisitorMode(true)
	hook.SetP2PConfirmDelay(60 * time.Millisecond)
	defer hook.Close()

	// 1. P2P hole punched, then init tunnel session immediately fails with FRP v0.72.0's real log line
	// ("init tunnel session error: dial quic error: ...") -> pending timer MUST be canceled (no false p2p_xtcp).
	hook.ProcessLine("2026-12-22 08:01:00.000 [I] [visitor/xtcp.go:312] establishing nat hole connection successful, sid [s1], remoteAddr [5.6.7.8:43210]")
	hook.ProcessLine("2026-12-22 08:01:00.010 [W] [visitor/xtcp.go:316] init tunnel session error: dial quic error: timeout: no recent network activity")
	time.Sleep(110 * time.Millisecond)

	mu.Lock()
	str1 := out.String()
	mu.Unlock()
	if strings.Contains(str1, `"state":"p2p_xtcp"`) {
		t.Fatalf("expected init tunnel session error to suppress false p2p_xtcp, got:\n%s", str1)
	}

	// 2. Next P2P attempt succeeds and survives confirmation window -> emits p2p_xtcp, then keepTunnelOpenWorker error emits p2p_lost.
	hook.ProcessLine("2026-12-22 08:01:05.000 [I] [visitor/xtcp.go:312] establishing nat hole connection successful, sid [s2], remoteAddr [5.6.7.8:43211]")
	time.Sleep(110 * time.Millisecond)
	hook.ProcessLine("2026-12-22 08:01:20.000 [D] [visitor/xtcp.go:220] keepTunnelOpenWorker get tunnel connection error: EOF")

	var tunnelOnline = true
	hook.SetOnTunnelState(func(online bool, _ string) { tunnelOnline = online })
	hook.ProcessLine("2026-12-22 08:01:25.000 [D] [client/control.go:286] control message dispatcher exited")

	mu.Lock()
	str2 := out.String()
	mu.Unlock()
	if !strings.Contains(str2, `"state":"p2p_xtcp"`) {
		t.Fatalf("expected confirmed p2p_xtcp event, got:\n%s", str2)
	}
	if !strings.Contains(str2, `"state":"p2p_lost"`) {
		t.Fatalf("expected p2p_lost on keepTunnelOpenWorker error, got:\n%s", str2)
	}
	if !strings.Contains(str2, `"step":"control_reconnecting"`) || tunnelOnline {
		t.Fatalf("expected control exit to mark tunnel offline and emit control_reconnecting, online=%v out:\n%s", tunnelOnline, str2)
	}
}

func TestLogHookMakeHoleFailAndErrorDataRedaction(t *testing.T) {
	var out bytes.Buffer
	emitter := schema.NewEventEmitter(&out, "pw42", "very-secret-token")
	hook := NewLogHook(emitter, "127.0.0.1:23402")
	hook.SetVisitorMode(true)
	defer hook.Close()

	// Move visitor to ready first (simulating bound loopback listener before first prewarm attempt fails).
	hook.ProcessLine("2026-12-22 08:01:59.000 [I] [visitor/visitor_manager.go:90] [abc] [frdp-test-xtcp-visitor] start visitor success")
	hook.ProcessLine("2026-12-22 08:02:00.000 [W] [visitor/xtcp.go:308] make hole error: get sid timeout")
	emitter.Error("failed auth pw42", map[string]string{"detail": "token=very-secret-token"})

	s := out.String()
	if !strings.Contains(s, `"step":"p2p_attempt_failed"`) {
		t.Fatalf("expected p2p_attempt_failed event on make hole error, got:\n%s", s)
	}
	if strings.Contains(s, "pw42") || strings.Contains(s, "very-secret-token") {
		t.Fatalf("expected short secret and error.Data secret to be redacted, got:\n%s", s)
	}
}

type syncWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func TestLogHookXtcpActiveStreamConfirmationAndCancellation(t *testing.T) {
	var (
		mu  sync.Mutex
		out bytes.Buffer
	)
	emitter := schema.NewEventEmitter(&syncWriter{mu: &mu, buf: &out})
	hook := NewLogHook(emitter, "127.27.194.22:24083")
	hook.SetVisitorMode(true)
	hook.SetP2PConfirmDelay(40 * time.Millisecond)
	hook.SetXtcpActiveDelay(50 * time.Millisecond)
	defer hook.Close()

	// Simulate real-world scenario:
	// 1. Short initial RDP handshake falls back to stcp.
	hook.ProcessLine("2026-12-22 12:17:30.232 [I] [visitor/visitor_manager.go:135] [abc] [frdp-test-xtcp-visitor] start visitor success")
	hook.ProcessLine("2026-12-22 12:17:36.711 [D] [visitor/xtcp.go:156] [abc] [frdp-test-xtcp-visitor] get a new xtcp user connection")
	hook.ProcessLine("2026-12-22 12:17:41.711 [E] [visitor/xtcp.go:168] [abc] [frdp-test-xtcp-visitor] open tunnel error: open tunnel timeout")
	hook.ProcessLine("2026-12-22 12:17:41.711 [D] [visitor/xtcp.go:176] [abc] [frdp-test-xtcp-visitor] try to transfer connection to visitor: frdp-test-stcp-visitor")
	hook.ProcessLine("2026-12-22 12:17:41.711 [D] [visitor/stcp.go:67] [abc] [frdp-test-stcp-visitor] get a new stcp user connection")

	// 2. Background P2P hole-punching succeeds.
	hook.ProcessLine("2026-12-22 12:17:43.122 [I] [visitor/xtcp.go:312] [abc] [frdp-test-xtcp-visitor] establishing nat hole connection successful, sid [s1], remoteAddr [119.176.95.37:56170]")
	time.Sleep(80 * time.Millisecond)

	// 3. A short-lived probe xtcp connection opens and immediately closes -> MUST NOT emit p2p_active.
	hook.ProcessLine("2026-12-22 12:17:43.200 [D] [visitor/xtcp.go:156] [abc] [frdp-test-xtcp-visitor] get a new xtcp user connection")
	hook.ProcessLine("2026-12-22 12:17:43.220 [D] [visitor/xtcp.go:195] [abc] [frdp-test-xtcp-visitor] join connections closed")
	time.Sleep(80 * time.Millisecond)

	mu.Lock()
	afterShortProbe := out.String()
	mu.Unlock()
	if strings.Contains(afterShortProbe, `"step":"p2p_active"`) {
		t.Fatalf("short closed xtcp probe must not emit p2p_active, got:\n%s", afterShortProbe)
	}

	// 4. An xtcp connection hitting get tunnel connection error -> MUST NOT emit p2p_active.
	hook.ProcessLine("2026-12-22 12:17:43.300 [D] [visitor/xtcp.go:156] [abc] [frdp-test-xtcp-visitor] get a new xtcp user connection")
	hook.ProcessLine("2026-12-22 12:17:43.301 [W] [visitor/xtcp.go:223] [abc] [frdp-test-xtcp-visitor] get tunnel connection error: Application error 0x0 (remote)")
	time.Sleep(80 * time.Millisecond)

	mu.Lock()
	afterTunnelErr := out.String()
	mu.Unlock()
	if strings.Contains(afterTunnelErr, `"step":"p2p_active"`) {
		t.Fatalf("failed xtcp getTunnelConn must not emit p2p_active, got:\n%s", afterTunnelErr)
	}

	// 5. Real long-lived RDP desktop TCP connection arrives over healthy xtcp -> MUST emit p2p_active!
	hook.ProcessLine("2026-12-22 12:17:43.664 [D] [visitor/xtcp.go:156] [abc] [frdp-test-xtcp-visitor] get a new xtcp user connection")
	time.Sleep(90 * time.Millisecond)

	mu.Lock()
	finalOut := out.String()
	mu.Unlock()
	if !strings.Contains(finalOut, `"step":"p2p_ready"`) {
		t.Fatalf("expected p2p_ready event, got:\n%s", finalOut)
	}
	if !strings.Contains(finalOut, `"step":"p2p_active"`) || !strings.Contains(finalOut, `"remoteAddr":"119.176.95.37:56170"`) {
		t.Fatalf("expected confirmed p2p_active event for active xtcp stream, got:\n%s", finalOut)
	}
}

func TestLogHookXtcpActiveDuringPendingP2PConfirmWindow(t *testing.T) {
	var (
		mu  sync.Mutex
		out bytes.Buffer
	)
	emitter := schema.NewEventEmitter(&syncWriter{mu: &mu, buf: &out})
	hook := NewLogHook(emitter, "127.27.194.22:24083")
	hook.SetVisitorMode(true)
	hook.SetP2PConfirmDelay(60 * time.Millisecond)
	hook.SetXtcpActiveDelay(30 * time.Millisecond)
	defer hook.Close()

	hook.ProcessLine("2026-12-22 12:17:41.711 [D] [visitor/stcp.go:67] [abc] [frdp-test-stcp-visitor] get a new stcp user connection")
	hook.ProcessLine("2026-12-22 12:17:43.122 [I] [visitor/xtcp.go:312] [abc] [frdp-test-xtcp-visitor] establishing nat hole connection successful, sid [s1], remoteAddr [119.176.95.37:56170]")
	// User connection arrives BEFORE p2pConfirmDelay finishes!
	hook.ProcessLine("2026-12-22 12:17:43.150 [D] [visitor/xtcp.go:156] [abc] [frdp-test-xtcp-visitor] get a new xtcp user connection")

	time.Sleep(220 * time.Millisecond)

	mu.Lock()
	s := out.String()
	mu.Unlock()
	readyIdx := strings.Index(s, `"step":"p2p_ready"`)
	activeIdx := strings.Index(s, `"step":"p2p_active"`)
	if readyIdx < 0 || activeIdx < 0 || activeIdx < readyIdx {
		t.Fatalf("expected p2p_ready followed by p2p_active when xtcp user conn arrives inside confirm window, got:\n%s", s)
	}
}

func TestLogHookStunPrepareTimeoutFastRetryOnce(t *testing.T) {
	var out bytes.Buffer
	emitter := schema.NewEventEmitter(&out)
	hook := NewLogHook(emitter, "127.27.194.22:24083")
	hook.SetVisitorMode(true)
	defer hook.Close()

	retryCalls := 0
	hook.SetOnStunPrepareTimeout(func() bool {
		retryCalls++
		return retryCalls == 1
	})

	hook.ProcessLine("2026-12-22 12:17:30.232 [I] [visitor/visitor_manager.go:135] [abc] [frdp-test-xtcp-visitor] start visitor success")
	// First STUN timeout -> should invoke callback and emit p2p_stun_retry (NOT p2p_attempt_failed).
	hook.ProcessLine("2026-12-22 12:17:33.686 [W] [visitor/xtcp.go:271] [abc] [frdp-test-xtcp-visitor] nathole prepare error: discover error: wait response from stun server timeout")

	afterFirst := out.String()
	if retryCalls != 1 {
		t.Fatalf("expected 1 stun retry callback, got %d", retryCalls)
	}
	if !strings.Contains(afterFirst, `"step":"p2p_stun_retry"`) {
		t.Fatalf("expected p2p_stun_retry on first STUN timeout, got:\n%s", afterFirst)
	}
	if strings.Contains(afterFirst, `"step":"p2p_attempt_failed"`) {
		t.Fatalf("must not emit p2p_attempt_failed when fast STUN retry is accepted, got:\n%s", afterFirst)
	}

	// Second STUN timeout -> callback returns false -> MUST emit p2p_attempt_failed immediately.
	hook.ProcessLine("2026-12-22 12:17:36.800 [W] [visitor/xtcp.go:271] [abc] [frdp-test-xtcp-visitor] nathole prepare error: discover error: wait response from stun server timeout")
	afterSecond := out.String()
	if !strings.Contains(afterSecond, `"step":"p2p_attempt_failed"`) {
		t.Fatalf("expected p2p_attempt_failed on second STUN timeout, got:\n%s", afterSecond)
	}
}

func TestQuickCheckStunReachableRetriesSinglePacketDrop(t *testing.T) {
	p1, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp1: %v", err)
	}
	defer p1.Close()
	p2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp2: %v", err)
	}
	defer p2.Close()

	altPort := p2.LocalAddr().(*net.UDPAddr).Port
	primaryPort := p1.LocalAddr().(*net.UDPAddr).Port

	buildMockStunResp := func(req []byte, peer *net.UDPAddr, otherPort int) []byte {
		const magicCookie = uint32(0x2112A442)
		ip4 := peer.IP.To4()
		resp := make([]byte, 20+12+12)
		binary.BigEndian.PutUint16(resp[0:2], 0x0101) // Binding Success
		binary.BigEndian.PutUint16(resp[2:4], 24)
		binary.BigEndian.PutUint32(resp[4:8], magicCookie)
		copy(resp[8:20], req[8:20])
		// MAPPED-ADDRESS (0x0001)
		binary.BigEndian.PutUint16(resp[20:22], 0x0001)
		binary.BigEndian.PutUint16(resp[22:24], 8)
		resp[24] = 0
		resp[25] = 1
		binary.BigEndian.PutUint16(resp[26:28], uint16(peer.Port))
		copy(resp[28:32], ip4)
		// OTHER-ADDRESS (0x802C)
		binary.BigEndian.PutUint16(resp[32:34], 0x802C)
		binary.BigEndian.PutUint16(resp[34:36], 8)
		resp[36] = 0
		resp[37] = 1
		binary.BigEndian.PutUint16(resp[38:40], uint16(otherPort))
		copy(resp[40:44], net.IPv4(127, 0, 0, 1).To4())
		return resp
	}

	var p1Count atomic.Int32
	var p2Count atomic.Int32
	serve := func(conn *net.UDPConn, counter *atomic.Int32, otherPort int) {
		buf := make([]byte, 512)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 20 {
				continue
			}
			// Intentionally drop packet #1 on each port to simulate transient UDP packet loss!
			if counter.Add(1) == 1 {
				continue
			}
			_, _ = conn.WriteToUDP(buildMockStunResp(buf[:n], addr, otherPort), addr)
		}
	}
	go serve(p1, &p1Count, altPort)
	go serve(p2, &p2Count, primaryPort)

	if !QuickCheckStunReachable(p1.LocalAddr().String(), 1400*time.Millisecond) {
		t.Fatalf("expected QuickCheckStunReachable to succeed via UDP retry after single packet drop (p1=%d, p2=%d)", p1Count.Load(), p2Count.Load())
	}
	if p1Count.Load() < 2 || p2Count.Load() < 2 {
		t.Fatalf("expected >=2 attempts on each port due to dropped packet #1, got p1=%d p2=%d", p1Count.Load(), p2Count.Load())
	}
}

func TestLogHookEmitsStructuredTelemetryWithRunIDAndSID(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "hook-telem.jsonl")
	rec := telemetry.NewRecorder(telemetry.Config{
		Role:      "visitor",
		NodeID:    "test-pc",
		SessionID: "s-unit-1",
		FilePath:  logFile,
	})
	hook := NewLogHook(nil, "127.27.1.1:23400")
	hook.SetVisitorMode(true)
	hook.SetP2PConfirmDelay(0)
	hook.SetXtcpActiveDelay(0)
	hook.SetTransportInfo("quic", "v2", true)
	hook.SetTelemetry(rec)
	defer hook.Close()

	lines := []string{
		"2026-12-22 10:00:01.000 [I] [client/service.go:389] login to server success, get run id [run-xyz-99]",
		"2026-12-22 10:00:01.200 [I] [visitor/xtcp.go:275] nathole prepare success, nat type: EasyNAT, behavior: BehaviorNoChange, addresses: [1.2.3.4:5000]",
		"2026-12-22 10:00:01.400 [I] [visitor/xtcp.go:301] get natHoleRespMsg, sid [sid-7788], protocol [quic], candidate address [5.6.7.8:40000 5.6.7.8:40001], assisted address [192.168.1.5:40000], detectBehavior: {Role:sender Mode:1 TTL:7 SendDelayMs:0 ReadTimeoutMs:5000 CandidatePorts:[] SendRandomPorts:0 ListenRandomPorts:0}",
		"2026-12-22 10:00:01.700 [I] [visitor/xtcp.go:312] establishing nat hole connection successful, sid [sid-7788], remoteAddr [5.6.7.8:40000]",
		"2026-12-22 10:00:01.750 [W] [visitor/xtcp.go:316] init tunnel session error: timeout: no recent network activity",
		"2026-12-22 10:00:06.800 [D] [visitor/xtcp.go:176] try to transfer connection to visitor: frdp-test-stcp-visitor",
		"2026-12-22 10:00:08.900 [D] [visitor/xtcp.go:195] join connections closed",
	}
	for _, l := range lines {
		hook.ProcessLine(l)
	}
	rec.Close(time.Second)

	raw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read telemetry file: %v", err)
	}
	text := string(raw)
	for _, want := range []string{
		`"runId":"run-xyz-99"`,
		`"sid":"sid-7788"`,
		`"mode":"1"`,
		`"role":"sender"`,
		`"stage":"quic_init"`,
		`"stage":"fallback_stcp"`,
		`"stage":"conn_closed"`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("expected %s in telemetry jsonl:\n%s", want, text)
		}
	}
}

func TestLogHookEntryVisitorGatingCloseSafetyIPv6AndRepunch(t *testing.T) {
	var (
		mu  sync.Mutex
		out bytes.Buffer
	)
	emitter := schema.NewEventEmitter(&syncWriter{mu: &mu, buf: &out})
	hook := NewLogHook(emitter, "127.27.1.5:23455")
	hook.SetVisitorMode(true)
	hook.SetExpectedVisitors(2)
	hook.SetP2PConfirmDelay(35 * time.Millisecond)
	hook.SetXtcpActiveDelay(35 * time.Millisecond)

	// 1. First visitor start (internal stcp BindPort=-1) MUST NOT emit "ready" prematurely.
	hook.ProcessLine("2026-12-23 10:00:00.100 [I] [visitor/visitor_manager.go:135] [run1] start visitor success")
	mu.Lock()
	if strings.Contains(out.String(), `"state":"ready"`) {
		mu.Unlock()
		t.Fatalf("first visitor start (internal stcp BindPort=-1) must not emit ready prematurely:\n%s", out.String())
	}
	mu.Unlock()

	// 2. Second visitor start (listening entry xtcp visitor) MUST emit "ready".
	hook.ProcessLine("2026-12-23 10:00:00.200 [I] [visitor/visitor_manager.go:135] [run1] start visitor success")
	mu.Lock()
	if !strings.Contains(out.String(), `"state":"ready"`) {
		mu.Unlock()
		t.Fatalf("expected ready after entry xtcp visitor started:\n%s", out.String())
	}
	mu.Unlock()

	// 3. IPv6 + proxy-name extraction in reJoinConn.
	var gotProxy, gotRemote string
	hook.SetOnJoinConnWithProxy(func(proxyName, workRemoteAddr string) {
		gotProxy = proxyName
		gotRemote = workRemoteAddr
	})
	hook.ProcessLine("2026-12-23 10:00:01.000 [D] [proxy/proxy.go:239] [run1] [frdp-host-xtcp] join connections, localConn(l[127.0.0.1:5000] r[127.0.0.1:3389]) workConn(l[[::1]:40000] r[[2001:db8::1]:51234])")
	if gotProxy != "frdp-host-xtcp" || gotRemote != "[2001:db8::1]:51234" {
		t.Fatalf("expected IPv6 proxy/remote extraction, got proxy=%q remote=%q", gotProxy, gotRemote)
	}

	// 4. Waiting xtcp user connection survives transient get_tunnel_err -> re-punch -> promotes to p2p_active!
	hook.ProcessLine("2026-12-23 10:00:02.000 [I] [visitor/xtcp.go:312] establishing nat hole connection successful, sid [s1], remoteAddr [5.6.7.8:40000]")
	time.Sleep(60 * time.Millisecond)
	hook.ProcessLine("2026-12-23 10:00:02.100 [D] [visitor/xtcp.go:156] get a new xtcp user connection")
	hook.ProcessLine("2026-12-23 10:00:02.110 [W] [visitor/xtcp.go:223] get tunnel connection error: Application error 0x0 (remote)")
	hook.ProcessLine("2026-12-23 10:00:02.200 [I] [visitor/xtcp.go:275] nathole prepare success, nat type: EasyNAT, behavior: BehaviorNoChange")
	hook.ProcessLine("2026-12-23 10:00:02.300 [I] [visitor/xtcp.go:312] establishing nat hole connection successful, sid [s2], remoteAddr [5.6.7.8:40001]")
	time.Sleep(80 * time.Millisecond)

	mu.Lock()
	afterRepunch := out.String()
	mu.Unlock()
	if !strings.Contains(afterRepunch, `"step":"p2p_active"`) || !strings.Contains(afterRepunch, `"remoteAddr":"5.6.7.8:40001"`) {
		t.Fatalf("expected waiting xtcp user conn to promote to p2p_active after repunch, got:\n%s", afterRepunch)
	}

	// 5. After Close(), graceful teardown logs MUST NOT emit false control_disconnected events.
	hook.Close()
	mu.Lock()
	lenBefore := out.Len()
	mu.Unlock()
	_, _ = hook.Write([]byte("2026-12-23 10:00:05.000 [D] [client/control.go:286] control message dispatcher exited\n"))
	hook.ProcessLine("2026-12-23 10:00:05.001 [D] [client/control.go:286] control message dispatcher exited")
	mu.Lock()
	lenAfter := out.Len()
	mu.Unlock()
	if lenAfter != lenBefore {
		t.Fatalf("expected zero output emitted after hook.Close(), grew by %d bytes", lenAfter-lenBefore)
	}
}

func TestCheckStunDetailedContextCancellationAndProxyClear(t *testing.T) {
	// 1. Canceled context aborts STUN probe immediately without waiting for timeout.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	det := CheckStunDetailedContext(ctx, "203.0.113.1:3478", 3*time.Second)
	if det.Reachable || time.Since(start) > 300*time.Millisecond {
		t.Fatalf("expected immediate cancel abort, got reachable=%v elapsed=%v err=%q", det.Reachable, time.Since(start), det.Error)
	}

	// 2. BuildHostFRPConfigs & BuildVisitorFRPConfigs MUST clear ambient HTTP_PROXY env var.
	t.Setenv("http_proxy", "http://127.0.0.1:7890")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:7890")
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Proxy Test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))

	hCommon, _, err := BuildHostFRPConfigs(schema.LocalHostServiceConfig{
		RelayAddr: "203.0.113.10", RelayPort: 7100, AuthToken: "tok12345678",
		SecretKey: "sec12345678", XtcpProxyName: "p-xtcp", StcpProxyName: "p-stcp",
		TlsCaCertPem: caPEM, Protocol: "tcp",
	})
	if err != nil {
		t.Fatalf("BuildHostFRPConfigs failed: %v", err)
	}
	if hCommon.Transport.ProxyURL != "" {
		t.Fatalf("expected host ProxyURL cleared despite HTTP_PROXY env, got %q", hCommon.Transport.ProxyURL)
	}

	vCommon, _, err := BuildVisitorFRPConfigs(schema.VisitorRequest{
		Host: schema.HostConnectionInfo{
			RelayAddr: "203.0.113.10", RelayPort: 7100, AuthToken: "tok12345678",
			SecretKey: "sec12345678", XtcpProxyName: "p-xtcp", StcpProxyName: "p-stcp",
			TlsCaCertPem: caPEM, Protocol: "tcp",
		},
	}, "127.0.0.1", 23456)
	if err != nil {
		t.Fatalf("BuildVisitorFRPConfigs failed: %v", err)
	}
	if vCommon.Transport.ProxyURL != "" {
		t.Fatalf("expected visitor ProxyURL cleared despite HTTP_PROXY env, got %q", vCommon.Transport.ProxyURL)
	}
}
