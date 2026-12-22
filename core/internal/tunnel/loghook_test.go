package tunnel

import (
	"bytes"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/frdp/core/internal/schema"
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

	// 1. P2P hole punched, then init tunnel session immediately fails -> pending timer MUST be canceled (no false p2p_xtcp).
	hook.ProcessLine("2026-12-22 08:01:00.000 [I] [visitor/xtcp.go:312] establishing nat hole connection successful, sid [s1], remoteAddr [5.6.7.8:43210]")
	hook.ProcessLine("2026-12-22 08:01:00.010 [W] [visitor/xtcp.go:316] init tunnel session error: timeout: no recent network activity")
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
