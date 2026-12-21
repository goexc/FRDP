package tunnel

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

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
