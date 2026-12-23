package tunnel

import (
	"bytes"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	frplog "github.com/fatedier/frp/pkg/util/log"
	goliblog "github.com/fatedier/golib/log"

	"github.com/frdp/core/internal/schema"
	"github.com/frdp/core/internal/telemetry"
)

type frpLogDispatcher struct {
	active atomic.Pointer[LogHook]
}

func (d *frpLogDispatcher) Write(p []byte) (int, error) {
	if h := d.active.Load(); h != nil {
		return h.Write(p)
	}
	return len(p), nil
}

var (
	globalLogDispatch     frpLogDispatcher
	globalLogDispatchOnce sync.Once
)

const (
	defaultP2PConfirmDelay = 350 * time.Millisecond
	defaultXtcpActiveDelay = 350 * time.Millisecond
)

var (
	reNatPrepare    = regexp.MustCompile(`nathole prepare success, nat type:\s*([^,]+),\s*behavior:\s*([^,]+)`)
	reNatHoleResp   = regexp.MustCompile(`get natHoleRespMsg, sid \[([^\]]+)\], protocol \[([^\]]+)\], candidate address \[([^\]]*)\], assisted address \[([^\]]*)\], detectBehavior:\s*(.+)$`)
	reP2PReady      = regexp.MustCompile(`establishing nat hole connection successful, sid \[([^\]]+)\], remoteAddr \[([^\]]+)\]`)
	reInitSessErr   = regexp.MustCompile(`init tunnel session error:\s*(.+)$`)
	reDialQuicErr   = regexp.MustCompile(`(?:dial quic error|quic accept connection error):\s*(.+)$`)
	reKeepAliveErr  = regexp.MustCompile(`keepTunnelOpenWorker get tunnel connection error:\s*(.+)$`)
	reOpenTunnelErr = regexp.MustCompile(`open tunnel error:\s*(.+)$`)
	reGetTunnelErr  = regexp.MustCompile(`get tunnel connection error:\s*(.+)$`)
	reFallback      = regexp.MustCompile(`try to transfer connection to visitor:\s*(\S+)`)
	reStcpConn      = regexp.MustCompile(`get a new stcp user connection`)
	reXtcpUserConn  = regexp.MustCompile(`get a new xtcp user connection`)
	reJoinClosed    = regexp.MustCompile(`join connections closed`)
	reProxyStart    = regexp.MustCompile(`\[([^\]]+)\] start proxy success`)
	reVisitorRun    = regexp.MustCompile(`\[([^\]]+)\] start visitor success`)
	reStartErr      = regexp.MustCompile(`start error:\s*(.+)$`)
	reLoginOK       = regexp.MustCompile(`login to server success`)
	reLoginRunID    = regexp.MustCompile(`login to server success, get run id \[([^\]]+)\]`)
	reMakeHoleEr    = regexp.MustCompile(`(make hole error|nathole precheck error|nathole prepare error|nathole exchange info error):\s*(.+)$`)
	reLoginErr      = regexp.MustCompile(`connect to server error:\s*(.+)$`)
	reControlExit   = regexp.MustCompile(`control message dispatcher exited`)
	reJoinConn      = regexp.MustCompile(`(?:\[([^\[\]]+)\]\s+)?join connections, localConn\(l\[.+?\] r\[.+?\]\) workConn\(l\[.+?\] r\[(.+?)\]\)`)
	reBehaviorRole  = regexp.MustCompile(`Role:(\S+)`)
	reBehaviorMode  = regexp.MustCompile(`Mode:(\d+)`)
	reBehaviorTTL   = regexp.MustCompile(`TTL:(\d+)`)
)

// LogHook implements io.Writer to intercept FRP v0.72.0 internal logs and emit
// structured state transitions for the native desktop UI.
type LogHook struct {
	procMu              sync.RWMutex
	mu                  sync.Mutex
	buf                 bytes.Buffer
	emitter             *schema.EventEmitter
	telemetryRec        *telemetry.Recorder
	localAddr           string
	isVisitor           bool
	expectedVisitors    int
	startedVisitors     int
	protocol            string
	wireProtocol        string
	tlsVerified         bool
	runID               string
	currentSID          string
	natType             string
	natBehavior         string
	lastHoleMode        string
	lastHoleRole        string
	lastHoleStart       time.Time
	lastConnStart       time.Time
	activeConnPath      string
	mode                string // "connecting", "ready", "p2p_xtcp", "relay_stcp"
	remote              string
	closed              bool
	hasUserConn         bool
	pendingUserXtcpWait bool
	p2pConfirmDelay     time.Duration
	pendingP2PTimer     *time.Timer
	pendingP2PSeq       uint64
	xtcpActiveDelay     time.Duration
	pendingXtcpTimer    *time.Timer
	pendingXtcpSeq      uint64

	onReady              func()
	readyOnce            sync.Once
	onP2P                func(remoteAddr string)
	onJoinConn           func(workRemoteAddr string)
	onJoinConnWithProxy  func(proxyName, workRemoteAddr string)
	onStartError         func(errMsg string)
	onTunnelState        func(online bool, errMsg string)
	onStunPrepareTimeout func() bool
}

func NewLogHook(emitter *schema.EventEmitter, localAddr string) *LogHook {
	return &LogHook{
		emitter:         emitter,
		localAddr:       localAddr,
		mode:            "connecting",
		p2pConfirmDelay: 0, // Zero by default for deterministic unit tests; RunVisitor enables defaultP2PConfirmDelay.
	}
}

func (h *LogHook) SetVisitorMode(isVisitor bool) {
	h.mu.Lock()
	h.isVisitor = isVisitor
	if isVisitor && h.p2pConfirmDelay == 0 {
		h.p2pConfirmDelay = defaultP2PConfirmDelay
	}
	if isVisitor && h.xtcpActiveDelay == 0 {
		h.xtcpActiveDelay = defaultXtcpActiveDelay
	}
	h.mu.Unlock()
}

func (h *LogHook) SetP2PConfirmDelay(d time.Duration) {
	h.mu.Lock()
	h.p2pConfirmDelay = d
	h.mu.Unlock()
}

func (h *LogHook) SetXtcpActiveDelay(d time.Duration) {
	h.mu.Lock()
	h.xtcpActiveDelay = d
	h.mu.Unlock()
}

func (h *LogHook) SetOnStunPrepareTimeout(fn func() bool) {
	h.mu.Lock()
	h.onStunPrepareTimeout = fn
	h.mu.Unlock()
}

func (h *LogHook) SetTransportInfo(protocol, wireProtocol string, tlsVerified bool) {
	h.mu.Lock()
	h.protocol = protocol
	h.wireProtocol = wireProtocol
	h.tlsVerified = tlsVerified
	h.mu.Unlock()
}

// SetTelemetry attaches an optional structured JSONL telemetry recorder to capture
// cross-node runID/sid correlation, P2P stages, and protocol switches.
func (h *LogHook) SetTelemetry(rec *telemetry.Recorder) {
	h.mu.Lock()
	h.telemetryRec = rec
	h.mu.Unlock()
}

func (h *LogHook) recordTelemetry(ev telemetry.Event) {
	h.mu.Lock()
	rec := h.telemetryRec
	proto := h.protocol
	runID := h.runID
	sid := h.currentSID
	h.mu.Unlock()
	if rec == nil {
		return
	}
	if ev.Proto == "" {
		ev.Proto = proto
	}
	if ev.RunID == "" {
		ev.RunID = runID
	}
	if ev.SID == "" {
		ev.SID = sid
	}
	rec.Record(ev)
}

func (h *LogHook) SetOnReady(fn func()) {
	h.mu.Lock()
	h.onReady = fn
	h.mu.Unlock()
}

func (h *LogHook) SetOnP2P(fn func(remoteAddr string)) {
	h.mu.Lock()
	h.onP2P = fn
	h.mu.Unlock()
}

func (h *LogHook) SetExpectedVisitors(n int) {
	h.mu.Lock()
	h.expectedVisitors = n
	h.mu.Unlock()
}

func (h *LogHook) SetOnJoinConn(fn func(workRemoteAddr string)) {
	h.mu.Lock()
	h.onJoinConn = fn
	h.mu.Unlock()
}

func (h *LogHook) SetOnJoinConnWithProxy(fn func(proxyName, workRemoteAddr string)) {
	h.mu.Lock()
	h.onJoinConnWithProxy = fn
	h.mu.Unlock()
}

func (h *LogHook) SetOnStartError(fn func(errMsg string)) {
	h.mu.Lock()
	h.onStartError = fn
	h.mu.Unlock()
}

func (h *LogHook) SetOnTunnelState(fn func(online bool, errMsg string)) {
	h.mu.Lock()
	h.onTunnelState = fn
	h.mu.Unlock()
}

// Close unregisters this hook from FRP's global logger, waits for any in-flight Write/ProcessLine
// call to finish, and cancels pending confirmation timers so zero events escape after teardown.
func (h *LogHook) Close() {
	globalLogDispatch.active.CompareAndSwap(h, nil)
	h.procMu.Lock()
	h.mu.Lock()
	h.closed = true
	h.cancelPendingP2PLocked()
	h.cancelPendingXtcpLocked()
	h.mu.Unlock()
	h.procMu.Unlock()
}

func (h *LogHook) cancelPendingP2PLocked() {
	h.pendingP2PSeq++
	if h.pendingP2PTimer != nil {
		h.pendingP2PTimer.Stop()
		h.pendingP2PTimer = nil
	}
}

func (h *LogHook) cancelPendingXtcpLocked() {
	h.pendingXtcpSeq++
	if h.pendingXtcpTimer != nil {
		h.pendingXtcpTimer.Stop()
		h.pendingXtcpTimer = nil
	}
}

func (h *LogHook) emitLog(level, msg string) {
	if h.emitter != nil {
		h.emitter.Log(level, msg)
	}
}

func (h *LogHook) emitState(state, step, localAddr, remoteAddr, natType, proto, wireProto string, tlsVerified bool, msg string) {
	if h.emitter != nil {
		h.emitter.StateWithTransport(state, step, localAddr, remoteAddr, natType, proto, wireProto, tlsVerified, msg)
	}
}

// Install atomically routes FRP's package-global logger into this LogHook at debug level
// via a process-wide thread-safe dispatcher (zero data race on frplog.Logger across reconnects).
func (h *LogHook) Install() {
	globalLogDispatch.active.Store(h)
	globalLogDispatchOnce.Do(func() {
		writer := goliblog.NewConsoleWriter(goliblog.ConsoleConfig{
			Colorful: false,
		}, &globalLogDispatch)
		frplog.Logger = frplog.Logger.WithOptions(
			goliblog.WithOutput(writer),
			goliblog.WithLevel(goliblog.DebugLevel),
		)
	})
}

func (h *LogHook) Write(p []byte) (int, error) {
	h.procMu.RLock()
	defer h.procMu.RUnlock()

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return len(p), nil
	}
	h.buf.Write(p)
	var lines []string
	for {
		line, err := h.buf.ReadString('\n')
		if err != nil {
			h.buf.WriteString(line)
			break
		}
		lines = append(lines, strings.TrimSpace(line))
	}
	h.mu.Unlock()

	for _, line := range lines {
		if line != "" {
			h.ProcessLine(line)
		}
	}
	return len(p), nil
}

// mightMatchAnyState performs a fast substring pre-filter before running regexes,
// avoiding 18 regex evaluations on every high-frequency heartbeat/stream debug line.
func mightMatchAnyState(line string) bool {
	return strings.Contains(line, "join connections,") ||
		strings.Contains(line, "join connections closed") ||
		strings.Contains(line, "login to server") ||
		strings.Contains(line, "nathole") ||
		strings.Contains(line, "nat hole") ||
		strings.Contains(line, "natHoleRespMsg") ||
		strings.Contains(line, "init tunnel session error") ||
		strings.Contains(line, "dial quic error") ||
		strings.Contains(line, "quic accept connection error") ||
		strings.Contains(line, "keepTunnelOpenWorker") ||
		strings.Contains(line, "open tunnel error") ||
		strings.Contains(line, "get tunnel connection error") ||
		strings.Contains(line, "transfer connection to visitor") ||
		strings.Contains(line, "stcp user connection") ||
		strings.Contains(line, "xtcp user connection") ||
		strings.Contains(line, "start proxy success") ||
		strings.Contains(line, "start visitor success") ||
		strings.Contains(line, "start error:") ||
		strings.Contains(line, "make hole error") ||
		strings.Contains(line, "connect to server error") ||
		strings.Contains(line, "control message dispatcher exited")
}

// ProcessLine parses a single FRP log line and emits structured state/log events.
func (h *LogHook) ProcessLine(line string) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.mu.Unlock()

	level := detectLevel(line)
	h.emitLog(level, line)

	if !mightMatchAnyState(line) {
		return
	}

	if m := reJoinConn.FindStringSubmatch(line); len(m) >= 3 {
		proxyName := strings.TrimSpace(m[1])
		if strings.Contains(proxyName, ".go:") || strings.Contains(proxyName, "/") {
			proxyName = ""
		}
		workRemote := strings.TrimSpace(m[2])
		h.mu.Lock()
		onJoin := h.onJoinConn
		onJoinProxy := h.onJoinConnWithProxy
		h.mu.Unlock()
		if workRemote != "" {
			if onJoinProxy != nil {
				onJoinProxy(proxyName, workRemote)
			} else if onJoin != nil {
				onJoin(workRemote)
			}
		}
		return
	}

	if reControlExit.MatchString(line) {
		h.mu.Lock()
		h.cancelPendingP2PLocked()
		h.cancelPendingXtcpLocked()
		h.mode = "connecting"
		h.remote = ""
		h.startedVisitors = 0
		local := h.localAddr
		nat := h.natType
		proto, wireProto, tlsVer := h.protocol, h.wireProtocol, h.tlsVerified
		onTunnel := h.onTunnelState
		h.mu.Unlock()
		h.emitState("connecting", "control_reconnecting", local, "", nat, proto, wireProto, tlsVer, "与公网中转服务器的控制连接已断开，正在重连...")
		h.recordTelemetry(telemetry.Event{
			Event:  "ctrl_switch",
			Level:  "warn",
			Proto:  proto,
			Stage:  "control_disconnected",
			Reason: "control_message_dispatcher_exited",
			OK:     telemetry.BoolPtr(false),
		})
		if onTunnel != nil {
			onTunnel(false, "控制连接断开，正在重连")
		}
		return
	}

	if m := reLoginErr.FindStringSubmatch(line); len(m) >= 2 {
		errTxt := strings.TrimSpace(m[1])
		h.mu.Lock()
		h.cancelPendingP2PLocked()
		h.cancelPendingXtcpLocked()
		h.mode = "connecting"
		h.remote = ""
		h.startedVisitors = 0
		local := h.localAddr
		nat := h.natType
		proto, wireProto, tlsVer := h.protocol, h.wireProtocol, h.tlsVerified
		onTunnel := h.onTunnelState
		h.mu.Unlock()
		h.emitState("connecting", "login_retry", local, "", nat, proto, wireProto, tlsVer, "连接中转服务器重试中: "+errTxt)
		h.recordTelemetry(telemetry.Event{
			Event:  "ctrl_dial",
			Level:  "warn",
			Proto:  proto,
			Stage:  "login_retry",
			OK:     telemetry.BoolPtr(false),
			Error:  errTxt,
		})
		if onTunnel != nil {
			onTunnel(false, errTxt)
		}
		return
	}

	if reLoginOK.MatchString(line) {
		var extractedRunID string
		if rm := reLoginRunID.FindStringSubmatch(line); len(rm) >= 2 {
			extractedRunID = strings.TrimSpace(rm[1])
		}
		h.mu.Lock()
		if extractedRunID != "" {
			h.runID = extractedRunID
		}
		rec := h.telemetryRec
		isVisitor := h.isVisitor
		if !isVisitor && h.mode == "connecting" {
			h.mode = "ready"
		}
		mode := h.mode
		nat := h.natType
		local := h.localAddr
		remote := h.remote
		proto, wireProto, tlsVer := h.protocol, h.wireProtocol, h.tlsVerified
		onReady := h.onReady
		onTunnel := h.onTunnelState
		h.mu.Unlock()
		if rec != nil && extractedRunID != "" {
			rec.SetRunID(extractedRunID)
		}
		h.recordTelemetry(telemetry.Event{
			Event: "ctrl_dial",
			Proto: proto,
			RunID: extractedRunID,
			Stage: "login_ok",
			OK:    telemetry.BoolPtr(true),
			Fields: map[string]any{
				"wireProtocol": wireProto,
				"tlsVerified":  tlsVer,
			},
		})
		if isVisitor {
			// Visitor must NOT declare "ready" until visitor.Run() actually binds the local loopback listener!
			msg := "已登录公网中转服务器，正在启动本地回环入口..."
			if mode != "connecting" {
				msg = "已登录公网中转服务器，隧道准备就绪"
			}
			h.emitState(mode, "login_ok", local, remote, nat, proto, wireProto, tlsVer, msg)
		} else {
			h.emitState(mode, "login_ok", local, remote, nat, proto, wireProto, tlsVer, "已登录公网中转服务器，隧道准备就绪")
			if onReady != nil {
				h.readyOnce.Do(onReady)
			}
		}
		if onTunnel != nil {
			onTunnel(true, "")
		}
		return
	}

	if m := reNatPrepare.FindStringSubmatch(line); len(m) >= 3 {
		natTypeRaw := strings.TrimSpace(m[1])
		behaviorRaw := strings.TrimSpace(m[2])
		nat := natTypeRaw + " (" + behaviorRaw + ")"
		h.mu.Lock()
		h.natType = nat
		h.natBehavior = behaviorRaw
		// Start a fresh hole-punching cycle: clear stale sid/mode/role from any prior round.
		h.currentSID = ""
		h.lastHoleMode = ""
		h.lastHoleRole = ""
		h.lastHoleStart = time.Now()
		rec := h.telemetryRec
		mode := h.mode
		local := h.localAddr
		remote := h.remote
		proto, wireProto, tlsVer := h.protocol, h.wireProtocol, h.tlsVerified
		h.mu.Unlock()
		if rec != nil {
			rec.SetSID("")
		}
		h.emitState(mode, "nat_prepare", local, remote, nat, proto, wireProto, tlsVer, "本机 NAT 类型探测完成: "+nat)
		h.recordTelemetry(telemetry.Event{
			Event: "p2p_attempt",
			Stage: "prepare",
			OK:    telemetry.BoolPtr(true),
			Fields: map[string]any{
				"natType":  natTypeRaw,
				"behavior": behaviorRaw,
			},
		})
		return
	}

	if m := reNatHoleResp.FindStringSubmatch(line); len(m) >= 6 {
		sid := strings.TrimSpace(m[1])
		holeProto := strings.TrimSpace(m[2])
		candStr := strings.TrimSpace(m[3])
		assistStr := strings.TrimSpace(m[4])
		behaviorDesc := strings.TrimSpace(m[5])
		candCount := countSpaceTokens(candStr)
		assistCount := countSpaceTokens(assistStr)
		role := extractFirstGroup(reBehaviorRole, behaviorDesc)
		holeMode := extractFirstGroup(reBehaviorMode, behaviorDesc)
		ttl := extractFirstGroup(reBehaviorTTL, behaviorDesc)

		h.mu.Lock()
		h.currentSID = sid
		h.lastHoleMode = holeMode
		h.lastHoleRole = role
		if h.lastHoleStart.IsZero() {
			h.lastHoleStart = time.Now()
		}
		rec := h.telemetryRec
		h.mu.Unlock()

		if rec != nil && sid != "" {
			rec.SetSID(sid)
		}
		h.recordTelemetry(telemetry.Event{
			Event: "p2p_attempt",
			SID:   sid,
			Stage: "exchange",
			OK:    telemetry.BoolPtr(true),
			Fields: map[string]any{
				"holeProtocol":   holeProto,
				"mode":           holeMode,
				"role":           role,
				"ttl":            ttl,
				"candidateCount": candCount,
				"assistedCount":  assistCount,
			},
		})
		return
	}

	// Check reInitSessErr BEFORE reDialQuicErr because FRP v0.72.0 emits
	// "init tunnel session error: dial quic error: <err>" which matches both regexes.
	if m := reInitSessErr.FindStringSubmatch(line); len(m) >= 2 {
		errTxt := strings.TrimSpace(m[1])
		h.mu.Lock()
		hadPending := h.pendingP2PTimer != nil
		h.cancelPendingP2PLocked()
		h.cancelPendingXtcpLocked()
		wasP2P := h.mode == "p2p_xtcp"
		if wasP2P {
			h.mode = "ready"
			h.remote = ""
		}
		local := h.localAddr
		nat := h.natType
		proto, wireProto, tlsVer := h.protocol, h.wireProtocol, h.tlsVerified
		holeMode := h.lastHoleMode
		holeRole := h.lastHoleRole
		h.mu.Unlock()
		h.emitLog("warn", "P2P QUIC 隧道握手失败（可能存在 MTU 黑洞或 UDP 拦截），将自动回退 stcp: "+errTxt)
		h.recordTelemetry(telemetry.Event{
			Event: "p2p_attempt",
			Level: "warn",
			Stage: "quic_init",
			OK:    telemetry.BoolPtr(false),
			Error: errTxt,
			Fields: map[string]any{
				"mode": holeMode,
				"role": holeRole,
			},
		})
		if wasP2P || hadPending {
			h.emitState("p2p_lost", "p2p_init_failed", local, "", nat, proto, wireProto, tlsVer, "P2P QUIC 握手未成功，已撤销直连就绪状态并将自动回退加密中转")
		}
		return
	}

	if m := reDialQuicErr.FindStringSubmatch(line); len(m) >= 2 {
		errTxt := strings.TrimSpace(m[1])
		h.recordTelemetry(telemetry.Event{
			Event: "p2p_attempt",
			Level: "warn",
			Stage: "host_quic",
			OK:    telemetry.BoolPtr(false),
			Error: errTxt,
		})
		return
	}

	if m := reKeepAliveErr.FindStringSubmatch(line); len(m) >= 2 {
		errTxt := strings.TrimSpace(m[1])
		h.mu.Lock()
		h.cancelPendingP2PLocked()
		h.cancelPendingXtcpLocked()
		wasP2P := h.mode == "p2p_xtcp"
		if wasP2P {
			h.mode = "ready"
			h.remote = ""
		}
		local := h.localAddr
		nat := h.natType
		proto, wireProto, tlsVer := h.protocol, h.wireProtocol, h.tlsVerified
		h.mu.Unlock()
		h.recordTelemetry(telemetry.Event{
			Event:  "data_path",
			Level:  "warn",
			Path:   "xtcp",
			Stage:  "p2p_keepalive_lost",
			Reason: "keepalive_error",
			OK:     telemetry.BoolPtr(false),
			Error:  errTxt,
		})
		if wasP2P {
			h.emitState("p2p_lost", "p2p_keepalive_failed", local, "", nat, proto, wireProto, tlsVer, "后台 P2P 会话已失效，正在自动重新探测: "+errTxt)
		}
		return
	}

	if m := reP2PReady.FindStringSubmatch(line); len(m) >= 3 {
		sid := strings.TrimSpace(m[1])
		remoteAddr := strings.TrimSpace(m[2])
		h.mu.Lock()
		if h.closed {
			h.mu.Unlock()
			return
		}
		if sid != "" {
			h.currentSID = sid
		}
		var holeCostMs int64
		if !h.lastHoleStart.IsZero() {
			holeCostMs = time.Since(h.lastHoleStart).Milliseconds()
			h.lastHoleStart = time.Time{}
		}
		holeMode := h.lastHoleMode
		holeRole := h.lastHoleRole
		natSnapshot := h.natType
		rec := h.telemetryRec
		delay := h.p2pConfirmDelay
		isVisitor := h.isVisitor
		onP2P := h.onP2P
		if !isVisitor || delay <= 0 {
			h.cancelPendingP2PLocked()
			h.mode = "p2p_xtcp"
			h.remote = remoteAddr
			nat := h.natType
			local := h.localAddr
			proto, wireProto, tlsVer := h.protocol, h.wireProtocol, h.tlsVerified
			h.mu.Unlock()
			if rec != nil && sid != "" {
				rec.SetSID(sid)
			}
			h.recordTelemetry(telemetry.Event{
				Event:  "p2p_attempt",
				SID:    sid,
				Stage:  "makehole",
				OK:     telemetry.BoolPtr(true),
				CostMs: holeCostMs,
				Fields: map[string]any{
					"remoteAddr": remoteAddr,
					"natType":    natSnapshot,
					"mode":       holeMode,
					"role":       holeRole,
				},
			})
			h.emitState("p2p_xtcp", "p2p_ready", local, remoteAddr, nat, proto, wireProto, tlsVer, "P2P 直连打洞成功 (xtcp): "+remoteAddr)
			if onP2P != nil {
				onP2P(remoteAddr)
			}
			return
		}

		// Visitor mode with confirmation window: wait briefly for FRP's sv.session.Init (quic.Dial)
		// so premature mstsc launch doesn't hit ErrNoTunnelSession or report false-positive P2P on QUIC init failure.
		h.cancelPendingP2PLocked()
		seq := h.pendingP2PSeq
		h.pendingP2PTimer = time.AfterFunc(delay, func() {
			h.mu.Lock()
			if h.closed || h.pendingP2PSeq != seq {
				h.mu.Unlock()
				return
			}
			h.pendingP2PTimer = nil
			h.mode = "p2p_xtcp"
			h.remote = remoteAddr
			nat := h.natType
			local := h.localAddr
			proto, wireProto, tlsVer := h.protocol, h.wireProtocol, h.tlsVerified
			cb := h.onP2P
			// If a waiting xtcp user connection survived a transient get_tunnel_err and triggered
			// re-punching, promote it to p2p_active once the new P2P tunnel confirms.
			promoteWaitingXtcp := h.pendingUserXtcpWait && h.pendingXtcpTimer == nil
			if promoteWaitingXtcp {
				h.pendingUserXtcpWait = false
				h.activeConnPath = "xtcp"
				h.lastConnStart = time.Now()
			}
			h.mu.Unlock()
			h.recordTelemetry(telemetry.Event{
				Event:  "p2p_attempt",
				SID:    sid,
				Stage:  "ready",
				OK:     telemetry.BoolPtr(true),
				CostMs: holeCostMs,
				Fields: map[string]any{
					"remoteAddr": remoteAddr,
					"natType":    nat,
					"mode":       holeMode,
					"role":       holeRole,
				},
			})
			h.emitState("p2p_xtcp", "p2p_ready", local, remoteAddr, nat, proto, wireProto, tlsVer, "P2P 直连打洞成功 (xtcp): "+remoteAddr)
			if promoteWaitingXtcp {
				h.recordTelemetry(telemetry.Event{
					Event:  "data_path",
					Path:   "xtcp",
					Stage:  "p2p_active",
					Reason: "xtcp_user_conn_repunched",
					OK:     telemetry.BoolPtr(true),
					Fields: map[string]any{"remoteAddr": remoteAddr},
				})
				h.emitState("p2p_xtcp", "p2p_active", local, remoteAddr, nat, proto, wireProto, tlsVer, "当前远程桌面会话已通过 P2P 直连 (xtcp) 传输: "+remoteAddr)
			}
			if cb != nil {
				cb(remoteAddr)
			}
		})
		h.mu.Unlock()
		if rec != nil && sid != "" {
			rec.SetSID(sid)
		}
		h.recordTelemetry(telemetry.Event{
			Event:  "p2p_attempt",
			SID:    sid,
			Stage:  "makehole",
			OK:     telemetry.BoolPtr(true),
			CostMs: holeCostMs,
			Fields: map[string]any{
				"remoteAddr": remoteAddr,
				"natType":    natSnapshot,
				"mode":       holeMode,
				"role":       holeRole,
			},
		})
		return
	}

	if m := reFallback.FindStringSubmatch(line); len(m) >= 2 {
		h.mu.Lock()
		h.hasUserConn = true
		h.pendingUserXtcpWait = false
		h.cancelPendingP2PLocked()
		h.cancelPendingXtcpLocked()
		h.mode = "relay_stcp"
		h.remote = ""
		h.activeConnPath = "stcp"
		h.lastConnStart = time.Now()
		nat := h.natType
		local := h.localAddr
		proto, wireProto, tlsVer := h.protocol, h.wireProtocol, h.tlsVerified
		rec := h.telemetryRec
		h.mu.Unlock()
		h.recordTelemetry(telemetry.Event{
			Event:  "data_path",
			Level:  "warn",
			Path:   "stcp",
			Stage:  "fallback_stcp",
			Reason: "xtcp_fallback_timeout",
			OK:     telemetry.BoolPtr(true),
			Fields: map[string]any{"fallbackTarget": m[1], "natType": nat},
		})
		if rec != nil {
			rec.TriggerFlushAsync()
		}
		h.emitState("relay_stcp", "fallback_stcp", local, "", nat, proto, wireProto, tlsVer, "xtcp 打洞超时，已自动回退到加密中转 (stcp): "+m[1])
		return
	}

	if reStcpConn.MatchString(line) {
		h.mu.Lock()
		h.hasUserConn = true
		h.pendingUserXtcpWait = false
		h.cancelPendingP2PLocked()
		h.cancelPendingXtcpLocked()
		h.mode = "relay_stcp"
		h.remote = ""
		h.activeConnPath = "stcp"
		h.lastConnStart = time.Now()
		nat := h.natType
		local := h.localAddr
		proto, wireProto, tlsVer := h.protocol, h.wireProtocol, h.tlsVerified
		h.mu.Unlock()
		h.recordTelemetry(telemetry.Event{
			Event:  "data_path",
			Path:   "stcp",
			Stage:  "stcp_active",
			Reason: "stcp_user_conn",
			OK:     telemetry.BoolPtr(true),
		})
		h.emitState("relay_stcp", "stcp_active", local, "", nat, proto, wireProto, tlsVer, "当前会话正在通过公网加密中转 (stcp) 传输")
		return
	}

	if reJoinClosed.MatchString(line) {
		h.mu.Lock()
		h.pendingUserXtcpWait = false
		h.cancelPendingXtcpLocked()
		var durMs int64
		path := h.activeConnPath
		if !h.lastConnStart.IsZero() {
			durMs = time.Since(h.lastConnStart).Milliseconds()
			h.lastConnStart = time.Time{}
		}
		h.mu.Unlock()
		if path != "" || durMs > 0 {
			h.recordTelemetry(telemetry.Event{
				Event:  "data_path",
				Path:   path,
				Stage:  "conn_closed",
				CostMs: durMs,
			})
		}
		return
	}

	if m := reGetTunnelErr.FindStringSubmatch(line); len(m) >= 2 {
		h.mu.Lock()
		h.cancelPendingXtcpLocked()
		h.mu.Unlock()
		h.recordTelemetry(telemetry.Event{
			Event: "data_path",
			Level: "warn",
			Path:  "xtcp",
			Stage: "get_tunnel_err",
			OK:    telemetry.BoolPtr(false),
			Error: strings.TrimSpace(m[1]),
		})
		return
	}

	if reXtcpUserConn.MatchString(line) {
		h.mu.Lock()
		if h.closed {
			h.mu.Unlock()
			return
		}
		h.hasUserConn = true
		h.pendingUserXtcpWait = true
		if !h.isVisitor || (h.mode != "p2p_xtcp" && h.pendingP2PTimer == nil) {
			h.mu.Unlock()
			return
		}
		delay := h.xtcpActiveDelay
		if h.pendingP2PTimer != nil {
			minDelay := h.p2pConfirmDelay + 80*time.Millisecond
			if delay < minDelay {
				delay = minDelay
			}
		}
		if delay <= 0 {
			if h.mode != "p2p_xtcp" {
				h.mu.Unlock()
				return
			}
			h.pendingUserXtcpWait = false
			h.cancelPendingXtcpLocked()
			h.activeConnPath = "xtcp"
			h.lastConnStart = time.Now()
			local := h.localAddr
			remote := h.remote
			nat := h.natType
			proto, wireProto, tlsVer := h.protocol, h.wireProtocol, h.tlsVerified
			h.mu.Unlock()
			h.recordTelemetry(telemetry.Event{
				Event:  "data_path",
				Path:   "xtcp",
				Stage:  "p2p_active",
				Reason: "xtcp_user_conn",
				OK:     telemetry.BoolPtr(true),
				Fields: map[string]any{"remoteAddr": remote},
			})
			h.emitState("p2p_xtcp", "p2p_active", local, remote, nat, proto, wireProto, tlsVer, "当前远程桌面会话已通过 P2P 直连 (xtcp) 传输: "+remote)
			return
		}

		// Confirm that the newly accepted xtcp user connection actually stays open over P2P
		// without falling back to stcp, failing getTunnelConn, or closing immediately as a short probe.
		h.cancelPendingXtcpLocked()
		seq := h.pendingXtcpSeq
		h.pendingXtcpTimer = time.AfterFunc(delay, func() {
			h.mu.Lock()
			if h.closed || h.pendingXtcpSeq != seq || h.mode != "p2p_xtcp" {
				h.mu.Unlock()
				return
			}
			h.pendingXtcpTimer = nil
			h.pendingUserXtcpWait = false
			h.activeConnPath = "xtcp"
			h.lastConnStart = time.Now()
			local := h.localAddr
			remote := h.remote
			nat := h.natType
			proto, wireProto, tlsVer := h.protocol, h.wireProtocol, h.tlsVerified
			h.mu.Unlock()
			h.recordTelemetry(telemetry.Event{
				Event:  "data_path",
				Path:   "xtcp",
				Stage:  "p2p_active",
				Reason: "xtcp_user_conn",
				OK:     telemetry.BoolPtr(true),
				Fields: map[string]any{"remoteAddr": remote},
			})
			h.emitState("p2p_xtcp", "p2p_active", local, remote, nat, proto, wireProto, tlsVer, "当前远程桌面会话已通过 P2P 直连 (xtcp) 传输: "+remote)
		})
		h.mu.Unlock()
		return
	}

	if m := reStartErr.FindStringSubmatch(line); len(m) >= 2 {
		errTxt := strings.TrimSpace(m[1])
		h.mu.Lock()
		onStartErr := h.onStartError
		h.mu.Unlock()
		h.emitLog("error", "本地访客/代理启动失败: "+errTxt)
		if onStartErr != nil {
			onStartErr(errTxt)
		}
		return
	}

	if m := reProxyStart.FindStringSubmatch(line); len(m) >= 2 {
		h.mu.Lock()
		if h.mode == "connecting" {
			h.mode = "ready"
		}
		mode := h.mode
		local := h.localAddr
		remote := h.remote
		nat := h.natType
		proto, wireProto, tlsVer := h.protocol, h.wireProtocol, h.tlsVerified
		onTunnel := h.onTunnelState
		h.mu.Unlock()
		h.emitState(mode, "proxy_start", local, remote, nat, proto, wireProto, tlsVer, "被控代理已上线: "+m[1])
		if onTunnel != nil {
			onTunnel(true, "")
		}
		return
	}

	if reVisitorRun.MatchString(line) {
		h.mu.Lock()
		h.startedVisitors++
		needed := h.expectedVisitors
		if needed <= 0 {
			needed = 1
		}
		// In xtcp+stcp mode (needed == 2), wait until both internal stcp (BindPort=-1) and
		// entry xtcp (listening loopback port) visitors report start success before emitting "ready".
		if h.startedVisitors < needed {
			h.mu.Unlock()
			return
		}
		if h.mode == "connecting" {
			h.mode = "ready"
		}
		mode := h.mode
		local := h.localAddr
		remote := h.remote
		nat := h.natType
		proto, wireProto, tlsVer := h.protocol, h.wireProtocol, h.tlsVerified
		onReady := h.onReady
		h.mu.Unlock()
		h.emitState(mode, "visitor_ready", local, remote, nat, proto, wireProto, tlsVer, "本地访客入口已监听: "+local)
		if onReady != nil {
			h.readyOnce.Do(onReady)
		}
		return
	}

	if m := reOpenTunnelErr.FindStringSubmatch(line); len(m) >= 2 {
		errTxt := strings.TrimSpace(m[1])
		h.mu.Lock()
		h.cancelPendingXtcpLocked()
		h.mu.Unlock()
		h.recordTelemetry(telemetry.Event{
			Event: "p2p_attempt",
			Level: "warn",
			Stage: "open_tunnel",
			OK:    telemetry.BoolPtr(false),
			Error: errTxt,
		})
		h.emitLog("warn", "打开 P2P 隧道失败，准备回退 stcp: "+errTxt)
		return
	}

	if m := reMakeHoleEr.FindStringSubmatch(line); len(m) >= 3 {
		errKind := strings.TrimSpace(m[1])
		errTxt := strings.TrimSpace(m[2])
		stage := mapHoleErrKindToStage(errKind)
		isStunPrepareTimeout := strings.Contains(line, "nathole prepare error") &&
			strings.Contains(strings.ToLower(errTxt), "wait response from stun server timeout")
		h.mu.Lock()
		mode := h.mode
		hasUserConn := h.hasUserConn
		local := h.localAddr
		remote := h.remote
		nat := h.natType
		holeMode := h.lastHoleMode
		holeRole := h.lastHoleRole
		var costMs int64
		if !h.lastHoleStart.IsZero() {
			costMs = time.Since(h.lastHoleStart).Milliseconds()
		}
		proto, wireProto, tlsVer := h.protocol, h.wireProtocol, h.tlsVerified
		onStunTimeout := h.onStunPrepareTimeout
		h.mu.Unlock()
		h.recordTelemetry(telemetry.Event{
			Event:  "p2p_attempt",
			Level:  "warn",
			Stage:  stage,
			OK:     telemetry.BoolPtr(false),
			CostMs: costMs,
			Error:  errTxt,
			Fields: map[string]any{
				"natType":  nat,
				"mode":     holeMode,
				"role":     holeRole,
				"stunFast": isStunPrepareTimeout && !hasUserConn,
			},
		})
		if isStunPrepareTimeout && mode == "ready" && !hasUserConn && onStunTimeout != nil && onStunTimeout() {
			h.emitLog("warn", "首轮 STUN 探测因 UDP 偶发丢包超时，正在跳过冷却期立即重试 P2P 打洞: "+errTxt)
			h.emitState("ready", "p2p_stun_retry", local, remote, nat, proto, wireProto, tlsVer, "首轮 STUN 探测偶发超时，正在立即重试 P2P 直连...")
			return
		}
		h.emitLog("warn", "P2P 打洞尝试未成功，将在连接时自动回退 stcp: "+errTxt)
		// Signal early prewarm failure so UI does not waste the rest of the 4s prewarm window
		// while FRP's processTunnelStartEvents is sleeping for its 10s cooldown.
		if mode == "ready" {
			h.emitState("ready", "p2p_attempt_failed", local, remote, nat, proto, wireProto, tlsVer, "首轮 P2P 探测未通，正快速通过加密中转连接...")
		}
	}
}

func mapHoleErrKindToStage(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "nathole precheck error":
		return "precheck"
	case "nathole prepare error":
		return "prepare"
	case "nathole exchange info error":
		return "exchange"
	default:
		return "makehole"
	}
}

func countSpaceTokens(raw string) int {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	return len(strings.Fields(trimmed))
}

func extractFirstGroup(re *regexp.Regexp, s string) string {
	if m := re.FindStringSubmatch(s); len(m) >= 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func detectLevel(line string) string {
	switch {
	case strings.Contains(line, "[E]"):
		return "error"
	case strings.Contains(line, "[W]"):
		return "warn"
	case strings.Contains(line, "[D]"), strings.Contains(line, "[T]"):
		return "debug"
	default:
		return "info"
	}
}
