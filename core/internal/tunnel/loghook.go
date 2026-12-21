package tunnel

import (
	"bytes"
	"regexp"
	"strings"
	"sync"

	goliblog "github.com/fatedier/golib/log"
	frplog "github.com/fatedier/frp/pkg/util/log"

	"github.com/frdp/core/internal/schema"
)

var (
	reNatPrepare = regexp.MustCompile(`nathole prepare success, nat type:\s*([^,]+),\s*behavior:\s*([^,]+)`)
	reP2PReady   = regexp.MustCompile(`establishing nat hole connection successful, sid \[[^\]]+\], remoteAddr \[([^\]]+)\]`)
	reFallback   = regexp.MustCompile(`try to transfer connection to visitor:\s*(\S+)`)
	reStcpConn   = regexp.MustCompile(`get a new stcp user connection`)
	reProxyStart = regexp.MustCompile(`\[([^\]]+)\] start proxy success`)
	reVisitorRun = regexp.MustCompile(`\[([^\]]+)\] start visitor success`)
	reLoginOK    = regexp.MustCompile(`login to server success`)
	reMakeHoleEr = regexp.MustCompile(`(?:make hole error|nathole precheck error|nathole prepare error|nathole exchange info error):\s*(.+)$`)
	reLoginErr   = regexp.MustCompile(`connect to server error:\s*(.+)$`)
	reJoinConn   = regexp.MustCompile(`join connections, localConn\(l\[[^\]]+\] r\[[^\]]+\]\) workConn\(l\[[^\]]+\] r\[([^\]]+)\]\)`)
)

// LogHook implements io.Writer to intercept FRP v0.72.0 internal logs and emit
// structured state transitions for the native desktop UI.
type LogHook struct {
	mu         sync.Mutex
	buf        bytes.Buffer
	emitter    *schema.EventEmitter
	localAddr  string
	natType    string
	mode       string // "connecting", "ready", "p2p_xtcp", "relay_stcp"
	remote     string
	onReady    func()
	readyOnce  sync.Once
	onP2P      func(remoteAddr string)
	onJoinConn func(workRemoteAddr string)
}

func NewLogHook(emitter *schema.EventEmitter, localAddr string) *LogHook {
	return &LogHook{
		emitter:   emitter,
		localAddr: localAddr,
		mode:      "connecting",
	}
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

func (h *LogHook) SetOnJoinConn(fn func(workRemoteAddr string)) {
	h.mu.Lock()
	h.onJoinConn = fn
	h.mu.Unlock()
}

func (h *LogHook) emitLog(level, msg string) {
	if h.emitter != nil {
		h.emitter.Log(level, msg)
	}
}

func (h *LogHook) emitState(state, localAddr, remoteAddr, natType, msg string) {
	if h.emitter != nil {
		h.emitter.State(state, localAddr, remoteAddr, natType, msg)
	}
}

// Install redirects FRP's package-global logger into this LogHook at debug level.
func (h *LogHook) Install() {
	writer := goliblog.NewConsoleWriter(goliblog.ConsoleConfig{
		Colorful: false,
	}, h)
	frplog.Logger = frplog.Logger.WithOptions(
		goliblog.WithOutput(writer),
		goliblog.WithLevel(goliblog.DebugLevel),
	)
}

func (h *LogHook) Write(p []byte) (int, error) {
	h.mu.Lock()
	h.buf.Write(p)
	var lines []string
	for {
		line, err := h.buf.ReadString('\n')
		if err != nil {
			// Put partial line back into buffer.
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

// ProcessLine parses a single FRP log line and emits structured state/log events.
func (h *LogHook) ProcessLine(line string) {
	level := detectLevel(line)
	h.emitLog(level, line)

	if m := reJoinConn.FindStringSubmatch(line); len(m) >= 2 {
		workRemote := strings.TrimSpace(m[1])
		h.mu.Lock()
		onJoin := h.onJoinConn
		h.mu.Unlock()
		if onJoin != nil && workRemote != "" {
			onJoin(workRemote)
		}
		return
	}

	if reLoginOK.MatchString(line) {
		h.mu.Lock()
		if h.mode == "connecting" {
			h.mode = "ready"
		}
		mode := h.mode
		nat := h.natType
		local := h.localAddr
		remote := h.remote
		onReady := h.onReady
		h.mu.Unlock()
		h.emitState(mode, local, remote, nat, "已登录公网中转服务器，隧道准备就绪")
		if onReady != nil {
			h.readyOnce.Do(onReady)
		}
		return
	}

	if m := reNatPrepare.FindStringSubmatch(line); len(m) >= 3 {
		nat := strings.TrimSpace(m[1]) + " (" + strings.TrimSpace(m[2]) + ")"
		h.mu.Lock()
		h.natType = nat
		mode := h.mode
		local := h.localAddr
		remote := h.remote
		h.mu.Unlock()
		h.emitState(mode, local, remote, nat, "本机 NAT 类型探测完成: "+nat)
		return
	}

	if m := reP2PReady.FindStringSubmatch(line); len(m) >= 2 {
		remoteAddr := strings.TrimSpace(m[1])
		h.mu.Lock()
		h.mode = "p2p_xtcp"
		h.remote = remoteAddr
		nat := h.natType
		local := h.localAddr
		onP2P := h.onP2P
		h.mu.Unlock()
		h.emitState("p2p_xtcp", local, remoteAddr, nat, "P2P 直连打洞成功 (xtcp): "+remoteAddr)
		if onP2P != nil {
			onP2P(remoteAddr)
		}
		return
	}

	if m := reFallback.FindStringSubmatch(line); len(m) >= 2 {
		h.mu.Lock()
		h.mode = "relay_stcp"
		nat := h.natType
		local := h.localAddr
		h.mu.Unlock()
		h.emitState("relay_stcp", local, "", nat, "xtcp 打洞超时，已自动回退到加密中转 (stcp): "+m[1])
		return
	}

	if reStcpConn.MatchString(line) {
		h.mu.Lock()
		h.mode = "relay_stcp"
		nat := h.natType
		local := h.localAddr
		h.mu.Unlock()
		h.emitState("relay_stcp", local, "", nat, "当前会话正在通过公网加密中转 (stcp) 传输")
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
		h.mu.Unlock()
		h.emitState(mode, local, remote, nat, "被控代理已上线: "+m[1])
		return
	}

	if m := reVisitorRun.FindStringSubmatch(line); len(m) >= 2 {
		h.mu.Lock()
		if h.mode == "connecting" {
			h.mode = "ready"
		}
		mode := h.mode
		local := h.localAddr
		remote := h.remote
		nat := h.natType
		onReady := h.onReady
		h.mu.Unlock()
		h.emitState(mode, local, remote, nat, "本地访客入口已监听: "+local+" ("+m[1]+")")
		if onReady != nil {
			h.readyOnce.Do(onReady)
		}
		return
	}

	if m := reMakeHoleEr.FindStringSubmatch(line); len(m) >= 2 {
		h.emitLog("warn", "P2P 打洞尝试未成功，将在连接时自动回退 stcp: "+strings.TrimSpace(m[1]))
		return
	}

	if m := reLoginErr.FindStringSubmatch(line); len(m) >= 2 {
		h.mu.Lock()
		local := h.localAddr
		nat := h.natType
		h.mu.Unlock()
		h.emitState("connecting", local, "", nat, "连接中转服务器重试中: "+strings.TrimSpace(m[1]))
	}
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
