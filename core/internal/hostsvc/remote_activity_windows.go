//go:build windows

package hostsvc

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/eventlog"

	"github.com/frdp/core/internal/schema"
	"github.com/frdp/core/internal/telemetry"
)

const (
	wtsCurrentServerHandle = 0

	wtsStateActive       = 0
	wtsProtocolTypeRDP   = 2
	wtsInfoUserName      = 5
	wtsInfoClientName    = 10
	wtsInfoClientAddress = 14
	wtsInfoClientProto   = 16

	wtsEventConsoleConnect    = 1
	wtsEventConsoleDisconnect = 2
	wtsEventRemoteConnect     = 3
	wtsEventRemoteDisconnect  = 4
	wtsEventSessionLogon      = 5
	wtsEventSessionLogoff     = 6

	maxRecentRemoteRecords = 30
	inboundMatchWindow     = 60 * time.Second
)

var (
	modWtsapi32                  = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSEnumerateSessionsW    = modWtsapi32.NewProc("WTSEnumerateSessionsW")
	procWTSQuerySessionInfoW     = modWtsapi32.NewProc("WTSQuerySessionInformationW")
	procWTSFreeMemory            = modWtsapi32.NewProc("WTSFreeMemory")
	modWinsta                    = windows.NewLazySystemDLL("winsta.dll")
	procWinStationQueryInfoW     = modWinsta.NewProc("WinStationQueryInformationW")
)

const winStationRemoteAddressClass = 29

type wtsSessionInfoW struct {
	SessionID      uint32
	WinStationName *uint16
	State          uint32
}

type wtsClientAddress struct {
	AddressFamily uint32
	Address       [20]byte
}

// PublicStatusDir holds strictly non-sensitive, read-only runtime status files
// readable by standard-user FRDP.exe while keeping C:\ProgramData\FRDP\host.dat locked to SYSTEM/Admins.
func PublicStatusDir() string {
	return filepath.Join(DataDir(), "public")
}

func RemoteActivityFilePath() string {
	return filepath.Join(PublicStatusDir(), "remote-activity.json")
}

// HostTelemetryFilePath returns the public read-only JSONL telemetry file written by FRDPHostService.
// Strictly contains zero credentials/secrets; readable by standard-user diagnostics scripts.
func HostTelemetryFilePath() string {
	return filepath.Join(PublicStatusDir(), "host-telemetry.jsonl")
}

func ensurePublicStatusDir() error {
	if err := RejectReparsePoint(DataDir()); err != nil {
		return err
	}
	dir := PublicStatusDir()
	if err := RejectReparsePoint(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return hardenPublicStatusDirACL(dir)
}

func hardenPublicStatusDirACL(dirPath string) error {
	// SYSTEM + Administrators: Owner + Full Control; Authenticated Users: Read & Execute only (no write).
	return applyProtectedSecurity(dirPath, true, true)
}

func hardenPublicStatusFileACL(targetFile string) error {
	// Files MUST NOT use (OI)(CI) flags; grant SYSTEM + Administrators Full Control and Authenticated Users Read-only.
	return applyProtectedSecurity(targetFile, false, true)
}

type observedRdpSession struct {
	SessionID  uint32
	ClientName string
	UserName   string
	ClientAddr string
}

// QueryActiveRDPSessions enumerates all currently active RDP sessions via native Win32 WTS API.
func QueryActiveRDPSessions() []observedRdpSession {
	var (
		pInfo *wtsSessionInfoW
		count uint32
	)
	r, _, _ := procWTSEnumerateSessionsW.Call(
		wtsCurrentServerHandle,
		0,
		1,
		uintptr(unsafe.Pointer(&pInfo)),
		uintptr(unsafe.Pointer(&count)),
	)
	if r == 0 || pInfo == nil {
		return nil
	}
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(pInfo)))
	if count == 0 {
		return nil
	}

	sessions := unsafe.Slice(pInfo, count)
	var active []observedRdpSession
	for _, s := range sessions {
		if s.State != wtsStateActive {
			continue
		}
		if queryWTSProtocolType(s.SessionID) != wtsProtocolTypeRDP {
			continue
		}
		// Prefer kernel-verified peer IP from WinStationRemoteAddress over client-reported WTSClientAddress
		// so mobile/FreeRDP clients via loopback are attributed accurately and LAN clients cannot spoof 127.0.0.1.
		clientAddr := strings.TrimSpace(queryWinStationRemoteAddr(s.SessionID))
		if clientAddr == "" {
			clientAddr = strings.TrimSpace(queryWTSClientAddr(s.SessionID))
		}
		active = append(active, observedRdpSession{
			SessionID:  s.SessionID,
			ClientName: strings.TrimSpace(queryWTSString(s.SessionID, wtsInfoClientName)),
			UserName:   strings.TrimSpace(queryWTSString(s.SessionID, wtsInfoUserName)),
			ClientAddr: clientAddr,
		})
	}
	sort.Slice(active, func(i, j int) bool { return active[i].SessionID < active[j].SessionID })
	return active
}

func queryWTSProtocolType(sessionID uint32) uint16 {
	var (
		buf   *uint16
		bytes uint32
	)
	r, _, _ := procWTSQuerySessionInfoW.Call(
		wtsCurrentServerHandle,
		uintptr(sessionID),
		wtsInfoClientProto,
		uintptr(unsafe.Pointer(&buf)),
		uintptr(unsafe.Pointer(&bytes)),
	)
	if r == 0 || buf == nil {
		return 0
	}
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(buf)))
	if bytes < 2 {
		return 0
	}
	return *buf
}

func queryWTSString(sessionID uint32, infoClass uint32) string {
	var (
		buf   *uint16
		bytes uint32
	)
	r, _, _ := procWTSQuerySessionInfoW.Call(
		wtsCurrentServerHandle,
		uintptr(sessionID),
		uintptr(infoClass),
		uintptr(unsafe.Pointer(&buf)),
		uintptr(unsafe.Pointer(&bytes)),
	)
	if r == 0 || buf == nil {
		return ""
	}
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(buf)))
	return windows.UTF16PtrToString(buf)
}

func queryWinStationRemoteAddr(sessionID uint32) string {
	if err := procWinStationQueryInfoW.Find(); err != nil {
		return ""
	}
	var buf [64]byte
	var retLen uint32
	r, _, _ := procWinStationQueryInfoW.Call(
		wtsCurrentServerHandle,
		uintptr(sessionID),
		winStationRemoteAddressClass,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if r == 0 || retLen < 8 {
		return ""
	}
	family := binary.LittleEndian.Uint16(buf[0:2])
	switch family {
	case windows.AF_INET:
		ip := net.IPv4(buf[4], buf[5], buf[6], buf[7])
		if ip.IsUnspecified() {
			return ""
		}
		return ip.String()
	case windows.AF_INET6:
		if retLen < 24 {
			return ""
		}
		ip := net.IP(append([]byte(nil), buf[8:24]...))
		if ip.IsUnspecified() {
			return ""
		}
		if v4 := ip.To4(); v4 != nil {
			return v4.String()
		}
		return ip.String()
	default:
		return ""
	}
}

func queryWTSClientAddr(sessionID uint32) string {
	var (
		buf   *wtsClientAddress
		bytes uint32
	)
	r, _, _ := procWTSQuerySessionInfoW.Call(
		wtsCurrentServerHandle,
		uintptr(sessionID),
		wtsInfoClientAddress,
		uintptr(unsafe.Pointer(&buf)),
		uintptr(unsafe.Pointer(&bytes)),
	)
	if r == 0 || buf == nil {
		return ""
	}
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(buf)))
	if bytes < uint32(unsafe.Sizeof(wtsClientAddress{})) {
		return ""
	}

	// Per Microsoft WTS_CLIENT_ADDRESS specification, IPv4 (AF_INET=2) and IPv6 (AF_INET6=23)
	// raw bytes begin at offset 2 inside Address[20].
	switch buf.AddressFamily {
	case windows.AF_INET:
		ip := net.IPv4(buf.Address[2], buf.Address[3], buf.Address[4], buf.Address[5])
		if ip.IsUnspecified() {
			return ""
		}
		return ip.String()
	case windows.AF_INET6:
		ip := net.IP(append([]byte(nil), buf.Address[2:18]...))
		if ip.IsUnspecified() {
			return ""
		}
		return ip.String()
	default:
		return ""
	}
}

func isLoopbackClientAddr(addr string) bool {
	s := strings.TrimSpace(addr)
	if s == "" {
		return false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	ip := net.ParseIP(s)
	return ip != nil && ip.IsLoopback()
}

type trackedSession struct {
	recordID      string
	rawClientName string
	session       schema.ActiveRemoteSession
	connectedAt   time.Time
}

type remoteActivityTracker struct {
	mu                 sync.Mutex
	stopped            bool
	statusPath         string
	hardenDir          func(string) error
	hardenFile         func(string) error
	querySessions      func() []observedRdpSession
	nowFn              func() time.Time
	guard              *LegalNoticeGuard
	elog               *eventlog.Log
	telemetryRec       *telemetry.Recorder
	legalNoticeEnabled bool

	lastInboundChannel string
	lastInboundPeer    string
	lastInboundAt      time.Time

	tunnelOnline       bool
	tunnelState        string
	tunnelProtocol     string
	tunnelWireProtocol string
	tunnelTlsVerified  bool
	tunnelLastError    string
	tunnelConnectedAt  string
	lastLegalActive    bool

	active map[uint32]*trackedSession
	recent []schema.RemoteSessionRecord

	lastWrittenDigest string
}

func newRemoteActivityTracker(legalNoticeEnabled bool, elog *eventlog.Log) *remoteActivityTracker {
	t := &remoteActivityTracker{
		statusPath:         RemoteActivityFilePath(),
		hardenDir:          hardenPublicStatusDirACL,
		hardenFile:         hardenPublicStatusFileACL,
		querySessions:      QueryActiveRDPSessions,
		nowFn:              time.Now,
		guard:              newLegalNoticeGuard(),
		elog:               elog,
		legalNoticeEnabled: legalNoticeEnabled,
		active:             map[uint32]*trackedSession{},
	}
	t.loadExistingHistory()
	return t
}

func (t *remoteActivityTracker) loadExistingHistory() {
	raw, err := os.ReadFile(t.statusPath)
	if err != nil {
		return
	}
	var snap schema.RemoteActivitySnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return
	}
	if len(snap.RecentSessions) > maxRecentRemoteRecords {
		snap.RecentSessions = snap.RecentSessions[:maxRecentRemoteRecords]
	}
	t.recent = snap.RecentSessions
}

func (t *remoteActivityTracker) RecordInboundTunnel(channel, peerAddr string) {
	t.mu.Lock()
	if t.stopped {
		t.mu.Unlock()
		return
	}
	now := t.nowFn()
	t.lastInboundChannel = strings.TrimSpace(channel)
	t.lastInboundPeer = strings.TrimSpace(peerAddr)
	t.lastInboundAt = now

	// Enrich any currently active FRDP session that was previously classified generically as "frdp_tunnel"
	// or still lacks PeerAddr for the same channel. Never overwrite an active "frdp_relay" session with "frdp_p2p",
	// because a background hole-punch attempt does not migrate an established TCP RDP connection.
	updated := false
	for _, ts := range t.active {
		if !ts.session.ViaFrdp {
			continue
		}
		if ts.session.AccessChannel == "frdp_tunnel" ||
			(ts.session.PeerAddr == "" && t.lastInboundPeer != "" && ts.session.AccessChannel == t.lastInboundChannel) {
			ts.session.AccessChannel = t.lastInboundChannel
			if t.lastInboundPeer != "" {
				ts.session.PeerAddr = t.lastInboundPeer
			}
			for i := range t.recent {
				if t.recent[i].ID == ts.recordID {
					t.recent[i].AccessChannel = ts.session.AccessChannel
					t.recent[i].PeerAddr = ts.session.PeerAddr
					break
				}
			}
			updated = true
		}
	}
	t.mu.Unlock()

	if updated {
		t.Reconcile(0, true)
	}
}

func (t *remoteActivityTracker) UpdateTunnelStatus(online bool, state, proto, wireProto string, tlsVerified bool, errMsg string) {
	t.mu.Lock()
	if t.stopped {
		t.mu.Unlock()
		return
	}
	now := t.nowFn()
	wasOnline := t.tunnelOnline
	t.tunnelOnline = online
	t.tunnelState = strings.TrimSpace(state)
	if strings.TrimSpace(proto) != "" {
		t.tunnelProtocol = strings.TrimSpace(proto)
	}
	if strings.TrimSpace(wireProto) != "" {
		t.tunnelWireProtocol = strings.TrimSpace(wireProto)
	}
	t.tunnelTlsVerified = tlsVerified
	if online {
		t.tunnelLastError = ""
		if !wasOnline || t.tunnelConnectedAt == "" {
			t.tunnelConnectedAt = now.Format(time.RFC3339)
		}
	} else {
		t.tunnelLastError = strings.TrimSpace(errMsg)
	}
	snap := t.buildSnapshotLocked(now, true, t.lastLegalActive)
	t.writeSnapshotIfChangedLocked(snap, false)
	t.mu.Unlock()
}

func (t *remoteActivityTracker) SetTelemetry(rec *telemetry.Recorder) {
	t.mu.Lock()
	t.telemetryRec = rec
	t.mu.Unlock()
}

func (t *remoteActivityTracker) SetLegalNoticeEnabled(enabled bool) {
	t.mu.Lock()
	if t.stopped {
		t.mu.Unlock()
		return
	}
	t.legalNoticeEnabled = enabled
	t.mu.Unlock()
	t.Reconcile(0, true)
}

func (t *remoteActivityTracker) Reconcile(eventType uint32, serviceRunning bool) {
	observed := t.querySessions()

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stopped {
		return
	}

	now := t.nowFn()
	obsMap := make(map[uint32]observedRdpSession, len(observed))
	for _, o := range observed {
		obsMap[o.SessionID] = o
	}

	// 1. Close tracked sessions that are no longer active RDP sessions.
	for sid, ts := range t.active {
		obs, stillActive := obsMap[sid]
		// Compare against rawClientName (not display fallback "远端主机"/peer) so delayed WTS
		// ClientName population updates in place rather than emitting a 1-second ghost disconnect.
		identityChanged := stillActive &&
			((obs.ClientName != "" && ts.rawClientName != "" && !strings.EqualFold(obs.ClientName, ts.rawClientName)) ||
				(obs.UserName != "" && ts.session.UserName != "" && !strings.EqualFold(obs.UserName, ts.session.UserName)))
		if !stillActive || identityChanged {
			reason := "remote_disconnect"
			switch eventType {
			case wtsEventConsoleConnect:
				reason = "local_takeover"
			case wtsEventSessionLogoff:
				reason = "logoff"
			}
			t.closeRecordLocked(ts, now, reason)
			delete(t.active, sid)
		}
	}

	// 2. Open or refresh active sessions.
	for _, obs := range observed {
		if existing, ok := t.active[obs.SessionID]; ok {
			if existing.rawClientName == "" && obs.ClientName != "" {
				existing.rawClientName = obs.ClientName
				existing.session.ClientName = obs.ClientName
				t.updateRecentSessionIdentityLocked(existing)
			}
			if existing.session.UserName == "" && obs.UserName != "" {
				existing.session.UserName = obs.UserName
				t.updateRecentSessionIdentityLocked(existing)
			}
			continue
		}

		viaFrdp := isLoopbackClientAddr(obs.ClientAddr)
		channel := "direct_rdp"
		peer := obs.ClientAddr
		var matchAgeMs int64 = -1
		if viaFrdp {
			channel = "frdp_tunnel"
			peer = ""
			if t.lastInboundChannel != "" && now.Sub(t.lastInboundAt) <= inboundMatchWindow {
				channel = t.lastInboundChannel
				peer = t.lastInboundPeer
				matchAgeMs = now.Sub(t.lastInboundAt).Milliseconds()
			}
		}

		clientName := obs.ClientName
		if clientName == "" {
			if peer != "" {
				clientName = peer
			} else {
				clientName = "远端主机"
			}
		}

		recID := newActivityRecordID(now)
		activeSess := schema.ActiveRemoteSession{
			SessionID:     obs.SessionID,
			ClientName:    clientName,
			UserName:      obs.UserName,
			ClientAddr:    obs.ClientAddr,
			AccessChannel: channel,
			PeerAddr:      peer,
			ConnectedAt:   now.Format(time.RFC3339),
			ViaFrdp:       viaFrdp,
		}
		t.active[obs.SessionID] = &trackedSession{
			recordID:      recID,
			rawClientName: obs.ClientName,
			session:       activeSess,
			connectedAt:   now,
		}

		// Close any lingering open records for the same session ID from a prior service restart.
		for i := range t.recent {
			if t.recent[i].SessionID == obs.SessionID && t.recent[i].DisconnectedAt == "" {
				t.recent[i].DisconnectedAt = now.Format(time.RFC3339)
				if t.recent[i].EndReason == "" {
					t.recent[i].EndReason = "remote_disconnect"
				}
			}
		}

		rec := schema.RemoteSessionRecord{
			ID:            recID,
			SessionID:     obs.SessionID,
			ClientName:    clientName,
			UserName:      obs.UserName,
			ClientAddr:    obs.ClientAddr,
			AccessChannel: channel,
			PeerAddr:      peer,
			ConnectedAt:   activeSess.ConnectedAt,
			ViaFrdp:       viaFrdp,
		}
		t.recent = append([]schema.RemoteSessionRecord{rec}, t.recent...)
		if len(t.recent) > maxRecentRemoteRecords {
			t.recent = t.recent[:maxRecentRemoteRecords]
		}
		if t.elog != nil {
			_ = t.elog.Info(10, fmt.Sprintf("FRDPHostService detected active remote RDP session: client=%s user=%s channel=%s peer=%s",
				clientName, obs.UserName, channel, peer))
		}
		if t.telemetryRec != nil {
			t.telemetryRec.Record(telemetry.Event{
				Event: "wts_session",
				Stage: "connected",
				Path:  mapAccessChannelToPath(channel),
				OK:    telemetry.BoolPtr(true),
				Fields: map[string]any{
					"sessionId":  obs.SessionID,
					"channel":    channel,
					"viaFrdp":    viaFrdp,
					"matchAgeMs": matchAgeMs,
				},
			})
		}
	}

	// 3. Reconcile LegalNoticeGuard.
	activeList := t.activeSessionsSortedLocked()
	legalActive := false
	if t.guard != nil {
		var lerr error
		legalActive, lerr = t.guard.Sync(serviceRunning && t.legalNoticeEnabled, activeList)
		if lerr != nil && t.elog != nil {
			_ = t.elog.Warning(11, fmt.Sprintf("FRDPHostService LegalNotice sync warning: %v", lerr))
		}
	}
	t.lastLegalActive = legalActive

	// 4. Persist public read-only snapshot if changed.
	snap := t.buildSnapshotLocked(now, serviceRunning, legalActive)
	snap.ActiveSessions = activeList
	t.writeSnapshotIfChangedLocked(snap, false)
}

func (t *remoteActivityTracker) buildSnapshotLocked(now time.Time, serviceRunning, legalActive bool) schema.RemoteActivitySnapshot {
	return schema.RemoteActivitySnapshot{
		Version:            1,
		UpdatedAt:          now.Format(time.RFC3339),
		ServiceRunning:     serviceRunning,
		TunnelOnline:       serviceRunning && t.tunnelOnline,
		TunnelState:        t.tunnelState,
		TunnelProtocol:     t.tunnelProtocol,
		TunnelWireProtocol: t.tunnelWireProtocol,
		TunnelTlsVerified:  t.tunnelTlsVerified,
		TunnelLastError:    t.tunnelLastError,
		TunnelConnectedAt:  t.tunnelConnectedAt,
		LegalNoticeEnabled: t.legalNoticeEnabled,
		LegalNoticeActive:  legalActive,
		ActiveSessions:     t.activeSessionsSortedLocked(),
		RecentSessions:     append([]schema.RemoteSessionRecord(nil), t.recent...),
	}
}

func (t *remoteActivityTracker) OnServiceStop() {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.stopped = true
	now := t.nowFn()
	t.tunnelOnline = false
	t.tunnelState = "stopped"
	t.tunnelLastError = ""
	t.lastLegalActive = false
	if t.guard != nil {
		if err := t.guard.Restore(); err != nil && t.elog != nil {
			_ = t.elog.Warning(12, fmt.Sprintf("FRDPHostService failed to restore LegalNotice on stop: %v", err))
		}
	}
	snap := t.buildSnapshotLocked(now, false, false)
	t.writeSnapshotIfChangedLocked(snap, true)
}

func (t *remoteActivityTracker) closeRecordLocked(ts *trackedSession, now time.Time, reason string) {
	dur := int64(now.Sub(ts.connectedAt).Seconds())
	if dur < 0 {
		dur = 0
	}
	for i := range t.recent {
		if t.recent[i].ID == ts.recordID {
			t.recent[i].DisconnectedAt = now.Format(time.RFC3339)
			t.recent[i].DurationSec = dur
			t.recent[i].EndReason = reason
			break
		}
	}
	if t.elog != nil {
		_ = t.elog.Info(10, fmt.Sprintf("FRDPHostService remote RDP session ended: client=%s reason=%s duration=%ds",
			ts.session.ClientName, reason, dur))
	}
	if t.telemetryRec != nil {
		t.telemetryRec.Record(telemetry.Event{
			Event:  "wts_session",
			Stage:  "disconnected",
			Path:   mapAccessChannelToPath(ts.session.AccessChannel),
			Reason: reason,
			CostMs: dur * 1000,
			Fields: map[string]any{
				"sessionId": ts.session.SessionID,
				"channel":   ts.session.AccessChannel,
				"viaFrdp":   ts.session.ViaFrdp,
			},
		})
	}
}

func mapAccessChannelToPath(channel string) string {
	switch channel {
	case "frdp_p2p":
		return "xtcp"
	case "frdp_relay":
		return "stcp"
	default:
		return channel
	}
}

func (t *remoteActivityTracker) updateRecentSessionIdentityLocked(ts *trackedSession) {
	for i := range t.recent {
		if t.recent[i].ID == ts.recordID {
			t.recent[i].ClientName = ts.session.ClientName
			t.recent[i].UserName = ts.session.UserName
			break
		}
	}
}

func (t *remoteActivityTracker) activeSessionsSortedLocked() []schema.ActiveRemoteSession {
	if len(t.active) == 0 {
		return nil
	}
	list := make([]schema.ActiveRemoteSession, 0, len(t.active))
	for _, ts := range t.active {
		list = append(list, ts.session)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].SessionID < list[j].SessionID })
	return list
}

func (t *remoteActivityTracker) writeSnapshotIfChangedLocked(snap schema.RemoteActivitySnapshot, force bool) {
	// Digest excludes UpdatedAt so idle 5-second ticks produce ZERO disk writes.
	digestSnap := snap
	digestSnap.UpdatedAt = ""
	digestBytes, err := json.Marshal(digestSnap)
	if err != nil {
		return
	}
	digest := string(digestBytes)
	if !force && digest == t.lastWrittenDigest {
		return
	}

	dir := filepath.Dir(t.statusPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	if t.hardenDir != nil {
		_ = t.hardenDir(dir)
	}

	raw, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return
	}
	f, err := os.CreateTemp(dir, "remote-activity-*.tmp")
	if err != nil {
		return
	}
	tmp := f.Name()
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return
	}
	_ = f.Sync()
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return
	}
	if t.hardenFile != nil {
		_ = t.hardenFile(tmp)
	}
	if err := os.Rename(tmp, t.statusPath); err != nil {
		_ = os.Remove(tmp)
		return
	}
	if t.hardenFile != nil {
		_ = t.hardenFile(t.statusPath)
	}
	t.lastWrittenDigest = digest
}

func newActivityRecordID(now time.Time) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%d-%s", now.UnixMilli(), hex.EncodeToString(b[:]))
}

// LoadRemoteActivitySnapshot reads the public status file written by FRDPHostService
// and merges live WTS active RDP sessions so host-status always returns accurate state.
func LoadRemoteActivitySnapshot() *schema.RemoteActivitySnapshot {
	snap := &schema.RemoteActivitySnapshot{
		Version:   1,
		UpdatedAt: time.Now().Format(time.RFC3339),
	}
	if raw, err := os.ReadFile(RemoteActivityFilePath()); err == nil {
		var parsed schema.RemoteActivitySnapshot
		if json.Unmarshal(raw, &parsed) == nil {
			snap = &parsed
		}
	}
	svcState := QueryState()
	snap.ServiceRunning = svcState.Running
	if !svcState.Running {
		snap.TunnelOnline = false
		snap.TunnelState = "stopped"
		snap.TunnelLastError = ""
	}

	if cfg, err := LoadConfig(); err == nil {
		snap.LegalNoticeEnabled = cfg.LegalNoticeEnabled
	}

	// Merge live WTS active sessions in case the service is stopped or hasn't flushed yet.
	live := QueryActiveRDPSessions()
	if len(live) == 0 {
		snap.ActiveSessions = nil
	} else {
		existingBySid := make(map[uint32]schema.ActiveRemoteSession, len(snap.ActiveSessions))
		for _, a := range snap.ActiveSessions {
			existingBySid[a.SessionID] = a
		}
		merged := make([]schema.ActiveRemoteSession, 0, len(live))
		for _, o := range live {
			if prev, ok := existingBySid[o.SessionID]; ok {
				if o.ClientName != "" {
					prev.ClientName = o.ClientName
				}
				if o.UserName != "" {
					prev.UserName = o.UserName
				}
				merged = append(merged, prev)
				continue
			}
			viaFrdp := isLoopbackClientAddr(o.ClientAddr)
			ch := "direct_rdp"
			peer := o.ClientAddr
			if viaFrdp {
				ch = "frdp_tunnel"
				peer = ""
			}
			name := o.ClientName
			if name == "" {
				name = "远端主机"
			}
			merged = append(merged, schema.ActiveRemoteSession{
				SessionID:     o.SessionID,
				ClientName:    name,
				UserName:      o.UserName,
				ClientAddr:    o.ClientAddr,
				AccessChannel: ch,
				PeerAddr:      peer,
				ConnectedAt:   time.Now().Format(time.RFC3339),
				ViaFrdp:       viaFrdp,
			})
		}
		snap.ActiveSessions = merged
	}
	return snap
}
