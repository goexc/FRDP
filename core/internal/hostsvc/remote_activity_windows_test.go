//go:build windows

package hostsvc

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/frdp/core/internal/schema"
)

type memLegalNoticeStore struct {
	caption    string
	capExists  bool
	text       string
	textExists bool
	writes     int
}

func (m *memLegalNoticeStore) Read() (string, bool, string, bool, error) {
	return m.caption, m.capExists, m.text, m.textExists, nil
}

func (m *memLegalNoticeStore) Write(caption, text string) error {
	m.caption = caption
	m.capExists = true
	m.text = text
	m.textExists = true
	m.writes++
	return nil
}

func TestLegalNoticeGuardApplyPreserveAndRestore(t *testing.T) {
	backupPath := filepath.Join(t.TempDir(), "legal-notice-backup.json")
	store := &memLegalNoticeStore{
		caption:    "Corp Notice",
		capExists:  true,
		text:       "Authorized personnel only.",
		textExists: true,
	}
	guard := &LegalNoticeGuard{
		store:      store,
		backupPath: backupPath,
	}

	sessions := []schema.ActiveRemoteSession{
		{
			SessionID:     1,
			ClientName:    "OFFICE-LAPTOP",
			UserName:      "Alice",
			AccessChannel: "frdp_p2p",
			PeerAddr:      "198.51.100.7:54321",
			ViaFrdp:       true,
		},
	}

	// 1. Disabled: must not touch existing corporate policy.
	active, err := guard.Sync(false, sessions)
	if err != nil || active {
		t.Fatalf("expected inactive without error when disabled, got active=%v err=%v", active, err)
	}
	if store.writes != 0 {
		t.Fatalf("expected 0 writes when disabled and untouched, got %d", store.writes)
	}

	// 2. Enabled + active session: backs up original, writes FRDP warning + preserves original corporate text.
	active, err = guard.Sync(true, sessions)
	if err != nil || !active {
		t.Fatalf("expected active LegalNotice, got active=%v err=%v", active, err)
	}
	if store.caption != frdpLegalNoticeCaption {
		t.Fatalf("unexpected caption: %q", store.caption)
	}
	if !strings.Contains(store.text, "OFFICE-LAPTOP") || !strings.Contains(store.text, "FRDP P2P 直连") || !strings.Contains(store.text, "Authorized personnel only.") {
		t.Fatalf("expected client name, channel, and original corporate text in body, got: %q", store.text)
	}
	if _, err := os.Stat(backupPath); err != nil {
		t.Fatalf("expected backup file created: %v", err)
	}

	// 3. Idempotent sync does not rewrite registry.
	prevWrites := store.writes
	if active, err = guard.Sync(true, sessions); err != nil || !active || store.writes != prevWrites {
		t.Fatalf("expected idempotent sync with no extra writes, got active=%v err=%v writes=%d", active, err, store.writes)
	}

	// 4. Crash recovery simulation: brand-new guard instance starts with no active sessions -> restores exact original values.
	recoveredGuard := &LegalNoticeGuard{
		store:      store,
		backupPath: backupPath,
	}
	active, err = recoveredGuard.Sync(true, nil)
	if err != nil || active {
		t.Fatalf("expected inactive after restore, got active=%v err=%v", active, err)
	}
	if store.caption != "Corp Notice" || store.text != "Authorized personnel only." {
		t.Fatalf("expected exact original policy restored, got caption=%q text=%q", store.caption, store.text)
	}
	if _, err := os.Stat(backupPath); !os.IsNotExist(err) {
		t.Fatalf("expected backup file removed after restore, err=%v", err)
	}
}

func TestLegalNoticeGuardHandlesWhitespaceOnlyWindowsDefault(t *testing.T) {
	backupPath := filepath.Join(t.TempDir(), "legal-notice-backup.json")
	store := &memLegalNoticeStore{
		caption:    "",
		capExists:  true,
		text:       " ", // Real Windows 10 22H2 default unset value
		textExists: true,
	}
	guard := &LegalNoticeGuard{
		store:      store,
		backupPath: backupPath,
	}

	sessions := []schema.ActiveRemoteSession{{SessionID: 1, ClientName: "HOME-PC", AccessChannel: "frdp_relay", ViaFrdp: true}}
	if active, err := guard.Sync(true, sessions); err != nil || !active {
		t.Fatalf("apply failed: active=%v err=%v", active, err)
	}
	if strings.Contains(store.text, "原系统登录声明") {
		t.Fatalf("whitespace-only default text should not trigger corporate notice section: %q", store.text)
	}
	if err := guard.Restore(); err != nil {
		t.Fatalf("restore failed: %v", err)
	}
	if store.caption != "" || store.text != " " {
		t.Fatalf("expected exact default restored, got caption=%q text=%q", store.caption, store.text)
	}
}

func TestRemoteActivityTrackerLifecycleAndACL(t *testing.T) {
	tmpDir := t.TempDir()
	statusDir := filepath.Join(tmpDir, "public")
	statusPath := filepath.Join(statusDir, "remote-activity.json")
	backupPath := filepath.Join(tmpDir, "legal-notice-backup.json")

	now := time.Date(2026, 12, 21, 8, 30, 0, 0, time.UTC)
	var observed []observedRdpSession
	store := &memLegalNoticeStore{caption: "", capExists: true, text: "", textExists: true}

	tracker := &remoteActivityTracker{
		statusPath: statusPath,
		hardenDir:  hardenPublicStatusDirACL,
		hardenFile: hardenPublicStatusFileACL,
		querySessions: func() []observedRdpSession {
			return observed
		},
		nowFn:              func() time.Time { return now },
		guard:              &LegalNoticeGuard{store: store, backupPath: backupPath},
		legalNoticeEnabled: true,
		active:             map[uint32]*trackedSession{},
	}

	// 1. FRP P2P inbound arrives, then RDP session connects via 127.0.0.1.
	tracker.RecordInboundTunnel("frdp_p2p", "203.0.113.42:51820")
	now = now.Add(2 * time.Second)
	observed = []observedRdpSession{
		{SessionID: 1, ClientName: "OFFICE-PC", UserName: "Administrator", ClientAddr: "127.0.0.1"},
	}
	tracker.Reconcile(wtsEventRemoteConnect, true)

	raw, err := os.ReadFile(statusPath)
	if err != nil {
		t.Fatalf("expected public status file readable after ACL hardening: %v", err)
	}
	var snap schema.RemoteActivitySnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("invalid snapshot json: %v", err)
	}
	if len(snap.ActiveSessions) != 1 || snap.ActiveSessions[0].ClientName != "OFFICE-PC" || snap.ActiveSessions[0].AccessChannel != "frdp_p2p" || !snap.ActiveSessions[0].ViaFrdp {
		t.Fatalf("unexpected active sessions: %+v", snap.ActiveSessions)
	}
	if !snap.LegalNoticeActive || store.caption != frdpLegalNoticeCaption {
		t.Fatalf("expected LegalNotice active during remote control")
	}

	// 2. Local user takes over console 90 seconds later -> closes record as local_takeover & restores LegalNotice.
	now = now.Add(90 * time.Second)
	observed = nil
	tracker.Reconcile(wtsEventConsoleConnect, true)

	raw, err = os.ReadFile(statusPath)
	if err != nil {
		t.Fatalf("ReadFile after disconnect failed: %v", err)
	}
	snap = schema.RemoteActivitySnapshot{}
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if len(snap.ActiveSessions) != 0 {
		t.Fatalf("expected 0 active sessions after local takeover, got %+v", snap.ActiveSessions)
	}
	if snap.LegalNoticeActive || store.caption != "" {
		t.Fatalf("expected LegalNotice restored after local takeover, active=%v caption=%q", snap.LegalNoticeActive, store.caption)
	}
	if len(snap.RecentSessions) != 1 || snap.RecentSessions[0].EndReason != "local_takeover" || snap.RecentSessions[0].DurationSec != 90 {
		t.Fatalf("unexpected recent session record: %+v", snap.RecentSessions)
	}
}

func TestRemoteActivityRelayNotOverwrittenByP2PAndTunnelTelemetry(t *testing.T) {
	tmpDir := t.TempDir()
	statusDir := filepath.Join(tmpDir, "public")
	statusPath := filepath.Join(statusDir, "remote-activity.json")
	backupPath := filepath.Join(tmpDir, "legal-notice-backup.json")

	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	observed := []observedRdpSession{
		{SessionID: 2, ClientName: "CLIENT-RELAY", UserName: "Admin", ClientAddr: "127.0.0.1"},
	}
	store := &memLegalNoticeStore{caption: "", capExists: true, text: "", textExists: true}

	tracker := &remoteActivityTracker{
		statusPath:    statusPath,
		querySessions: func() []observedRdpSession { return observed },
		nowFn:         func() time.Time { return now },
		guard:         &LegalNoticeGuard{store: store, backupPath: backupPath},
		active:        map[uint32]*trackedSession{},
	}

	// 1. Update tunnel telemetry (Plan A TCP fallback online).
	tracker.UpdateTunnelStatus(true, "online", "tcp", "v2", true, "")

	// 2. Establish an active FRDP relay session.
	tracker.RecordInboundTunnel("frdp_relay", "198.51.100.10:50000")
	tracker.Reconcile(wtsEventRemoteConnect, true)

	// 3. A background P2P hole punch arrives later -> MUST NOT mislabel the active relay session as frdp_p2p!
	now = now.Add(5 * time.Second)
	tracker.RecordInboundTunnel("frdp_p2p", "203.0.113.88:60000")

	raw, err := os.ReadFile(statusPath)
	if err != nil {
		t.Fatalf("read snapshot failed: %v", err)
	}
	var snap schema.RemoteActivitySnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	if !snap.TunnelOnline || snap.TunnelState != "online" || snap.TunnelProtocol != "tcp" || snap.TunnelWireProtocol != "v2" || !snap.TunnelTlsVerified {
		t.Fatalf("unexpected tunnel telemetry in snapshot: %+v", snap)
	}
	if len(snap.ActiveSessions) != 1 || snap.ActiveSessions[0].AccessChannel != "frdp_relay" {
		t.Fatalf("expected active session to remain frdp_relay (not overwritten by background p2p), got %+v", snap.ActiveSessions)
	}

	// 4. Stopping the service must mark TunnelOnline=false and TunnelState="stopped".
	tracker.OnServiceStop()
	raw, _ = os.ReadFile(statusPath)
	snap = schema.RemoteActivitySnapshot{}
	_ = json.Unmarshal(raw, &snap)
	if snap.TunnelOnline || snap.TunnelState != "stopped" {
		t.Fatalf("expected stopped tunnel telemetry after OnServiceStop, got online=%v state=%q", snap.TunnelOnline, snap.TunnelState)
	}

	// 5. Late callbacks AFTER OnServiceStop MUST be ignored (no resurrection to ServiceRunning=true).
	tracker.UpdateTunnelStatus(true, "online", "quic", "v2", true, "")
	tracker.Reconcile(wtsEventRemoteConnect, true)
	raw, _ = os.ReadFile(statusPath)
	snap = schema.RemoteActivitySnapshot{}
	_ = json.Unmarshal(raw, &snap)
	if snap.ServiceRunning || snap.TunnelOnline || snap.TunnelState != "stopped" {
		t.Fatalf("late callbacks after OnServiceStop resurrected running state: %+v", snap)
	}
}

func TestRemoteActivityDelayedClientNameUpdatesInPlaceWithoutGhostDisconnect(t *testing.T) {
	tmpDir := t.TempDir()
	statusPath := filepath.Join(tmpDir, "public", "remote-activity.json")
	backupPath := filepath.Join(tmpDir, "legal-notice-backup.json")

	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	observed := []observedRdpSession{
		{SessionID: 5, ClientName: "", UserName: "Admin", ClientAddr: "127.0.0.1"},
	}
	store := &memLegalNoticeStore{caption: "", capExists: true, text: "", textExists: true}
	tracker := &remoteActivityTracker{
		statusPath:    statusPath,
		querySessions: func() []observedRdpSession { return observed },
		nowFn:         func() time.Time { return now },
		guard:         &LegalNoticeGuard{store: store, backupPath: backupPath},
		active:        map[uint32]*trackedSession{},
	}

	tracker.RecordInboundTunnel("frdp_p2p", "203.0.113.50:55000")
	tracker.Reconcile(wtsEventRemoteConnect, true)

	// 1.2s later WTS populates the real ClientName -> must update IN PLACE, NOT create a 1s ghost disconnect!
	now = now.Add(1200 * time.Millisecond)
	observed[0].ClientName = "LAPTOP-REAL"
	tracker.Reconcile(wtsEventRemoteConnect, true)

	raw, err := os.ReadFile(statusPath)
	if err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	var snap schema.RemoteActivitySnapshot
	_ = json.Unmarshal(raw, &snap)
	if len(snap.RecentSessions) != 1 {
		t.Fatalf("expected exactly 1 recent session (no 1s ghost disconnect!), got %d: %+v", len(snap.RecentSessions), snap.RecentSessions)
	}
	if snap.RecentSessions[0].ClientName != "LAPTOP-REAL" || snap.RecentSessions[0].DisconnectedAt != "" {
		t.Fatalf("expected in-place ClientName update while still open, got: %+v", snap.RecentSessions[0])
	}
}

func TestLegalNoticeGuardRefusesToWipePolicyOnCorruptBackup(t *testing.T) {
	backupPath := filepath.Join(t.TempDir(), "corrupt-backup.json")
	if err := os.WriteFile(backupPath, []byte("{corrupt json"), 0o600); err != nil {
		t.Fatalf("write corrupt backup: %v", err)
	}
	store := &memLegalNoticeStore{
		caption:    frdpLegalNoticeCaption,
		capExists:  true,
		text:       "existing enterprise text",
		textExists: true,
	}
	guard := &LegalNoticeGuard{store: store, backupPath: backupPath}

	if err := guard.Restore(); err == nil {
		t.Fatalf("expected Restore() to fail on corrupt backup instead of wiping policy")
	}
	if store.writes != 0 {
		t.Fatalf("expected zero registry writes on corrupt backup, got %d", store.writes)
	}
}
