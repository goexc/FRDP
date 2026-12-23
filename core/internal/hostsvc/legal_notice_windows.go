//go:build windows

package hostsvc

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/frdp/core/internal/schema"
)

func withCrossProcessHostMutex(enabled bool, fn func() error) error {
	if !enabled {
		return fn()
	}
	var h windows.Handle
	for _, name := range []string{`Global\FRDP_HostState_v1`, `Local\FRDP_HostState_v1`} {
		ptr, err := windows.UTF16PtrFromString(name)
		if err != nil {
			continue
		}
		handle, err := windows.CreateMutex(nil, false, ptr)
		if handle != 0 {
			h = handle
			break
		}
		if err == nil {
			break
		}
	}
	if h == 0 {
		return fn()
	}
	defer windows.CloseHandle(h)

	ev, err := windows.WaitForSingleObject(h, 5000)
	if err == nil && (ev == windows.WAIT_OBJECT_0 || ev == uint32(windows.WAIT_ABANDONED)) {
		defer windows.ReleaseMutex(h)
	}
	return fn()
}

const (
	regPoliciesSystemPath  = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	regLegalNoticeCaption  = "LegalNoticeCaption"
	regLegalNoticeText     = "LegalNoticeText"
	frdpLegalNoticeCaption = "FRDP 远程控制提示"
)

// legalNoticeBackup records the host's pre-existing LegalNotice values before FRDP touches them,
// ensuring exact restoration on disconnect, service stop, uninstall, or crash recovery.
type legalNoticeBackup struct {
	CaptionExisted  bool   `json:"captionExisted"`
	OriginalCaption string `json:"originalCaption"`
	TextExisted     bool   `json:"textExisted"`
	OriginalText    string `json:"originalText"`
	BackedUpAt      string `json:"backedUpAt"`
}

type legalNoticeStore interface {
	Read() (caption string, capExists bool, text string, textExists bool, err error)
	Write(caption, text string) error
}

type winLegalNoticeRegStore struct{}

func (winLegalNoticeRegStore) Read() (string, bool, string, bool, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, regPoliciesSystemPath, registry.QUERY_VALUE)
	if err != nil {
		return "", false, "", false, err
	}
	defer k.Close()

	capVal, _, capErr := k.GetStringValue(regLegalNoticeCaption)
	txtVal, _, txtErr := k.GetStringValue(regLegalNoticeText)
	return capVal, capErr == nil, txtVal, txtErr == nil, nil
}

func (winLegalNoticeRegStore) Write(caption, text string) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, regPoliciesSystemPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()

	if err := k.SetStringValue(regLegalNoticeCaption, caption); err != nil {
		return err
	}
	return k.SetStringValue(regLegalNoticeText, text)
}

func LegalNoticeBackupPath() string {
	return filepath.Join(DataDir(), "legal-notice-backup.json")
}

// LegalNoticeGuard dynamically manages Windows LegalNoticeCaption/LegalNoticeText while
// remote sessions are active, preserving and restoring any pre-existing policy cleanly.
type LegalNoticeGuard struct {
	mu         sync.Mutex
	store      legalNoticeStore
	backupPath string
	active     bool
	lastBody   string
	hardenFn   func(string) error
}

func newLegalNoticeGuard() *LegalNoticeGuard {
	return &LegalNoticeGuard{
		store:      winLegalNoticeRegStore{},
		backupPath: LegalNoticeBackupPath(),
		hardenFn:   hardenFileACL,
	}
}

func (g *LegalNoticeGuard) IsActive() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.active
}

// Sync applies LegalNotice when enabled and at least one remote session is active,
// or restores the original registry policy otherwise.
func (g *LegalNoticeGuard) Sync(enabled bool, sessions []schema.ActiveRemoteSession) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	useGlobalMutex := strings.EqualFold(filepath.Clean(g.backupPath), filepath.Clean(LegalNoticeBackupPath()))
	var syncErr error
	_ = withCrossProcessHostMutex(useGlobalMutex, func() error {
		if !enabled || len(sessions) == 0 {
			syncErr = g.restoreLocked()
		} else {
			syncErr = g.applyLocked(sessions)
		}
		return nil
	})
	return g.active, syncErr
}

// Restore restores the backed-up LegalNotice policy (or clears stale FRDP notice if backup is missing).
func (g *LegalNoticeGuard) Restore() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	useGlobalMutex := strings.EqualFold(filepath.Clean(g.backupPath), filepath.Clean(LegalNoticeBackupPath()))
	return withCrossProcessHostMutex(useGlobalMutex, g.restoreLocked)
}

// RestoreLegalNoticeIfBackedUp cleans up any FRDP-applied LegalNotice on uninstall or disabling.
func RestoreLegalNoticeIfBackedUp() error {
	return newLegalNoticeGuard().Restore()
}

func (g *LegalNoticeGuard) loadBackupLocked() (*legalNoticeBackup, error) {
	raw, err := os.ReadFile(g.backupPath)
	if err != nil {
		return nil, err
	}
	var b legalNoticeBackup
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, err
	}
	return &b, nil
}

func (g *LegalNoticeGuard) saveBackupLocked(b legalNoticeBackup) error {
	dir := filepath.Dir(g.backupPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "legal-notice-backup-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if g.hardenFn != nil {
		_ = g.hardenFn(tmp)
	}
	if err := os.Rename(tmp, g.backupPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if g.hardenFn != nil {
		_ = g.hardenFn(g.backupPath)
	}
	return nil
}

func (g *LegalNoticeGuard) applyLocked(sessions []schema.ActiveRemoteSession) error {
	backup, err := g.loadBackupLocked()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			// Refuse to overwrite an existing unreadable/corrupt backup file so a pre-existing
			// enterprise GPO LegalNotice can never be silently destroyed.
			return fmt.Errorf("读取已有 LegalNotice 备份文件失败（拒绝覆写原策略）: %w", err)
		}
		// Create initial backup from current registry BEFORE FRDP modifies it.
		curCap, capExists, curTxt, txtExists, rerr := g.store.Read()
		if rerr != nil {
			return fmt.Errorf("读取当前 LegalNotice 注册表失败: %w", rerr)
		}
		if curCap == frdpLegalNoticeCaption {
			// Stale FRDP notice without backup file: treat original as blank.
			curCap = ""
			curTxt = ""
		}
		b := legalNoticeBackup{
			CaptionExisted:  capExists,
			OriginalCaption: curCap,
			TextExisted:     txtExists,
			OriginalText:    curTxt,
			BackedUpAt:      time.Now().Format(time.RFC3339),
		}
		if err := g.saveBackupLocked(b); err != nil {
			return fmt.Errorf("保存 LegalNotice 原值备份失败: %w", err)
		}
		backup = &b
	}

	body := formatFrdpLegalNoticeBody(sessions, backup.OriginalText)
	if g.active && g.lastBody == body {
		return nil
	}

	if err := g.store.Write(frdpLegalNoticeCaption, body); err != nil {
		return fmt.Errorf("写入 LegalNotice 注册表失败: %w", err)
	}
	g.active = true
	g.lastBody = body
	return nil
}

func (g *LegalNoticeGuard) restoreLocked() error {
	backup, berr := g.loadBackupLocked()
	if berr == nil && backup != nil {
		// Restore exact original values (note: Windows uses "" to disable LegalNotice).
		origCap := backup.OriginalCaption
		origTxt := backup.OriginalText
		if !backup.CaptionExisted {
			origCap = ""
		}
		if !backup.TextExisted {
			origTxt = ""
		}
		if err := g.store.Write(origCap, origTxt); err != nil {
			return fmt.Errorf("还原 LegalNotice 注册表原值失败: %w", err)
		}
		_ = os.Remove(g.backupPath)
		g.active = false
		g.lastBody = ""
		return nil
	}
	if berr != nil && !errors.Is(berr, os.ErrNotExist) {
		// Never treat permission/sharing/JSON errors as "no backup" — doing so would erase
		// a pre-existing enterprise LegalNotice policy with empty strings!
		return fmt.Errorf("读取 LegalNotice 原值备份失败，已跳过清空以保护原系统策略: %w", berr)
	}

	// No backup file exists: still check for a stale FRDP-owned notice to guarantee zero residue.
	curCap, _, _, _, rerr := g.store.Read()
	if rerr == nil && curCap == frdpLegalNoticeCaption {
		if err := g.store.Write("", ""); err != nil {
			return fmt.Errorf("清理残留 FRDP LegalNotice 失败: %w", err)
		}
	}
	g.active = false
	g.lastBody = ""
	return nil
}

func formatFrdpLegalNoticeBody(sessions []schema.ActiveRemoteSession, preExistingText string) string {
	var parts []string
	for _, s := range sessions {
		name := strings.TrimSpace(s.ClientName)
		if name == "" {
			name = "未知远端主机"
		}
		chanLabel := describeAccessChannelCN(s.AccessChannel)
		detail := chanLabel
		if strings.TrimSpace(s.UserName) != "" {
			detail = fmt.Sprintf("账号：%s，方式：%s", s.UserName, chanLabel)
		}
		if strings.TrimSpace(s.PeerAddr) != "" {
			detail += fmt.Sprintf("，来源：%s", s.PeerAddr)
		}
		parts = append(parts, fmt.Sprintf("「%s」（%s）", name, detail))
	}

	body := fmt.Sprintf(
		"当前电脑正被 %s 远程控制。\r\n\r\n继续登录本地桌面将立即中断远端会话；若非本人授权，请立即解锁检查或断开网络。",
		strings.Join(parts, "、"),
	)
	if trimmedOrig := strings.TrimSpace(preExistingText); trimmedOrig != "" {
		body += "\r\n\r\n---------- 原系统登录声明 ----------\r\n" + trimmedOrig
	}
	return body
}

func describeAccessChannelCN(ch string) string {
	switch ch {
	case "frdp_p2p":
		return "FRDP P2P 直连"
	case "frdp_relay":
		return "FRDP 加密中转"
	case "frdp_tunnel":
		return "FRDP 加密隧道"
	case "direct_rdp":
		return "局域网/直接 RDP"
	default:
		return "远程桌面"
	}
}
