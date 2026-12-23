//go:build windows

package hostsvc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/frdp/core/internal/deploy"
	"github.com/frdp/core/internal/dpapi"
	"github.com/frdp/core/internal/schema"
	"github.com/frdp/core/internal/telemetry"
	"github.com/frdp/core/internal/tunnel"
	"github.com/frdp/core/internal/winrdp"
)

const (
	ServiceName        = schema.DefaultServiceName
	ServiceDisplayName = "FRDP Remote Desktop Host Tunnel"
	ServiceDescription = "FRDP 原生被控端隧道服务（FRP xtcp P2P + stcp TLS 加密回退，仅转发本地 127.0.0.1:3389）"

	pbtApmResumeSuspend   = 0x07
	pbtApmResumeAutomatic = 0x12
)

var engineVersion string

// SetEngineVersion records the running frdp-engine version for host telemetry metadata.
func SetEngineVersion(ver string) {
	engineVersion = strings.TrimSpace(ver)
}

func DataDir() string {
	return filepath.Join(resolveProgramDataDir(), "FRDP")
}

func ConfigFilePath() string {
	return filepath.Join(DataDir(), "host.dat")
}

func InstalledExePath() string {
	return filepath.Join(DataDir(), "frdp-engine.exe")
}

// ServiceState reports installation and runtime status of FRDPHostService.
type ServiceState struct {
	Installed bool
	Running   bool
}

func QueryState() ServiceState {
	// Use read-only SCM permissions so both elevated and standard users can accurately detect FRDPHostService.
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return ServiceState{}
	}
	defer windows.CloseServiceHandle(scm)

	svcNamePtr, err := windows.UTF16PtrFromString(ServiceName)
	if err != nil {
		return ServiceState{}
	}
	s, err := windows.OpenService(scm, svcNamePtr, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return ServiceState{}
	}
	defer windows.CloseServiceHandle(s)

	var status windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(s, &status); err != nil {
		return ServiceState{Installed: true}
	}
	return ServiceState{
		Installed: true,
		Running:   status.CurrentState == windows.SERVICE_RUNNING,
	}
}

// FileSHA256 computes the lowercase hex SHA-256 digest of a file.
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// SyncServiceBinary replaces C:\ProgramData\FRDP\frdp-engine.exe when FRDPHostService is installed
// and the binary SHA-256 differs. If stopping, replacing, ACL hardening, starting, or post-start
// stability verification fails, it automatically restores the backed-up previous binary and restarts
// FRDPHostService so remote hosts never become permanently unreachable.
func SyncServiceBinary(newExePath string, healthCheckWait time.Duration) (synced bool, running bool, err error) {
	if !winrdp.IsAdmin() {
		return false, false, errors.New("同步 FRDPHostService 二进制需要管理员权限")
	}

	m, err := mgr.Connect()
	if err != nil {
		return false, false, fmt.Errorf("连接 Windows 服务管理器失败: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		// Service not installed; nothing to sync.
		return false, false, nil
	}
	defer s.Close()

	st, qerr := s.Query()
	wasRunning := qerr == nil && (st.State == svc.Running || st.State == svc.StartPending)

	dstExe := InstalledExePath()
	newHash, err := FileSHA256(newExePath)
	if err != nil {
		return false, wasRunning, fmt.Errorf("计算新版引擎 SHA-256 失败: %w", err)
	}
	if oldHash, herr := FileSHA256(dstExe); herr == nil && strings.EqualFold(oldHash, newHash) {
		// Identical binary: avoid unnecessary service restart (zero downtime!).
		return false, wasRunning, nil
	}

	if err := ensureRestrictedDataDir(); err != nil {
		return false, wasRunning, err
	}

	backupExe := dstExe + ".bak"
	hasBackup := false
	if _, statErr := os.Stat(dstExe); statErr == nil {
		if berr := copyFileAtomic(dstExe, backupExe); berr != nil {
			return false, wasRunning, fmt.Errorf("备份当前服务引擎失败: %w", berr)
		}
		_ = hardenFileACL(backupExe)
		hasBackup = true
	}

	rollback := func(cause error) error {
		if !hasBackup {
			return cause
		}
		stopServiceWait(s)
		if rerr := copyFileAtomicWithRetry(backupExe, dstExe, 5*time.Second); rerr != nil {
			return fmt.Errorf("%w（且回滚恢复旧服务二进制失败: %v）", cause, rerr)
		}
		_ = hardenFileACL(dstExe)
		_ = os.Remove(backupExe)
		if wasRunning {
			if serr := startAndWaitRunning(s, 15*time.Second); serr != nil {
				return fmt.Errorf("%w（已恢复旧二进制，但重新启动旧服务失败: %v）", cause, serr)
			}
		}
		return fmt.Errorf("%w（已自动回滚至旧版 FRDPHostService）", cause)
	}

	stopServiceWait(s)

	if err := copyFileAtomicWithRetry(newExePath, dstExe, 6*time.Second); err != nil {
		return false, wasRunning, rollback(fmt.Errorf("替换 %s 失败: %w", dstExe, err))
	}
	if err := hardenFileACL(dstExe); err != nil {
		return false, wasRunning, rollback(fmt.Errorf("加固服务引擎 ACL 失败: %w", err))
	}

	if wasRunning {
		if err := startAndWaitRunning(s, 15*time.Second); err != nil {
			return false, false, rollback(fmt.Errorf("启动新版 FRDPHostService 失败: %w", err))
		}
		if healthCheckWait > 0 {
			deadline := time.Now().Add(healthCheckWait)
			for time.Now().Before(deadline) {
				time.Sleep(500 * time.Millisecond)
				cur, cerr := s.Query()
				if cerr != nil || cur.State != svc.Running {
					return false, false, rollback(errors.New("新版 FRDPHostService 启动后异常退出"))
				}
			}
		}
	}

	if hasBackup {
		_ = os.Remove(backupExe)
	}
	return true, wasRunning, nil
}

func startAndWaitRunning(s *mgr.Service, timeout time.Duration) error {
	if err := s.Start(); err != nil {
		return err
	}
	startedAt := time.Now()
	deadline := startedAt.Add(timeout)
	seenPending := false
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err == nil {
			if st.State == svc.Running {
				return nil
			}
			if st.State == svc.StartPending {
				seenPending = true
			} else if st.State == svc.Stopped && (seenPending || time.Since(startedAt) > 1500*time.Millisecond) {
				return errors.New("服务启动后已立即停止")
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	return errors.New("等待 FRDPHostService 进入 Running 状态超时")
}

func copyFileAtomicWithRetry(src, dst string, maxWait time.Duration) error {
	deadline := time.Now().Add(maxWait)
	var lastErr error
	for {
		lastErr = copyFileAtomic(src, dst)
		if lastErr == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return lastErr
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func LoadConfig() (schema.LocalHostServiceConfig, error) {
	var cfg schema.LocalHostServiceConfig
	raw, err := dpapi.ReadProtectedFile(ConfigFilePath())
	if err != nil {
		return cfg, err
	}
	defer clear(raw)
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func LoadConfiguredHostInfo() *schema.HostConnectionInfo {
	cfg, err := LoadConfig()
	if err != nil || cfg.RelayAddr == "" {
		return nil
	}
	return ConfigToHostInfo(cfg)
}

func ConfigToHostInfo(cfg schema.LocalHostServiceConfig) *schema.HostConnectionInfo {
	return &schema.HostConnectionInfo{
		ID:                cfg.HostID,
		Name:              cfg.HostName,
		HostName:          cfg.HostName,
		RelayAddr:         cfg.RelayAddr,
		RelayPort:         cfg.RelayPort,
		AuthToken:         cfg.AuthToken,
		Protocol:          cfg.Protocol,
		WireProtocol:      cfg.WireProtocol,
		TlsCaCertPem:      cfg.TlsCaCertPem,
		StunServer:        cfg.StunServer,
		XtcpProxyName:     cfg.XtcpProxyName,
		StcpProxyName:     cfg.StcpProxyName,
		SecretKey:         cfg.SecretKey,
		RdpUsername:       cfg.RdpUsername,
		RdpPort:           cfg.LocalRDPPort,
		KeepTunnelOpen:    true,
		FallbackTimeoutMs: schema.DefaultFallbackMs,
		PreferredPreset:   "p2p_hq",
		StcpLimit:         cfg.StcpLimit,
		TelemetryEnabled:  cfg.TelemetryEnabled,
		TelemetryPort:     cfg.TelemetryPort,
	}
}

func SaveConfig(cfg schema.LocalHostServiceConfig) error {
	if err := ensureRestrictedDataDir(); err != nil {
		return err
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	defer clear(raw)
	if err := dpapi.WriteProtectedFile(ConfigFilePath(), raw, true); err != nil {
		return err
	}
	return hardenFileACL(ConfigFilePath())
}

// Setup configures Windows RDP (if requested), persists encrypted host config, and installs/restarts FRDPHostService.
func Setup(req schema.HostSetupRequest, emitter *schema.EventEmitter) (schema.HostConnectionInfo, error) {
	var info schema.HostConnectionInfo
	if !winrdp.IsAdmin() {
		return info, errors.New("部署本机被控端服务与 RDP 策略需要管理员权限")
	}

	var existing *schema.LocalHostServiceConfig
	if !req.RotateCredentials {
		if prev, err := LoadConfig(); err == nil && strings.TrimSpace(prev.HostID) != "" {
			existing = &prev
		}
	}

	wireProto, err := tunnel.NormalizeWireProtocol(req.WireProtocol)
	if err != nil {
		return info, err
	}
	tlsCA := strings.TrimSpace(req.TlsCaCertPem)
	if tlsCA == "" && existing != nil &&
		strings.EqualFold(strings.TrimSpace(existing.RelayAddr), strings.TrimSpace(req.RelayAddr)) &&
		existing.RelayPort == req.RelayPort {
		tlsCA = strings.TrimSpace(existing.TlsCaCertPem)
	}
	if _, err := tunnel.ParsePinnedCAPool(tlsCA); err != nil {
		return info, err
	}

	emitter.Progress("rdp_config", 20, "正在检测共享模式并配置本机 Windows 远程桌面（NLA 自适应 + H.264/AVC）...")
	if req.ConfigureRDP || req.EnableH264 || req.EnableAVC444 {
		cfgRes, err := winrdp.Configure(req.ConfigureRDP, req.EnableH264, req.EnableAVC444)
		if err != nil {
			return info, err
		}
		if req.ConfigureRDP && cfgRes.ForceGuestEnabled && !cfgRes.NLAEnforced {
			emitter.Log("warn", "检测到本机 LSA 处于「仅来宾」局域网共享模式 (forceguest=1)，为兼顾局域网免密共享与远程桌面（避免 0x80090304 认证冲突），已自动关闭 NLA（仍保留 TLS 协商加密与 FRP 端到端加密，不开放公网 3389）。")
		}
	}

	hostName := strings.TrimSpace(req.HostName)
	if hostName == "" {
		hostName, _ = os.Hostname()
	}
	if hostName == "" {
		hostName = "win-host"
	}

	hostID, xtcpName, stcpName, secretKey, err := resolveHostIdentity(hostName, req, existing)
	if err != nil {
		return info, err
	}
	emitter.AddSecret(req.AuthToken)
	emitter.AddSecret(secretKey)

	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	if proto != "quic" && proto != "tcp" {
		proto = schema.DefaultProtocol
	}
	stun := strings.TrimSpace(req.StunServer)
	if stun == "" {
		stun = schema.DefaultStunServer
	}
	localRdpPort := req.LocalRdpPort
	if localRdpPort <= 0 || localRdpPort > 65535 {
		localRdpPort = winrdp.QueryRDPPort()
	}

	rdpUser := strings.TrimSpace(req.RdpUsername)
	if rdpUser == "" {
		rdpUser = winrdp.Inspect().CurrentUser
	}

	legalNoticeEnabled := false
	if existing != nil {
		legalNoticeEnabled = existing.LegalNoticeEnabled
	}
	if req.LegalNoticeEnabled != nil {
		legalNoticeEnabled = *req.LegalNoticeEnabled
	}

	telemetryEnabled := false
	telemetryPort := 0
	if existing != nil {
		telemetryEnabled = existing.TelemetryEnabled
		telemetryPort = existing.TelemetryPort
	}
	if req.TelemetryEnabled != nil {
		telemetryEnabled = *req.TelemetryEnabled
	}
	if req.TelemetryPort > 0 && req.TelemetryPort <= 65535 {
		telemetryPort = req.TelemetryPort
	}
	if telemetryEnabled && telemetryPort <= 0 {
		s1, s2 := deploy.ResolveStunPorts(req.RelayPort, 0, 0)
		telemetryPort = deploy.ResolveTelemetryPort(req.RelayPort, s1, s2, 0)
	}

	svcCfg := schema.LocalHostServiceConfig{
		Version:            schema.SchemaVersion,
		HostID:             hostID,
		HostName:           hostName,
		RelayAddr:          strings.TrimSpace(req.RelayAddr),
		RelayPort:          req.RelayPort,
		AuthToken:          strings.TrimSpace(req.AuthToken),
		Protocol:           proto,
		WireProtocol:       wireProto,
		TlsCaCertPem:       tlsCA,
		StunServer:         stun,
		XtcpProxyName:      xtcpName,
		StcpProxyName:      stcpName,
		SecretKey:          secretKey,
		LocalRDPPort:       localRdpPort,
		StcpLimit:          strings.TrimSpace(req.StcpLimit),
		RdpUsername:        rdpUser,
		LegalNoticeEnabled: legalNoticeEnabled,
		TelemetryEnabled:   telemetryEnabled,
		TelemetryPort:      telemetryPort,
		UpdatedAt:          time.Now().Format(time.RFC3339),
	}

	// Validate config via embedded FRP validator before touching Windows Service.
	if _, _, err := tunnel.BuildHostFRPConfigs(svcCfg); err != nil {
		return info, err
	}

	emitter.Progress("save_config", 45, "正在使用 Windows DPAPI (LocalMachine) 加密保存本机被控配置...")
	if err := SaveConfig(svcCfg); err != nil {
		return info, err
	}
	_ = ensurePublicStatusDir()
	if !legalNoticeEnabled {
		_ = RestoreLegalNoticeIfBackedUp()
	}

	if req.InstallService {
		emitter.Progress("install_service", 70, "正在注册并启动原生 Windows 服务 FRDPHostService...")
		srcExe := strings.TrimSpace(req.EngineExePath)
		if srcExe == "" {
			var err error
			srcExe, err = os.Executable()
			if err != nil {
				return info, err
			}
		}
		if err := installOrRestartService(srcExe); err != nil {
			return info, err
		}
	}

	info = *ConfigToHostInfo(svcCfg)
	emitter.Progress("done", 100, "本机被控端配置与 FRDPHostService 部署完成！")
	return info, nil
}

// QueryLegalNoticeEnabled reads the configured LegalNotice toggle for both admin and standard users.
func QueryLegalNoticeEnabled() bool {
	if cfg, err := LoadConfig(); err == nil {
		return cfg.LegalNoticeEnabled
	}
	if raw, err := os.ReadFile(RemoteActivityFilePath()); err == nil {
		var snap schema.RemoteActivitySnapshot
		if json.Unmarshal(raw, &snap) == nil {
			return snap.LegalNoticeEnabled
		}
	}
	return false
}

// SetLegalNoticeEnabled toggles dynamic LegalNotice protection in host.dat and hot-reloads
// FRDPHostService via SERVICE_CONTROL_PARAMCHANGE without interrupting active FRP tunnels.
func SetLegalNoticeEnabled(enabled bool) (schema.RemoteActivitySnapshot, error) {
	if !winrdp.IsAdmin() {
		return schema.RemoteActivitySnapshot{}, errors.New("开关 Windows 登录前提示策略需要管理员权限")
	}

	cfg, err := LoadConfig()
	if err != nil {
		return schema.RemoteActivitySnapshot{}, fmt.Errorf("请先完成第 2 步「开启本机远程访问」后再配置登录前提示（读取本机配置失败: %w）", err)
	}
	cfg.LegalNoticeEnabled = enabled
	cfg.UpdatedAt = time.Now().Format(time.RFC3339)
	if err := SaveConfig(cfg); err != nil {
		return schema.RemoteActivitySnapshot{}, fmt.Errorf("保存本机配置失败: %w", err)
	}
	_ = ensurePublicStatusDir()

	if !enabled {
		if rerr := RestoreLegalNoticeIfBackedUp(); rerr != nil {
			return schema.RemoteActivitySnapshot{}, rerr
		}
	}

	notified := false
	if m, merr := mgr.Connect(); merr == nil {
		defer m.Disconnect()
		if s, serr := m.OpenService(ServiceName); serr == nil {
			defer s.Close()
			if st, qerr := s.Query(); qerr == nil && st.State == svc.Running {
				if _, cerr := s.Control(svc.ParamChange); cerr == nil {
					notified = true
					time.Sleep(250 * time.Millisecond)
				}
			}
		}
	}

	if !notified {
		// Service is not currently running (or older service binary does not yet accept ParamChange):
		// reconcile LegalNotice & public snapshot directly so the toggle still takes effect immediately.
		tracker := newRemoteActivityTracker(enabled, nil)
		svcState := QueryState()
		tracker.Reconcile(0, svcState.Running)
	}

	return *LoadRemoteActivitySnapshot(), nil
}

// SetTelemetryEnabled toggles FRDPHostService diagnostic log upload in host.dat and hot-reloads
// the running Windows service via SERVICE_CONTROL_PARAMCHANGE without dropping active tunnels.
func SetTelemetryEnabled(enabled bool, telemetryPort int) (schema.HostTelemetryResult, error) {
	if !winrdp.IsAdmin() {
		return schema.HostTelemetryResult{}, errors.New("同步被控后台服务的排障汇聚开关需要管理员权限")
	}

	cfg, err := LoadConfig()
	if err != nil {
		return schema.HostTelemetryResult{}, fmt.Errorf("本机尚未配置被控服务（读取 host.dat 失败: %w）", err)
	}
	cfg.TelemetryEnabled = enabled
	if telemetryPort > 0 && telemetryPort <= 65535 {
		cfg.TelemetryPort = telemetryPort
	} else if enabled && cfg.TelemetryPort <= 0 {
		s1, s2 := deploy.ResolveStunPorts(cfg.RelayPort, 0, 0)
		cfg.TelemetryPort = deploy.ResolveTelemetryPort(cfg.RelayPort, s1, s2, 0)
	}
	cfg.UpdatedAt = time.Now().Format(time.RFC3339)
	if err := SaveConfig(cfg); err != nil {
		return schema.HostTelemetryResult{}, fmt.Errorf("保存本机配置失败: %w", err)
	}

	synced := false
	if m, merr := mgr.Connect(); merr == nil {
		defer m.Disconnect()
		if s, serr := m.OpenService(ServiceName); serr == nil {
			defer s.Close()
			if st, qerr := s.Query(); qerr == nil && st.State == svc.Running {
				if _, cerr := s.Control(svc.ParamChange); cerr == nil {
					synced = true
				}
			}
		}
	}

	msg := "已关闭本机被控端诊断日志汇聚（本地环形日志仍保留，不断开当前隧道）"
	if enabled {
		msg = fmt.Sprintf("已开启本机被控端诊断日志汇聚（目标 %s:%d，不断开当前隧道）", cfg.RelayAddr, cfg.TelemetryPort)
	}
	return schema.HostTelemetryResult{
		Enabled:       cfg.TelemetryEnabled,
		TelemetryPort: cfg.TelemetryPort,
		ServiceSynced: synced,
		Message:       msg,
	}, nil
}

func Uninstall(emitter *schema.EventEmitter) error {
	if !winrdp.IsAdmin() {
		return errors.New("卸载本机被控服务需要管理员权限")
	}
	emitter.Progress("stop_service", 30, "正在停止并卸载 FRDPHostService...")
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	if s, err := m.OpenService(ServiceName); err == nil {
		stopServiceWait(s)
		_ = s.Delete()
		_ = s.Close()
	}
	_ = eventlog.Remove(ServiceName)

	emitter.Progress("cleanup", 75, "正在还原登录提示并清理本机加密配置 %ProgramData%\\FRDP\\host.dat...")
	_ = RestoreLegalNoticeIfBackedUp()
	_ = os.Remove(LegalNoticeBackupPath())
	_ = os.Remove(RemoteActivityFilePath())
	if matches, gerr := filepath.Glob(HostTelemetryFilePath() + "*"); gerr == nil {
		for _, m := range matches {
			_ = os.Remove(m)
		}
	}
	_ = os.Remove(PublicStatusDir())
	_ = os.Remove(ConfigFilePath())
	_ = os.Remove(InstalledExePath())
	emitter.Progress("done", 100, "FRDPHostService 已卸载清理完成")
	return nil
}

func installOrRestartService(srcExe string) error {
	if err := ensureRestrictedDataDir(); err != nil {
		return err
	}

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("连接 Windows 服务管理器失败: %w", err)
	}
	defer m.Disconnect()

	// Stop existing service before replacing executable binary.
	existing, openErr := m.OpenService(ServiceName)
	wasRunning := false
	if openErr == nil {
		if st, qerr := existing.Query(); qerr == nil {
			wasRunning = st.State == svc.Running || st.State == svc.StartPending
		}
		stopServiceWait(existing)
	}

	dstExe := InstalledExePath()
	samePath := strings.EqualFold(filepath.Clean(srcExe), filepath.Clean(dstExe))
	backupExe := dstExe + ".install.bak"
	hasBackup := false

	rollbackBinary := func(cause error) error {
		if hasBackup {
			if existing != nil {
				stopServiceWait(existing)
			}
			if rerr := copyFileAtomicWithRetry(backupExe, dstExe, 5*time.Second); rerr == nil {
				_ = hardenFileACL(dstExe)
				_ = os.Remove(backupExe)
				if wasRunning && existing != nil {
					_ = startAndWaitRunning(existing, 12*time.Second)
				}
			}
		}
		return cause
	}

	if !samePath {
		if _, statErr := os.Stat(dstExe); statErr == nil {
			if berr := copyFileAtomic(dstExe, backupExe); berr == nil {
				_ = hardenFileACL(backupExe)
				hasBackup = true
			}
		}
		if err := copyFileAtomicWithRetry(srcExe, dstExe, 6*time.Second); err != nil {
			if existing != nil {
				defer existing.Close()
			}
			return rollbackBinary(fmt.Errorf("复制服务可执行文件到 %s 失败: %w", dstExe, err))
		}
		if err := hardenFileACL(dstExe); err != nil {
			if existing != nil {
				defer existing.Close()
			}
			return rollbackBinary(fmt.Errorf("设置服务可执行文件权限失败: %w", err))
		}
	}

	if openErr == nil {
		defer existing.Close()
		cfg, err := existing.Config()
		if err == nil {
			cfg.DisplayName = ServiceDisplayName
			cfg.Description = ServiceDescription
			cfg.StartType = mgr.StartAutomatic
			cfg.BinaryPathName = fmt.Sprintf(`"%s" host-service`, dstExe)
			if uerr := existing.UpdateConfig(cfg); uerr != nil {
				return rollbackBinary(fmt.Errorf("更新 FRDPHostService 服务配置失败: %w", uerr))
			}
		}
	} else {
		existing, err = m.CreateService(
			ServiceName,
			dstExe,
			mgr.Config{
				DisplayName:      ServiceDisplayName,
				Description:      ServiceDescription,
				StartType:        mgr.StartAutomatic,
				ServiceStartName: "", // LocalSystem
			},
			"host-service",
		)
		if err != nil {
			return rollbackBinary(fmt.Errorf("注册 Windows 服务失败: %w", err))
		}
		defer existing.Close()
		_ = eventlog.InstallAsEventCreate(ServiceName, eventlog.Error|eventlog.Warning|eventlog.Info)
	}

	// Configure automatic recovery on failure (restart after 5s, 15s, 30s) including non-crash exits.
	_ = existing.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 15 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
	}, 86400)
	_ = existing.SetRecoveryActionsOnNonCrashFailures(true)

	if err := startAndWaitRunning(existing, 12*time.Second); err != nil {
		return rollbackBinary(fmt.Errorf("启动 FRDPHostService 失败: %w", err))
	}
	if hasBackup {
		_ = os.Remove(backupExe)
	}
	return nil
}

func stopServiceWait(s *mgr.Service) {
	st, err := s.Query()
	if err != nil || st.State == svc.Stopped {
		return
	}
	_, _ = s.Control(svc.Stop)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		st, err = s.Query()
		if err != nil || st.State == svc.Stopped {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func ensureRestrictedDataDir() error {
	dir := DataDir()
	if err := RejectReparsePoint(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return hardenDirACL(dir)
}

func hardenDirACL(dirPath string) error {
	// Restrict directory strictly to SYSTEM and Administrators (Owner + Protected DACL with OI/CI).
	return applyProtectedSecurity(dirPath, true, false)
}

func hardenFileACL(filePath string) error {
	// Files MUST NOT use (OI)(CI) flags; grant Full Control directly to SYSTEM and Administrators with NO_INHERITANCE.
	return applyProtectedSecurity(filePath, false, false)
}

func copyFileAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

var reSlug = regexp.MustCompile(`[^a-z0-9-]+`)

// resolveHostIdentity preserves existing HostID, proxy names, and SecretKey across routine
// updates (e.g. toggling H.264/AVC444 or switching quic/tcp) so existing remote clients and
// deterministic loopback credentials never break unless RotateCredentials is explicitly requested.
func resolveHostIdentity(
	hostName string,
	req schema.HostSetupRequest,
	existing *schema.LocalHostServiceConfig,
) (hostID, xtcpName, stcpName, secretKey string, err error) {
	hostID = strings.TrimSpace(req.HostID)
	if hostID == "" && !req.RotateCredentials && existing != nil {
		hostID = strings.TrimSpace(existing.HostID)
	}
	if hostID == "" {
		var suffix string
		suffix, err = deploy.GenerateRandomHex(4)
		if err != nil {
			return "", "", "", "", err
		}
		hostID = fmt.Sprintf("%s-%s", sanitizeProxySlug(hostName), suffix)
	}

	if !req.RotateCredentials && existing != nil && existing.HostID == hostID &&
		strings.TrimSpace(existing.XtcpProxyName) != "" && strings.TrimSpace(existing.StcpProxyName) != "" {
		xtcpName = strings.TrimSpace(existing.XtcpProxyName)
		stcpName = strings.TrimSpace(existing.StcpProxyName)
	} else {
		xtcpName = fmt.Sprintf("frdp-%s-xtcp", hostID)
		stcpName = fmt.Sprintf("frdp-%s-stcp", hostID)
	}

	secretKey = strings.TrimSpace(req.SecretKey)
	if secretKey == "" && !req.RotateCredentials && existing != nil {
		secretKey = strings.TrimSpace(existing.SecretKey)
	}
	if secretKey == "" {
		secretKey, err = deploy.GenerateRandomHex(32)
		if err != nil {
			return "", "", "", "", err
		}
	}
	return hostID, xtcpName, stcpName, secretKey, nil
}

func sanitizeProxySlug(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	s = reSlug.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if s == "" {
		return "win-host"
	}
	if len(s) > 20 {
		s = s[:20]
	}
	return s
}

// RunAsService enters the Windows SCM service dispatcher loop.
func RunAsService() error {
	return svc.Run(ServiceName, &frdpWindowsService{})
}

type frdpWindowsService struct{}

func (s *frdpWindowsService) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptPowerEvent | svc.AcceptSessionChange | svc.AcceptParamChange
	changes <- svc.Status{State: svc.StartPending}

	elog, _ := eventlog.Open(ServiceName)
	if elog != nil {
		defer elog.Close()
	}

	// Always recover any stale LegalNotice left from an unclean shutdown BEFORE loading config,
	// so a config-load failure never leaves the Windows login screen stuck with an old banner.
	_ = RestoreLegalNoticeIfBackedUp()

	cfg, err := LoadConfig()
	if err != nil {
		if elog != nil {
			_ = elog.Error(1, fmt.Sprintf("FRDPHostService failed to load DPAPI config: %v", err))
		}
		return false, 1
	}
	if _, _, verr := tunnel.BuildHostFRPConfigs(cfg); verr != nil {
		if elog != nil {
			_ = elog.Error(2, fmt.Sprintf("FRDPHostService config rejected by strict v2.0+ validation (missing TLS CA or unsupported wire protocol): %v", verr))
		}
		return false, 2
	}

	rootCtx, rootCancel := context.WithCancel(context.Background())
	defer rootCancel()

	_ = ensurePublicStatusDir()
	telemRec := telemetry.NewRecorder(telemetry.Config{
		Role:          "host",
		NodeID:        cfg.HostID,
		AppVersion:    engineVersion,
		FilePath:      HostTelemetryFilePath(),
		MaxFileBytes:  2 * 1024 * 1024,
		MaxBackups:    3,
		OnFileCreated: hardenPublicStatusFileACL,
		UploadEnabled: cfg.TelemetryEnabled,
		RelayAddr:     cfg.RelayAddr,
		TelemetryPort: cfg.TelemetryPort,
		AuthToken:     cfg.AuthToken,
		TlsCaCertPem:  cfg.TlsCaCertPem,
		FlushInterval: 5 * time.Minute,
		Secrets:       []string{cfg.AuthToken, cfg.SecretKey},
	})
	telemRec.StartPeriodicFlush(rootCtx)
	defer telemRec.Close(2 * time.Second)

	tracker := newRemoteActivityTracker(cfg.LegalNoticeEnabled, elog)
	tracker.SetTelemetry(telemRec)
	// Initial reconcile immediately recovers/restores any stale LegalNotice left by an unclean shutdown.
	tracker.Reconcile(0, true)

	var (
		startMu     sync.Mutex
		mu          sync.Mutex
		runCancel   context.CancelFunc
		runDone     chan struct{}
		restartCh   = make(chan struct{}, 1)
		workerWg    sync.WaitGroup
	)

	startRunner := func() {
		startMu.Lock()
		defer startMu.Unlock()

		mu.Lock()
		prevCancel := runCancel
		prevDone := runDone
		mu.Unlock()

		if prevCancel != nil {
			prevCancel()
			if prevDone != nil {
				// Wait up to 5s (interruptible by service stop) so the previous FRP control session
				// closes cleanly before re-registering proxies (prevents duplicate proxy registration races).
				select {
				case <-prevDone:
				case <-rootCtx.Done():
					return
				case <-time.After(5 * time.Second):
				}
			}
		}
		if rootCtx.Err() != nil {
			return
		}

		ctx, cancel := context.WithCancel(rootCtx)
		done := make(chan struct{})
		mu.Lock()
		runCancel = cancel
		runDone = done
		mu.Unlock()

		go func() {
			defer close(done)
			hooks := tunnel.HostRuntimeHooks{
				OnInboundConn: tracker.RecordInboundTunnel,
				OnTunnelState: tracker.UpdateTunnelStatus,
				Telemetry:     telemRec,
			}
			for {
				if ctx.Err() != nil {
					return
				}
				err := tunnel.RunHostWithHooks(ctx, cfg, nil, hooks)
				if ctx.Err() != nil {
					return
				}
				if err != nil {
					telemRec.Record(telemetry.Event{
						Event: "ctrl_switch",
						Level: "warn",
						Stage: "host_runner_exit",
						Error: err.Error(),
					})
				}
				if elog != nil && err != nil {
					_ = elog.Warning(2, fmt.Sprintf("FRDPHostService tunnel exited (%v), retrying in 5s", err))
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(5 * time.Second):
				}
			}
		}()
	}

	startRunner()

	// Dedicated resume-debounce worker keeps SCM control loop non-blocking and coalesces
	// paired PBT_APMRESUMEAUTOMATIC + PBT_APMRESUMESUSPEND events into a single reconnect.
	workerWg.Add(1)
	go func() {
		defer workerWg.Done()
		var lastRestartAt time.Time
		const resumeDebounce = 2500 * time.Millisecond
		const resumeCooldown = 5 * time.Second
		for {
			select {
			case <-rootCtx.Done():
				return
			case <-restartCh:
			}
			// Coalesce burst power events within the NIC/DHCP settle window.
			debounceTimer := time.NewTimer(resumeDebounce)
		coalesce:
			for {
				select {
				case <-rootCtx.Done():
					debounceTimer.Stop()
					return
				case <-restartCh:
					// Absorb paired resume event without extending indefinitely.
				case <-debounceTimer.C:
					break coalesce
				}
			}
			if !lastRestartAt.IsZero() && time.Since(lastRestartAt) < resumeCooldown {
				continue
			}
			if rootCtx.Err() != nil {
				return
			}
			lastRestartAt = time.Now()
			if elog != nil {
				_ = elog.Info(1, "FRDPHostService system resume detected, reconnecting tunnel...")
			}
			telemRec.Record(telemetry.Event{
				Event:  "power_resume",
				Stage:  "resume_detected",
				Reason: "pbt_apmresume",
			})
			startRunner()
			if rootCtx.Err() == nil {
				tracker.Reconcile(0, true)
			}
		}
	}()

	if cfg.TelemetryEnabled {
		go func() {
			select {
			case <-rootCtx.Done():
				return
			case <-time.After(10 * time.Second):
				telemRec.TriggerFlushAsync()
			}
		}()
	}
	if elog != nil {
		_ = elog.Info(1, fmt.Sprintf("FRDPHostService started for %s:%d (%s)", cfg.RelayAddr, cfg.RelayPort, cfg.XtcpProxyName))
	}
	changes <- svc.Status{State: svc.Running, Accepts: accepted}

	reconcileTicker := time.NewTicker(5 * time.Second)
	defer reconcileTicker.Stop()

	for {
		select {
		case <-reconcileTicker.C:
			if rootCtx.Err() == nil {
				tracker.Reconcile(0, true)
			}

		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				// Stop order: cancel rootCtx & runner FIRST and drain async workers BEFORE
				// OnServiceStop() so late callbacks can never overwrite remote-activity.json or LegalNotice.
				rootCancel()
				mu.Lock()
				cancelFn := runCancel
				doneCh := runDone
				mu.Unlock()
				if cancelFn != nil {
					cancelFn()
				}
				if doneCh != nil {
					select {
					case <-doneCh:
					case <-time.After(3 * time.Second):
					}
				}
				workersDone := make(chan struct{})
				go func() {
					workerWg.Wait()
					close(workersDone)
				}()
				select {
				case <-workersDone:
				case <-time.After(2 * time.Second):
				}
				tracker.OnServiceStop()
				return false, 0
			case svc.PowerEvent:
				if c.EventType == pbtApmResumeAutomatic || c.EventType == pbtApmResumeSuspend {
					select {
					case restartCh <- struct{}{}:
					default:
					}
				}
			case svc.SessionChange:
				evType := c.EventType
				tracker.Reconcile(evType, true)
				if evType == wtsEventRemoteConnect || evType == wtsEventConsoleConnect || evType == wtsEventRemoteDisconnect {
					// Follow-up reconcile after 1.2s in case WTS ClientName or FRP tunnel metadata settles slightly later.
					workerWg.Add(1)
					go func(et uint32) {
						defer workerWg.Done()
						select {
						case <-rootCtx.Done():
							return
						case <-time.After(1200 * time.Millisecond):
							if rootCtx.Err() == nil {
								tracker.Reconcile(et, true)
							}
						}
					}(evType)
				}
			case svc.ParamChange:
				if updatedCfg, lerr := LoadConfig(); lerr == nil {
					tracker.SetLegalNoticeEnabled(updatedCfg.LegalNoticeEnabled)
					telemRec.SetUploadConfig(updatedCfg.TelemetryEnabled, updatedCfg.RelayAddr, updatedCfg.TelemetryPort, updatedCfg.AuthToken, updatedCfg.TlsCaCertPem)
					if updatedCfg.TelemetryEnabled {
						telemRec.Record(telemetry.Event{
							Event: "telemetry_config",
							Stage: "hot_enabled",
							OK:    telemetry.BoolPtr(true),
							Fields: map[string]any{
								"telemetryPort": updatedCfg.TelemetryPort,
							},
						})
						telemRec.TriggerFlushAsync()
					}
				}
			}
		}
	}
}
