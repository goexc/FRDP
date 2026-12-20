package selfupdate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/frdp/core/internal/hostsvc"
	"github.com/frdp/core/internal/schema"
)

// ExecuteOptions allows unit tests to stub OS process/service hooks cleanly.
type ExecuteOptions struct {
	SyncServiceFunc   func(newEnginePath string, healthWait time.Duration) (synced bool, running bool, err error)
	LaunchAppFunc     func(exePath, workDir string, minimized bool) error
	WaitProcessFunc   func(pid int, waitTimeout, killTimeout time.Duration) error
	ServiceHealthWait time.Duration
	FileLockRetryWait time.Duration
	PlanFilePath      string // optional path to remove on completion
}

type replacedRecord struct {
	relPath       string
	existedBefore bool
}

// ExecutePlanFile loads a SelfUpdatePlan JSON file (stripping optional UTF-8 BOM) and runs ExecutePlan.
func ExecutePlanFile(planFilePath string) error {
	raw, err := os.ReadFile(planFilePath)
	if err != nil {
		return fmt.Errorf("读取升级计划文件失败: %w", err)
	}
	raw = bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	var plan schema.SelfUpdatePlan
	if err := json.Unmarshal(raw, &plan); err != nil {
		return fmt.Errorf("解析升级计划 JSON 失败: %w", err)
	}
	return ExecutePlan(plan, ExecuteOptions{PlanFilePath: planFilePath})
}

// ExecutePlan runs the detached unattended self-update workflow:
// wait for old FRDP.exe exit -> verify staged payload -> backup & atomic replace manifest files
// -> sync FRDPHostService (with automatic rollback on failure) -> persist status -> relaunch app.
func ExecutePlan(plan schema.SelfUpdatePlan, opts ExecuteOptions) error {
	logger := newUpdateLogger(plan.LogFilePath)
	defer logger.Close()

	logger.Logf("==== FRDP 离线包自升级开始 (PlanID=%s) ====", plan.PlanID)
	logger.Logf("InstallDir=%s PayloadDir=%s ParentPID=%d SyncHostService=%v",
		plan.InstallDir, plan.PayloadDir, plan.ParentPID, plan.SyncHostService)

	if strings.TrimSpace(plan.PayloadDir) == "" || strings.TrimSpace(plan.InstallDir) == "" {
		err := errors.New("升级计划缺少有效的 payloadDir 或 installDir")
		writeStatusFile(plan.StatusFilePath, schema.SelfUpdateStatus{
			PlanID:              plan.PlanID,
			State:               "failed",
			Timestamp:           time.Now().Format(time.RFC3339),
			TargetEngineVersion: plan.TargetEngineVersion,
			TargetFrpVersion:    plan.TargetFrpVersion,
			Message:             "离线升级计划参数无效",
			ErrorDetail:         err.Error(),
			LogFilePath:         plan.LogFilePath,
		})
		return err
	}

	appExeName := strings.TrimSpace(plan.AppExeName)
	if appExeName == "" {
		appExeName = "FRDP.exe"
	}
	appExePath := filepath.Join(plan.InstallDir, appExeName)

	syncSvcFn := opts.SyncServiceFunc
	if syncSvcFn == nil {
		syncSvcFn = hostsvc.SyncServiceBinary
	}
	launchFn := opts.LaunchAppFunc
	if launchFn == nil {
		launchFn = launchDetachedApp
	}
	waitFn := opts.WaitProcessFunc
	if waitFn == nil {
		waitFn = waitForProcessExit
	}
	healthWait := opts.ServiceHealthWait
	if healthWait <= 0 {
		healthWait = 3 * time.Second
	}
	lockRetryWait := opts.FileLockRetryWait
	if lockRetryWait <= 0 {
		lockRetryWait = 6 * time.Second
	}

	writeStatusFile(plan.StatusFilePath, schema.SelfUpdateStatus{
		PlanID:              plan.PlanID,
		State:               "in_progress",
		Timestamp:           time.Now().Format(time.RFC3339),
		TargetEngineVersion: plan.TargetEngineVersion,
		TargetFrpVersion:    plan.TargetFrpVersion,
		Message:             "正在执行离线升级覆盖与服务同步...",
		LogFilePath:         plan.LogFilePath,
	})

	// Phase 1: Wait for old FRDP.exe (and its JobObject children) to exit cleanly.
	if plan.ParentPID > 0 {
		logger.Logf("[1/5] 等待旧版进程 PID=%d 退出...", plan.ParentPID)
		if err := waitFn(plan.ParentPID, 15*time.Second, 5*time.Second); err != nil {
			logger.Logf("等待旧版进程退出出现告警: %v（将继续尝试替换文件）", err)
		} else {
			logger.Logf("旧版进程已完全退出。")
		}
	}

	// Phase 2: Re-verify staged payload integrity before mutating installDir.
	logger.Logf("[2/5] 复核预解压目录完整性...")
	stagedEnginePath := filepath.Join(plan.PayloadDir, "frdp-engine.exe")
	actualSha, err := fileSHA256(stagedEnginePath)
	if err != nil {
		return failBeforeMutation(logger, plan, appExePath, launchFn, opts.PlanFilePath,
			fmt.Errorf("预解压目录缺失 frdp-engine.exe: %w", err))
	}
	if plan.ExpectedEngineSha256 != "" && !strings.EqualFold(actualSha, plan.ExpectedEngineSha256) {
		return failBeforeMutation(logger, plan, appExePath, launchFn, opts.PlanFilePath,
			fmt.Errorf("预解压引擎 SHA-256 校验不一致（期望 %s，实际 %s），已中止升级", plan.ExpectedEngineSha256, actualSha))
	}

	files, _, err := collectRelativeFiles(plan.PayloadDir)
	if err != nil || len(files) == 0 {
		return failBeforeMutation(logger, plan, appExePath, launchFn, opts.PlanFilePath,
			fmt.Errorf("读取预解压文件清单失败: %w", err))
	}

	// Phase 3: Backup existing target files (ONLY manifest files, never wipe installDir) & atomically replace.
	backupDir := filepath.Join(filepath.Dir(filepath.Clean(plan.StagingDir)), "update-backup-"+sanitizeID(plan.PlanID))
	_ = os.RemoveAll(backupDir)
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return failBeforeMutation(logger, plan, appExePath, launchFn, opts.PlanFilePath,
			fmt.Errorf("创建回滚备份目录失败: %w", err))
	}

	logger.Logf("[3/5] 正在备份并覆盖 %d 个应用文件至 %s ...", len(files), plan.InstallDir)
	records := make([]replacedRecord, 0, len(files))
	rollbackInstallDir := func() error {
		logger.Logf("开始回滚应用目录文件...")
		var rbErrs []string
		for i := len(records) - 1; i >= 0; i-- {
			rec := records[i]
			dst := filepath.Join(plan.InstallDir, filepath.FromSlash(rec.relPath))
			if rec.existedBefore {
				bak := filepath.Join(backupDir, filepath.FromSlash(rec.relPath))
				if cerr := copyFileAtomicRetry(bak, dst, lockRetryWait); cerr != nil {
					rbErrs = append(rbErrs, fmt.Sprintf("恢复 %s 失败: %v", rec.relPath, cerr))
				}
			} else {
				_ = os.Remove(dst)
			}
		}
		if len(rbErrs) > 0 {
			return errors.New(strings.Join(rbErrs, "; "))
		}
		logger.Logf("应用目录文件已完整回滚。")
		return nil
	}

	for _, rel := range files {
		src := filepath.Join(plan.PayloadDir, filepath.FromSlash(rel))
		dst := filepath.Join(plan.InstallDir, filepath.FromSlash(rel))
		existed := fileExists(dst)
		if existed {
			bak := filepath.Join(backupDir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(bak), 0o700); err != nil {
				rbErr := rollbackInstallDir()
				return failWithRollback(logger, plan, appExePath, launchFn, opts.PlanFilePath, backupDir,
					fmt.Errorf("准备备份目录失败: %w", err), rbErr)
			}
			if err := copyFileAtomicRetry(dst, bak, lockRetryWait); err != nil {
				rbErr := rollbackInstallDir()
				return failWithRollback(logger, plan, appExePath, launchFn, opts.PlanFilePath, backupDir,
					fmt.Errorf("备份旧文件 %s 失败: %w", rel, err), rbErr)
			}
		}

		records = append(records, replacedRecord{relPath: rel, existedBefore: existed})
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			rbErr := rollbackInstallDir()
			return failWithRollback(logger, plan, appExePath, launchFn, opts.PlanFilePath, backupDir,
				fmt.Errorf("创建目标子目录失败 (%s): %w", rel, err), rbErr)
		}
		if err := copyFileAtomicRetry(src, dst, lockRetryWait); err != nil {
			rbErr := rollbackInstallDir()
			return failWithRollback(logger, plan, appExePath, launchFn, opts.PlanFilePath, backupDir,
				fmt.Errorf("覆盖文件 %s 失败（可能仍被占用或权限不足）: %w", rel, err), rbErr)
		}
	}
	logger.Logf("应用目录覆盖完成。")

	// Phase 4: Sync FRDPHostService if requested (SyncServiceBinary handles SHA-256 skip & automatic service rollback).
	serviceSynced := false
	serviceRunning := false
	if plan.SyncHostService {
		logger.Logf("[4/5] 正在核对并同步 Windows 后台服务 FRDPHostService...")
		newInstalledEngine := filepath.Join(plan.InstallDir, "frdp-engine.exe")
		synced, running, serr := syncSvcFn(newInstalledEngine, healthWait)
		serviceSynced = synced
		serviceRunning = running
		if serr != nil {
			logger.Logf("同步 FRDPHostService 失败: %v；即将回滚应用目录以保持版本一致...", serr)
			rbErr := rollbackInstallDir()
			return failWithRollback(logger, plan, appExePath, launchFn, opts.PlanFilePath, backupDir, serr, rbErr)
		}
		if synced {
			logger.Logf("FRDPHostService 已同步至新版内核（Running=%v）。", running)
		} else {
			logger.Logf("FRDPHostService 内核无变化，已跳过重启（零断线，Running=%v）。", running)
		}
	} else {
		logger.Logf("[4/5] 无需同步 FRDPHostService，跳过服务步骤。")
	}

	// Phase 5: Persist success status, clean temporary staging/backup files, and relaunch updated FRDP.exe.
	msg := fmt.Sprintf("离线升级成功！已更新至 v%s（FRP v%s）", plan.TargetEngineVersion, plan.TargetFrpVersion)
	if serviceSynced {
		msg += "，FRDPHostService 已同步重启并正常运行。"
	} else if plan.SyncHostService && serviceRunning {
		msg += "，FRDPHostService 内核一致已保持运行不断线。"
	} else {
		msg += "。"
	}

	writeStatusFile(plan.StatusFilePath, schema.SelfUpdateStatus{
		PlanID:              plan.PlanID,
		State:               "succeeded",
		Timestamp:           time.Now().Format(time.RFC3339),
		TargetEngineVersion: plan.TargetEngineVersion,
		TargetFrpVersion:    plan.TargetFrpVersion,
		ServiceSynced:       serviceSynced,
		ServiceRunning:      serviceRunning,
		Message:             msg,
		LogFilePath:         plan.LogFilePath,
	})

	_ = os.RemoveAll(plan.StagingDir)
	_ = os.RemoveAll(backupDir)
	if opts.PlanFilePath != "" {
		_ = os.Remove(opts.PlanFilePath)
	}

	logger.Logf("[5/5] 正在重新启动新版客户端: %s (minimized=%v)", appExePath, plan.RelaunchMinimized)
	if err := launchFn(appExePath, plan.InstallDir, plan.RelaunchMinimized); err != nil {
		logger.Logf("启动新版客户端失败: %v", err)
		writeStatusFile(plan.StatusFilePath, schema.SelfUpdateStatus{
			PlanID:              plan.PlanID,
			State:               "succeeded",
			Timestamp:           time.Now().Format(time.RFC3339),
			TargetEngineVersion: plan.TargetEngineVersion,
			TargetFrpVersion:    plan.TargetFrpVersion,
			ServiceSynced:       serviceSynced,
			ServiceRunning:      serviceRunning,
			Message:             msg + "（但自动拉起界面失败，请手动启动 FRDP.exe）",
			ErrorDetail:         err.Error(),
			LogFilePath:         plan.LogFilePath,
		})
		return fmt.Errorf("升级文件已替换，但重启客户端失败: %w", err)
	}

	logger.Logf("==== 升级流程全部完成 ====")
	return nil
}

func failBeforeMutation(
	logger *updateLogger,
	plan schema.SelfUpdatePlan,
	appExePath string,
	launchFn func(string, string, bool) error,
	planFilePath string,
	cause error,
) error {
	logger.Logf("升级中止（未修改安装目录）: %v", cause)
	writeStatusFile(plan.StatusFilePath, schema.SelfUpdateStatus{
		PlanID:              plan.PlanID,
		State:               "failed",
		Timestamp:           time.Now().Format(time.RFC3339),
		TargetEngineVersion: plan.TargetEngineVersion,
		TargetFrpVersion:    plan.TargetFrpVersion,
		Message:             "离线升级未执行（预检复核未通过），已保持原版本运行。",
		ErrorDetail:         cause.Error(),
		LogFilePath:         plan.LogFilePath,
	})
	if planFilePath != "" {
		_ = os.Remove(planFilePath)
	}
	_ = launchFn(appExePath, plan.InstallDir, plan.RelaunchMinimized)
	return cause
}

func failWithRollback(
	logger *updateLogger,
	plan schema.SelfUpdatePlan,
	appExePath string,
	launchFn func(string, string, bool) error,
	planFilePath string,
	backupDir string,
	cause error,
	rollbackErr error,
) error {
	state := "rolled_back"
	msg := "离线升级失败，已自动回滚至升级前版本。"
	errDetail := cause.Error()
	if rollbackErr != nil {
		state = "failed"
		msg = "离线升级失败且部分文件回滚异常，请检查升级日志。"
		errDetail = fmt.Sprintf("%s | 回滚异常: %v", errDetail, rollbackErr)
	}
	logger.Logf("升级失败 [%s]: %s", state, errDetail)

	writeStatusFile(plan.StatusFilePath, schema.SelfUpdateStatus{
		PlanID:              plan.PlanID,
		State:               state,
		Timestamp:           time.Now().Format(time.RFC3339),
		TargetEngineVersion: plan.TargetEngineVersion,
		TargetFrpVersion:    plan.TargetFrpVersion,
		Message:             msg,
		ErrorDetail:         errDetail,
		LogFilePath:         plan.LogFilePath,
	})

	if rollbackErr == nil {
		_ = os.RemoveAll(backupDir)
	}
	_ = os.RemoveAll(plan.StagingDir)
	if planFilePath != "" {
		_ = os.Remove(planFilePath)
	}

	logger.Logf("正在重新拉起原版客户端: %s", appExePath)
	_ = launchFn(appExePath, plan.InstallDir, plan.RelaunchMinimized)
	return cause
}

func copyFileAtomicRetry(src, dst string, maxWait time.Duration) error {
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

func copyFileAtomic(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp := fmt.Sprintf("%s.frdp-upd-%d.tmp", dst, time.Now().UnixNano())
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
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func writeStatusFile(path string, status schema.SelfUpdateStatus) {
	if strings.TrimSpace(path) == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	b, err := json.MarshalIndent(status, "", "  ")
	if err != nil {
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, path)
}

func sanitizeID(id string) string {
	var b strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return fmt.Sprintf("%d", time.Now().Unix())
	}
	return b.String()
}

type updateLogger struct {
	f *os.File
}

func newUpdateLogger(path string) *updateLogger {
	if strings.TrimSpace(path) == "" {
		return &updateLogger{}
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return &updateLogger{}
	}
	return &updateLogger{f: f}
}

func (l *updateLogger) Logf(format string, args ...any) {
	if l == nil || l.f == nil {
		return
	}
	ts := time.Now().Format("2006-01-02 15:04:05")
	_, _ = fmt.Fprintf(l.f, "[%s] %s\n", ts, fmt.Sprintf(format, args...))
}

func (l *updateLogger) Close() {
	if l != nil && l.f != nil {
		_ = l.f.Close()
		l.f = nil
	}
}
