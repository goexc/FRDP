package selfupdate

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/frdp/core/internal/hostsvc"
	"github.com/frdp/core/internal/schema"
	"github.com/frdp/core/internal/winrdp"
)

const (
	MaxZipSizeBytes        int64 = 256 * 1024 * 1024 // 256 MiB compressed guard
	MaxExtractedTotalBytes int64 = 512 * 1024 * 1024 // 512 MiB extracted guard
	MaxExtractedFileCount        = 2000
	EngineProbeTimeout           = 10 * time.Second
)

// RequiredPackageFiles lists the mandatory files that every valid FRDP Windows release archive must provide.
var RequiredPackageFiles = []string{
	"FRDP.exe",
	"FRDP.dll",
	"FRDP.deps.json",
	"FRDP.runtimeconfig.json",
	"frdp-engine.exe",
}

// InspectOptions allows tests to inject engine dry-run probing or service state inspection.
type InspectOptions struct {
	ProbeEngineVersion        func(enginePath string) (engineVer, frpVer string, err error)
	QueryServiceState         func() hostsvc.ServiceState
	ServiceExePath            func() string
	IsAdmin                   func() bool
	CheckHostConfigForUpgrade func(targetEngineVer string) error
}

// InspectAndStage extracts, validates, and dry-run probes an offline FRDP .zip upgrade archive.
func InspectAndStage(req schema.UpdateInspectRequest, emitter *schema.EventEmitter) (schema.UpdateInspectResult, error) {
	return InspectAndStageWithOptions(req, emitter, InspectOptions{})
}

func InspectAndStageWithOptions(req schema.UpdateInspectRequest, emitter *schema.EventEmitter, opts InspectOptions) (schema.UpdateInspectResult, error) {
	var res schema.UpdateInspectResult

	zipPath := strings.TrimSpace(req.ZipPath)
	stagingDir := strings.TrimSpace(req.StagingDir)
	installDir := strings.TrimSpace(req.InstallDir)
	if zipPath == "" {
		return res, errors.New("请先选择升级压缩包 (.zip)")
	}
	if stagingDir == "" {
		return res, errors.New("缺少临时解压目录参数 (stagingDir)")
	}
	if installDir == "" {
		return res, errors.New("缺少当前应用安装目录参数 (installDir)")
	}

	absZip, err := filepath.Abs(zipPath)
	if err != nil {
		return res, fmt.Errorf("解析压缩包路径失败: %w", err)
	}
	absStaging, err := filepath.Abs(stagingDir)
	if err != nil {
		return res, fmt.Errorf("解析临时目录路径失败: %w", err)
	}
	absInstall, err := filepath.Abs(installDir)
	if err != nil {
		return res, fmt.Errorf("解析安装目录路径失败: %w", err)
	}

	if pathsOverlap(absStaging, absInstall) {
		return res, errors.New("临时解压目录不能与应用安装目录重叠")
	}

	zInfo, err := os.Stat(absZip)
	if err != nil {
		return res, fmt.Errorf("无法读取升级压缩包: %w", err)
	}
	if zInfo.IsDir() {
		return res, errors.New("所选路径是文件夹，请选择 .zip 压缩包文件")
	}
	if zInfo.Size() == 0 {
		return res, errors.New("升级压缩包为空文件")
	}
	if zInfo.Size() > MaxZipSizeBytes {
		return res, fmt.Errorf("升级压缩包体积过大（%d MB），超过安全上限 256 MB", zInfo.Size()/(1024*1024))
	}

	if emitter != nil {
		emitter.Progress("extract", 20, "正在安全解压升级压缩包并进行路径校验...")
	}

	// Clean any stale contents before extracting.
	_ = os.RemoveAll(absStaging)
	if err := os.MkdirAll(absStaging, 0o700); err != nil {
		return res, fmt.Errorf("创建临时解压目录失败: %w", err)
	}

	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = os.RemoveAll(absStaging)
		}
	}()

	if err := safeExtractZip(absZip, absStaging); err != nil {
		return res, err
	}

	if emitter != nil {
		emitter.Progress("validate_files", 50, "正在核验压缩包内的核心程序与文件清单...")
	}

	payloadDir, err := detectPayloadDir(absStaging)
	if err != nil {
		return res, err
	}

	for _, reqFile := range RequiredPackageFiles {
		fp := filepath.Join(payloadDir, reqFile)
		st, serr := os.Stat(fp)
		if serr != nil || st.IsDir() || st.Size() == 0 {
			return res, fmt.Errorf("升级包缺少必需文件或文件为空: %s（请确认选择的是完整的 FRDP Windows 发布压缩包）", reqFile)
		}
	}

	files, totalBytes, err := collectRelativeFiles(payloadDir)
	if err != nil {
		return res, fmt.Errorf("扫描解压文件清单失败: %w", err)
	}
	if len(files) == 0 {
		return res, errors.New("升级包中未包含有效文件")
	}

	if emitter != nil {
		emitter.Progress("probe_engine", 75, "正在试运行新版 frdp-engine.exe 验证完整性与兼容性...")
	}

	stagedEnginePath := filepath.Join(payloadDir, "frdp-engine.exe")
	probeFn := opts.ProbeEngineVersion
	if probeFn == nil {
		probeFn = probeEngineVersionBinary
	}
	engVer, frpVer, err := probeFn(stagedEnginePath)
	if err != nil {
		return res, fmt.Errorf("新版核心引擎预检试跑失败（压缩包可能损坏、架构不匹配或被安全软件拦截）: %w", err)
	}

	stagedSha, err := fileSHA256(stagedEnginePath)
	if err != nil {
		return res, fmt.Errorf("计算新版引擎 SHA-256 失败: %w", err)
	}

	querySvc := opts.QueryServiceState
	if querySvc == nil {
		querySvc = hostsvc.QueryState
	}
	svcState := querySvc()

	svcExeFn := opts.ServiceExePath
	if svcExeFn == nil {
		svcExeFn = hostsvc.InstalledExePath
	}
	isAdminFn := opts.IsAdmin
	if isAdminFn == nil {
		isAdminFn = winrdp.IsAdmin
	}
	isAdmin := isAdminFn()

	// Anti-lockout guard: upgrading an active FRDPHostService to v2.0+ requires a pinned TLS CA in host.dat.
	if svcState.Installed && parseMajorVersion(engVer) >= 2 {
		if opts.CheckHostConfigForUpgrade != nil {
			if err := opts.CheckHostConfigForUpgrade(engVer); err != nil {
				return res, err
			}
		} else if opts.QueryServiceState == nil && isAdmin {
			if err := checkLocalHostConfigForV2Upgrade(); err != nil {
				return res, err
			}
		}
	}

	var currentSvcSha string
	willSyncService := false
	if svcState.Installed {
		if svcPath := svcExeFn(); svcPath != "" {
			if h, herr := fileSHA256(svcPath); herr == nil {
				currentSvcSha = h
				willSyncService = !strings.EqualFold(stagedSha, currentSvcSha)
			} else {
				// Standard users cannot read C:\ProgramData\FRDP due to restricted ACL;
				// conservatively require elevation so the service binary can be inspected/synced safely.
				willSyncService = true
			}
		} else {
			willSyncService = true
		}
	}

	installWritable := checkDirWritable(absInstall)
	requiresAdmin := willSyncService || !installWritable

	var summaryParts []string
	summaryParts = append(summaryParts, fmt.Sprintf("引擎 v%s / FRP v%s", engVer, frpVer))
	summaryParts = append(summaryParts, fmt.Sprintf("共 %d 个文件（%.1f MB）", len(files), float64(totalBytes)/(1024*1024)))
	if svcState.Installed {
		if willSyncService {
			if currentSvcSha == "" && !isAdmin {
				summaryParts = append(summaryParts, "已检测到 FRDPHostService（需管理员权限核对并同步服务内核）")
			} else {
				summaryParts = append(summaryParts, "检测到内核更新，升级时将自动同步重启 FRDPHostService（短断线约 3–5 秒）")
			}
		} else {
			summaryParts = append(summaryParts, "服务内核无变化，升级过程无需重启 FRDPHostService（被控端不断线）")
		}
	} else {
		summaryParts = append(summaryParts, "本机未安装 FRDPHostService，仅更新客户端目录")
	}

	res = schema.UpdateInspectResult{
		ZipPath:                    absZip,
		StagingDir:                 absStaging,
		PayloadDir:                 payloadDir,
		EngineVersion:              engVer,
		FrpVersion:                 frpVer,
		FileCount:                  len(files),
		TotalBytes:                 totalBytes,
		Files:                      files,
		StagedEngineSha256:         stagedSha,
		CurrentServiceEngineSha256: currentSvcSha,
		ServiceInstalled:           svcState.Installed,
		ServiceRunning:             svcState.Running,
		WillSyncService:            willSyncService,
		InstallDirWritable:         installWritable,
		IsAdmin:                    isAdmin,
		RequiresAdmin:              requiresAdmin,
		Summary:                    strings.Join(summaryParts, " · "),
	}

	cleanupOnErr = false
	if emitter != nil {
		emitter.Progress("done", 100, "升级包预检与试跑验证全部通过！")
	}
	return res, nil
}

func safeExtractZip(zipPath, destDir string) error {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("打开压缩包失败（请确认是有效的 .zip 文件）: %w", err)
	}
	defer r.Close()

	cleanDest := filepath.Clean(destDir)
	var totalWritten int64
	fileCount := 0

	for _, f := range r.File {
		if f.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("出于安全限制，升级包不允许包含符号链接: %s", f.Name)
		}

		rawName := strings.ReplaceAll(f.Name, "\\", "/")
		if strings.HasPrefix(rawName, "/") || strings.Contains(rawName, ":") {
			return fmt.Errorf("压缩包包含非法绝对路径: %s", f.Name)
		}
		for _, seg := range strings.Split(rawName, "/") {
			if seg == ".." {
				return fmt.Errorf("压缩包包含非法路径穿越条目: %s", f.Name)
			}
		}

		relPath := filepath.FromSlash(strings.TrimSuffix(rawName, "/"))
		if relPath == "" || relPath == "." {
			continue
		}
		targetPath := filepath.Join(cleanDest, relPath)
		relCheck, err := filepath.Rel(cleanDest, targetPath)
		if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(os.PathSeparator)) {
			return fmt.Errorf("压缩包条目越界目标目录: %s", f.Name)
		}

		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(targetPath, 0o755); err != nil {
				return fmt.Errorf("创建解压子目录失败: %w", err)
			}
			continue
		}

		fileCount++
		if fileCount > MaxExtractedFileCount {
			return fmt.Errorf("压缩包文件数量超过安全上限（%d）", MaxExtractedFileCount)
		}

		if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
			return fmt.Errorf("创建目标父目录失败: %w", err)
		}

		rc, err := f.Open()
		if err != nil {
			return fmt.Errorf("读取压缩包条目 %s 失败: %w", f.Name, err)
		}

		remaining := MaxExtractedTotalBytes - totalWritten
		if remaining <= 0 {
			_ = rc.Close()
			return errors.New("压缩包解压总大小超过安全上限 512 MB")
		}

		out, err := os.OpenFile(targetPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
		if err != nil {
			_ = rc.Close()
			return fmt.Errorf("写入解压文件 %s 失败: %w", f.Name, err)
		}

		n, copyErr := io.Copy(out, io.LimitReader(rc, remaining+1))
		closeOutErr := out.Close()
		_ = rc.Close()

		if copyErr != nil {
			return fmt.Errorf("解压文件 %s 失败: %w", f.Name, copyErr)
		}
		if closeOutErr != nil {
			return fmt.Errorf("保存解压文件 %s 失败: %w", f.Name, closeOutErr)
		}
		if n > remaining {
			return errors.New("压缩包解压总大小超过安全上限 512 MB（疑似压缩炸弹）")
		}
		totalWritten += n
	}

	return nil
}

func detectPayloadDir(stagingDir string) (string, error) {
	if fileExists(filepath.Join(stagingDir, "FRDP.exe")) {
		return stagingDir, nil
	}

	entries, err := os.ReadDir(stagingDir)
	if err != nil {
		return "", fmt.Errorf("读取解压目录失败: %w", err)
	}

	var candidateDirs []string
	for _, entry := range entries {
		name := entry.Name()
		if strings.EqualFold(name, "__MACOSX") || strings.EqualFold(name, ".DS_Store") {
			continue
		}
		if entry.IsDir() {
			candidateDirs = append(candidateDirs, filepath.Join(stagingDir, name))
		}
	}

	if len(candidateDirs) == 1 && fileExists(filepath.Join(candidateDirs[0], "FRDP.exe")) {
		return candidateDirs[0], nil
	}

	return "", errors.New("未在压缩包根目录或唯一顶层文件夹中找到 FRDP.exe，请确认选择的是正确的 FRDP 发行压缩包")
}

func collectRelativeFiles(rootDir string) ([]string, int64, error) {
	var files []string
	var total int64
	err := filepath.WalkDir(rootDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(rootDir, path)
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(rel))
		total += info.Size()
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	sort.Strings(files)
	return files, total, nil
}

func probeEngineVersionBinary(enginePath string) (string, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), EngineProbeTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, enginePath, "version")
	cmd.Dir = filepath.Dir(enginePath)
	configureHiddenWindow(cmd)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return "", "", errors.New("试运行超时（超过 10 秒）")
		}
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg != "" {
			return "", "", fmt.Errorf("%w (%s)", err, errMsg)
		}
		return "", "", err
	}

	scanner := bufio.NewScanner(&stdout)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ev struct {
			Type string `json:"type"`
			Data struct {
				EngineVersion string `json:"engineVersion"`
				FrpVersion    string `json:"frpVersion"`
			} `json:"data"`
		}
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue
		}
		if ev.Type == "result" && strings.TrimSpace(ev.Data.EngineVersion) != "" {
			return strings.TrimSpace(ev.Data.EngineVersion), strings.TrimSpace(ev.Data.FrpVersion), nil
		}
	}
	return "", "", errors.New("新版引擎未输出合法的 version 结果事件")
}

func fileSHA256(path string) (string, error) {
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

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

func checkDirWritable(dir string) bool {
	probe := filepath.Join(dir, fmt.Sprintf(".frdp-write-probe-%d.tmp", time.Now().UnixNano()))
	f, err := os.OpenFile(probe, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false
	}
	_ = f.Close()
	_ = os.Remove(probe)
	return true
}

func pathsOverlap(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if strings.EqualFold(ca, cb) {
		return true
	}
	if rel, err := filepath.Rel(ca, cb); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return true
	}
	if rel, err := filepath.Rel(cb, ca); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return true
	}
	return false
}

func parseMajorVersion(ver string) int {
	s := strings.TrimPrefix(strings.TrimSpace(ver), "v")
	parts := strings.SplitN(s, ".", 2)
	if len(parts) == 0 {
		return 0
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0
	}
	return major
}

func checkLocalHostConfigForV2Upgrade() error {
	cfg, err := hostsvc.LoadConfig()
	if err != nil {
		return fmt.Errorf("检测到本机已安装 FRDPHostService，但无法读取 host.dat 核验中转 TLS CA 证书（%v）。为避免升级至 v2.0+ 后远端主机失联，请先在「本机与部署」确认配置并更新本机服务后再升级", err)
	}
	ca := strings.TrimSpace(cfg.TlsCaCertPem)
	if ca == "" {
		return errors.New("检测到本机 FRDPHostService 配置（host.dat）缺少中转 TLS CA 证书：直接升级至 FRDP v2.0+ 强校验版会导致远端失联。请先在「本机与部署」同步中转 CA 并点击「更新本机配置」，确认服务在线后再升级。")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(ca)) {
		return errors.New("检测到本机 FRDPHostService 配置中的中转 TLS CA 证书无效：升级至 FRDP v2.0+ 前请先在「本机与部署」重新同步中转 CA 并更新本机配置。")
	}
	return nil
}
