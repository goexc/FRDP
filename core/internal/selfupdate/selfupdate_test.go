package selfupdate

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/frdp/core/internal/hostsvc"
	"github.com/frdp/core/internal/schema"
)

func createTestZip(t *testing.T, zipPath string, entries map[string]string) {
	t.Helper()
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatalf("create zip failed: %v", err)
	}
	defer f.Close()

	zw := zip.NewWriter(f)
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("zip create entry %s failed: %v", name, err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatalf("zip write entry %s failed: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close failed: %v", err)
	}
}

func validPackageEntries(prefix string, enginePayload string) map[string]string {
	return map[string]string{
		prefix + "FRDP.exe":                "new-frdp-exe-bytes",
		prefix + "FRDP.dll":                "new-frdp-dll-bytes",
		prefix + "FRDP.deps.json":          `{"runtimeTarget":{}}`,
		prefix + "FRDP.runtimeconfig.json": `{"runtimeOptions":{}}`,
		prefix + "frdp-engine.exe":         enginePayload,
		prefix + "FRDP.pdb":                "new-pdb-bytes",
	}
}

func TestInspectAndStageSupportsNestedAndFlatArchives(t *testing.T) {
	for _, tc := range []struct {
		name   string
		prefix string
	}{
		{name: "flat", prefix: ""},
		{name: "single_top_folder", prefix: "FRDP-Windows-x64/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			installDir := filepath.Join(root, "install")
			stagingDir := filepath.Join(root, "staging")
			svcExe := filepath.Join(root, "svc-frdp-engine.exe")
			zipPath := filepath.Join(root, "pkg.zip")

			if err := os.MkdirAll(installDir, 0o755); err != nil {
				t.Fatalf("mkdir installDir: %v", err)
			}
			if err := os.WriteFile(svcExe, []byte("old-engine-binary"), 0o644); err != nil {
				t.Fatalf("write svcExe: %v", err)
			}
			createTestZip(t, zipPath, validPackageEntries(tc.prefix, "new-engine-binary"))

			res, err := InspectAndStageWithOptions(schema.UpdateInspectRequest{
				ZipPath:    zipPath,
				StagingDir: stagingDir,
				InstallDir: installDir,
			}, nil, InspectOptions{
				ProbeEngineVersion: func(enginePath string) (string, string, error) {
					return "1.2.0", "0.72.0", nil
				},
				QueryServiceState: func() hostsvc.ServiceState {
					return hostsvc.ServiceState{Installed: true, Running: true}
				},
				ServiceExePath: func() string { return svcExe },
				IsAdmin:        func() bool { return true },
			})
			if err != nil {
				t.Fatalf("InspectAndStage failed: %v", err)
			}
			if res.EngineVersion != "1.2.0" || res.FrpVersion != "0.72.0" {
				t.Fatalf("unexpected versions: engine=%q frp=%q", res.EngineVersion, res.FrpVersion)
			}
			if !res.WillSyncService || !res.RequiresAdmin {
				t.Fatalf("expected WillSyncService=true and RequiresAdmin=true when binary hash differs, got %+v", res)
			}
			if res.FileCount != 6 {
				t.Fatalf("expected 6 files, got %d", res.FileCount)
			}
		})
	}
}

func TestInspectSkipsServiceSyncWhenEngineHashUnchanged(t *testing.T) {
	root := t.TempDir()
	installDir := filepath.Join(root, "install")
	stagingDir := filepath.Join(root, "staging")
	svcExe := filepath.Join(root, "svc-frdp-engine.exe")
	zipPath := filepath.Join(root, "pkg.zip")

	_ = os.MkdirAll(installDir, 0o755)
	_ = os.WriteFile(svcExe, []byte("identical-engine-binary"), 0o644)
	createTestZip(t, zipPath, validPackageEntries("", "identical-engine-binary"))

	res, err := InspectAndStageWithOptions(schema.UpdateInspectRequest{
		ZipPath:    zipPath,
		StagingDir: stagingDir,
		InstallDir: installDir,
	}, nil, InspectOptions{
		ProbeEngineVersion: func(string) (string, string, error) { return "1.0.0", "0.72.0", nil },
		QueryServiceState:  func() hostsvc.ServiceState { return hostsvc.ServiceState{Installed: true, Running: true} },
		ServiceExePath:     func() string { return svcExe },
		IsAdmin:            func() bool { return true },
	})
	if err != nil {
		t.Fatalf("InspectAndStage failed: %v", err)
	}
	if res.WillSyncService {
		t.Fatalf("expected WillSyncService=false when SHA-256 matches, got true")
	}
	if res.RequiresAdmin {
		t.Fatalf("expected RequiresAdmin=false when installDir writable and service unchanged")
	}
}

func TestInspectRejectsZipSlipAndMissingFiles(t *testing.T) {
	root := t.TempDir()
	installDir := filepath.Join(root, "install")
	_ = os.MkdirAll(installDir, 0o755)

	slipZip := filepath.Join(root, "slip.zip")
	createTestZip(t, slipZip, map[string]string{
		"../evil.txt": "pwned",
	})
	staging1 := filepath.Join(root, "staging1")
	_, err := InspectAndStageWithOptions(schema.UpdateInspectRequest{
		ZipPath:    slipZip,
		StagingDir: staging1,
		InstallDir: installDir,
	}, nil, InspectOptions{
		ProbeEngineVersion: func(string) (string, string, error) { return "1.0.0", "0.72.0", nil },
	})
	if err == nil || !strings.Contains(err.Error(), "路径穿越") {
		t.Fatalf("expected zip slip rejection, got: %v", err)
	}
	if _, statErr := os.Stat(staging1); !os.IsNotExist(statErr) {
		t.Fatalf("expected staging dir cleaned up on error")
	}

	missingZip := filepath.Join(root, "missing.zip")
	createTestZip(t, missingZip, map[string]string{
		"FRDP.exe": "stub",
	})
	staging2 := filepath.Join(root, "staging2")
	_, err = InspectAndStageWithOptions(schema.UpdateInspectRequest{
		ZipPath:    missingZip,
		StagingDir: staging2,
		InstallDir: installDir,
	}, nil, InspectOptions{
		ProbeEngineVersion: func(string) (string, string, error) { return "1.0.0", "0.72.0", nil },
	})
	if err == nil || !strings.Contains(err.Error(), "缺少必需文件") {
		t.Fatalf("expected missing required file error, got: %v", err)
	}
}

func TestExecutePlanSuccessPreservesUnrelatedUserFiles(t *testing.T) {
	root := t.TempDir()
	installDir := filepath.Join(root, "install")
	stagingDir := filepath.Join(root, "staging")
	payloadDir := filepath.Join(stagingDir, "FRDP-Windows-x64")
	statusPath := filepath.Join(root, "update-status.json")
	logPath := filepath.Join(root, "update.log")

	_ = os.MkdirAll(installDir, 0o755)
	_ = os.MkdirAll(payloadDir, 0o755)

	// Existing install directory with old app files + an unrelated personal file (must NOT be touched!).
	_ = os.WriteFile(filepath.Join(installDir, "FRDP.exe"), []byte("old-exe"), 0o644)
	_ = os.WriteFile(filepath.Join(installDir, "frdp-engine.exe"), []byte("old-engine"), 0o644)
	_ = os.WriteFile(filepath.Join(installDir, "user-personal-notes.txt"), []byte("keep-me"), 0o644)

	// New payload files (including an extra newly added asset).
	for rel, content := range validPackageEntries("", "new-engine-v2") {
		_ = os.WriteFile(filepath.Join(payloadDir, rel), []byte(content), 0o644)
	}
	_ = os.WriteFile(filepath.Join(payloadDir, "new-feature.txt"), []byte("hello-v2"), 0o644)

	expectedSha, err := fileSHA256(filepath.Join(payloadDir, "frdp-engine.exe"))
	if err != nil {
		t.Fatalf("hash staged engine: %v", err)
	}

	var launchedExe string
	var launchedMinimized bool
	var syncedService bool

	plan := schema.SelfUpdatePlan{
		PlanID:               "test-ok-1",
		StagingDir:           stagingDir,
		PayloadDir:           payloadDir,
		InstallDir:           installDir,
		AppExeName:           "FRDP.exe",
		ParentPID:            12345,
		RelaunchMinimized:    true,
		SyncHostService:      true,
		ExpectedEngineSha256: expectedSha,
		TargetEngineVersion:  "1.2.0",
		TargetFrpVersion:     "0.72.0",
		StatusFilePath:       statusPath,
		LogFilePath:          logPath,
	}

	err = ExecutePlan(plan, ExecuteOptions{
		WaitProcessFunc: func(int, time.Duration, time.Duration) error { return nil },
		SyncServiceFunc: func(newEnginePath string, _ time.Duration) (bool, bool, error) {
			syncedService = true
			b, _ := os.ReadFile(newEnginePath)
			if string(b) != "new-engine-v2" {
				t.Errorf("service sync received unexpected engine content: %q", string(b))
			}
			return true, true, nil
		},
		LaunchAppFunc: func(exePath, workDir string, minimized bool) error {
			launchedExe = exePath
			launchedMinimized = minimized
			return nil
		},
		ServiceHealthWait: 10 * time.Millisecond,
		FileLockRetryWait: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("ExecutePlan failed: %v", err)
	}

	if !syncedService {
		t.Fatalf("expected SyncServiceFunc to be called")
	}
	if launchedExe != filepath.Join(installDir, "FRDP.exe") || !launchedMinimized {
		t.Fatalf("unexpected launch: exe=%q minimized=%v", launchedExe, launchedMinimized)
	}

	gotExe, _ := os.ReadFile(filepath.Join(installDir, "FRDP.exe"))
	if string(gotExe) != "new-frdp-exe-bytes" {
		t.Fatalf("FRDP.exe not updated: got %q", string(gotExe))
	}
	gotNotes, _ := os.ReadFile(filepath.Join(installDir, "user-personal-notes.txt"))
	if string(gotNotes) != "keep-me" {
		t.Fatalf("unrelated user file was modified or deleted: %q", string(gotNotes))
	}

	statusRaw, err := os.ReadFile(statusPath)
	if err != nil {
		t.Fatalf("read status file: %v", err)
	}
	var st schema.SelfUpdateStatus
	if err := json.Unmarshal(statusRaw, &st); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if st.State != "succeeded" || !st.ServiceSynced || !st.ServiceRunning {
		t.Fatalf("unexpected final status: %+v", st)
	}
}

func TestExecutePlanRollsBackInstallDirWhenServiceSyncFails(t *testing.T) {
	root := t.TempDir()
	installDir := filepath.Join(root, "install")
	stagingDir := filepath.Join(root, "staging")
	payloadDir := filepath.Join(stagingDir, "payload")
	statusPath := filepath.Join(root, "update-status.json")
	logPath := filepath.Join(root, "update.log")

	_ = os.MkdirAll(installDir, 0o755)
	_ = os.MkdirAll(payloadDir, 0o755)

	_ = os.WriteFile(filepath.Join(installDir, "FRDP.exe"), []byte("old-exe-v1"), 0o644)
	_ = os.WriteFile(filepath.Join(installDir, "frdp-engine.exe"), []byte("old-engine-v1"), 0o644)

	for rel, content := range validPackageEntries("", "bad-engine-v2") {
		_ = os.WriteFile(filepath.Join(payloadDir, rel), []byte(content), 0o644)
	}
	_ = os.WriteFile(filepath.Join(payloadDir, "brand-new-only-in-v2.dll"), []byte("temp"), 0o644)

	expectedSha, _ := fileSHA256(filepath.Join(payloadDir, "frdp-engine.exe"))
	relaunched := false

	plan := schema.SelfUpdatePlan{
		PlanID:               "test-rb-1",
		StagingDir:           stagingDir,
		PayloadDir:           payloadDir,
		InstallDir:           installDir,
		AppExeName:           "FRDP.exe",
		SyncHostService:      true,
		ExpectedEngineSha256: expectedSha,
		TargetEngineVersion:  "2.0.0",
		TargetFrpVersion:     "0.72.0",
		StatusFilePath:       statusPath,
		LogFilePath:          logPath,
	}

	err := ExecutePlan(plan, ExecuteOptions{
		WaitProcessFunc: func(int, time.Duration, time.Duration) error { return nil },
		SyncServiceFunc: func(string, time.Duration) (bool, bool, error) {
			return false, false, errors.New("simulated new service crash on startup")
		},
		LaunchAppFunc: func(string, string, bool) error {
			relaunched = true
			return nil
		},
		ServiceHealthWait: 10 * time.Millisecond,
		FileLockRetryWait: 200 * time.Millisecond,
	})
	if err == nil {
		t.Fatalf("expected ExecutePlan to fail when service sync fails")
	}
	if !relaunched {
		t.Fatalf("expected old FRDP.exe to be relaunched after rollback")
	}

	// Verify old files were fully restored AND new-only file was removed.
	gotExe, _ := os.ReadFile(filepath.Join(installDir, "FRDP.exe"))
	if string(gotExe) != "old-exe-v1" {
		t.Fatalf("expected FRDP.exe rolled back to old-exe-v1, got %q", string(gotExe))
	}
	gotEng, _ := os.ReadFile(filepath.Join(installDir, "frdp-engine.exe"))
	if string(gotEng) != "old-engine-v1" {
		t.Fatalf("expected frdp-engine.exe rolled back to old-engine-v1, got %q", string(gotEng))
	}
	if _, statErr := os.Stat(filepath.Join(installDir, "brand-new-only-in-v2.dll")); !os.IsNotExist(statErr) {
		t.Fatalf("expected newly introduced file to be removed on rollback")
	}

	statusRaw, _ := os.ReadFile(statusPath)
	var st schema.SelfUpdateStatus
	_ = json.Unmarshal(statusRaw, &st)
	if st.State != "rolled_back" {
		t.Fatalf("expected status state=rolled_back, got %+v", st)
	}
}

func TestExecutePlanAbortsOnSha256MismatchBeforeMutation(t *testing.T) {
	root := t.TempDir()
	installDir := filepath.Join(root, "install")
	stagingDir := filepath.Join(root, "staging")
	payloadDir := filepath.Join(stagingDir, "payload")
	statusPath := filepath.Join(root, "update-status.json")

	_ = os.MkdirAll(installDir, 0o755)
	_ = os.MkdirAll(payloadDir, 0o755)
	_ = os.WriteFile(filepath.Join(installDir, "FRDP.exe"), []byte("untouched-old"), 0o644)
	for rel, content := range validPackageEntries("", "tampered-engine") {
		_ = os.WriteFile(filepath.Join(payloadDir, rel), []byte(content), 0o644)
	}

	err := ExecutePlan(schema.SelfUpdatePlan{
		PlanID:               "test-sha-mismatch",
		StagingDir:           stagingDir,
		PayloadDir:           payloadDir,
		InstallDir:           installDir,
		ExpectedEngineSha256: "0000000000000000000000000000000000000000000000000000000000000000",
		StatusFilePath:       statusPath,
	}, ExecuteOptions{
		WaitProcessFunc: func(int, time.Duration, time.Duration) error { return nil },
		LaunchAppFunc:   func(string, string, bool) error { return nil },
	})
	if err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected SHA-256 mismatch error, got: %v", err)
	}
	gotExe, _ := os.ReadFile(filepath.Join(installDir, "FRDP.exe"))
	if string(gotExe) != "untouched-old" {
		t.Fatalf("installDir must remain untouched on hash mismatch, got %q", string(gotExe))
	}
}

func TestExecutePlanFileStripsUTF8BOM(t *testing.T) {
	root := t.TempDir()
	planPath := filepath.Join(root, "plan-bom.json")
	statusPath := filepath.Join(root, "status.json")
	// Deliberately invalid empty payloadDir with UTF-8 BOM prefix to verify JSON parsing succeeds past BOM.
	bomJSON := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"planId":"bom-test","statusFilePath":`+strconvQuote(statusPath)+`}`)...)
	if err := os.WriteFile(planPath, bomJSON, 0o600); err != nil {
		t.Fatalf("write bom plan: %v", err)
	}
	err := ExecutePlanFile(planPath)
	if err == nil {
		t.Fatalf("expected missing payloadDir error, got nil")
	}
	if strings.Contains(err.Error(), "解析升级计划 JSON 失败") {
		t.Fatalf("BOM was not stripped before JSON unmarshal: %v", err)
	}
}

func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestInspectV2AntiLockoutGuardBlocksMissingHostCA(t *testing.T) {
	root := t.TempDir()
	installDir := filepath.Join(root, "install")
	stagingBlocked := filepath.Join(root, "staging-blocked")
	stagingAllowed := filepath.Join(root, "staging-allowed")
	svcExe := filepath.Join(root, "svc-frdp-engine.exe")
	zipPath := filepath.Join(root, "pkg-v2.zip")

	_ = os.MkdirAll(installDir, 0o755)
	_ = os.WriteFile(svcExe, []byte("old-v1-engine"), 0o644)
	createTestZip(t, zipPath, validPackageEntries("", "new-v2-engine"))

	// 1. When installed service's host.dat lacks TLS CA, upgrading to v2.0.0 MUST be blocked before staging completes.
	_, err := InspectAndStageWithOptions(schema.UpdateInspectRequest{
		ZipPath:    zipPath,
		StagingDir: stagingBlocked,
		InstallDir: installDir,
	}, nil, InspectOptions{
		ProbeEngineVersion: func(string) (string, string, error) { return "2.0.0", "0.72.0", nil },
		QueryServiceState:  func() hostsvc.ServiceState { return hostsvc.ServiceState{Installed: true, Running: true} },
		ServiceExePath:     func() string { return svcExe },
		IsAdmin:            func() bool { return true },
		CheckHostConfigForUpgrade: func(ver string) error {
			return errors.New("检测到本机 host.dat 缺少中转 TLS CA 证书")
		},
	})
	if err == nil || !strings.Contains(err.Error(), "TLS CA") {
		t.Fatalf("expected v2.0.0 upgrade preflight to block missing CA, got: %v", err)
	}
	if _, statErr := os.Stat(stagingBlocked); !os.IsNotExist(statErr) {
		t.Fatalf("expected blocked staging dir to be cleaned up")
	}

	// 2. When host.dat has valid TLS CA, v2.0.0 preflight succeeds cleanly.
	res, err := InspectAndStageWithOptions(schema.UpdateInspectRequest{
		ZipPath:    zipPath,
		StagingDir: stagingAllowed,
		InstallDir: installDir,
	}, nil, InspectOptions{
		ProbeEngineVersion:        func(string) (string, string, error) { return "2.0.0", "0.72.0", nil },
		QueryServiceState:         func() hostsvc.ServiceState { return hostsvc.ServiceState{Installed: true, Running: true} },
		ServiceExePath:            func() string { return svcExe },
		IsAdmin:                   func() bool { return true },
		CheckHostConfigForUpgrade: func(string) error { return nil },
	})
	if err != nil || res.EngineVersion != "2.0.0" {
		t.Fatalf("expected v2.0.0 preflight with valid CA to succeed, got res=%+v err=%v", res, err)
	}
}

func buildManifestJSON(t *testing.T, engVer, frpVer string, entries map[string]string) string {
	t.Helper()
	files := make(map[string]PackageManifestEntry, len(entries))
	for name, content := range entries {
		sum := sha256.Sum256([]byte(content))
		files[name] = PackageManifestEntry{
			SHA256: hex.EncodeToString(sum[:]),
			Size:   int64(len(content)),
		}
	}
	m := PackageManifest{
		SchemaVersion: 1,
		EngineVersion: engVer,
		FrpVersion:    frpVer,
		Arch:          "amd64",
		Files:         files,
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return string(raw)
}

func TestInspectManifestVerificationAndTamperRejection(t *testing.T) {
	root := t.TempDir()
	installDir := filepath.Join(root, "install")
	_ = os.MkdirAll(installDir, 0o755)

	// 1. Valid manifest passes and sets ManifestVerified=true + FileSha256 map.
	entries := validPackageEntries("", "engine-v220")
	entries[PackageManifestFile] = buildManifestJSON(t, "2.2.0", "0.72.0", entries)
	okZip := filepath.Join(root, "valid-manifest.zip")
	createTestZip(t, okZip, entries)

	res, err := InspectAndStageWithOptions(schema.UpdateInspectRequest{
		ZipPath:    okZip,
		StagingDir: filepath.Join(root, "staging-ok"),
		InstallDir: installDir,
	}, nil, InspectOptions{
		ProbeEngineVersion: func(string) (string, string, error) { return "2.2.0", "0.72.0", nil },
		QueryServiceState:  func() hostsvc.ServiceState { return hostsvc.ServiceState{} },
		IsAdmin:            func() bool { return false },
	})
	if err != nil {
		t.Fatalf("expected valid manifest inspect to succeed, got: %v", err)
	}
	if !res.ManifestVerified {
		t.Fatalf("expected ManifestVerified=true")
	}
	if len(res.FileSha256) != len(entries) || res.FileSha256["FRDP.exe"] == "" {
		t.Fatalf("expected full FileSha256 map populated, got %d entries", len(res.FileSha256))
	}

	// 2. Tampered FRDP.exe after manifest generation must fail.
	tampered := validPackageEntries("", "engine-v220")
	tampered[PackageManifestFile] = buildManifestJSON(t, "2.2.0", "0.72.0", tampered)
	tampered["FRDP.exe"] = "evil-tampered-exe-bytes"
	tamperedZip := filepath.Join(root, "tampered.zip")
	createTestZip(t, tamperedZip, tampered)
	if _, err := InspectAndStageWithOptions(schema.UpdateInspectRequest{
		ZipPath:    tamperedZip,
		StagingDir: filepath.Join(root, "staging-tampered"),
		InstallDir: installDir,
	}, nil, InspectOptions{
		ProbeEngineVersion: func(string) (string, string, error) { return "2.2.0", "0.72.0", nil },
	}); err == nil || !strings.Contains(err.Error(), "清单") {
		t.Fatalf("expected tampered manifest failure, got: %v", err)
	}

	// 3. Extra unlisted file in ZIP must fail manifest check.
	extra := validPackageEntries("", "engine-v220")
	extra[PackageManifestFile] = buildManifestJSON(t, "2.2.0", "0.72.0", extra)
	extra["rogue.dll"] = "hijack"
	extraZip := filepath.Join(root, "extra.zip")
	createTestZip(t, extraZip, extra)
	if _, err := InspectAndStageWithOptions(schema.UpdateInspectRequest{
		ZipPath:    extraZip,
		StagingDir: filepath.Join(root, "staging-extra"),
		InstallDir: installDir,
	}, nil, InspectOptions{
		ProbeEngineVersion: func(string) (string, string, error) { return "2.2.0", "0.72.0", nil },
	}); err == nil || !strings.Contains(err.Error(), "清单") {
		t.Fatalf("expected unlisted file manifest failure, got: %v", err)
	}
}

func TestInspectRejectsDosReservedNamesAndDirectoryFlood(t *testing.T) {
	root := t.TempDir()
	installDir := filepath.Join(root, "install")
	_ = os.MkdirAll(installDir, 0o755)

	for _, badName := range []string{"CON.txt", "sub/NUL", "FRDP.exe."} {
		zpath := filepath.Join(root, "bad-"+strings.ReplaceAll(badName, "/", "_")+".zip")
		createTestZip(t, zpath, map[string]string{badName: "x"})
		if _, err := InspectAndStageWithOptions(schema.UpdateInspectRequest{
			ZipPath:    zpath,
			StagingDir: filepath.Join(root, "st-"+strings.ReplaceAll(badName, "/", "_")),
			InstallDir: installDir,
		}, nil, InspectOptions{
			ProbeEngineVersion: func(string) (string, string, error) { return "2.2.0", "0.72.0", nil },
		}); err == nil {
			t.Fatalf("expected unsafe zip entry %q to be rejected", badName)
		}
	}

	// Directory flood exceeding MaxExtractedFileCount must be rejected.
	floodZip := filepath.Join(root, "dir-flood.zip")
	f, err := os.Create(floodZip)
	if err != nil {
		t.Fatalf("create flood zip: %v", err)
	}
	zw := zip.NewWriter(f)
	for i := 0; i <= MaxExtractedFileCount+10; i++ {
		if _, err := zw.Create(fmt.Sprintf("d%04d/", i)); err != nil {
			t.Fatalf("create dir entry: %v", err)
		}
	}
	_ = zw.Close()
	_ = f.Close()

	if _, err := InspectAndStageWithOptions(schema.UpdateInspectRequest{
		ZipPath:    floodZip,
		StagingDir: filepath.Join(root, "st-flood"),
		InstallDir: installDir,
	}, nil, InspectOptions{
		ProbeEngineVersion: func(string) (string, string, error) { return "2.2.0", "0.72.0", nil },
	}); err == nil || !strings.Contains(err.Error(), "超过安全上限") {
		t.Fatalf("expected directory flood to be rejected, got: %v", err)
	}
}

func TestExecutePlanPathGuardsFullFileHashesAndProtectedSyncSource(t *testing.T) {
	root := t.TempDir()
	installDir := filepath.Join(root, "install")
	stagingDir := filepath.Join(root, "staging")
	payloadDir := filepath.Join(stagingDir, "payload")
	outsideDir := filepath.Join(root, "outside")
	statusPath := filepath.Join(root, "status.json")

	_ = os.MkdirAll(installDir, 0o755)
	_ = os.MkdirAll(payloadDir, 0o755)
	_ = os.MkdirAll(outsideDir, 0o755)
	_ = os.WriteFile(filepath.Join(installDir, "FRDP.exe"), []byte("orig-exe"), 0o644)
	for rel, content := range validPackageEntries("", "engine-v220") {
		_ = os.WriteFile(filepath.Join(payloadDir, rel), []byte(content), 0o644)
	}
	engSha, _ := fileSHA256(filepath.Join(payloadDir, "frdp-engine.exe"))

	// 1. Path traversal in AppExeName must be rejected before any mutation.
	if err := ExecutePlan(schema.SelfUpdatePlan{
		PlanID:               "bad-appexe",
		StagingDir:           stagingDir,
		PayloadDir:           payloadDir,
		InstallDir:           installDir,
		AppExeName:           `..\evil.exe`,
		ExpectedEngineSha256: engSha,
		StatusFilePath:       statusPath,
	}, ExecuteOptions{}); err == nil {
		t.Fatalf("expected traversal AppExeName to be rejected")
	}

	// 2. PayloadDir outside StagingDir must be rejected.
	if err := ExecutePlan(schema.SelfUpdatePlan{
		PlanID:               "bad-payload",
		StagingDir:           stagingDir,
		PayloadDir:           outsideDir,
		InstallDir:           installDir,
		AppExeName:           "FRDP.exe",
		ExpectedEngineSha256: engSha,
		StatusFilePath:       statusPath,
	}, ExecuteOptions{}); err == nil {
		t.Fatalf("expected PayloadDir outside StagingDir to be rejected")
	}

	// 3. Tampered FRDP.exe caught by ExpectedFileSha256 before mutation.
	allHashes := map[string]string{}
	for rel := range validPackageEntries("", "engine-v220") {
		h, _ := fileSHA256(filepath.Join(payloadDir, rel))
		allHashes[rel] = h
	}
	tamperedHashes := map[string]string{}
	for k, v := range allHashes {
		tamperedHashes[k] = v
	}
	tamperedHashes["FRDP.exe"] = "0000000000000000000000000000000000000000000000000000000000000000"
	if err := ExecutePlan(schema.SelfUpdatePlan{
		PlanID:               "bad-frdp-sha",
		StagingDir:           stagingDir,
		PayloadDir:           payloadDir,
		InstallDir:           installDir,
		AppExeName:           "FRDP.exe",
		ExpectedEngineSha256: engSha,
		ExpectedFileSha256:   tamperedHashes,
		StatusFilePath:       statusPath,
	}, ExecuteOptions{
		WaitProcessFunc: func(int, time.Duration, time.Duration) error { return nil },
		LaunchAppFunc:   func(string, string, bool) error { return nil },
	}); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected tampered FRDP.exe to be rejected by ExpectedFileSha256, got: %v", err)
	}
	gotOrig, _ := os.ReadFile(filepath.Join(installDir, "FRDP.exe"))
	if string(gotOrig) != "orig-exe" {
		t.Fatalf("installDir must not be mutated on file hash mismatch")
	}

	// 4. SyncServiceFunc MUST receive the protected stagedEnginePath inside PayloadDir (NOT InstallDir).
	var syncedPath string
	err := ExecutePlan(schema.SelfUpdatePlan{
		PlanID:               "sync-source-check",
		StagingDir:           stagingDir,
		PayloadDir:           payloadDir,
		InstallDir:           installDir,
		AppExeName:           "FRDP.exe",
		SyncHostService:      true,
		ExpectedEngineSha256: engSha,
		ExpectedFileSha256:   allHashes,
		TargetEngineVersion:  "2.2.0",
		StatusFilePath:       statusPath,
	}, ExecuteOptions{
		WaitProcessFunc: func(int, time.Duration, time.Duration) error { return nil },
		SyncServiceFunc: func(p string, _ time.Duration) (bool, bool, error) {
			syncedPath = p
			return true, true, nil
		},
		LaunchAppFunc: func(string, string, bool) error { return nil },
	})
	if err != nil {
		t.Fatalf("ExecutePlan failed: %v", err)
	}
	wantStagedEngine := filepath.Join(payloadDir, "frdp-engine.exe")
	if !strings.EqualFold(filepath.Clean(syncedPath), filepath.Clean(wantStagedEngine)) {
		t.Fatalf("SyncServiceFunc must read from protected staged engine %q, got %q", wantStagedEngine, syncedPath)
	}
}
