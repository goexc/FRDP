//go:build windows

package selfupdate

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/frdp/core/internal/winrdp"
)

const (
	tokenMaximumAllowed       = 0x02000000
	logonWithProfile          = 0x00000001
	securityImpersonation     = 2
	tokenPrimary              = 1
)

var (
	modUser32                   = windows.NewLazySystemDLL("user32.dll")
	procGetShellWindow          = modUser32.NewProc("GetShellWindow")
	procGetWindowThreadProcID   = modUser32.NewProc("GetWindowThreadProcessId")
	modAdvapi32                 = windows.NewLazySystemDLL("advapi32.dll")
	procCreateProcessWithTokenW = modAdvapi32.NewProc("CreateProcessWithTokenW")
)

func waitForProcessExitWithIdentity(
	pid int,
	expectedStartUnixNano int64,
	expectedExePath string,
	waitTimeout, forceKillTimeout time.Duration,
) error {
	if pid <= 0 {
		return nil
	}

	access := uint32(windows.SYNCHRONIZE | windows.PROCESS_QUERY_LIMITED_INFORMATION | windows.PROCESS_TERMINATE)
	h, err := windows.OpenProcess(access, false, uint32(pid))
	canTerminate := true
	if err != nil {
		if err == windows.ERROR_INVALID_PARAMETER {
			return nil
		}
		h, err = windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
		if err != nil {
			if err == windows.ERROR_INVALID_PARAMETER {
				return nil
			}
			return fmt.Errorf("打开旧进程 PID=%d 句柄失败: %w", pid, err)
		}
		canTerminate = false
	}
	defer windows.CloseHandle(h)

	// Verify process identity (image path + creation time) to prevent terminating an unrelated process if Windows recycled the PID.
	if !matchesExpectedProcessIdentity(h, expectedStartUnixNano, expectedExePath) {
		return nil
	}

	var waitMs uint32 = 15000
	if waitTimeout > 0 {
		ms := waitTimeout.Milliseconds()
		if ms > 0 && ms <= 0x7FFFFFFF {
			waitMs = uint32(ms)
		}
	}
	ev, err := windows.WaitForSingleObject(h, waitMs)
	if err == nil && ev == windows.WAIT_OBJECT_0 {
		return nil
	}
	if ev != uint32(windows.WAIT_TIMEOUT) {
		return fmt.Errorf("等待旧进程 PID=%d 退出失败: %w", pid, err)
	}

	if !canTerminate {
		return fmt.Errorf("旧进程 PID=%d 未在超时时间内退出，且无权限强制结束", pid)
	}
	if !matchesExpectedProcessIdentity(h, expectedStartUnixNano, expectedExePath) {
		return nil
	}
	if err := windows.TerminateProcess(h, 1); err != nil {
		// Process may have exited right as TerminateProcess raced.
		if evRace, _ := windows.WaitForSingleObject(h, 500); evRace == windows.WAIT_OBJECT_0 {
			return nil
		}
		return fmt.Errorf("强制结束旧进程 PID=%d 失败: %w", pid, err)
	}

	var killMs uint32 = 5000
	if forceKillTimeout > 0 {
		ms := forceKillTimeout.Milliseconds()
		if ms > 0 && ms <= 0x7FFFFFFF {
			killMs = uint32(ms)
		}
	}
	ev2, err2 := windows.WaitForSingleObject(h, killMs)
	if err2 == nil && ev2 == windows.WAIT_OBJECT_0 {
		return nil
	}
	return fmt.Errorf("强制结束旧进程 PID=%d 后仍未退出", pid)
}

func matchesExpectedProcessIdentity(h windows.Handle, expectedStartUnixNano int64, expectedExePath string) bool {
	if expectedStartUnixNano > 0 {
		var creation, exit, kernel, user windows.Filetime
		if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err == nil {
			actualNano := creation.Nanoseconds()
			diff := actualNano - expectedStartUnixNano
			if diff < 0 {
				diff = -diff
			}
			// Allow +-2s tolerance for clock/rounding differences; PID reuse will differ more or fail path check.
			if diff > int64(2*time.Second) {
				return false
			}
		}
	}

	wantExe := strings.TrimSpace(expectedExePath)
	if wantExe != "" {
		buf := make([]uint16, 1024)
		sz := uint32(len(buf))
		if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &sz); err == nil && sz > 0 {
			actualExe := windows.UTF16ToString(buf[:sz])
			if !strings.EqualFold(filepath.Clean(actualExe), filepath.Clean(wantExe)) {
				return false
			}
		}
	}
	return true
}

func launchDetachedApp(exePath, workDir string, minimized bool) error {
	args := []string{"--wait-single-instance"}
	if minimized {
		args = append(args, "--minimized")
	}

	// When the updater ran elevated (for service sync / protected install dir),
	// de-elevate the relaunched GUI app back to the desktop shell's standard Medium-IL token.
	if winrdp.IsAdmin() {
		if err := launchDetachedViaShellToken(exePath, workDir, args); err == nil {
			return nil
		}
	}

	cmd := exec.Command(exePath, args...)
	cmd.Dir = workDir
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP,
	}
	return cmd.Start()
}

func launchDetachedViaShellToken(exePath, workDir string, args []string) error {
	hwnd, _, _ := procGetShellWindow.Call()
	if hwnd == 0 {
		return fmt.Errorf("desktop shell window unavailable")
	}
	var shellPID uint32
	_, _, _ = procGetWindowThreadProcID.Call(hwnd, uintptr(unsafe.Pointer(&shellPID)))
	if shellPID == 0 {
		return fmt.Errorf("desktop shell PID unavailable")
	}

	shellProc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, shellPID)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(shellProc)

	var shellToken windows.Token
	if err := windows.OpenProcessToken(shellProc, windows.TOKEN_DUPLICATE, &shellToken); err != nil {
		return err
	}
	defer shellToken.Close()

	var primaryToken windows.Token
	if err := windows.DuplicateTokenEx(
		shellToken,
		tokenMaximumAllowed,
		nil,
		securityImpersonation,
		tokenPrimary,
		&primaryToken,
	); err != nil {
		return err
	}
	defer primaryToken.Close()

	var cmdLine strings.Builder
	cmdLine.WriteString(`"`)
	cmdLine.WriteString(exePath)
	cmdLine.WriteString(`"`)
	for _, a := range args {
		cmdLine.WriteByte(' ')
		cmdLine.WriteString(syscall.EscapeArg(a))
	}

	appPtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return err
	}
	cmdPtr, err := windows.UTF16PtrFromString(cmdLine.String())
	if err != nil {
		return err
	}
	var dirPtr *uint16
	if strings.TrimSpace(workDir) != "" {
		dirPtr, err = windows.UTF16PtrFromString(workDir)
		if err != nil {
			return err
		}
	}

	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation

	r, _, callErr := procCreateProcessWithTokenW.Call(
		uintptr(primaryToken),
		uintptr(logonWithProfile),
		uintptr(unsafe.Pointer(appPtr)),
		uintptr(unsafe.Pointer(cmdPtr)),
		uintptr(windows.CREATE_NEW_PROCESS_GROUP),
		0,
		uintptr(unsafe.Pointer(dirPtr)),
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)
	if r == 0 {
		return callErr
	}
	_ = windows.CloseHandle(pi.Thread)
	_ = windows.CloseHandle(pi.Process)
	return nil
}
