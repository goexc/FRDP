//go:build windows

package selfupdate

import (
	"fmt"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

func configureHiddenWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow: true,
	}
}

func waitForProcessExit(pid int, waitTimeout, forceKillTimeout time.Duration) error {
	if pid <= 0 {
		return nil
	}

	access := uint32(windows.SYNCHRONIZE | windows.PROCESS_TERMINATE)
	h, err := windows.OpenProcess(access, false, uint32(pid))
	canTerminate := true
	if err != nil {
		if err == windows.ERROR_INVALID_PARAMETER {
			// Process has already exited.
			return nil
		}
		h, err = windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
		if err != nil {
			if err == windows.ERROR_INVALID_PARAMETER {
				return nil
			}
			return fmt.Errorf("打开旧进程 PID=%d 句柄失败: %w", pid, err)
		}
		canTerminate = false
	}
	defer windows.CloseHandle(h)

	waitMs := uint32(waitTimeout.Milliseconds())
	if waitMs == 0 {
		waitMs = 15000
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
	if err := windows.TerminateProcess(h, 1); err != nil {
		return fmt.Errorf("强制结束旧进程 PID=%d 失败: %w", pid, err)
	}

	killMs := uint32(forceKillTimeout.Milliseconds())
	if killMs == 0 {
		killMs = 5000
	}
	ev2, err2 := windows.WaitForSingleObject(h, killMs)
	if err2 == nil && ev2 == windows.WAIT_OBJECT_0 {
		return nil
	}
	return fmt.Errorf("强制结束旧进程 PID=%d 后仍未退出", pid)
}

func launchDetachedApp(exePath, workDir string, minimized bool) error {
	args := []string{"--wait-single-instance"}
	if minimized {
		args = append(args, "--minimized")
	}
	cmd := exec.Command(exePath, args...)
	cmd.Dir = workDir
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP,
	}
	return cmd.Start()
}
