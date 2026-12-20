//go:build !windows

package selfupdate

import (
	"errors"
	"os/exec"
	"time"
)

func configureHiddenWindow(_ *exec.Cmd) {}

func waitForProcessExit(_ int, _, _ time.Duration) error {
	return nil
}

func launchDetachedApp(_, _ string, _ bool) error {
	return errors.New("detached Windows app relaunch is only supported on Windows")
}
