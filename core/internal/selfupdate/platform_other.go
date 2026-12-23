//go:build !windows

package selfupdate

import (
	"errors"
	"time"
)

func waitForProcessExitWithIdentity(_ int, _ int64, _ string, _, _ time.Duration) error {
	return nil
}

func launchDetachedApp(_, _ string, _ bool) error {
	return errors.New("detached Windows app relaunch is only supported on Windows")
}
