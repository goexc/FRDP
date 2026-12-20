//go:build !windows

package hostsvc

import (
	"errors"
	"time"

	"github.com/frdp/core/internal/schema"
)

type ServiceState struct {
	Installed bool
	Running   bool
}

func QueryState() ServiceState { return ServiceState{} }
func InstalledExePath() string { return "" }
func FileSHA256(_ string) (string, error) {
	return "", errors.New("not supported on this platform")
}
func SyncServiceBinary(_ string, _ time.Duration) (bool, bool, error) {
	return false, false, errors.New("Windows service sync is only supported on Windows")
}
func LoadConfiguredHostInfo() *schema.HostConnectionInfo { return nil }
func Setup(_ schema.HostSetupRequest, _ *schema.EventEmitter) (schema.HostConnectionInfo, error) {
	return schema.HostConnectionInfo{}, errors.New("Windows service setup is only supported on Windows")
}
func Uninstall(_ *schema.EventEmitter) error {
	return errors.New("Windows service uninstall is only supported on Windows")
}
func RunAsService() error {
	return errors.New("Windows service runtime is only supported on Windows")
}
