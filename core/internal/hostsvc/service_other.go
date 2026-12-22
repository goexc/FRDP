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

func SetEngineVersion(_ string)         {}
func QueryState() ServiceState          { return ServiceState{} }
func InstalledExePath() string { return "" }
func FileSHA256(_ string) (string, error) {
	return "", errors.New("not supported on this platform")
}
func SyncServiceBinary(_ string, _ time.Duration) (bool, bool, error) {
	return false, false, errors.New("Windows service sync is only supported on Windows")
}
func LoadConfig() (schema.LocalHostServiceConfig, error) {
	return schema.LocalHostServiceConfig{}, errors.New("Windows service config is only supported on Windows")
}
func LoadConfiguredHostInfo() *schema.HostConnectionInfo { return nil }
func QueryLegalNoticeEnabled() bool                      { return false }
func LoadRemoteActivitySnapshot() *schema.RemoteActivitySnapshot {
	return &schema.RemoteActivitySnapshot{Version: 1}
}
func SetLegalNoticeEnabled(_ bool) (schema.RemoteActivitySnapshot, error) {
	return schema.RemoteActivitySnapshot{}, errors.New("Windows LegalNotice policy is only supported on Windows")
}
func SetTelemetryEnabled(_ bool, _ int) (schema.HostTelemetryResult, error) {
	return schema.HostTelemetryResult{}, errors.New("Windows host telemetry sync is only supported on Windows")
}
func Setup(_ schema.HostSetupRequest, _ *schema.EventEmitter) (schema.HostConnectionInfo, error) {
	return schema.HostConnectionInfo{}, errors.New("Windows service setup is only supported on Windows")
}
func Uninstall(_ *schema.EventEmitter) error {
	return errors.New("Windows service uninstall is only supported on Windows")
}
func RunAsService() error {
	return errors.New("Windows service runtime is only supported on Windows")
}
