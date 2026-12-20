//go:build !windows

package winrdp

import "errors"

type Status struct {
	IsAdmin             bool
	MachineName         string
	CurrentUser         string
	RDPEnabled          bool
	NLAEnabled          bool
	H264HardwareEnabled bool
	AVC444Enabled       bool
	TermServiceRunning  bool
	LockoutThreshold    int
	TunProxyDetected    bool
	TunProxyAdapters    []string
	LocalIPs            []string
}

func IsAdmin() bool { return false }
func Inspect() Status { return Status{} }
func Configure(_, _, _ bool) error {
	return errors.New("Windows RDP configuration is only supported on Windows")
}
