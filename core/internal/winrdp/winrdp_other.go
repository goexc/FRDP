//go:build !windows

package winrdp

import "errors"

func IsAdmin() bool             { return false }
func IsForceGuestEnabled() bool { return false }
func QueryRDPPort() int         { return 3389 }
func Inspect() Status           { return Status{} }
func Configure(_, _, _ bool) (ConfigureResult, error) {
	return ConfigureResult{}, errors.New("Windows RDP configuration is only supported on Windows")
}
