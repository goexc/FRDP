//go:build !windows

package dpapi

import "errors"

func Protect(_ []byte, _ bool) ([]byte, error) {
	return nil, errors.New("DPAPI is only supported on Windows")
}

func Unprotect(_ []byte) ([]byte, error) {
	return nil, errors.New("DPAPI is only supported on Windows")
}

func WriteProtectedFile(_ string, _ []byte, _ bool) error {
	return errors.New("DPAPI is only supported on Windows")
}

func ReadProtectedFile(_ string) ([]byte, error) {
	return nil, errors.New("DPAPI is only supported on Windows")
}
