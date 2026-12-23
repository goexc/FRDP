//go:build !windows

package hostsvc

import "os"

func RejectReparsePoint(_ string) error { return nil }

func HardenAdminDir(dirPath string) error {
	return os.MkdirAll(dirPath, 0o700)
}

func HardenAdminFile(_ string) error { return nil }
