//go:build windows

package dpapi

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	cryptProtectUIForbidden  = 0x01
	cryptProtectLocalMachine = 0x04
)

var (
	crypt32              = windows.NewLazySystemDLL("crypt32.dll")
	procCryptProtectData = crypt32.NewProc("CryptProtectData")
	procCryptUnprotect   = crypt32.NewProc("CryptUnprotectData")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func newBlob(d []byte) *dataBlob {
	if len(d) == 0 {
		return &dataBlob{}
	}
	return &dataBlob{
		cbData: uint32(len(d)),
		pbData: &d[0],
	}
}

func (b *dataBlob) toBytes() []byte {
	if b.cbData == 0 || b.pbData == nil {
		return nil
	}
	out := make([]byte, b.cbData)
	copy(out, unsafe.Slice(b.pbData, b.cbData))
	return out
}

func (b *dataBlob) zeroAndFree() {
	if b.pbData == nil {
		return
	}
	if b.cbData > 0 {
		clear(unsafe.Slice(b.pbData, b.cbData))
	}
	_, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(b.pbData)))
	b.pbData = nil
	b.cbData = 0
}

// Protect encrypts plaintext using Windows DPAPI.
// When localMachine is true, any process on the same machine with file read access
// (such as NT AUTHORITY\SYSTEM Windows Service) can decrypt it.
func Protect(plaintext []byte, localMachine bool) ([]byte, error) {
	var outBlob dataBlob
	flags := uint32(cryptProtectUIForbidden)
	if localMachine {
		flags |= cryptProtectLocalMachine
	}
	inBlob := newBlob(plaintext)
	r, _, err := procCryptProtectData.Call(
		uintptr(unsafe.Pointer(inBlob)),
		0,
		0,
		0,
		0,
		uintptr(flags),
		uintptr(unsafe.Pointer(&outBlob)),
	)
	runtime.KeepAlive(inBlob)
	runtime.KeepAlive(plaintext)
	if r == 0 {
		return nil, fmt.Errorf("CryptProtectData failed: %w", err)
	}
	defer outBlob.zeroAndFree()
	return outBlob.toBytes(), nil
}

// Unprotect decrypts a Windows DPAPI ciphertext blob.
func Unprotect(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, fmt.Errorf("DPAPI ciphertext is empty")
	}
	var outBlob dataBlob
	inBlob := newBlob(ciphertext)
	r, _, err := procCryptUnprotect.Call(
		uintptr(unsafe.Pointer(inBlob)),
		0,
		0,
		0,
		0,
		uintptr(cryptProtectUIForbidden),
		uintptr(unsafe.Pointer(&outBlob)),
	)
	runtime.KeepAlive(inBlob)
	runtime.KeepAlive(ciphertext)
	if r == 0 {
		return nil, fmt.Errorf("CryptUnprotectData failed: %w", err)
	}
	defer outBlob.zeroAndFree()
	return outBlob.toBytes(), nil
}

// WriteProtectedFile atomically encrypts plaintext with DPAPI and writes it to path.
func WriteProtectedFile(path string, plaintext []byte, localMachine bool) error {
	encrypted, err := Protect(plaintext, localMachine)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create dir %s failed: %w", dir, err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, encrypted, 0o600); err != nil {
		return fmt.Errorf("write temp file failed: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace file failed: %w", err)
	}
	return nil
}

// ReadProtectedFile reads and decrypts a DPAPI-protected file.
func ReadProtectedFile(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Unprotect(raw)
}
