//go:build windows

package dpapi

import (
	"bytes"
	"path/filepath"
	"testing"
)

func TestDPAPIRoundTrip(t *testing.T) {
	secret := []byte(`{"authToken":"top-secret-token-123456","secretKey":"rdp-secret-abcdef"}`)

	for _, scope := range []bool{false, true} {
		enc, err := Protect(secret, scope)
		if err != nil {
			t.Fatalf("Protect(localMachine=%v) failed: %v", scope, err)
		}
		if bytes.Contains(enc, []byte("top-secret-token")) {
			t.Fatalf("ciphertext contains plaintext")
		}
		dec, err := Unprotect(enc)
		if err != nil {
			t.Fatalf("Unprotect(localMachine=%v) failed: %v", scope, err)
		}
		if !bytes.Equal(dec, secret) {
			t.Fatalf("decrypted mismatch: got %q, want %q", dec, secret)
		}
	}

	tmpPath := filepath.Join(t.TempDir(), "host.dat")
	if err := WriteProtectedFile(tmpPath, secret, true); err != nil {
		t.Fatalf("WriteProtectedFile failed: %v", err)
	}
	got, err := ReadProtectedFile(tmpPath)
	if err != nil {
		t.Fatalf("ReadProtectedFile failed: %v", err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("file roundtrip mismatch")
	}
}
