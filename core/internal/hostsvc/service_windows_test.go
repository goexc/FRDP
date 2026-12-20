//go:build windows

package hostsvc

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/frdp/core/internal/schema"
)

func TestHardenDirAndFileACLRemainsReadable(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "FRDP-ACL-Test")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("MkdirAll failed: %v", err)
	}
	if err := hardenDirACL(dir); err != nil {
		t.Fatalf("hardenDirACL failed: %v", err)
	}

	file := filepath.Join(dir, "host.dat")
	want := []byte("dpapi-test-blob")
	if err := os.WriteFile(file, want, 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	if err := hardenFileACL(file); err != nil {
		t.Fatalf("hardenFileACL failed: %v", err)
	}

	got, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("ReadFile after hardenFileACL failed (regression of empty DACL bug!): %v", err)
	}
	if string(got) != string(want) {
		t.Fatalf("content mismatch: got %q, want %q", got, want)
	}
}

func TestResolveHostIdentityPreservesExistingByDefault(t *testing.T) {
	existing := &schema.LocalHostServiceConfig{
		HostID:        "workstation-a1b2c3d4",
		XtcpProxyName: "frdp-workstation-a1b2c3d4-xtcp",
		StcpProxyName: "frdp-workstation-a1b2c3d4-stcp",
		SecretKey:     "existing-secret-key-0123456789abcdef",
	}

	// Routine update without HostID/SecretKey should preserve existing identity & secret.
	id, xtcp, stcp, sk, err := resolveHostIdentity("NewAlias", schema.HostSetupRequest{}, existing)
	if err != nil {
		t.Fatalf("resolveHostIdentity failed: %v", err)
	}
	if id != existing.HostID || xtcp != existing.XtcpProxyName || stcp != existing.StcpProxyName || sk != existing.SecretKey {
		t.Fatalf("expected existing identity preserved, got id=%q xtcp=%q stcp=%q sk=%q", id, xtcp, stcp, sk)
	}

	// Explicit RotateCredentials should generate a fresh identity and secret.
	id2, xtcp2, stcp2, sk2, err := resolveHostIdentity("NewAlias", schema.HostSetupRequest{RotateCredentials: true}, existing)
	if err != nil {
		t.Fatalf("resolveHostIdentity(rotate) failed: %v", err)
	}
	if id2 == existing.HostID || xtcp2 == existing.XtcpProxyName || stcp2 == existing.StcpProxyName || sk2 == existing.SecretKey {
		t.Fatalf("expected fresh credentials on rotate, got identical values")
	}
}
