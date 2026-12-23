package deploy

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/frdp/core/internal/schema"
)

func generateTestEd25519PEM(t *testing.T, passphrase string) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	var block *pem.Block
	if passphrase != "" {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "test", []byte(passphrase))
	} else {
		block, err = ssh.MarshalPrivateKey(priv, "test")
	}
	if err != nil {
		t.Fatalf("ssh.MarshalPrivateKey: %v", err)
	}
	return string(pem.EncodeToMemory(block))
}

func TestBuildAuthMethodsValidationAndGuards(t *testing.T) {
	// Reject PuTTY .ppk files with actionable message.
	_, err := buildAuthMethods(schema.SSHCredentials{
		AuthType:      "key",
		PrivateKeyPEM: "PuTTY-User-Key-File-2: ssh-rsa\nEncryption: none\n",
	})
	if err == nil || !strings.Contains(err.Error(), "PuTTY") {
		t.Fatalf("expected PuTTY rejection error, got: %v", err)
	}

	// Accept valid plaintext and passphrase-protected OpenSSH Ed25519 keys.
	plainPEM := generateTestEd25519PEM(t, "")
	methods, err := buildAuthMethods(schema.SSHCredentials{
		AuthType:      "key",
		PrivateKeyPEM: plainPEM,
	})
	if err != nil || len(methods) != 1 {
		t.Fatalf("expected valid plaintext Ed25519 key to succeed, got methods=%d err=%v", len(methods), err)
	}

	encPEM := generateTestEd25519PEM(t, "s3cr3t-pass")
	if _, err := buildAuthMethods(schema.SSHCredentials{AuthType: "key", PrivateKeyPEM: encPEM}); err == nil {
		t.Fatalf("expected encrypted key without passphrase to fail")
	}
	methods, err = buildAuthMethods(schema.SSHCredentials{
		AuthType:      "key",
		PrivateKeyPEM: encPEM,
		KeyPassphrase: "s3cr3t-pass",
	})
	if err != nil || len(methods) != 1 {
		t.Fatalf("expected encrypted key with right passphrase to succeed, got err=%v", err)
	}

	// Reject empty password and unsupported auth type.
	if _, err := buildAuthMethods(schema.SSHCredentials{AuthType: "password", Password: ""}); err == nil {
		t.Fatalf("expected empty password to fail")
	}
	if _, err := buildAuthMethods(schema.SSHCredentials{AuthType: "kerberos"}); err == nil {
		t.Fatalf("expected unknown authType to fail")
	}
}

func TestKeyboardInteractiveGuards2FAAndEchoPrompts(t *testing.T) {
	methods, err := buildAuthMethods(schema.SSHCredentials{
		AuthType: "password",
		Password: "my-ssh-password",
	})
	if err != nil || len(methods) != 2 {
		t.Fatalf("expected 2 auth methods (password + kb-interactive), got %d err=%v", len(methods), err)
	}
	kb, ok := methods[1].(ssh.KeyboardInteractiveChallenge)
	if !ok {
		t.Fatalf("expected methods[1] to be KeyboardInteractiveChallenge, got %T", methods[1])
	}

	// Empty questions -> allowed no-op.
	ans, err := kb("", "", nil, nil)
	if err != nil || ans != nil {
		t.Fatalf("expected nil response for empty prompt, got ans=%v err=%v", ans, err)
	}

	// Echoed prompt MUST be rejected (prevents leaking password into visible prompts).
	if _, err := kb("", "", []string{"Password:"}, []bool{true}); err == nil {
		t.Fatalf("expected echoed prompt to be rejected")
	}

	// Unrecognized 2FA/OTP prompt MUST be rejected.
	if _, err := kb("", "", []string{"Verification code:"}, []bool{false}); err == nil {
		t.Fatalf("expected 2FA/OTP prompt to be rejected")
	}

	// Fresh auth methods: single non-echoed password prompt succeeds, >2 rounds aborts.
	methods2, _ := buildAuthMethods(schema.SSHCredentials{AuthType: "password", Password: "pw1"})
	kb2 := methods2[1].(ssh.KeyboardInteractiveChallenge)
	ans, err = kb2("", "", []string{"root@host's password:"}, []bool{false})
	if err != nil || len(ans) != 1 || ans[0] != "pw1" {
		t.Fatalf("expected password prompt to succeed, got ans=%v err=%v", ans, err)
	}
	ans, err = kb2("", "", []string{"请输入密码："}, []bool{false})
	if err != nil || len(ans) != 1 || ans[0] != "pw1" {
		t.Fatalf("expected Chinese password prompt to succeed, got ans=%v err=%v", ans, err)
	}
	if _, err := kb2("", "", []string{"Password:"}, []bool{false}); err == nil {
		t.Fatalf("expected 3rd keyboard-interactive round to be rejected")
	}
}

func TestBoundedSyncBufferConcurrencyAndCap(t *testing.T) {
	var buf boundedSyncBuffer
	chunk := make([]byte, 512*1024)
	for i := range chunk {
		chunk[i] = 'A'
	}

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 2; j++ {
				n, err := buf.Write(chunk)
				if err != nil || n != len(chunk) {
					t.Errorf("unexpected write result: n=%d err=%v", n, err)
				}
			}
		}()
	}
	wg.Wait()

	got := buf.String()
	if len(got) != maxSSHOutputBytes {
		t.Fatalf("expected boundedSyncBuffer cap %d bytes, got %d", maxSSHOutputBytes, len(got))
	}
}

func TestHostKeyErrorsFormatting(t *testing.T) {
	u := &HostKeyUntrustedError{Host: "203.0.113.10", KeyType: "ssh-ed25519", Fingerprint: "SHA256:abc"}
	if !strings.Contains(u.Error(), "203.0.113.10") || !strings.Contains(u.Error(), "SHA256:abc") {
		t.Fatalf("unexpected HostKeyUntrustedError message: %s", u.Error())
	}
	m := &HostKeyMismatchError{Host: "203.0.113.10", Expected: "SHA256:old", Actual: "SHA256:new"}
	if !strings.Contains(m.Error(), "SHA256:old") || !strings.Contains(m.Error(), "SHA256:new") {
		t.Fatalf("unexpected HostKeyMismatchError message: %s", m.Error())
	}
}
