package sharecode

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/frdp/core/internal/schema"
)

func generateTestCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "FRDP ShareCode Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create test ca cert: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func sampleHost(t *testing.T) schema.HostConnectionInfo {
	t.Helper()
	return schema.HostConnectionInfo{
		ID:                "host-01",
		Name:              "办公室工作站",
		HostName:          "WIN-DEV-01",
		RelayAddr:         "203.0.113.10",
		RelayPort:         7100,
		AuthToken:         "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Protocol:          "quic",
		WireProtocol:      "v2",
		TlsCaCertPem:      generateTestCAPEM(t),
		StunServer:        "stun.miwifi.com:3478",
		XtcpProxyName:     "frdp-win-dev-01-xtcp",
		StcpProxyName:     "frdp-win-dev-01-stcp",
		SecretKey:         "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
		RdpUsername:       "Administrator",
		RdpPort:           3389,
		KeepTunnelOpen:    true,
		FallbackTimeoutMs: 5000,
		PreferredPreset:   "p2p_hq",
	}
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	host := sampleHost(t)
	code, err := Encode(host, "StrongPass!2026")
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	if !strings.HasPrefix(code, CodePrefix) {
		t.Fatalf("unexpected prefix: %s", code)
	}
	// Ensure no plaintext secrets leak into the encoded string.
	if strings.Contains(code, host.AuthToken) || strings.Contains(code, host.SecretKey) || strings.Contains(code, host.RelayAddr) {
		t.Fatalf("plaintext leaked into share code")
	}

	bundle, err := Decode(code, "StrongPass!2026")
	if err != nil {
		t.Fatalf("Decode failed: %v", err)
	}
	if bundle.Host.RelayAddr != host.RelayAddr ||
		bundle.Host.AuthToken != host.AuthToken ||
		bundle.Host.SecretKey != host.SecretKey ||
		bundle.Host.XtcpProxyName != host.XtcpProxyName ||
		bundle.Host.StcpProxyName != host.StcpProxyName ||
		bundle.Host.WireProtocol != "v2" ||
		strings.TrimSpace(bundle.Host.TlsCaCertPem) != strings.TrimSpace(host.TlsCaCertPem) ||
		bundle.Host.Name != host.Name {
		t.Fatalf("decoded mismatch: got %+v, want %+v", bundle.Host, host)
	}
}

func TestDecodeWrongPassphrase(t *testing.T) {
	code, err := Encode(sampleHost(t), "CorrectPass")
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	_, err = Decode(code, "WrongPass")
	if !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed, got: %v", err)
	}
}

func TestDecodeTamperedCode(t *testing.T) {
	code, err := Encode(sampleHost(t), "CorrectPass")
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	// Flip both an interior authenticated ciphertext character and the final Base64 character.
	for _, idx := range []int{len(code) - 1, len(code) - 5} {
		b := []byte(code)
		if b[idx] == 'A' {
			b[idx] = 'B'
		} else {
			b[idx] = 'A'
		}
		if _, err = Decode(string(b), "CorrectPass"); err == nil {
			t.Fatalf("expected tamper failure at index %d, got nil", idx)
		}
	}
}

func TestEncodeDecodeRejectsMissingCAAndWireV1(t *testing.T) {
	noCA := sampleHost(t)
	noCA.TlsCaCertPem = ""
	if _, err := Encode(noCA, "StrongPass"); err == nil || !strings.Contains(err.Error(), "TLS CA") {
		t.Fatalf("expected Encode without TLS CA to fail, got: %v", err)
	}

	badCA := sampleHost(t)
	badCA.TlsCaCertPem = "not-a-cert"
	if _, err := Encode(badCA, "StrongPass"); err == nil {
		t.Fatalf("expected Encode with invalid PEM CA to fail")
	}

	v1Host := sampleHost(t)
	v1Host.WireProtocol = "v1"
	if _, err := Encode(v1Host, "StrongPass"); err == nil || !strings.Contains(err.Error(), "Wire") {
		t.Fatalf("expected Encode with Wire v1 to fail, got: %v", err)
	}

	// Craft a legacy v1.x ShareCode without TlsCaCertPem and confirm Decode rejects it strictly in v2.0+.
	legacyBundle := schema.ShareBundle{
		Version:   schema.SchemaVersion,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
		Host:      noCA,
	}
	rawJSON, err := json.Marshal(legacyBundle)
	if err != nil {
		t.Fatalf("marshal legacy bundle: %v", err)
	}
	var compressed bytes.Buffer
	zw := zlib.NewWriter(&compressed)
	_, _ = zw.Write(rawJSON)
	_ = zw.Close()

	salt := make([]byte, saltSize)
	nonce := make([]byte, nonceSize)
	key := argon2.IDKey([]byte("LegacyPass"), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	aad := append([]byte{wireVersion}, salt...)
	ct := gcm.Seal(nil, nonce, compressed.Bytes(), aad)
	pkt := append(append(aad, nonce...), ct...)
	legacyCode := CodePrefix + base64.RawURLEncoding.EncodeToString(pkt)

	if _, err := Decode(legacyCode, "LegacyPass"); err == nil || !strings.Contains(err.Error(), "TLS CA") {
		t.Fatalf("expected Decode of legacy CA-less share code to be rejected in v2.0+, got: %v", err)
	}
}
