package deploy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"
)

// GenerateRelayTLSBundle creates a per-relay self-signed ECDSA P-256 CA certificate and
// an accompanying server leaf certificate bound to host and optional publicIP SANs.
// Using P-256 keeps the CA PEM compact (~550 bytes) so it embeds cleanly in DPAPI configs
// and compressed frdp://v1. share codes while enabling strict in-memory TLS pinning.
func GenerateRelayTLSBundle(host, publicIP string) (caCertPEM, serverCertPEM, serverKeyPEM, caFingerprint string, err error) {
	trimmedHost := strings.TrimSpace(host)
	trimmedIP := strings.TrimSpace(publicIP)
	if trimmedHost == "" && trimmedIP == "" {
		return "", "", "", "", errors.New("生成中转 TLS 证书失败：服务器地址不能为空")
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", "", "", fmt.Errorf("生成中转 CA 密钥失败: %w", err)
	}
	caSerial, err := randomCertSerial()
	if err != nil {
		return "", "", "", "", err
	}

	now := time.Now().UTC()
	notBefore := now.Add(-1 * time.Hour)
	notAfter := now.AddDate(10, 0, 0)

	label := trimmedHost
	if label == "" {
		label = trimmedIP
	}

	caTmpl := &x509.Certificate{
		SerialNumber: caSerial,
		Subject: pkix.Name{
			Organization: []string{"FRDP Relay"},
			CommonName:   "FRDP Relay CA (" + label + ")",
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return "", "", "", "", fmt.Errorf("签发中转 CA 证书失败: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return "", "", "", "", fmt.Errorf("解析中转 CA 证书失败: %w", err)
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", "", "", fmt.Errorf("生成服务端 TLS 密钥失败: %w", err)
	}
	srvSerial, err := randomCertSerial()
	if err != nil {
		return "", "", "", "", err
	}

	var dnsNames []string
	var ipAddrs []net.IP
	addTarget := func(target string) {
		t := strings.TrimSpace(target)
		if t == "" {
			return
		}
		if ip := net.ParseIP(t); ip != nil {
			for _, existing := range ipAddrs {
				if existing.Equal(ip) {
					return
				}
			}
			ipAddrs = append(ipAddrs, ip)
			return
		}
		for _, existing := range dnsNames {
			if strings.EqualFold(existing, t) {
				return
			}
		}
		dnsNames = append(dnsNames, t)
	}
	addTarget(trimmedHost)
	addTarget(trimmedIP)
	addTarget("frdp-relay.internal")

	srvTmpl := &x509.Certificate{
		SerialNumber: srvSerial,
		Subject: pkix.Name{
			Organization: []string{"FRDP Relay"},
			CommonName:   label,
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		return "", "", "", "", fmt.Errorf("签发服务端 TLS 证书失败: %w", err)
	}

	srvKeyDER, err := x509.MarshalPKCS8PrivateKey(srvKey)
	if err != nil {
		return "", "", "", "", fmt.Errorf("序列化服务端 TLS 私钥失败: %w", err)
	}

	caCertPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	serverCertPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}))
	serverKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: srvKeyDER}))

	sum := sha256.Sum256(caDER)
	caFingerprint = "SHA256:" + hex.EncodeToString(sum[:])
	return caCertPEM, serverCertPEM, serverKeyPEM, caFingerprint, nil
}

// CertSHA256Fingerprint computes the SHA256:<hex> fingerprint of the first PEM certificate block.
func CertSHA256Fingerprint(certPEM string) string {
	block, _ := pem.Decode([]byte(strings.TrimSpace(certPEM)))
	if block == nil || len(block.Bytes) == 0 {
		return ""
	}
	sum := sha256.Sum256(block.Bytes)
	return "SHA256:" + hex.EncodeToString(sum[:])
}

// ValidateRelayCertBundleForHost verifies that serverCertPEM is signed by caCertPEM,
// both CA and leaf have at least 30 days of remaining validity, and leaf SANs cover both
// host and publicIP (when supplied) so routine re-deploys safely preserve valid trust anchors.
func ValidateRelayCertBundleForHost(caCertPEM, serverCertPEM, host, publicIP string) bool {
	caPEM := strings.TrimSpace(caCertPEM)
	srvPEM := strings.TrimSpace(serverCertPEM)
	if caPEM == "" || srvPEM == "" {
		return false
	}

	minValidUntil := time.Now().UTC().Add(30 * 24 * time.Hour)

	caBlock, _ := pem.Decode([]byte(caPEM))
	if caBlock == nil || caBlock.Type != "CERTIFICATE" {
		return false
	}
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil || !caCert.IsCA || minValidUntil.After(caCert.NotAfter) {
		return false
	}

	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	block, _ := pem.Decode([]byte(srvPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return false
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || minValidUntil.After(leaf.NotAfter) {
		return false
	}

	var targets []string
	if h := strings.TrimSpace(host); h != "" {
		targets = append(targets, h)
	}
	if ip := strings.TrimSpace(publicIP); ip != "" && !strings.EqualFold(ip, strings.TrimSpace(host)) {
		targets = append(targets, ip)
	}
	if len(targets) == 0 {
		return false
	}

	now := time.Now().UTC()
	for _, target := range targets {
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots:       pool,
			DNSName:     target,
			CurrentTime: now,
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			return false
		}
	}
	return true
}

// ValidateRelayCertBundleWithKey additionally verifies that serverKeyPEM matches serverCertPEM
// before reusing an on-disk relay certificate bundle.
func ValidateRelayCertBundleWithKey(caCertPEM, serverCertPEM, serverKeyPEM, host, publicIP string) bool {
	if !ValidateRelayCertBundleForHost(caCertPEM, serverCertPEM, host, publicIP) {
		return false
	}
	keyPEM := strings.TrimSpace(serverKeyPEM)
	if keyPEM == "" {
		return false
	}
	_, err := tls.X509KeyPair([]byte(strings.TrimSpace(serverCertPEM)), []byte(keyPEM))
	return err == nil
}

func randomCertSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("生成证书序列号失败: %w", err)
	}
	if n.Sign() <= 0 {
		n = big.NewInt(1)
	}
	return n, nil
}
