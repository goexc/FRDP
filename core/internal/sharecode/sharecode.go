package sharecode

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/frdp/core/internal/schema"
)

const (
	CodePrefix          = "frdp://v1."
	wireVersion         = byte(1)
	saltSize            = 16
	nonceSize           = 12
	argonTime           = 3
	argonMemory         = 64 * 1024 // 64 MiB
	argonThreads        = 4
	argonKeyLen         = 32 // AES-256
	MaxShareCodeLength  = 32 * 1024
	MaxPassphraseLength = 1024
)

var (
	ErrInvalidFormat   = errors.New("连接码格式无效，应以 frdp://v1. 开头")
	ErrEmptyPassphrase = errors.New("加密口令不能为空（建议至少 6 位）")
	ErrDecryptFailed   = errors.New("解密失败：口令错误或连接码已被篡改")
)

func containsControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func validateStrictHostSecurity(host *schema.HostConnectionInfo) error {
	ca := strings.TrimSpace(host.TlsCaCertPem)
	if ca == "" {
		return errors.New("缺少中转服务器 TLS CA 证书（FRDP v2.0+ 不兼容旧版无 CA 连接码，请先同步中转 CA 后重新导出）")
	}
	if len(ca) > 32*1024 {
		return errors.New("中转 TLS CA 证书内容过大")
	}

	rest := []byte(ca)
	now := time.Now().UTC()
	validCACount := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			if len(bytes.TrimSpace(rest)) > 0 && validCACount == 0 {
				return errors.New("中转 TLS CA 证书格式无效（无法解析 PEM）")
			}
			break
		}
		if block.Type != "CERTIFICATE" {
			return fmt.Errorf("中转 TLS CA 证书包含非证书 PEM 块 (%s)，禁止混入私钥或其他数据", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("中转 TLS CA 证书解析失败: %w", err)
		}
		if now.After(cert.NotAfter) {
			return errors.New("中转 TLS CA 证书已过期，请重新部署中转刷新证书后导出")
		}
		if cert.BasicConstraintsValid && cert.IsCA {
			validCACount++
		}
	}
	if validCACount == 0 {
		return errors.New("中转 TLS CA 证书无效（未包含有效的 CA 根证书块）")
	}

	host.TlsCaCertPem = ca + "\n"
	wp := strings.ToLower(strings.TrimSpace(host.WireProtocol))
	if wp != "" && wp != schema.DefaultWireProtocol {
		return fmt.Errorf("不支持的 Wire 协议 %q（FRDP v2.0+ 仅支持 Wire v2）", host.WireProtocol)
	}
	host.WireProtocol = schema.DefaultWireProtocol
	return nil
}

func validateHostConnectionInfo(host *schema.HostConnectionInfo) error {
	host.ID = strings.TrimSpace(host.ID)
	host.Name = strings.TrimSpace(host.Name)
	host.HostName = strings.TrimSpace(host.HostName)
	host.RelayAddr = strings.TrimSpace(host.RelayAddr)
	host.AuthToken = strings.TrimSpace(host.AuthToken)
	host.Protocol = strings.ToLower(strings.TrimSpace(host.Protocol))
	host.StunServer = strings.TrimSpace(host.StunServer)
	host.XtcpProxyName = strings.TrimSpace(host.XtcpProxyName)
	host.StcpProxyName = strings.TrimSpace(host.StcpProxyName)
	host.SecretKey = strings.TrimSpace(host.SecretKey)
	host.RdpUsername = strings.TrimSpace(host.RdpUsername)
	host.PreferredPreset = strings.TrimSpace(host.PreferredPreset)
	host.StcpLimit = strings.TrimSpace(host.StcpLimit)

	if host.RelayAddr == "" || host.RelayPort < 1 || host.RelayPort > 65535 {
		return errors.New("中转服务器地址或端口无效（端口须在 1–65535 之间）")
	}
	if host.AuthToken == "" || host.SecretKey == "" {
		return errors.New("缺少必要的认证 Token 或 SecretKey")
	}
	if host.XtcpProxyName == "" || host.StcpProxyName == "" {
		return errors.New("缺少必要的 xtcp / stcp 代理名称")
	}
	if host.Protocol != "" && host.Protocol != "quic" && host.Protocol != "tcp" {
		return fmt.Errorf("不支持的传输协议 %q（仅支持 quic 或 tcp）", host.Protocol)
	}
	if host.RdpPort < 0 || host.RdpPort > 65535 {
		return fmt.Errorf("无效的 RDP 端口: %d", host.RdpPort)
	}
	if host.TelemetryPort < 0 || host.TelemetryPort > 65535 {
		return fmt.Errorf("无效的遥测汇聚端口: %d", host.TelemetryPort)
	}
	if host.FallbackTimeoutMs < 0 || host.FallbackTimeoutMs > 60000 {
		return fmt.Errorf("无效的回退超时配置: %d ms", host.FallbackTimeoutMs)
	}

	singleLineFields := []struct {
		label string
		val   string
	}{
		{"ID", host.ID},
		{"显示名称", host.Name},
		{"主机名", host.HostName},
		{"中转地址", host.RelayAddr},
		{"AuthToken", host.AuthToken},
		{"协议", host.Protocol},
		{"STUN 服务器", host.StunServer},
		{"xtcp 代理名", host.XtcpProxyName},
		{"stcp 代理名", host.StcpProxyName},
		{"SecretKey", host.SecretKey},
		{"RDP 用户名", host.RdpUsername},
		{"画质预设", host.PreferredPreset},
		{"中转限速", host.StcpLimit},
	}
	for _, f := range singleLineFields {
		if containsControlChar(f.val) {
			return fmt.Errorf("连接信息字段「%s」包含非法换行或控制字符", f.label)
		}
	}

	return validateStrictHostSecurity(host)
}

// Encode encrypts a HostConnectionInfo bundle into a compact single-string share code:
// frdp://v1.<base64url(version || salt(16) || nonce(12) || aes256gcm(zlib(json)))>
func Encode(host schema.HostConnectionInfo, passphrase string) (string, error) {
	if len(strings.TrimSpace(passphrase)) == 0 {
		return "", ErrEmptyPassphrase
	}
	if len(passphrase) > MaxPassphraseLength {
		return "", fmt.Errorf("加密口令长度超过上限 (%d)", MaxPassphraseLength)
	}
	if err := validateHostConnectionInfo(&host); err != nil {
		return "", err
	}

	bundle := schema.ShareBundle{
		Version:   schema.SchemaVersion,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
		Host:      host,
	}
	rawJSON, err := json.Marshal(bundle)
	if err != nil {
		return "", fmt.Errorf("序列化连接信息失败: %w", err)
	}
	defer clear(rawJSON)

	var compressed bytes.Buffer
	zw, err := zlib.NewWriterLevel(&compressed, zlib.BestCompression)
	if err != nil {
		return "", err
	}
	if _, err := zw.Write(rawJSON); err != nil {
		_ = zw.Close()
		return "", err
	}
	if err := zw.Close(); err != nil {
		return "", err
	}

	salt := make([]byte, saltSize)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", fmt.Errorf("生成随机盐失败: %w", err)
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("生成随机 Nonce 失败: %w", err)
	}

	key := argon2.IDKey([]byte(passphrase), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	// Authenticate version + salt as AAD so tampering header bytes always fails GCM verification.
	aad := make([]byte, 1+saltSize)
	aad[0] = wireVersion
	copy(aad[1:], salt)

	ciphertext := gcm.Seal(nil, nonce, compressed.Bytes(), aad)

	packet := make([]byte, 0, 1+saltSize+nonceSize+len(ciphertext))
	packet = append(packet, wireVersion)
	packet = append(packet, salt...)
	packet = append(packet, nonce...)
	packet = append(packet, ciphertext...)

	return CodePrefix + base64.RawURLEncoding.EncodeToString(packet), nil
}

// Decode decrypts and validates a single-string encrypted share code.
func Decode(code string, passphrase string) (schema.ShareBundle, error) {
	var out schema.ShareBundle
	code = strings.TrimSpace(code)
	if !strings.HasPrefix(code, CodePrefix) {
		return out, ErrInvalidFormat
	}
	if len(code) > MaxShareCodeLength {
		return out, fmt.Errorf("连接码长度超过安全上限 (%d 字节)", MaxShareCodeLength)
	}
	if len(strings.TrimSpace(passphrase)) == 0 {
		return out, ErrEmptyPassphrase
	}
	if len(passphrase) > MaxPassphraseLength {
		return out, fmt.Errorf("加密口令长度超过上限 (%d)", MaxPassphraseLength)
	}

	encoded := strings.TrimPrefix(code, CodePrefix)
	packet, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return out, ErrInvalidFormat
	}
	minLen := 1 + saltSize + nonceSize + 16 // version + salt + nonce + GCM tag
	if len(packet) < minLen || packet[0] != wireVersion {
		return out, ErrInvalidFormat
	}

	salt := packet[1 : 1+saltSize]
	nonce := packet[1+saltSize : 1+saltSize+nonceSize]
	ciphertext := packet[1+saltSize+nonceSize:]

	key := argon2.IDKey([]byte(passphrase), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return out, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return out, err
	}

	aad := packet[:1+saltSize]
	plainZlib, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return out, ErrDecryptFailed
	}
	defer clear(plainZlib)

	zr, err := zlib.NewReader(bytes.NewReader(plainZlib))
	if err != nil {
		return out, fmt.Errorf("解压连接信息失败: %w", err)
	}
	defer zr.Close()

	// Guard against zip bombs: a ShareBundle is well under 64 KiB.
	rawJSON, err := io.ReadAll(io.LimitReader(zr, 64*1024))
	if err != nil {
		return out, fmt.Errorf("读取连接信息失败: %w", err)
	}
	defer clear(rawJSON)
	var extra [1]byte
	if n, _ := zr.Read(extra[:]); n > 0 {
		return out, errors.New("连接信息解压后超过 64 KiB 安全上限")
	}

	if err := json.Unmarshal(rawJSON, &out); err != nil {
		return out, fmt.Errorf("解析连接信息 JSON 失败: %w", err)
	}
	if out.Version != schema.SchemaVersion {
		return out, fmt.Errorf("不支持的连接码版本: %d", out.Version)
	}
	if err := validateHostConnectionInfo(&out.Host); err != nil {
		return out, err
	}
	return out, nil
}
