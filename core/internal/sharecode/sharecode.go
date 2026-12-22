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
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/frdp/core/internal/schema"
)

const (
	CodePrefix   = "frdp://v1."
	wireVersion  = byte(1)
	saltSize     = 16
	nonceSize    = 12
	argonTime    = 3
	argonMemory  = 64 * 1024 // 64 MiB
	argonThreads = 4
	argonKeyLen  = 32 // AES-256
)

var (
	ErrInvalidFormat   = errors.New("连接码格式无效，应以 frdp://v1. 开头")
	ErrEmptyPassphrase = errors.New("加密口令不能为空（建议至少 6 位）")
	ErrDecryptFailed   = errors.New("解密失败：口令错误或连接码已被篡改")
)

func validateStrictHostSecurity(host *schema.HostConnectionInfo) error {
	ca := strings.TrimSpace(host.TlsCaCertPem)
	if ca == "" {
		return errors.New("缺少中转服务器 TLS CA 证书（FRDP v2.0+ 不兼容旧版无 CA 连接码，请先同步中转 CA 后重新导出）")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(ca)) {
		return errors.New("中转 TLS CA 证书格式无效（无法解析 PEM）")
	}
	host.TlsCaCertPem = ca + "\n"
	wp := strings.ToLower(strings.TrimSpace(host.WireProtocol))
	if wp != "" && wp != schema.DefaultWireProtocol {
		return fmt.Errorf("不支持的 Wire 协议 %q（FRDP v2.0+ 仅支持 Wire v2）", host.WireProtocol)
	}
	host.WireProtocol = schema.DefaultWireProtocol
	return nil
}

// Encode encrypts a HostConnectionInfo bundle into a compact single-string share code:
// frdp://v1.<base64url(version || salt(16) || nonce(12) || aes256gcm(zlib(json)))>
func Encode(host schema.HostConnectionInfo, passphrase string) (string, error) {
	if len(strings.TrimSpace(passphrase)) == 0 {
		return "", ErrEmptyPassphrase
	}
	if strings.TrimSpace(host.RelayAddr) == "" || host.RelayPort <= 0 {
		return "", errors.New("中转服务器地址或端口无效")
	}
	if strings.TrimSpace(host.AuthToken) == "" || strings.TrimSpace(host.SecretKey) == "" {
		return "", errors.New("缺少必要的认证 Token 或 SecretKey")
	}
	if err := validateStrictHostSecurity(&host); err != nil {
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
	if len(strings.TrimSpace(passphrase)) == 0 {
		return out, ErrEmptyPassphrase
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
	if err := json.Unmarshal(rawJSON, &out); err != nil {
		return out, fmt.Errorf("解析连接信息 JSON 失败: %w", err)
	}
	if out.Version != schema.SchemaVersion {
		return out, fmt.Errorf("不支持的连接码版本: %d", out.Version)
	}
	if err := validateStrictHostSecurity(&out.Host); err != nil {
		return out, err
	}
	return out, nil
}
