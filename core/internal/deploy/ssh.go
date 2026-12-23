package deploy

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/frdp/core/internal/schema"
)

// HostKeyUntrustedError is returned when TrustOnFirstUse is false and no ExpectedFingerprint was given.
type HostKeyUntrustedError struct {
	Host        string `json:"host"`
	KeyType     string `json:"keyType"`
	Fingerprint string `json:"fingerprint"`
}

func (e *HostKeyUntrustedError) Error() string {
	return fmt.Sprintf("首次连接服务器 %s，请核验 SSH 主机公钥指纹 [%s] %s 后确认信任", e.Host, e.KeyType, e.Fingerprint)
}

// HostKeyMismatchError is returned when the server key does not match the pinned ExpectedFingerprint.
type HostKeyMismatchError struct {
	Host     string `json:"host"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
}

func (e *HostKeyMismatchError) Error() string {
	return fmt.Sprintf("SSH 主机公钥指纹不匹配（可能存在中间人风险）：期望 %s，实际 %s", e.Expected, e.Actual)
}

// SSHSession wraps an authenticated SSH client and captured host fingerprint.
type SSHSession struct {
	Client      *ssh.Client
	Fingerprint string

	stopOnce      sync.Once
	keepaliveStop chan struct{}
}

func DialSSH(creds schema.SSHCredentials) (*SSHSession, error) {
	host := strings.TrimSpace(creds.Host)
	if host == "" {
		return nil, errors.New("公网服务器 IP 或域名不能为空")
	}
	port := creds.Port
	if port <= 0 {
		port = schema.DefaultSSHPort
	}
	user := strings.TrimSpace(creds.Username)
	if user == "" {
		user = "root"
	}

	authMethods, err := buildAuthMethods(creds)
	if err != nil {
		return nil, err
	}

	var capturedFP string
	expectedFP := strings.TrimSpace(creds.ExpectedFingerprint)

	hostKeyCallback := func(hostname string, _ net.Addr, key ssh.PublicKey) error {
		fp := ssh.FingerprintSHA256(key)
		capturedFP = fp
		if expectedFP != "" {
			if fp != expectedFP {
				return &HostKeyMismatchError{
					Host:     host,
					Expected: expectedFP,
					Actual:   fp,
				}
			}
			return nil
		}
		if !creds.TrustOnFirstUse {
			return &HostKeyUntrustedError{
				Host:        host,
				KeyType:     key.Type(),
				Fingerprint: fp,
			}
		}
		return nil
	}

	cfg := &ssh.ClientConfig{
		User:              user,
		Auth:              authMethods,
		HostKeyCallback:   hostKeyCallback,
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSA},
		Timeout:           15 * time.Second,
	}

	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	client, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		var untrusted *HostKeyUntrustedError
		if errors.As(err, &untrusted) {
			return nil, untrusted
		}
		var mismatch *HostKeyMismatchError
		if errors.As(err, &mismatch) {
			return nil, mismatch
		}
		return nil, fmt.Errorf("SSH 连接 %s 失败: %w", addr, err)
	}

	sess := &SSHSession{
		Client:        client,
		Fingerprint:   capturedFP,
		keepaliveStop: make(chan struct{}),
	}
	go sess.keepaliveLoop()
	return sess, nil
}

func (s *SSHSession) keepaliveLoop() {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.keepaliveStop:
			return
		case <-ticker.C:
			if s.Client == nil {
				return
			}
			_, _, err := s.Client.SendRequest("keepalive@openssh.com", true, nil)
			if err != nil {
				return
			}
		}
	}
}

func buildAuthMethods(creds schema.SSHCredentials) ([]ssh.AuthMethod, error) {
	authType := strings.ToLower(strings.TrimSpace(creds.AuthType))
	if authType == "" {
		if strings.TrimSpace(creds.PrivateKeyPath) != "" || strings.TrimSpace(creds.PrivateKeyPEM) != "" {
			authType = "key"
		} else {
			authType = "password"
		}
	}

	switch authType {
	case "key":
		var keyBytes []byte
		if strings.TrimSpace(creds.PrivateKeyPEM) != "" {
			keyBytes = []byte(creds.PrivateKeyPEM)
		} else if p := strings.TrimSpace(creds.PrivateKeyPath); p != "" {
			var err error
			keyBytes, err = os.ReadFile(p)
			if err != nil {
				return nil, fmt.Errorf("读取私钥文件失败: %w", err)
			}
		} else {
			return nil, errors.New("请选择 SSH 私钥文件（OpenSSH PEM 格式）")
		}

		if bytes.HasPrefix(bytes.TrimSpace(keyBytes), []byte("PuTTY-User-Key-File-")) {
			return nil, errors.New("检测到 PuTTY (.ppk) 格式私钥；请改选同目录的 OpenSSH (.pem) 私钥文件，或使用 PuTTYgen 导出为 OpenSSH 格式")
		}

		var signer ssh.Signer
		var err error
		if creds.KeyPassphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(keyBytes, []byte(creds.KeyPassphrase))
		} else {
			signer, err = ssh.ParsePrivateKey(keyBytes)
		}
		if err != nil {
			return nil, fmt.Errorf("解析 SSH 私钥失败（若私钥带密码请填写私钥口令）: %w", err)
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil

	case "password":
		if creds.Password == "" {
			return nil, errors.New("SSH 登录密码不能为空")
		}
		pw := creds.Password
		kbRounds := 0
		return []ssh.AuthMethod{
			ssh.Password(pw),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, echos []bool) ([]string, error) {
				if len(questions) == 0 {
					return nil, nil
				}
				kbRounds++
				if kbRounds > 2 {
					return nil, errors.New("SSH 交互认证尝试次数过多，已中止")
				}
				// Only answer a single non-echoed password prompt; never send plaintext password to echoed or 2FA/OTP prompts.
				if len(questions) != 1 || len(echos) != 1 || echos[0] {
					return nil, errors.New("服务器要求非密码类交互认证（如 2FA/OTP 或回显输入），当前仅支持常规密码或 SSH 密钥认证")
				}
				qLower := strings.ToLower(strings.TrimSpace(questions[0]))
				if !strings.Contains(qLower, "password") && !strings.Contains(qLower, "passphrase") && !strings.Contains(questions[0], "密码") {
					return nil, fmt.Errorf("未识别的 SSH 交互提问 (%q)，为避免密码泄露已拒绝自动应答", strings.TrimSpace(questions[0]))
				}
				return []string{pw}, nil
			}),
		}, nil

	default:
		return nil, fmt.Errorf("不支持的 SSH 登录方式: %s", creds.AuthType)
	}
}

func (s *SSHSession) Close() error {
	var err error
	s.stopOnce.Do(func() {
		if s.keepaliveStop != nil {
			close(s.keepaliveStop)
		}
		if s.Client != nil {
			err = s.Client.Close()
		}
	})
	return err
}

// RemoteIPv4 returns the connected SSH peer IPv4 address, or empty if unavailable or IPv6-only.
func (s *SSHSession) RemoteIPv4() string {
	if s == nil || s.Client == nil || s.Client.RemoteAddr() == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(s.Client.RemoteAddr().String())
	if err != nil {
		host = s.Client.RemoteAddr().String()
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	if ip == nil {
		return ""
	}
	v4 := ip.To4()
	if v4 == nil {
		return ""
	}
	return v4.String()
}

// RunScript runs a POSIX shell script cleanly via `sh -s` with a default 90s timeout
// regardless of the remote user's login shell (zsh/bash/dash).
func (s *SSHSession) RunScript(script string) (stdout string, stderr string, err error) {
	return s.RunScriptWithTimeout(script, 90*time.Second)
}

const maxSSHOutputBytes = 4 * 1024 * 1024

type boundedSyncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *boundedSyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rem := maxSSHOutputBytes - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = b.buf.Write(p[:rem])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *boundedSyncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// RunScriptWithTimeout runs a POSIX shell script via `sh -s` and aborts cleanly if timeout elapses.
func (s *SSHSession) RunScriptWithTimeout(script string, timeout time.Duration) (stdout string, stderr string, err error) {
	sess, err := s.Client.NewSession()
	if err != nil {
		return "", "", err
	}
	defer sess.Close()

	// Normalize CRLF -> LF and enforce C locale so localized Linux utilities (ufw, free, df) stay parseable.
	cleanScript := "export LC_ALL=C LANG=C\n" + strings.ReplaceAll(script, "\r\n", "\n")
	sess.Stdin = strings.NewReader(cleanScript)

	var outBuf, errBuf boundedSyncBuffer
	sess.Stdout = &outBuf
	sess.Stderr = &errBuf

	if timeout <= 0 {
		err = sess.Run("sh -s")
		return outBuf.String(), errBuf.String(), err
	}

	done := make(chan error, 1)
	go func() {
		done <- sess.Run("sh -s")
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case err = <-done:
		return outBuf.String(), errBuf.String(), err
	case <-timer.C:
		_ = sess.Signal(ssh.SIGKILL)
		_ = sess.Close()
		select {
		case <-done:
		case <-time.After(1 * time.Second):
		}
		return outBuf.String(), errBuf.String(), fmt.Errorf("远端 SSH 命令执行超时（%s）", timeout)
	}
}

func sftpTempPath(remotePath string) string {
	var rb [8]byte
	if _, err := rand.Read(rb[:]); err != nil {
		return fmt.Sprintf("%s.tmp.%d", remotePath, time.Now().UnixNano())
	}
	return fmt.Sprintf("%s.tmp.%s", remotePath, hex.EncodeToString(rb[:]))
}

func sftpAtomicReplace(sc *sftp.Client, tmpPath, remotePath string) error {
	if err := sc.PosixRename(tmpPath, remotePath); err == nil {
		return nil
	}
	// Fallback for SFTP servers without posix-rename@openssh.com extension.
	_ = sc.Remove(remotePath)
	if err := sc.Rename(tmpPath, remotePath); err != nil {
		return fmt.Errorf("SFTP 原子替换 %s 失败: %w", remotePath, err)
	}
	return nil
}

// UploadFileSFTP uploads a local file atomically via a sibling temp file over SFTP,
// returning its SHA-256 hex digest.
func (s *SSHSession) UploadFileSFTP(localPath, remotePath string, perm os.FileMode, onProgress func(written, total int64)) (string, error) {
	src, err := os.Open(localPath)
	if err != nil {
		return "", fmt.Errorf("打开本地文件 %s 失败: %w", localPath, err)
	}
	defer src.Close()

	info, err := src.Stat()
	if err != nil {
		return "", err
	}
	total := info.Size()

	sc, err := sftp.NewClient(s.Client)
	if err != nil {
		return "", fmt.Errorf("建立 SFTP 会话失败: %w", err)
	}
	defer sc.Close()

	tmpPath := sftpTempPath(remotePath)
	committed := false
	defer func() {
		if !committed {
			_ = sc.Remove(tmpPath)
		}
	}()

	dst, err := sc.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return "", fmt.Errorf("SFTP 创建远端临时文件 %s 失败: %w", tmpPath, err)
	}

	if err := dst.Chmod(perm); err != nil {
		_ = dst.Close()
		return "", fmt.Errorf("SFTP 预设远端文件权限失败: %w", err)
	}

	hasher := sha256.New()
	buf := make([]byte, 64*1024)
	var written int64
	var lastEmit int64

	for {
		n, rerr := src.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if _, werr := dst.Write(chunk); werr != nil {
				_ = dst.Close()
				return "", fmt.Errorf("SFTP 写入远端文件失败: %w", werr)
			}
			_, _ = hasher.Write(chunk)
			written += int64(n)
			if onProgress != nil && (written-lastEmit >= 512*1024 || written == total) {
				onProgress(written, total)
				lastEmit = written
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = dst.Close()
			return "", fmt.Errorf("读取本地文件失败: %w", rerr)
		}
	}

	if err := dst.Chmod(perm); err != nil {
		_ = dst.Close()
		return "", fmt.Errorf("SFTP 设置远端文件权限失败: %w", err)
	}
	if err := dst.Close(); err != nil {
		return "", fmt.Errorf("SFTP 关闭远端临时文件失败: %w", err)
	}
	if err := sftpAtomicReplace(sc, tmpPath, remotePath); err != nil {
		return "", err
	}
	committed = true
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// ReadBytesSFTP reads up to maxBytes from remotePath via SFTP.
func (s *SSHSession) ReadBytesSFTP(remotePath string, maxBytes int64) ([]byte, error) {
	sc, err := sftp.NewClient(s.Client)
	if err != nil {
		return nil, fmt.Errorf("建立 SFTP 会话失败: %w", err)
	}
	defer sc.Close()

	f, err := sc.Open(remotePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	if maxBytes <= 0 {
		maxBytes = 256 * 1024
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

// WriteBytesSFTP writes content atomically to remotePath via a sibling temp file over SFTP,
// enforcing strict permissions BEFORE any bytes are written so secret files are never transiently world-readable.
func (s *SSHSession) WriteBytesSFTP(content []byte, remotePath string, perm os.FileMode) error {
	sc, err := sftp.NewClient(s.Client)
	if err != nil {
		return fmt.Errorf("建立 SFTP 会话失败: %w", err)
	}
	defer sc.Close()

	tmpPath := sftpTempPath(remotePath)
	committed := false
	defer func() {
		if !committed {
			_ = sc.Remove(tmpPath)
		}
	}()

	dst, err := sc.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return fmt.Errorf("SFTP 创建远端临时文件 %s 失败: %w", tmpPath, err)
	}

	if err := dst.Chmod(perm); err != nil {
		_ = dst.Close()
		return fmt.Errorf("SFTP 预设 %s 权限失败: %w", remotePath, err)
	}

	normalized := bytes.ReplaceAll(content, []byte("\r\n"), []byte("\n"))
	if _, err := dst.Write(normalized); err != nil {
		_ = dst.Close()
		return fmt.Errorf("SFTP 写入 %s 失败: %w", remotePath, err)
	}
	if err := dst.Chmod(perm); err != nil {
		_ = dst.Close()
		return fmt.Errorf("SFTP 设置 %s 权限失败: %w", remotePath, err)
	}
	if err := dst.Close(); err != nil {
		return fmt.Errorf("SFTP 关闭 %s 失败: %w", remotePath, err)
	}
	if err := sftpAtomicReplace(sc, tmpPath, remotePath); err != nil {
		return err
	}
	committed = true
	return nil
}
