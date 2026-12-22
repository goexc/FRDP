package tunnel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fatedier/frp/client"
	"github.com/fatedier/frp/pkg/auth"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/proto/wire"
	netpkg "github.com/fatedier/frp/pkg/util/net"
	frpver "github.com/fatedier/frp/pkg/util/version"
	"github.com/fatedier/frp/pkg/util/xlog"
	libnet "github.com/fatedier/golib/net"
	"github.com/fatedier/golib/net/stun"
	fmux "github.com/fatedier/yamux"
	quic "github.com/quic-go/quic-go"
	"github.com/samber/lo"
)

// NormalizeWireProtocol strictly validates FRP WireProtocol v2 (empty defaults to "v2").
// Legacy WireProtocol v1 is rejected in FRDP v2.0+ (requires server frps >= v0.72.0).
func NormalizeWireProtocol(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", wire.ProtocolV2:
		return wire.ProtocolV2, nil
	case wire.ProtocolV1:
		return "", errors.New("FRDP v2.0+ 已停用旧版 FRP Wire v1，强制要求 WireProtocol v2（要求服务端 frps >= v0.72.0）")
	default:
		return "", fmt.Errorf("不支持的 FRP Wire 协议: %q（FRDP v2.0+ 仅支持 Wire v2）", strings.TrimSpace(raw))
	}
}

// ParsePinnedCAPool strictly parses a mandatory PEM-encoded CA certificate into an in-memory x509.CertPool.
// Empty or invalid CA certificates are rejected in FRDP v2.0+ (zero InsecureSkipVerify fallback).
func ParsePinnedCAPool(caCertPEM string) (*x509.CertPool, error) {
	trimmed := strings.TrimSpace(caCertPEM)
	if trimmed == "" {
		return nil, errors.New("缺少中转服务器 TLS CA 证书（FRDP v2.0+ 强制校验中转证书，请重新部署中转或导入最新加密连接码）")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(trimmed)) {
		return nil, errors.New("解析中转 TLS CA 证书失败（无效的 PEM 格式）")
	}
	return pool, nil
}

// BuildClientTLSConfig builds a strict in-memory TLS configuration enforcing TLS >= 1.2
// and mandatory server certificate verification against the relay's pinned ECDSA CA
// (zero temporary files written to disk; InsecureSkipVerify is strictly false).
func BuildClientTLSConfig(serverName string, caCertPEM string, nextProtos []string) (*tls.Config, bool, error) {
	pool, err := ParsePinnedCAPool(caCertPEM)
	if err != nil {
		return nil, false, err
	}
	cfg := &tls.Config{
		RootCAs:            pool,
		ServerName:         strings.TrimSpace(serverName),
		InsecureSkipVerify: false,
		MinVersion:         tls.VersionTLS12,
		NextProtos:         nextProtos,
	}
	return cfg, true, nil
}

// DialResultHook observes control-plane transport dial attempts (QUIC / TCP + TLS) with latency and error.
type DialResultHook func(proto string, ok bool, costMs int64, err error)

// NewFRDPConnectorCreator returns a client.Connector factory that:
// 1. Performs strict pure in-memory TLS CA certificate pinning against caCertPEM;
// 2. Properly enforces DialServerTimeout on QUIC dial via context.WithTimeout (fixing FRP's unbounded QUIC dial).
func NewFRDPConnectorCreator(caCertPEM string) func(context.Context, *v1.ClientCommonConfig) client.Connector {
	return NewFRDPConnectorCreatorWithHook(caCertPEM, nil)
}

// NewFRDPConnectorCreatorWithHook extends NewFRDPConnectorCreator with an optional non-blocking dial telemetry hook.
func NewFRDPConnectorCreatorWithHook(caCertPEM string, onDial DialResultHook) func(context.Context, *v1.ClientCommonConfig) client.Connector {
	trimmedCA := strings.TrimSpace(caCertPEM)
	return func(ctx context.Context, cfg *v1.ClientCommonConfig) client.Connector {
		return &frdpConnector{
			ctx:       ctx,
			cfg:       cfg,
			caCertPEM: trimmedCA,
			onDial:    onDial,
		}
	}
}

type frdpConnector struct {
	ctx       context.Context
	cfg       *v1.ClientCommonConfig
	caCertPEM string
	onDial    DialResultHook

	muxSession *fmux.Session
	quicConn   *quic.Conn
	closeOnce  sync.Once
}

func (c *frdpConnector) Open() error {
	start := time.Now()
	proto := strings.ToLower(strings.TrimSpace(c.cfg.Transport.Protocol))
	if proto == "" {
		proto = "tcp"
	}
	err := c.openInternal()
	if c.onDial != nil {
		c.onDial(proto, err == nil, time.Since(start).Milliseconds(), err)
	}
	return err
}

func (c *frdpConnector) openInternal() error {
	xl := xlog.FromContextSafe(c.ctx)
	sn := c.cfg.Transport.TLS.ServerName
	if sn == "" {
		sn = c.cfg.ServerAddr
	}

	if strings.EqualFold(c.cfg.Transport.Protocol, "quic") {
		tlsConfig, _, err := BuildClientTLSConfig(sn, c.caCertPEM, []string{"frp"})
		if err != nil {
			xl.Warnf("fail to build tls configuration, err: %v", err)
			return err
		}

		dialTimeout := time.Duration(c.cfg.Transport.DialServerTimeout) * time.Second
		if dialTimeout <= 0 {
			dialTimeout = 10 * time.Second
		}
		dialCtx, cancel := context.WithTimeout(c.ctx, dialTimeout)
		defer cancel()

		conn, err := quic.DialAddr(
			dialCtx,
			net.JoinHostPort(c.cfg.ServerAddr, strconv.Itoa(c.cfg.ServerPort)),
			tlsConfig,
			&quic.Config{
				HandshakeIdleTimeout: dialTimeout,
				MaxIdleTimeout:       time.Duration(c.cfg.Transport.QUIC.MaxIdleTimeout) * time.Second,
				MaxIncomingStreams:   int64(c.cfg.Transport.QUIC.MaxIncomingStreams),
				KeepAlivePeriod:      time.Duration(c.cfg.Transport.QUIC.KeepalivePeriod) * time.Second,
			},
		)
		if err != nil {
			return err
		}
		c.quicConn = conn
		return nil
	}

	if !lo.FromPtr(c.cfg.Transport.TCPMux) {
		return nil
	}

	conn, err := c.realConnect()
	if err != nil {
		return err
	}

	fmuxCfg := fmux.DefaultConfig()
	fmuxCfg.KeepAliveInterval = time.Duration(c.cfg.Transport.TCPMuxKeepaliveInterval) * time.Second
	fmuxCfg.LogOutput = xlog.NewTraceWriter(xl)
	fmuxCfg.MaxStreamWindowSize = 6 * 1024 * 1024
	session, err := fmux.Client(conn, fmuxCfg)
	if err != nil {
		_ = conn.Close()
		return err
	}
	c.muxSession = session
	return nil
}

func (c *frdpConnector) Connect() (net.Conn, error) {
	if c.quicConn != nil {
		stream, err := c.quicConn.OpenStreamSync(c.ctx)
		if err != nil {
			return nil, err
		}
		return netpkg.QuicStreamToNetConn(stream, c.quicConn), nil
	}
	if c.muxSession != nil {
		stream, err := c.muxSession.OpenStream()
		if err != nil {
			return nil, err
		}
		return stream, nil
	}
	return c.realConnect()
}

func (c *frdpConnector) realConnect() (net.Conn, error) {
	xl := xlog.FromContextSafe(c.ctx)
	sn := c.cfg.Transport.TLS.ServerName
	if sn == "" {
		sn = c.cfg.ServerAddr
	}
	tlsConfig, _, err := BuildClientTLSConfig(sn, c.caCertPEM, nil)
	if err != nil {
		xl.Warnf("fail to build tls configuration, err: %v", err)
		return nil, err
	}

	proxyType, addr, proxyAuth, err := libnet.ParseProxyURL(c.cfg.Transport.ProxyURL)
	if err != nil {
		xl.Errorf("fail to parse proxy url")
		return nil, err
	}

	dialTimeout := time.Duration(c.cfg.Transport.DialServerTimeout) * time.Second
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}

	dialOptions := []libnet.DialOption{
		libnet.WithAfterHook(libnet.AfterHook{
			Hook: netpkg.DialHookCustomTLSHeadByte(true, lo.FromPtr(c.cfg.Transport.TLS.DisableCustomTLSFirstByte)),
		}),
		libnet.WithTLSConfig(tlsConfig),
		libnet.WithProtocol(c.cfg.Transport.Protocol),
		libnet.WithTimeout(dialTimeout),
		libnet.WithKeepAlive(time.Duration(c.cfg.Transport.DialServerKeepAlive) * time.Second),
		libnet.WithProxy(proxyType, addr),
		libnet.WithProxyAuth(proxyAuth),
	}
	if c.cfg.Transport.ConnectServerLocalIP != "" {
		dialOptions = append(dialOptions, libnet.WithLocalAddr(c.cfg.Transport.ConnectServerLocalIP))
	}
	return libnet.DialContext(
		c.ctx,
		net.JoinHostPort(c.cfg.ServerAddr, strconv.Itoa(c.cfg.ServerPort)),
		dialOptions...,
	)
}

func (c *frdpConnector) Close() error {
	c.closeOnce.Do(func() {
		if c.quicConn != nil {
			_ = c.quicConn.CloseWithError(0, "")
		}
		if c.muxSession != nil {
			_ = c.muxSession.Close()
		}
	})
	return nil
}

// IsAuthOrTLSCertError returns true when an error represents an authentication failure or
// TLS certificate verification failure that MUST NOT be masked by protocol/wire fallback.
func IsAuthOrTLSCertError(err error) bool {
	if err == nil {
		return false
	}
	var x509Unknown x509.UnknownAuthorityError
	var x509Host x509.HostnameError
	var x509Invalid x509.CertificateInvalidError
	if errors.As(err, &x509Unknown) || errors.As(err, &x509Host) || errors.As(err, &x509Invalid) {
		return true
	}
	lower := strings.ToLower(err.Error())
	for _, kw := range []string{
		"token in login doesn't match",
		"authorization failed",
		"authentication failed",
		"invalid token",
		"x509:",
		"certificate signed by unknown authority",
		"certificate is valid for",
		"certificate has expired",
		"bad certificate",
		"unknown authority",
		"tls ca",
		"已停用旧版 frp wire v1",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

// IsQuicTransportFallbackEligible reports whether a QUIC control-plane failure should trigger
// Plan A transparent runtime fallback to TCP + TLS.
func IsQuicTransportFallbackEligible(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || IsAuthOrTLSCertError(err) {
		return false
	}
	return true
}

func doStunBindingWithRetry(
	conn *net.UDPConn,
	stClient *stun.Client,
	target *net.UDPAddr,
	totalTimeout time.Duration,
	maxAttempts int,
) (stun.BindingResponse, error) {
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	if totalTimeout <= 0 {
		totalTimeout = 1200 * time.Millisecond
	}
	tx, err := stun.NewBindingTransaction(target)
	if err != nil {
		return stun.BindingResponse{}, err
	}

	overallDeadline := time.Now().Add(totalTimeout)
	perAttempt := totalTimeout / time.Duration(maxAttempts)
	if perAttempt < 350*time.Millisecond {
		perAttempt = 350 * time.Millisecond
	}

	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		remaining := time.Until(overallDeadline)
		if remaining <= 0 {
			break
		}
		stepTimeout := perAttempt
		if attempt == maxAttempts-1 || stepTimeout > remaining {
			stepTimeout = remaining
		}
		_ = conn.SetReadDeadline(time.Now().Add(stepTimeout))
		resp, err := stClient.Do(tx)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			return stun.BindingResponse{}, err
		}
	}
	if lastErr == nil {
		lastErr = context.DeadlineExceeded
	}
	return stun.BindingResponse{}, lastErr
}

// ClassifyDialError maps a transport/login error into a compact diagnostic category.
func ClassifyDialError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	if IsAuthOrTLSCertError(err) {
		lower := strings.ToLower(err.Error())
		if strings.Contains(lower, "token") || strings.Contains(lower, "auth") {
			return "auth"
		}
		return "tls_cert"
	}
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return "timeout"
	}
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline exceeded"):
		return "timeout"
	case strings.Contains(lower, "connection refused") || strings.Contains(lower, "actively refused"):
		return "conn_refused"
	case strings.Contains(lower, "network is unreachable") || strings.Contains(lower, "no route") || strings.Contains(lower, "no such host"):
		return "network_unreachable"
	case strings.Contains(lower, "eof") || strings.Contains(lower, "reset by peer") || strings.Contains(lower, "forcibly closed"):
		return "eof"
	default:
		return "other"
	}
}

// StunProbeDetail captures structured two-step RFC 5780 STUN reachability & timing telemetry.
type StunProbeDetail struct {
	Server     string
	Reachable  bool
	Step1OK    bool
	Step1Ms    int64
	Step2OK    bool
	Step2Ms    int64
	TotalMs    int64
	MappedAddr string
	OtherAddr  string
	Error      string
}

// CheckStunDetailed tests whether stunServer responds to a two-step RFC 5780 STUN Binding
// request within timeout (with 2-attempt UDP retransmission per step) and returns full timing & error diagnostics.
func CheckStunDetailed(stunServer string, timeout time.Duration) (detail StunProbeDetail) {
	target := strings.TrimSpace(stunServer)
	detail = StunProbeDetail{Server: target}
	if target == "" {
		detail.Error = "empty stun server"
		return detail
	}
	if timeout <= 0 {
		timeout = 1400 * time.Millisecond
	}
	totalStart := time.Now()
	defer func() { detail.TotalMs = time.Since(totalStart).Milliseconds() }()

	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		detail.Error = "listen udp: " + err.Error()
		return detail
	}
	defer conn.Close()

	stClient, err := stun.NewClient(conn)
	if err != nil {
		detail.Error = "init stun client: " + err.Error()
		return detail
	}
	primaryAddr, err := net.ResolveUDPAddr("udp4", target)
	if err != nil {
		detail.Error = "resolve primary: " + err.Error()
		return detail
	}

	s1Start := time.Now()
	resp1, err := doStunBindingWithRetry(conn, stClient, primaryAddr, timeout, 2)
	detail.Step1Ms = time.Since(s1Start).Milliseconds()
	if err != nil {
		detail.Error = "step1: " + err.Error()
		return detail
	}
	if resp1.MappedAddr == nil {
		detail.Error = "step1: missing MAPPED-ADDRESS"
		return detail
	}
	detail.MappedAddr = resp1.MappedAddr.String()
	if resp1.OtherAddr == nil {
		detail.Error = "step1: missing OTHER-ADDRESS"
		return detail
	}
	detail.Step1OK = true
	detail.OtherAddr = resp1.OtherAddr.String()

	s2Start := time.Now()
	resp2, err := doStunBindingWithRetry(conn, stClient, resp1.OtherAddr, timeout, 2)
	detail.Step2Ms = time.Since(s2Start).Milliseconds()
	if err != nil {
		detail.Error = "step2: " + err.Error()
		return detail
	}
	if resp2.MappedAddr == nil {
		detail.Error = "step2: missing MAPPED-ADDRESS"
		return detail
	}
	detail.Step2OK = true
	detail.Reachable = true
	return detail
}

// QuickCheckStunReachable tests whether stunServer responds to a two-step RFC 5780 STUN Binding
// request within timeout (with 2-attempt UDP retransmission per step to absorb transient packet loss
// and warm up Clash TUN / router UDP mappings).
func QuickCheckStunReachable(stunServer string, timeout time.Duration) bool {
	return CheckStunDetailed(stunServer, timeout).Reachable
}

// ResolveEffectiveStunServerDetailed verifies configuredStun (and fallbackStun if needed) and returns
// detailed step timings and error diagnostics for telemetry.
func ResolveEffectiveStunServerDetailed(configuredStun, defaultStun string) (effective string, fellBack bool, primaryDetail StunProbeDetail, fallbackDetail *StunProbeDetail) {
	cfg := strings.TrimSpace(configuredStun)
	def := strings.TrimSpace(defaultStun)
	if cfg == "" {
		cfg = def
	}
	if cfg == "" {
		return "", false, StunProbeDetail{Error: "empty stun server"}, nil
	}
	// Never add extra delay or override when using loopback (unit/E2E tests).
	if host, _, err := net.SplitHostPort(cfg); err == nil && IsLoopbackIP(host) {
		return cfg, false, StunProbeDetail{Server: cfg, Error: "loopback_skipped"}, nil
	}
	primaryDetail = CheckStunDetailed(cfg, 1400*time.Millisecond)
	if primaryDetail.Reachable || strings.EqualFold(cfg, def) || def == "" {
		return cfg, false, primaryDetail, nil
	}
	fb := CheckStunDetailed(def, 1400*time.Millisecond)
	fallbackDetail = &fb
	if fb.Reachable {
		return def, true, primaryDetail, fallbackDetail
	}
	return cfg, false, primaryDetail, fallbackDetail
}

// ResolveEffectiveStunServerWithStatus verifies and warms up the configured STUN server with
// fast UDP retries; if a custom/self-hosted STUN is unreachable while fallbackStun is reachable,
// transparently falls back for the current session (Plan A style). Also reports whether the
// resulting STUN server responded healthy (used to distinguish transient single-packet drops
// from networks where UDP STUN is completely blocked).
func ResolveEffectiveStunServerWithStatus(configuredStun, defaultStun string) (effective string, fellBack bool, reachable bool) {
	effective, fellBack, primaryDetail, fallbackDetail := ResolveEffectiveStunServerDetailed(configuredStun, defaultStun)
	if fellBack && fallbackDetail != nil {
		return effective, true, fallbackDetail.Reachable
	}
	return effective, false, primaryDetail.Reachable
}

// ResolveEffectiveStunServer verifies a custom/self-hosted STUN server quickly; if unreachable
// while fallbackStun is reachable, transparently falls back for the current session (Plan A style).
func ResolveEffectiveStunServer(configuredStun, defaultStun string) (effective string, fellBack bool) {
	effective, fellBack, _ = ResolveEffectiveStunServerWithStatus(configuredStun, defaultStun)
	return effective, fellBack
}

// ProbeFRPHandshake executes a strict, race-free FRP TLS (pinned CA) + WireProtocol v2 + Token Login handshake
// without touching FRP's global logger, enabling safe parallel TCP/QUIC/STUN probing.
func ProbeFRPHandshake(
	ctx context.Context,
	addr string,
	port int,
	token string,
	proto string,
	preferredWireProto string,
	caCertPEM string,
	timeout time.Duration,
) (ok bool, latencyMs int64, negotiatedWire string, tlsVerified bool, errMsg string) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if _, err := ParsePinnedCAPool(caCertPEM); err != nil {
		return false, 0, "", false, err.Error()
	}
	wireProto, err := NormalizeWireProtocol(preferredWireProto)
	if err != nil {
		return false, 0, "", true, err.Error()
	}

	attemptOK, lat, err := probeSingleFRPHandshake(ctx, addr, port, token, proto, wireProto, caCertPEM, timeout)
	if attemptOK {
		return true, lat, wireProto, true, ""
	}
	if err == nil {
		return false, lat, "", true, "握手失败"
	}
	var netErr net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
		return false, lat, "", true, "连接超时（云安全组或网络可能拦截了该端口）"
	}
	return false, lat, "", true, err.Error()
}

func probeSingleFRPHandshake(
	parentCtx context.Context,
	addr string,
	port int,
	token string,
	proto string,
	wireProto string,
	caCertPEM string,
	timeout time.Duration,
) (bool, int64, error) {
	tlsEnable := true
	timeoutSec := int64(timeout.Seconds())
	if timeoutSec < 1 {
		timeoutSec = 1
	}
	common := &v1.ClientCommonConfig{
		ServerAddr: addr,
		ServerPort: port,
		Auth: v1.AuthClientConfig{
			Method: v1.AuthMethodToken,
			Token:  token,
		},
		Transport: v1.ClientTransportConfig{
			Protocol:          proto,
			WireProtocol:      wireProto,
			DialServerTimeout: timeoutSec,
			TLS: v1.TLSClientConfig{
				Enable: &tlsEnable,
			},
		},
	}
	if err := common.Complete(); err != nil {
		return false, 0, err
	}
	authRuntime, err := auth.BuildClientAuth(&common.Auth)
	if err != nil {
		return false, 0, err
	}

	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()
	ctx = xlog.NewContext(ctx, xlog.New())

	start := time.Now()
	connector := NewFRDPConnectorCreator(caCertPEM)(ctx, common)
	if err := connector.Open(); err != nil {
		return false, time.Since(start).Milliseconds(), err
	}
	defer connector.Close()

	conn, err := connector.Connect()
	if err != nil {
		return false, time.Since(start).Milliseconds(), err
	}
	defer conn.Close()

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(timeout)
	}
	_ = conn.SetDeadline(deadline)

	loginMsg := &msg.Login{
		Arch:      runtime.GOARCH,
		Os:        runtime.GOOS,
		Hostname:  "frdp-probe",
		PoolCount: 1,
		Version:   frpver.Full(),
		Timestamp: time.Now().Unix(),
	}
	if err := authRuntime.Setter.SetLogin(loginMsg); err != nil {
		return false, time.Since(start).Milliseconds(), err
	}

	if err := wire.WriteMagic(conn); err != nil {
		return false, time.Since(start).Milliseconds(), err
	}
	wireConn := wire.NewConn(conn)
	rw := msg.NewV2ReadWriterWithConn(wireConn)
	clientHello, err := wire.NewClientHello(wire.BootstrapInfo{
		Transport: proto,
		TLS:       true,
		TCPMux:    lo.FromPtr(common.Transport.TCPMux),
	})
	if err != nil {
		return false, time.Since(start).Milliseconds(), err
	}
	frame, err := wire.NewJSONFrame(wire.FrameTypeClientHello, clientHello)
	if err != nil {
		return false, time.Since(start).Milliseconds(), err
	}
	if err := wireConn.WriteFrame(frame); err != nil {
		return false, time.Since(start).Milliseconds(), err
	}

	if err := rw.WriteMsg(loginMsg); err != nil {
		return false, time.Since(start).Milliseconds(), err
	}

	serverHelloFrame, err := wireConn.ReadFrame()
	if err != nil {
		return false, time.Since(start).Milliseconds(), err
	}
	if serverHelloFrame.Type != wire.FrameTypeServerHello {
		return false, time.Since(start).Milliseconds(), fmt.Errorf("unexpected frame type %d (服务端 frps 需 >= v0.72.0 并支持 Wire v2)", serverHelloFrame.Type)
	}
	var serverHello wire.ServerHello
	if err := wireConn.UnmarshalFrame(serverHelloFrame, &serverHello); err != nil {
		return false, time.Since(start).Milliseconds(), err
	}
	if serverHello.Error != "" {
		return false, time.Since(start).Milliseconds(), errors.New(serverHello.Error)
	}

	var resp msg.LoginResp
	if err := rw.ReadMsgInto(&resp); err != nil {
		return false, time.Since(start).Milliseconds(), err
	}
	elapsed := time.Since(start).Milliseconds()
	if resp.Error != "" {
		return false, elapsed, errors.New(resp.Error)
	}
	return true, elapsed, nil
}
