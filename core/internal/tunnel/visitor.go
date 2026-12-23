package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fatedier/frp/client"
	"github.com/fatedier/frp/pkg/config"
	"github.com/fatedier/frp/pkg/config/source"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/config/v1/validation"
	"github.com/fatedier/frp/pkg/policy/security"

	"github.com/frdp/core/internal/schema"
	"github.com/frdp/core/internal/telemetry"
)

const (
	visitorQuicDialTimeoutSec      = 5
	visitorTcpDialTimeoutSec       = 10
	visitorQuicReconnectSwitchWait = 18 * time.Second
	visitorXtcpMinRetryInterval    = 30
	visitorXtcpMaxRetriesAnHour    = 30
)

// IsLoopbackIP checks whether addr is a valid loopback IP address (127.0.0.0/8 or ::1).
func IsLoopbackIP(addr string) bool {
	ip := net.ParseIP(strings.TrimSpace(addr))
	return ip != nil && ip.IsLoopback()
}

// PickFreeLoopbackPort finds an available TCP port on 127.0.0.1.
func PickFreeLoopbackPort() (int, error) {
	return PickFreeLoopbackPortOn("127.0.0.1")
}

// PickFreeLoopbackPortOn finds an available TCP port on the given loopback IP.
func PickFreeLoopbackPortOn(bindAddr string) (int, error) {
	if !IsLoopbackIP(bindAddr) {
		bindAddr = "127.0.0.1"
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(bindAddr, "0"))
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

// ResolveLoopbackBindPort tries preferredPort on bindAddr first for stable RDP identity
// (preserving Windows Credential Manager & LocalDevices consent), falling back to an ephemeral port if busy.
func ResolveLoopbackBindPort(bindAddr string, preferredPort int) (int, error) {
	if !IsLoopbackIP(bindAddr) {
		bindAddr = "127.0.0.1"
	}
	if preferredPort > 0 && preferredPort <= 65535 {
		ln, err := net.Listen("tcp", net.JoinHostPort(bindAddr, strconv.Itoa(preferredPort)))
		if err == nil {
			_ = ln.Close()
			return preferredPort, nil
		}
	}
	return PickFreeLoopbackPortOn(bindAddr)
}

// BuildVisitorFRPConfigs constructs strictly in-memory FRP v0.72.0 visitor configs:
// an internal stcp fallback visitor (bindPort = -1) plus an xtcp entry visitor with fallbackTo.
func BuildVisitorFRPConfigs(req schema.VisitorRequest, bindAddr string, bindPort int) (*v1.ClientCommonConfig, []v1.VisitorConfigurer, error) {
	return buildVisitorFRPConfigsWithTransport(req, bindAddr, bindPort, req.Host.Protocol, req.Host.WireProtocol, req.Host.StunServer, 0)
}

func buildVisitorFRPConfigsWithTransport(
	req schema.VisitorRequest,
	bindAddr string,
	bindPort int,
	overrideProto string,
	overrideWireProto string,
	overrideStun string,
	dialTimeoutSec int64,
) (*v1.ClientCommonConfig, []v1.VisitorConfigurer, error) {
	return buildVisitorFRPConfigsWithOptions(req, bindAddr, bindPort, overrideProto, overrideWireProto, overrideStun, dialTimeoutSec, visitorXtcpMinRetryInterval)
}

func buildVisitorFRPConfigsWithOptions(
	req schema.VisitorRequest,
	bindAddr string,
	bindPort int,
	overrideProto string,
	overrideWireProto string,
	overrideStun string,
	dialTimeoutSec int64,
	xtcpMinRetryInterval int,
) (*v1.ClientCommonConfig, []v1.VisitorConfigurer, error) {
	if xtcpMinRetryInterval <= 0 {
		xtcpMinRetryInterval = visitorXtcpMinRetryInterval
	}
	h := req.Host
	if strings.TrimSpace(h.RelayAddr) == "" || h.RelayPort <= 0 {
		return nil, nil, fmt.Errorf("无效的中转服务器地址或端口")
	}
	if strings.TrimSpace(h.AuthToken) == "" || strings.TrimSpace(h.SecretKey) == "" {
		return nil, nil, fmt.Errorf("缺少必要的 AuthToken 或 SecretKey")
	}
	if strings.TrimSpace(h.XtcpProxyName) == "" || strings.TrimSpace(h.StcpProxyName) == "" {
		return nil, nil, fmt.Errorf("缺少远端 xtcp/stcp 代理名称")
	}
	if _, err := ParsePinnedCAPool(h.TlsCaCertPem); err != nil {
		return nil, nil, err
	}

	proto := strings.ToLower(strings.TrimSpace(overrideProto))
	if proto != "quic" && proto != "tcp" {
		proto = schema.DefaultProtocol
	}
	wireProto, err := NormalizeWireProtocol(overrideWireProto)
	if err != nil {
		return nil, nil, err
	}
	stun := strings.TrimSpace(overrideStun)
	if stun == "" {
		stun = schema.DefaultStunServer
	}
	fallbackMs := h.FallbackTimeoutMs
	if fallbackMs <= 0 {
		fallbackMs = schema.DefaultFallbackMs
	}
	if dialTimeoutSec <= 0 {
		if proto == "quic" {
			dialTimeoutSec = visitorQuicDialTimeoutSec
		} else {
			dialTimeoutSec = visitorTcpDialTimeoutSec
		}
	}

	common := &v1.ClientCommonConfig{
		ServerAddr:        h.RelayAddr,
		ServerPort:        h.RelayPort,
		NatHoleSTUNServer: stun,
		LoginFailExit:     boolPtr(true),
		Auth: v1.AuthClientConfig{
			Method: v1.AuthMethodToken,
			Token:  h.AuthToken,
		},
		Transport: v1.ClientTransportConfig{
			Protocol:          proto,
			WireProtocol:      wireProto,
			DialServerTimeout: dialTimeoutSec,
			TLS: v1.TLSClientConfig{
				Enable: boolPtr(true),
			},
		},
		Log: v1.LogConfig{
			To:                "console",
			Level:             "debug",
			DisablePrintColor: true,
		},
	}
	if err := common.Complete(); err != nil {
		return nil, nil, fmt.Errorf("初始化访客公共配置失败: %w", err)
	}
	// Never inherit ambient HTTP_PROXY/HTTPS_PROXY into TCP+TLS fallback control links.
	common.Transport.ProxyURL = ""

	var visitors []v1.VisitorConfigurer
	if req.ForceRelayOnly {
		stcpVisitor := &v1.STCPVisitorConfig{
			VisitorBaseConfig: v1.VisitorBaseConfig{
				Name:       h.StcpProxyName + "-visitor",
				Type:       string(v1.VisitorTypeSTCP),
				ServerName: h.StcpProxyName,
				SecretKey:  h.SecretKey,
				BindAddr:   bindAddr,
				BindPort:   bindPort,
				Transport: v1.VisitorTransport{
					UseEncryption:  true,
					UseCompression: false,
				},
			},
		}
		visitors = []v1.VisitorConfigurer{stcpVisitor}
	} else {
		stcpFallbackName := h.StcpProxyName + "-visitor"
		stcpVisitor := &v1.STCPVisitorConfig{
			VisitorBaseConfig: v1.VisitorBaseConfig{
				Name:       stcpFallbackName,
				Type:       string(v1.VisitorTypeSTCP),
				ServerName: h.StcpProxyName,
				SecretKey:  h.SecretKey,
				BindAddr:   bindAddr,
				BindPort:   -1,
				Transport: v1.VisitorTransport{
					UseEncryption:  true,
					UseCompression: false,
				},
			},
		}
		xtcpVisitor := &v1.XTCPVisitorConfig{
			VisitorBaseConfig: v1.VisitorBaseConfig{
				Name:       h.XtcpProxyName + "-visitor",
				Type:       string(v1.VisitorTypeXTCP),
				ServerName: h.XtcpProxyName,
				SecretKey:  h.SecretKey,
				BindAddr:   bindAddr,
				BindPort:   bindPort,
				Transport: v1.VisitorTransport{
					UseEncryption:  true,
					UseCompression: false,
				},
			},
			Protocol:          "quic",
			KeepTunnelOpen:    h.KeepTunnelOpen,
			MinRetryInterval:  xtcpMinRetryInterval,
			MaxRetriesAnHour:  visitorXtcpMaxRetriesAnHour,
			FallbackTo:        stcpFallbackName,
			FallbackTimeoutMs: fallbackMs,
		}
		visitors = []v1.VisitorConfigurer{stcpVisitor, xtcpVisitor}
	}

	visitors = config.CompleteVisitorConfigurers(visitors)
	unsafeFeatures := security.NewUnsafeFeatures(nil)
	if _, err := validation.ValidateAllClientConfig(common, nil, visitors, unsafeFeatures); err != nil {
		return nil, nil, fmt.Errorf("校验访客配置失败: %w", err)
	}
	return common, visitors, nil
}

// RunVisitor starts an on-demand FRP visitor tunnel bound strictly to loopback.
// Implements Plan A runtime control-plane QUIC -> TCP fallback (without mutating persisted configs),
// mandatory WireProtocol v2, strict in-memory TLS CA pinning, and automatic loopback port bind retry.
func RunVisitor(ctx context.Context, req schema.VisitorRequest, emitter *schema.EventEmitter) error {
	return RunVisitorWithTelemetry(ctx, req, emitter, nil)
}

// RunVisitorWithTelemetry runs the visitor tunnel while emitting structured protocol-switching events to rec.
func RunVisitorWithTelemetry(ctx context.Context, req schema.VisitorRequest, emitter *schema.EventEmitter, rec *telemetry.Recorder) error {
	debug.SetMemoryLimit(128 * 1024 * 1024)
	sessionStart := time.Now()

	if emitter != nil {
		emitter.AddSecret(req.Host.AuthToken)
		emitter.AddSecret(req.Host.SecretKey)
	}
	if rec != nil {
		rec.AddSecret(req.Host.AuthToken)
		rec.AddSecret(req.Host.SecretKey)
		if strings.TrimSpace(req.SessionID) != "" {
			rec.SetSessionID(req.SessionID)
		}
	}

	bindAddr := strings.TrimSpace(req.LocalBindAddr)
	if !IsLoopbackIP(bindAddr) {
		bindAddr = "127.0.0.1"
	}
	desiredPort := req.LocalBindPort

	proto := strings.ToLower(strings.TrimSpace(req.Host.Protocol))
	if proto != "quic" && proto != "tcp" {
		proto = schema.DefaultProtocol
	}
	wireProto, err := NormalizeWireProtocol(req.Host.WireProtocol)
	if err != nil {
		return err
	}
	const tlsVerified = true
	if _, err := ParsePinnedCAPool(req.Host.TlsCaCertPem); err != nil {
		return err
	}

	if rec != nil {
		fallbackMs := req.Host.FallbackTimeoutMs
		if fallbackMs <= 0 {
			fallbackMs = schema.DefaultFallbackMs
		}
		rec.Record(telemetry.Event{
			Event: "env_context",
			Proto: proto,
			Fields: map[string]any{
				"targetHostId":      req.Host.ID,
				"xtcpProxy":         req.Host.XtcpProxyName,
				"preferredProto":    proto,
				"forceRelay":        req.ForceRelayOnly,
				"keepTunnelOpen":    req.Host.KeepTunnelOpen,
				"fallbackTimeoutMs": fallbackMs,
				"rdpPreset":         req.RdpPreset,
				"tunDetected":       req.TunDetected,
				"telemetryUpload":   req.TelemetryEnabled && req.TelemetryPort > 0,
			},
		})
	}

	effectiveStun := strings.TrimSpace(req.Host.StunServer)
	if effectiveStun == "" {
		effectiveStun = schema.DefaultStunServer
	}
	stunReachable := false
	if !req.ForceRelayOnly {
		resolvedStun, stunFellBack, primaryDetail, fallbackDetail := ResolveEffectiveStunServerDetailedContext(ctx, effectiveStun, schema.DefaultStunServer)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if stunFellBack && fallbackDetail != nil {
			stunReachable = fallbackDetail.Reachable
		} else {
			stunReachable = primaryDetail.Reachable
		}
		if rec != nil {
			fields := map[string]any{
				"configured": effectiveStun,
				"effective":  resolvedStun,
				"fellBack":   stunFellBack,
				"step1Ok":    primaryDetail.Step1OK,
				"step1Ms":    primaryDetail.Step1Ms,
				"step2Ok":    primaryDetail.Step2OK,
				"step2Ms":    primaryDetail.Step2Ms,
			}
			if fallbackDetail != nil {
				fields["fallbackStep1Ok"] = fallbackDetail.Step1OK
				fields["fallbackStep2Ok"] = fallbackDetail.Step2OK
				fields["fallbackTotalMs"] = fallbackDetail.TotalMs
				if fallbackDetail.Error != "" {
					fields["fallbackError"] = fallbackDetail.Error
				}
			}
			lvl := "info"
			if stunFellBack || !stunReachable {
				lvl = "warn"
			}
			rec.Record(telemetry.Event{
				Event:  "stun_probe",
				Level:  lvl,
				OK:     telemetry.BoolPtr(stunReachable),
				CostMs: primaryDetail.TotalMs,
				Error:  primaryDetail.Error,
				Fields: fields,
			})
		}
		if stunFellBack && emitter != nil {
			emitter.Log("warn", fmt.Sprintf("自建 STUN (%s) 探测不可达，本次会话已自动回退至公共 STUN (%s) 以保障 P2P 打洞。", effectiveStun, resolvedStun))
		}
		effectiveStun = resolvedStun
	}

	defer func() {
		if rec != nil {
			rec.Record(telemetry.Event{
				Event:  "session_end",
				Proto:  proto,
				CostMs: time.Since(sessionStart).Milliseconds(),
			})
		}
	}()

	portRetryUsed := false
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		bindPort, err := ResolveLoopbackBindPort(bindAddr, desiredPort)
		if err != nil {
			return fmt.Errorf("分配本地回环端口失败: %w", err)
		}

		dialTimeout := int64(visitorTcpDialTimeoutSec)
		if proto == "quic" {
			dialTimeout = visitorQuicDialTimeoutSec
		}

		common, visitors, err := buildVisitorFRPConfigsWithTransport(req, bindAddr, bindPort, proto, wireProto, effectiveStun, dialTimeout)
		if err != nil {
			return err
		}

		localAddr := net.JoinHostPort(bindAddr, strconv.Itoa(bindPort))
		hook := NewLogHook(emitter, localAddr)
		hook.SetVisitorMode(true)
		hook.SetExpectedVisitors(len(visitors))
		hook.SetTransportInfo(proto, wireProto, tlsVerified)
		hook.SetTelemetry(rec)

		attemptCtx, attemptCancel := context.WithCancel(ctx)
		var (
			reasonMu          sync.Mutex
			bindErrMsg        string
			midSessionSwitch  bool
			stunFastRetryUsed bool
			onlineSince       time.Time
			offlineTimer      *time.Timer
			reloadWg          sync.WaitGroup
		)
		stopOfflineTimer := func() {
			reasonMu.Lock()
			if offlineTimer != nil {
				offlineTimer.Stop()
				offlineTimer = nil
			}
			reasonMu.Unlock()
		}

		hook.SetOnStartError(func(errMsg string) {
			reasonMu.Lock()
			if bindErrMsg == "" {
				bindErrMsg = errMsg
			}
			reasonMu.Unlock()
			attemptCancel()
		})

		// If a live QUIC control session drops mid-session and cannot recover within 18s,
		// transparently fall back to TCP + TLS (Plan A) instead of hanging forever on blocked UDP.
		if proto == "quic" {
			hook.SetOnTunnelState(func(online bool, _ string) {
				reasonMu.Lock()
				defer reasonMu.Unlock()
				if online {
					if onlineSince.IsZero() {
						onlineSince = time.Now()
					}
					if offlineTimer != nil {
						offlineTimer.Stop()
						offlineTimer = nil
					}
					return
				}
				if offlineTimer == nil && !midSessionSwitch {
					offlineTimer = time.AfterFunc(visitorQuicReconnectSwitchWait, func() {
						reasonMu.Lock()
						midSessionSwitch = true
						reasonMu.Unlock()
						attemptCancel()
					})
				}
			})
		}

		hook.Install()
		if emitter != nil {
			emitter.StateWithTransport(
				"connecting",
				"dial_relay",
				localAddr,
				"",
				"",
				proto,
				wireProto,
				tlsVerified,
				fmt.Sprintf("正在建立中转信令连接（%s / Wire %s / TLS CA 强校验）...", strings.ToUpper(proto), wireProto),
			)
		}

		cfgSource := source.NewConfigSource()
		if err := cfgSource.ReplaceAll(nil, visitors); err != nil {
			stopOfflineTimer()
			hook.Close()
			attemptCancel()
			return err
		}
		aggregator := source.NewAggregator(cfgSource)

		var dialHook DialResultHook
		if rec != nil {
			dialHook = func(dialProto string, ok bool, costMs int64, derr error) {
				ev := telemetry.Event{
					Event:  "ctrl_dial",
					Proto:  dialProto,
					Stage:  "connector_open",
					OK:     telemetry.BoolPtr(ok),
					CostMs: costMs,
				}
				if derr != nil {
					ev.Level = "warn"
					ev.Reason = ClassifyDialError(derr)
					ev.Error = derr.Error()
				}
				rec.Record(ev)
			}
		}

		svr, err := client.NewService(client.ServiceOptions{
			Common:                 common,
			ConfigSourceAggregator: aggregator,
			UnsafeFeatures:         security.NewUnsafeFeatures(nil),
			ConnectorCreator:       NewFRDPConnectorCreatorWithHook(req.Host.TlsCaCertPem, dialHook),
		})
		if err != nil {
			stopOfflineTimer()
			hook.Close()
			attemptCancel()
			return err
		}

		// When STUN was already verified healthy at startup, a first-round nathole prepare STUN timeout
		// (before any RDP client connects) is typically transient single-packet UDP loss (e.g. Clash TUN cold path).
		// Reload only the xtcp visitor once with a distinct MinRetryInterval so FRP immediately restarts
		// makeNatHole() instead of sleeping through its hardcoded 10s cooldown.
		var closingService bool
		svcCtx, svcCancel := context.WithCancel(context.Background())
		if !req.ForceRelayOnly && req.Host.KeepTunnelOpen && stunReachable {
			curBindPort := bindPort
			curProto := proto
			curDialTimeout := dialTimeout
			hook.SetOnStunPrepareTimeout(func() bool {
				reasonMu.Lock()
				if stunFastRetryUsed || closingService || attemptCtx.Err() != nil {
					reasonMu.Unlock()
					return false
				}
				stunFastRetryUsed = true
				reloadWg.Add(1)
				reasonMu.Unlock()

				_, retryVisitors, buildErr := buildVisitorFRPConfigsWithOptions(
					req, bindAddr, curBindPort, curProto, wireProto, effectiveStun, curDialTimeout, visitorXtcpMinRetryInterval+1,
				)
				if buildErr != nil {
					reloadWg.Done()
					return false
				}

				go func() {
					defer reloadWg.Done()
					if attemptCtx.Err() != nil {
						return
					}
					uerr := svr.UpdateAllConfigurer(nil, retryVisitors)
					if rec != nil {
						ev := telemetry.Event{
							Event: "p2p_attempt",
							Stage: "stun_fast_retry",
							OK:    telemetry.BoolPtr(uerr == nil),
						}
						if uerr != nil {
							ev.Level = "warn"
							ev.Error = uerr.Error()
						}
						rec.Record(ev)
					}
					if uerr != nil && emitter != nil {
						emitter.Log("warn", fmt.Sprintf("快速重载 xtcp 访客以跳过冷却期失败: %v", uerr))
					}
				}()
				return true
			})
		}

		closeDone := make(chan struct{})
		go func() {
			defer close(closeDone)
			<-attemptCtx.Done()
			reasonMu.Lock()
			closingService = true
			reasonMu.Unlock()
			// Wait for any in-flight UpdateAllConfigurer reload BEFORE stopping svr.Run(svcCtx)
			// so a reloaded visitor cannot leak a loopback listener after teardown.
			reloadWg.Wait()
			if ctx.Err() != nil {
				hook.Close()
			}
			svcCancel()
			svr.Close()
		}()

		runErr := svr.Run(svcCtx)
		attemptCancel()
		<-closeDone
		svcCancel()
		stopOfflineTimer()
		hook.Close()

		if ctx.Err() != nil {
			return ctx.Err()
		}

		reasonMu.Lock()
		gotBindErr := bindErrMsg
		gotMidSwitch := midSessionSwitch
		wasOnlineSince := onlineSince
		reasonMu.Unlock()

		if gotBindErr != "" {
			if !portRetryUsed && desiredPort > 0 {
				portRetryUsed = true
				desiredPort = 0
				if emitter != nil {
					emitter.Log("warn", fmt.Sprintf("首选本地回环端口 %s 绑定失败 (%s)，正在自动切换至空闲回环端口重试...", localAddr, gotBindErr))
				}
				continue
			}
			return fmt.Errorf("本地回环监听启动失败 (%s): %s", localAddr, gotBindErr)
		}

		if gotMidSwitch && proto == "quic" {
			var prevOnlineSec int64
			if !wasOnlineSince.IsZero() {
				prevOnlineSec = int64(time.Since(wasOnlineSince).Seconds())
			}
			proto = "tcp"
			if rec != nil {
				rec.Record(telemetry.Event{
					Event:  "ctrl_switch",
					Level:  "warn",
					Proto:  proto,
					Stage:  "mid_session_fallback",
					Reason: "quic_reconnect_timeout_18s",
					Fields: map[string]any{"from": "quic", "to": "tcp", "prevOnlineSec": prevOnlineSec},
				})
				rec.TriggerFlushAsync()
			}
			if emitter != nil {
				emitter.Log("warn", "QUIC (UDP) 控制连接断线重连超时，正在自动切换至 TCP + TLS...")
				emitter.StateWithTransport("connecting", "proto_fallback_tcp", localAddr, "", "", proto, wireProto, tlsVerified, "QUIC 控制面持续不可达，已自动回退至 TCP + TLS 重连...")
			}
			continue
		}

		if runErr == nil {
			return nil
		}

		if IsAuthOrTLSCertError(runErr) {
			return runErr
		}

		if proto == "quic" && IsQuicTransportFallbackEligible(runErr) {
			proto = "tcp"
			if rec != nil {
				rec.Record(telemetry.Event{
					Event:  "ctrl_switch",
					Level:  "warn",
					Proto:  proto,
					Stage:  "initial_fallback",
					Reason: ClassifyDialError(runErr),
					Error:  runErr.Error(),
					Fields: map[string]any{"from": "quic", "to": "tcp"},
				})
				rec.TriggerFlushAsync()
			}
			if emitter != nil {
				emitter.Log("warn", fmt.Sprintf("QUIC (UDP) 控制面登录失败 (%v)，按方案 A 自动无感回退至 TCP + TLS 重连...", runErr))
				emitter.StateWithTransport("connecting", "proto_fallback_tcp", localAddr, "", "", proto, wireProto, tlsVerified, "QUIC (UDP) 不可达，已自动回退至 TCP + TLS 连接中转...")
			}
			continue
		}

		if errors.Is(runErr, context.Canceled) {
			return ctx.Err()
		}
		return runErr
	}
}
