package tunnel

import (
	"context"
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
	"github.com/fatedier/frp/pkg/config/types"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/config/v1/validation"
	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/policy/security"
	"github.com/fatedier/frp/pkg/proto/wire"

	"github.com/frdp/core/internal/schema"
	"github.com/frdp/core/internal/telemetry"
)

const (
	hostQuicDialTimeoutSec      = 6
	hostTcpDialTimeoutSec       = 10
	hostQuicReconnectSwitchWait = 20 * time.Second
	maxKnownRelayRemotes        = 64
)

// HostRuntimeHooks receives lightweight non-sensitive inbound connection & connectivity telemetry from the host tunnel.
type HostRuntimeHooks struct {
	// OnInboundConn is called when an inbound P2P ("frdp_p2p") or relay ("frdp_relay") data connection is observed.
	OnInboundConn func(channel, peerAddr string)
	// OnTunnelState is called whenever the host's control-plane connection to frps changes online/offline/protocol state.
	OnTunnelState func(online bool, state, protocol, wireProtocol string, tlsVerified bool, errMsg string)
	// Telemetry receives structured JSONL protocol-switching & hole-punching diagnostics (strictly secret-redacted).
	Telemetry *telemetry.Recorder
}

func boolPtr(v bool) *bool { return &v }

// BuildHostFRPConfigs constructs strictly in-memory FRP v0.72.0 host configurations
// exposing ONLY xtcp + stcp (NEVER public tcp) for local 127.0.0.1:<localRdpPort>.
func BuildHostFRPConfigs(cfg schema.LocalHostServiceConfig) (*v1.ClientCommonConfig, []v1.ProxyConfigurer, error) {
	return buildHostFRPConfigsWithTransport(cfg, cfg.Protocol, cfg.WireProtocol, cfg.StunServer, false, 10)
}

func buildHostFRPConfigsWithTransport(
	cfg schema.LocalHostServiceConfig,
	overrideProto string,
	overrideWireProto string,
	overrideStun string,
	loginFailExit bool,
	dialTimeoutSec int64,
) (*v1.ClientCommonConfig, []v1.ProxyConfigurer, error) {
	if strings.TrimSpace(cfg.RelayAddr) == "" || cfg.RelayPort <= 0 {
		return nil, nil, fmt.Errorf("无效的中转服务器地址或端口")
	}
	if strings.TrimSpace(cfg.AuthToken) == "" || strings.TrimSpace(cfg.SecretKey) == "" {
		return nil, nil, fmt.Errorf("缺少必要的 AuthToken 或 SecretKey")
	}
	if strings.TrimSpace(cfg.XtcpProxyName) == "" || strings.TrimSpace(cfg.StcpProxyName) == "" {
		return nil, nil, fmt.Errorf("缺少 xtcp/stcp 代理名称")
	}
	if _, err := ParsePinnedCAPool(cfg.TlsCaCertPem); err != nil {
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
	rdpPort := cfg.LocalRDPPort
	if rdpPort <= 0 {
		rdpPort = schema.DefaultRDPPort
	}
	if dialTimeoutSec <= 0 {
		dialTimeoutSec = 10
	}

	common := &v1.ClientCommonConfig{
		ServerAddr:        cfg.RelayAddr,
		ServerPort:        cfg.RelayPort,
		NatHoleSTUNServer: stun,
		LoginFailExit:     boolPtr(loginFailExit),
		Auth: v1.AuthClientConfig{
			Method: v1.AuthMethodToken,
			Token:  cfg.AuthToken,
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
			Level:             "info",
			DisablePrintColor: true,
		},
	}
	if err := common.Complete(); err != nil {
		return nil, nil, fmt.Errorf("初始化公共配置失败: %w", err)
	}
	// Never inherit ambient HTTP_PROXY/HTTPS_PROXY into TCP+TLS fallback control links.
	common.Transport.ProxyURL = ""

	xtcp := &v1.XTCPProxyConfig{
		ProxyBaseConfig: v1.ProxyBaseConfig{
			Name: cfg.XtcpProxyName,
			Type: string(v1.ProxyTypeXTCP),
			Transport: v1.ProxyTransport{
				UseEncryption:  true,
				UseCompression: false,
			},
			ProxyBackend: v1.ProxyBackend{
				LocalIP:   "127.0.0.1",
				LocalPort: rdpPort,
			},
		},
		Secretkey: cfg.SecretKey,
	}

	stcpTransport := v1.ProxyTransport{
		UseEncryption:  true,
		UseCompression: false,
	}
	if limitStr := strings.TrimSpace(cfg.StcpLimit); limitStr != "" {
		q, err := types.NewBandwidthQuantity(limitStr)
		if err != nil {
			return nil, nil, fmt.Errorf("无效的 stcp 限速格式 %q（应如 512KB 或 1MB）: %w", limitStr, err)
		}
		stcpTransport.BandwidthLimit = q
		stcpTransport.BandwidthLimitMode = types.BandwidthLimitModeClient
	}

	stcp := &v1.STCPProxyConfig{
		ProxyBaseConfig: v1.ProxyBaseConfig{
			Name:      cfg.StcpProxyName,
			Type:      string(v1.ProxyTypeSTCP),
			Transport: stcpTransport,
			ProxyBackend: v1.ProxyBackend{
				LocalIP:   "127.0.0.1",
				LocalPort: rdpPort,
			},
		},
		Secretkey: cfg.SecretKey,
	}

	proxies := config.CompleteProxyConfigurers([]v1.ProxyConfigurer{xtcp, stcp})
	unsafeFeatures := security.NewUnsafeFeatures(nil)
	if _, err := validation.ValidateAllClientConfig(common, proxies, nil, unsafeFeatures); err != nil {
		return nil, nil, fmt.Errorf("校验被控端配置失败: %w", err)
	}
	return common, proxies, nil
}

// RunHost runs the embedded FRP host client until ctx is canceled.
func RunHost(ctx context.Context, cfg schema.LocalHostServiceConfig, emitter *schema.EventEmitter) error {
	return RunHostWithHooks(ctx, cfg, emitter, HostRuntimeHooks{})
}

// RunHostWithHooks runs the embedded FRP host client with Plan A runtime QUIC -> TCP fallback,
// strict in-memory TLS CA verification, mandatory WireProtocol v2, and real online/inbound telemetry.
func RunHostWithHooks(ctx context.Context, cfg schema.LocalHostServiceConfig, emitter *schema.EventEmitter, hooks HostRuntimeHooks) error {
	debug.SetMemoryLimit(128 * 1024 * 1024)

	if emitter != nil {
		emitter.AddSecret(cfg.AuthToken)
		emitter.AddSecret(cfg.SecretKey)
	}
	if hooks.Telemetry != nil {
		hooks.Telemetry.AddSecret(cfg.AuthToken)
		hooks.Telemetry.AddSecret(cfg.SecretKey)
	}
	if _, _, err := BuildHostFRPConfigs(cfg); err != nil {
		return err
	}

	rdpPort := cfg.LocalRDPPort
	if rdpPort <= 0 {
		rdpPort = schema.DefaultRDPPort
	}
	localTarget := fmt.Sprintf("127.0.0.1:%d", rdpPort)
	const tlsVerified = true
	const wireProto = wire.ProtocolV2

	preferredProto := strings.ToLower(strings.TrimSpace(cfg.Protocol))
	if preferredProto != "quic" && preferredProto != "tcp" {
		preferredProto = schema.DefaultProtocol
	}

	var (
		relayMu      sync.RWMutex
		relayRemotes = map[string]struct{}{}
	)
	relayPortStr := strconv.Itoa(cfg.RelayPort)
	relayConfigured := net.JoinHostPort(strings.TrimSpace(cfg.RelayAddr), relayPortStr)
	addRelayRemote := func(addr string) {
		addr = strings.TrimSpace(addr)
		if addr == "" {
			return
		}
		relayMu.Lock()
		if len(relayRemotes) >= maxKnownRelayRemotes {
			// Clear old entries periodically (e.g. DDNS churn) to keep map bounded.
			clear(relayRemotes)
		}
		relayRemotes[addr] = struct{}{}
		relayMu.Unlock()
	}
	seedRelayIPs := func() {
		addRelayRemote(relayConfigured)
		host := strings.TrimSpace(cfg.RelayAddr)
		if net.ParseIP(host) == nil && host != "" {
			resolveCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			if ips, err := net.DefaultResolver.LookupIPAddr(resolveCtx, host); err == nil {
				for _, ip := range ips {
					addRelayRemote(net.JoinHostPort(ip.IP.String(), relayPortStr))
				}
			}
		}
	}
	isKnownRelayRemote := func(addr string) bool {
		trimmed := strings.TrimSpace(addr)
		if strings.EqualFold(trimmed, relayConfigured) {
			return true
		}
		relayMu.RLock()
		_, ok := relayRemotes[trimmed]
		relayMu.RUnlock()
		return ok
	}

	notifyState := func(online bool, state, proto, wp, errMsg string) {
		if hooks.OnTunnelState != nil {
			hooks.OnTunnelState(online, state, proto, wp, tlsVerified, errMsg)
		}
	}

	proto := preferredProto
	backoff := 3 * time.Second
	var (
		cachedStunEffective string
		cachedStunFellBack  bool
		cachedStunAt        time.Time
	)
	const hostStunCacheTTL = 5 * time.Minute
	if hooks.Telemetry != nil {
		hooks.Telemetry.Record(telemetry.Event{
			Event: "env_context",
			Proto: preferredProto,
			Fields: map[string]any{
				"hostId":          cfg.HostID,
				"xtcpProxy":       cfg.XtcpProxyName,
				"preferredProto":  preferredProto,
				"telemetryUpload": cfg.TelemetryEnabled && cfg.TelemetryPort > 0,
			},
		})
	}

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		seedRelayIPs()

		effectiveStun := strings.TrimSpace(cfg.StunServer)
		if effectiveStun == "" {
			effectiveStun = schema.DefaultStunServer
		}
		var (
			resolvedStun string
			stunFellBack bool
		)
		if cachedStunEffective != "" && time.Since(cachedStunAt) < hostStunCacheTTL {
			resolvedStun = cachedStunEffective
			stunFellBack = cachedStunFellBack
		} else {
			var (
				primaryDetail  StunProbeDetail
				fallbackDetail *StunProbeDetail
			)
			resolvedStun, stunFellBack, primaryDetail, fallbackDetail = ResolveEffectiveStunServerDetailedContext(ctx, effectiveStun, schema.DefaultStunServer)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			cachedStunEffective = resolvedStun
			cachedStunFellBack = stunFellBack
			cachedStunAt = time.Now()
			if hooks.Telemetry != nil {
				stunOK := primaryDetail.Reachable
				if stunFellBack && fallbackDetail != nil {
					stunOK = fallbackDetail.Reachable
				}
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
				if stunFellBack || !stunOK {
					lvl = "warn"
				}
				hooks.Telemetry.Record(telemetry.Event{
					Event:  "stun_probe",
					Level:  lvl,
					Proto:  proto,
					OK:     telemetry.BoolPtr(stunOK),
					CostMs: primaryDetail.TotalMs,
					Error:  primaryDetail.Error,
					Fields: fields,
				})
			}
			if stunFellBack && emitter != nil {
				emitter.Log("warn", fmt.Sprintf("被控端检测到自建 STUN (%s) 不可达，当前会话自动回退公共 STUN (%s)。", effectiveStun, resolvedStun))
			}
		}
		effectiveStun = resolvedStun

		dialTimeout := int64(hostTcpDialTimeoutSec)
		if proto == "quic" {
			dialTimeout = hostQuicDialTimeoutSec
		}

		common, proxies, err := buildHostFRPConfigsWithTransport(cfg, proto, wireProto, effectiveStun, true, dialTimeout)
		if err != nil {
			notifyState(false, "error", proto, wireProto, err.Error())
			return err
		}

		attemptCtx, attemptCancel := context.WithCancel(ctx)
		var (
			switchMu         sync.Mutex
			midSessionSwitch bool
			offlineTimer     *time.Timer
			becameOnline     bool
			onlineSince      time.Time
		)
		stopOfflineTimer := func() {
			switchMu.Lock()
			if offlineTimer != nil {
				offlineTimer.Stop()
				offlineTimer = nil
			}
			switchMu.Unlock()
		}

		var hook *LogHook
		if emitter != nil || hooks.OnInboundConn != nil || hooks.OnTunnelState != nil || hooks.Telemetry != nil || proto == "quic" {
			hook = NewLogHook(emitter, localTarget)
			hook.SetTransportInfo(proto, wireProto, tlsVerified)
			hook.SetTelemetry(hooks.Telemetry)

			if hooks.OnInboundConn != nil || hooks.Telemetry != nil {
				// Only attribute P2P on ACTUAL joined data connections (never on MakeHole-only prewarm),
				// preventing background visitor hole-punching from mislabeling active STCP sessions.
				// Deduplicate repetitive 30s xtcp keepTunnelOpen probes in telemetry while keeping
				// OnInboundConn fresh for real-time WTS session attribution.
				var (
					inboundMu           sync.Mutex
					lastP2PPeer         string
					lastP2PTelemetryAt  time.Time
					suppressedP2PCount  int
				)
				hook.SetOnJoinConnWithProxy(func(proxyName, workRemoteAddr string) {
					addr := strings.TrimSpace(workRemoteAddr)
					if addr == "" {
						return
					}
					// Prefer explicit FRP proxy-name attribution over relay-IP heuristics so
					// DDNS rotation or relay IP churn never mislabels STCP traffic as P2P.
					if proxyName != "" {
						if proxyName != cfg.XtcpProxyName {
							return
						}
					} else if isKnownRelayRemote(addr) {
						return
					}
					if hooks.Telemetry != nil {
						now := time.Now()
						inboundMu.Lock()
						samePeer := addr == lastP2PPeer
						shouldRecord := !samePeer || now.Sub(lastP2PTelemetryAt) >= 5*time.Minute
						suppressed := 0
						if shouldRecord {
							if samePeer {
								suppressed = suppressedP2PCount
							}
							lastP2PPeer = addr
							lastP2PTelemetryAt = now
							suppressedP2PCount = 0
						} else {
							suppressedP2PCount++
						}
						inboundMu.Unlock()
						if shouldRecord {
							fields := map[string]any{"peerAddr": addr}
							if suppressed > 0 {
								fields["suppressedProbes"] = suppressed
							}
							hooks.Telemetry.Record(telemetry.Event{
								Event:  "data_path",
								Path:   "xtcp",
								Stage:  "host_inbound_p2p",
								OK:     telemetry.BoolPtr(true),
								Fields: fields,
							})
						}
					}
					if hooks.OnInboundConn != nil {
						hooks.OnInboundConn("frdp_p2p", addr)
					}
				})
			}

			curProto := proto
			curWire := wireProto
			hook.SetOnTunnelState(func(online bool, errMsg string) {
				switchMu.Lock()
				if online {
					becameOnline = true
					if onlineSince.IsZero() {
						onlineSince = time.Now()
					}
					if offlineTimer != nil {
						offlineTimer.Stop()
						offlineTimer = nil
					}
				} else if curProto == "quic" && offlineTimer == nil && !midSessionSwitch {
					offlineTimer = time.AfterFunc(hostQuicReconnectSwitchWait, func() {
						switchMu.Lock()
						midSessionSwitch = true
						switchMu.Unlock()
						attemptCancel()
					})
				}
				switchMu.Unlock()

				if online {
					notifyState(true, "online", curProto, curWire, "")
				} else {
					notifyState(false, "connecting", curProto, curWire, errMsg)
				}
			})

			hook.Install()
			if emitter != nil {
				emitter.StateWithTransport("connecting", "host_dial", localTarget, "", "", proto, wireProto, tlsVerified,
					fmt.Sprintf("正在连接公网中转服务器并注册被控代理（%s / Wire %s）...", strings.ToUpper(proto), wireProto))
			}
		}

		notifyState(false, "connecting", proto, wireProto, "")

		cfgSource := source.NewConfigSource()
		if err := cfgSource.ReplaceAll(proxies, nil); err != nil {
			stopOfflineTimer()
			if hook != nil {
				hook.Close()
			}
			attemptCancel()
			return err
		}
		aggregator := source.NewAggregator(cfgSource)

		var workConnCb func(*v1.ProxyBaseConfig, net.Conn, *msg.StartWorkConn) bool
		if hooks.OnInboundConn != nil || hooks.Telemetry != nil {
			var (
				relayInboundMu    sync.Mutex
				lastRelayPeer     string
				lastRelayTelemAt  time.Time
			)
			workConnCb = func(baseCfg *v1.ProxyBaseConfig, conn net.Conn, m *msg.StartWorkConn) bool {
				if baseCfg != nil && strings.EqualFold(baseCfg.Type, string(v1.ProxyTypeSTCP)) {
					if conn != nil && conn.RemoteAddr() != nil {
						addRelayRemote(conn.RemoteAddr().String())
					}
					peer := ""
					if m != nil && strings.TrimSpace(m.SrcAddr) != "" {
						if m.SrcPort > 0 {
							peer = net.JoinHostPort(strings.TrimSpace(m.SrcAddr), strconv.Itoa(int(m.SrcPort)))
						} else {
							peer = strings.TrimSpace(m.SrcAddr)
						}
					}
					if hooks.Telemetry != nil {
						now := time.Now()
						relayInboundMu.Lock()
						shouldRecord := peer != lastRelayPeer || now.Sub(lastRelayTelemAt) >= 10*time.Second
						if shouldRecord {
							lastRelayPeer = peer
							lastRelayTelemAt = now
						}
						relayInboundMu.Unlock()
						if shouldRecord {
							hooks.Telemetry.Record(telemetry.Event{
								Event:  "data_path",
								Path:   "stcp",
								Stage:  "host_inbound_relay",
								OK:     telemetry.BoolPtr(true),
								Fields: map[string]any{"peerAddr": peer},
							})
						}
					}
					if hooks.OnInboundConn != nil {
						hooks.OnInboundConn("frdp_relay", peer)
					}
				}
				return true
			}
		}

		var dialHook DialResultHook
		if hooks.Telemetry != nil {
			rec := hooks.Telemetry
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
			ConnectorCreator:       NewFRDPConnectorCreatorWithHook(cfg.TlsCaCertPem, dialHook),
			HandleWorkConnCb:       workConnCb,
		})
		if err != nil {
			stopOfflineTimer()
			if hook != nil {
				hook.Close()
			}
			attemptCancel()
			notifyState(false, "error", proto, wireProto, err.Error())
			return err
		}

		closeDone := make(chan struct{})
		go func() {
			defer close(closeDone)
			<-attemptCtx.Done()
			// On graceful parent shutdown, detach LogHook BEFORE closing FRP service so expected
			// teardown logs ("control message dispatcher exited") never emit false disconnect alerts.
			if ctx.Err() != nil && hook != nil {
				hook.Close()
			}
			svr.Close()
		}()

		runErr := svr.Run(attemptCtx)
		attemptCancel()
		<-closeDone
		stopOfflineTimer()
		if hook != nil {
			hook.Close()
		}

		if ctx.Err() != nil {
			return ctx.Err()
		}

		switchMu.Lock()
		gotMidSwitch := midSessionSwitch
		wasOnline := becameOnline
		wasOnlineSince := onlineSince
		switchMu.Unlock()

		if wasOnline {
			backoff = 3 * time.Second
		}

		if gotMidSwitch && proto == "quic" {
			var prevOnlineSec int64
			if !wasOnlineSince.IsZero() {
				prevOnlineSec = int64(time.Since(wasOnlineSince).Seconds())
			}
			proto = "tcp"
			if hooks.Telemetry != nil {
				hooks.Telemetry.Record(telemetry.Event{
					Event:  "ctrl_switch",
					Level:  "warn",
					Proto:  proto,
					Stage:  "mid_session_fallback",
					Reason: "quic_reconnect_timeout_20s",
					Fields: map[string]any{"from": "quic", "to": "tcp", "prevOnlineSec": prevOnlineSec},
				})
				hooks.Telemetry.TriggerFlushAsync()
			}
			if emitter != nil {
				emitter.Log("warn", "被控端 QUIC 控制连接长时间断线，按方案 A 自动切换至 TCP + TLS...")
			}
			continue
		}

		if runErr != nil {
			if proto == "quic" && IsQuicTransportFallbackEligible(runErr) {
				proto = "tcp"
				if hooks.Telemetry != nil {
					hooks.Telemetry.Record(telemetry.Event{
						Event:  "ctrl_switch",
						Level:  "warn",
						Proto:  proto,
						Stage:  "initial_fallback",
						Reason: ClassifyDialError(runErr),
						Error:  runErr.Error(),
						Fields: map[string]any{"from": "quic", "to": "tcp"},
					})
					hooks.Telemetry.TriggerFlushAsync()
				}
				if emitter != nil {
					emitter.Log("warn", fmt.Sprintf("被控端 QUIC 控制面登录失败 (%v)，按方案 A 立即自动回退至 TCP + TLS...", runErr))
				}
				notifyState(false, "connecting", proto, wireProto, "QUIC 不可达，已自动回退 TCP")
				continue
			}

			notifyState(false, "error", proto, wireProto, runErr.Error())
		}

		// Both protocols failed or auth/network offline: wait with bounded backoff, then retry
		// starting again from preferredProto so Plan A restores QUIC once UDP is healthy again.
		if proto != preferredProto && hooks.Telemetry != nil {
			var prevOnlineSec int64
			if !wasOnlineSince.IsZero() {
				prevOnlineSec = int64(time.Since(wasOnlineSince).Seconds())
			}
			hooks.Telemetry.Record(telemetry.Event{
				Event:  "ctrl_switch",
				Proto:  preferredProto,
				Stage:  "backoff_reset",
				Reason: "retry_preferred_proto",
				Fields: map[string]any{"from": proto, "to": preferredProto, "prevOnlineSec": prevOnlineSec, "backoffSec": int64(backoff.Seconds())},
			})
		}
		proto = preferredProto
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < 20*time.Second {
			backoff *= 2
			if backoff > 20*time.Second {
				backoff = 20 * time.Second
			}
		}
	}
}
