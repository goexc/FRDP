package tunnel

import (
	"context"
	"fmt"
	"net"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"

	"github.com/fatedier/frp/client"
	"github.com/fatedier/frp/pkg/config"
	"github.com/fatedier/frp/pkg/config/source"
	"github.com/fatedier/frp/pkg/config/types"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/config/v1/validation"
	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/policy/security"

	"github.com/frdp/core/internal/schema"
)

// HostRuntimeHooks receives lightweight non-sensitive inbound connection telemetry from the host tunnel.
type HostRuntimeHooks struct {
	// OnInboundConn is called when an inbound P2P ("frdp_p2p") or relay ("frdp_relay") connection is observed.
	OnInboundConn func(channel, peerAddr string)
}

func boolPtr(v bool) *bool { return &v }

// BuildHostFRPConfigs constructs strictly in-memory FRP v0.72.0 host configurations
// exposing ONLY xtcp + stcp (NEVER public tcp) for local 127.0.0.1:3389.
func BuildHostFRPConfigs(cfg schema.LocalHostServiceConfig) (*v1.ClientCommonConfig, []v1.ProxyConfigurer, error) {
	if strings.TrimSpace(cfg.RelayAddr) == "" || cfg.RelayPort <= 0 {
		return nil, nil, fmt.Errorf("无效的中转服务器地址或端口")
	}
	if strings.TrimSpace(cfg.AuthToken) == "" || strings.TrimSpace(cfg.SecretKey) == "" {
		return nil, nil, fmt.Errorf("缺少必要的 AuthToken 或 SecretKey")
	}
	if strings.TrimSpace(cfg.XtcpProxyName) == "" || strings.TrimSpace(cfg.StcpProxyName) == "" {
		return nil, nil, fmt.Errorf("缺少 xtcp/stcp 代理名称")
	}

	proto := strings.ToLower(strings.TrimSpace(cfg.Protocol))
	if proto != "quic" && proto != "tcp" {
		proto = schema.DefaultProtocol
	}
	stun := strings.TrimSpace(cfg.StunServer)
	if stun == "" {
		stun = schema.DefaultStunServer
	}
	rdpPort := cfg.LocalRDPPort
	if rdpPort <= 0 {
		rdpPort = schema.DefaultRDPPort
	}

	common := &v1.ClientCommonConfig{
		ServerAddr:        cfg.RelayAddr,
		ServerPort:        cfg.RelayPort,
		NatHoleSTUNServer: stun,
		LoginFailExit:     boolPtr(false), // Keep retrying automatically on network/boot glitches
		Auth: v1.AuthClientConfig{
			Method: v1.AuthMethodToken,
			Token:  cfg.AuthToken,
		},
		Transport: v1.ClientTransportConfig{
			Protocol:          proto,
			DialServerTimeout: 10,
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

// RunHostWithHooks runs the embedded FRP host client and optionally reports inbound P2P/relay peer telemetry.
func RunHostWithHooks(ctx context.Context, cfg schema.LocalHostServiceConfig, emitter *schema.EventEmitter, hooks HostRuntimeHooks) error {
	debug.SetMemoryLimit(64 * 1024 * 1024)

	common, proxies, err := BuildHostFRPConfigs(cfg)
	if err != nil {
		return err
	}

	rdpPort := cfg.LocalRDPPort
	if rdpPort <= 0 {
		rdpPort = schema.DefaultRDPPort
	}
	localTarget := fmt.Sprintf("127.0.0.1:%d", rdpPort)

	var (
		relayMu      sync.RWMutex
		relayRemotes = map[string]struct{}{}
	)
	relayConfigured := net.JoinHostPort(strings.TrimSpace(cfg.RelayAddr), strconv.Itoa(cfg.RelayPort))

	isKnownRelayRemote := func(addr string) bool {
		if strings.EqualFold(strings.TrimSpace(addr), relayConfigured) {
			return true
		}
		relayMu.RLock()
		_, ok := relayRemotes[addr]
		relayMu.RUnlock()
		return ok
	}

	if emitter != nil || hooks.OnInboundConn != nil {
		if emitter != nil {
			emitter.AddSecret(cfg.AuthToken)
			emitter.AddSecret(cfg.SecretKey)
		}
		hook := NewLogHook(emitter, localTarget)
		if hooks.OnInboundConn != nil {
			hook.SetOnP2P(func(remoteAddr string) {
				hooks.OnInboundConn("frdp_p2p", strings.TrimSpace(remoteAddr))
			})
			hook.SetOnJoinConn(func(workRemoteAddr string) {
				addr := strings.TrimSpace(workRemoteAddr)
				if addr == "" || isKnownRelayRemote(addr) {
					return
				}
				hooks.OnInboundConn("frdp_p2p", addr)
			})
		}
		hook.Install()
		if emitter != nil {
			emitter.State("connecting", localTarget, "", "", "正在连接公网中转服务器并注册被控代理...")
		}
	}

	cfgSource := source.NewConfigSource()
	if err := cfgSource.ReplaceAll(proxies, nil); err != nil {
		return err
	}
	aggregator := source.NewAggregator(cfgSource)

	var workConnCb func(*v1.ProxyBaseConfig, net.Conn, *msg.StartWorkConn) bool
	if hooks.OnInboundConn != nil {
		workConnCb = func(baseCfg *v1.ProxyBaseConfig, conn net.Conn, m *msg.StartWorkConn) bool {
			if baseCfg != nil && strings.EqualFold(baseCfg.Type, string(v1.ProxyTypeSTCP)) {
				if conn != nil && conn.RemoteAddr() != nil {
					ra := strings.TrimSpace(conn.RemoteAddr().String())
					if ra != "" {
						relayMu.Lock()
						relayRemotes[ra] = struct{}{}
						relayMu.Unlock()
					}
				}
				peer := ""
				if m != nil && strings.TrimSpace(m.SrcAddr) != "" {
					if m.SrcPort > 0 {
						peer = net.JoinHostPort(strings.TrimSpace(m.SrcAddr), strconv.Itoa(int(m.SrcPort)))
					} else {
						peer = strings.TrimSpace(m.SrcAddr)
					}
				}
				hooks.OnInboundConn("frdp_relay", peer)
			}
			return true
		}
	}

	svr, err := client.NewService(client.ServiceOptions{
		Common:                 common,
		ConfigSourceAggregator: aggregator,
		UnsafeFeatures:         security.NewUnsafeFeatures(nil),
		HandleWorkConnCb:       workConnCb,
	})
	if err != nil {
		return err
	}

	go func() {
		<-ctx.Done()
		svr.Close()
	}()

	return svr.Run(ctx)
}
