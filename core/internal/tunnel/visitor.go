package tunnel

import (
	"context"
	"fmt"
	"net"
	"runtime/debug"
	"strings"

	"github.com/fatedier/frp/client"
	"github.com/fatedier/frp/pkg/config"
	"github.com/fatedier/frp/pkg/config/source"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/config/v1/validation"
	"github.com/fatedier/frp/pkg/policy/security"

	"github.com/frdp/core/internal/schema"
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
		ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", bindAddr, preferredPort))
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

	proto := strings.ToLower(strings.TrimSpace(h.Protocol))
	if proto != "quic" && proto != "tcp" {
		proto = schema.DefaultProtocol
	}
	stun := strings.TrimSpace(h.StunServer)
	if stun == "" {
		stun = schema.DefaultStunServer
	}
	fallbackMs := h.FallbackTimeoutMs
	if fallbackMs <= 0 {
		fallbackMs = schema.DefaultFallbackMs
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
			DialServerTimeout: 10,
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
func RunVisitor(ctx context.Context, req schema.VisitorRequest, emitter *schema.EventEmitter) error {
	debug.SetMemoryLimit(64 * 1024 * 1024)

	bindAddr := strings.TrimSpace(req.LocalBindAddr)
	if !IsLoopbackIP(bindAddr) {
		bindAddr = "127.0.0.1"
	}
	bindPort, err := ResolveLoopbackBindPort(bindAddr, req.LocalBindPort)
	if err != nil {
		return fmt.Errorf("分配本地回环端口失败: %w", err)
	}

	common, visitors, err := BuildVisitorFRPConfigs(req, bindAddr, bindPort)
	if err != nil {
		return err
	}

	localAddr := fmt.Sprintf("%s:%d", bindAddr, bindPort)
	emitter.AddSecret(req.Host.AuthToken)
	emitter.AddSecret(req.Host.SecretKey)

	hook := NewLogHook(emitter, localAddr)
	hook.Install()

	emitter.State("connecting", localAddr, "", "", "正在建立中转信令连接...")

	cfgSource := source.NewConfigSource()
	if err := cfgSource.ReplaceAll(nil, visitors); err != nil {
		return err
	}
	aggregator := source.NewAggregator(cfgSource)

	svr, err := client.NewService(client.ServiceOptions{
		Common:                 common,
		ConfigSourceAggregator: aggregator,
		UnsafeFeatures:         security.NewUnsafeFeatures(nil),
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
