package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	frpver "github.com/fatedier/frp/pkg/util/version"

	"github.com/frdp/core/internal/deploy"
	"github.com/frdp/core/internal/hostsvc"
	"github.com/frdp/core/internal/schema"
	"github.com/frdp/core/internal/selfupdate"
	"github.com/frdp/core/internal/sharecode"
	"github.com/frdp/core/internal/telemetry"
	"github.com/frdp/core/internal/tunnel"
	"github.com/frdp/core/internal/winrdp"
)

const EngineVersion = "2.5.2"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	cmd := os.Args[1]
	emitter := schema.NewEventEmitter(os.Stdout)

	var err error
	switch cmd {
	case "version":
		emitter.Result(map[string]string{
			"engineVersion": EngineVersion,
			"frpVersion":    frpver.Full(),
		}, "ok")
	case "inspect":
		err = cmdInspect(emitter)
	case "deploy":
		err = cmdDeploy(emitter)
	case "undeploy":
		err = cmdUndeploy(emitter)
	case "probe":
		err = cmdProbe(emitter)
	case "host-status":
		err = cmdHostStatus(emitter)
	case "host-setup":
		err = cmdHostSetup(emitter)
	case "host-legal-notice":
		err = cmdHostLegalNotice(emitter)
	case "host-telemetry":
		err = cmdHostTelemetry(emitter)
	case "host-fix-rdp":
		err = cmdHostFixRdp(emitter)
	case "host-uninstall":
		err = cmdHostUninstall(emitter)
	case "host-service":
		hostsvc.SetEngineVersion(EngineVersion)
		if serr := hostsvc.RunAsService(); serr != nil {
			fmt.Fprintf(os.Stderr, "host-service error: %v\n", serr)
			os.Exit(1)
		}
		return
	case "host-run":
		err = cmdHostRun(emitter)
	case "visitor":
		err = cmdVisitor(emitter)
	case "share-encode":
		err = cmdShareEncode(emitter)
	case "share-decode":
		err = cmdShareDecode(emitter)
	case "update-inspect":
		err = cmdUpdateInspect(emitter)
	case "self-update":
		err = cmdSelfUpdate(emitter)
	default:
		emitter.Error("未知命令: "+cmd, nil)
		os.Exit(2)
	}

	if err != nil {
		var untrusted *deploy.HostKeyUntrustedError
		if errors.As(err, &untrusted) {
			emitter.Emit(schema.EngineEvent{
				Type:    "hostkey",
				Level:   "warn",
				Message: untrusted.Error(),
				Data:    untrusted,
			})
			os.Exit(10) // Dedicated exit code for TOFU host key confirmation
		}
		var mismatch *deploy.HostKeyMismatchError
		if errors.As(err, &mismatch) {
			emitter.Error(mismatch.Error(), mismatch)
			os.Exit(11)
		}
		emitter.Error(err.Error(), nil)
		os.Exit(1)
	}
}

func readStdinJSON(dst any) error {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 2*1024*1024))
	if err != nil {
		return fmt.Errorf("读取 stdin 请求失败: %w", err)
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return errors.New("stdin 请求体为空")
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("解析请求 JSON 失败: %w", err)
	}
	return nil
}

func cmdInspect(emitter *schema.EventEmitter) error {
	var req schema.DeployRequest
	if err := readStdinJSON(&req); err != nil {
		return err
	}
	emitter.AddSecret(req.SSH.Password)
	emitter.AddSecret(req.SSH.KeyPassphrase)
	emitter.AddSecret(req.SSH.PrivateKeyPEM)

	emitter.Progress("ssh_connect", 20, "正在通过 SSH 连接公网服务器...")
	sess, err := deploy.DialSSH(req.SSH)
	if err != nil {
		return err
	}
	defer sess.Close()

	port := req.BindPort
	if port <= 0 {
		port = schema.DefaultBindPort
	}
	emitter.Progress("inspect", 60, "正在读取系统信息、监听端口、Python3、防火墙与内核状态...")
	var stunPorts []int
	var p1, p2 int
	if deploy.ShouldDeployStun(req) {
		p1, p2 = deploy.ResolveStunPorts(port, req.StunPort, req.StunAltPort)
		stunPorts = []int{p1, p2}
	}
	telemPort := 0
	if deploy.ShouldDeployTelemetry(req) {
		telemPort = deploy.ResolveTelemetryPort(port, p1, p2, req.TelemetryPort)
	}
	insp, err := deploy.InspectServerWithTelemetry(sess, req.SSH.Host, port, stunPorts, telemPort)
	if err != nil {
		return err
	}
	emitter.Progress("done", 100, "服务器只读巡检完成")
	emitter.Result(insp, "巡检完成")
	return nil
}

func cmdDeploy(emitter *schema.EventEmitter) error {
	var req schema.DeployRequest
	if err := readStdinJSON(&req); err != nil {
		return err
	}
	emitter.AddSecret(req.SSH.Password)
	emitter.AddSecret(req.SSH.KeyPassphrase)
	emitter.AddSecret(req.SSH.PrivateKeyPEM)
	emitter.AddSecret(req.AuthToken)

	res, err := deploy.DeployRelay(req, emitter)
	if err != nil {
		return err
	}
	emitter.Result(res, res.Message)
	return nil
}

func cmdUndeploy(emitter *schema.EventEmitter) error {
	var req schema.UndeployRequest
	if err := readStdinJSON(&req); err != nil {
		return err
	}
	emitter.AddSecret(req.SSH.Password)
	emitter.AddSecret(req.SSH.KeyPassphrase)
	emitter.AddSecret(req.SSH.PrivateKeyPEM)

	res, err := deploy.UndeployRelay(req, emitter)
	if err != nil {
		return err
	}
	emitter.Result(res, res.Message)
	return nil
}

func cmdProbe(emitter *schema.EventEmitter) error {
	var req schema.ProbeRequest
	if err := readStdinJSON(&req); err != nil {
		return err
	}
	emitter.AddSecret(req.AuthToken)
	probeDesc := fmt.Sprintf("正在测试 %s:%d 的 TCP 与 QUIC 连通性...", req.ServerAddr, req.ServerPort)
	if strings.TrimSpace(req.StunServer) != "" {
		probeDesc = fmt.Sprintf("正在测试 %s:%d 的 TCP/QUIC 及 STUN (%s) 连通性...", req.ServerAddr, req.ServerPort, strings.TrimSpace(req.StunServer))
	}
	emitter.Progress("probe", 30, probeDesc)
	res := deploy.ProbeRelay(req)
	emitter.Progress("done", 100, res.Summary)
	emitter.Result(res, res.Summary)
	return nil
}

func cmdHostStatus(emitter *schema.EventEmitter) error {
	st := winrdp.Inspect()
	svcState := hostsvc.QueryState()
	resp := schema.WindowsHostStatus{
		IsAdmin:             st.IsAdmin,
		MachineName:         st.MachineName,
		CurrentUser:         st.CurrentUser,
		RDPEnabled:          st.RDPEnabled,
		NLAEnabled:          st.NLAEnabled,
		ForceGuestEnabled:   st.ForceGuestEnabled,
		H264HardwareEnabled: st.H264HardwareEnabled,
		AVC444Enabled:       st.AVC444Enabled,
		TermServiceRunning:  st.TermServiceRunning,
		LockoutThreshold:    st.LockoutThreshold,
		ServiceInstalled:    svcState.Installed,
		ServiceRunning:      svcState.Running,
		LegalNoticeEnabled:  hostsvc.QueryLegalNoticeEnabled(),
		TunProxyDetected:    st.TunProxyDetected,
		TunProxyAdapters:    st.TunProxyAdapters,
		ConfiguredHost:      hostsvc.LoadConfiguredHostInfo(),
		LocalIPs:            st.LocalIPs,
		RemoteActivity:      hostsvc.LoadRemoteActivitySnapshot(),
	}
	emitter.Result(resp, "ok")
	return nil
}

func cmdHostLegalNotice(emitter *schema.EventEmitter) error {
	var req schema.HostLegalNoticeRequest
	if err := readStdinJSON(&req); err != nil {
		return err
	}
	snap, err := hostsvc.SetLegalNoticeEnabled(req.Enabled)
	if err != nil {
		return err
	}
	msg := "已关闭被控期间 Windows 登录前提示并还原系统原策略"
	if req.Enabled {
		msg = "已开启被控期间 Windows 登录前提示（LegalNoticeText）"
	}
	emitter.Result(snap, msg)
	return nil
}

func cmdHostTelemetry(emitter *schema.EventEmitter) error {
	var req schema.HostTelemetryRequest
	if err := readStdinJSON(&req); err != nil {
		return err
	}
	res, err := hostsvc.SetTelemetryEnabled(req.Enabled, req.TelemetryPort)
	if err != nil {
		return err
	}
	emitter.Result(res, res.Message)
	return nil
}

func cmdHostSetup(emitter *schema.EventEmitter) error {
	var req schema.HostSetupRequest
	if err := readStdinJSON(&req); err != nil {
		return err
	}
	emitter.AddSecret(req.AuthToken)
	emitter.AddSecret(req.SecretKey)

	info, err := hostsvc.Setup(req, emitter)
	if err != nil {
		return err
	}
	emitter.Result(info, "本机被控端配置完成")
	return nil
}

func cmdHostFixRdp(emitter *schema.EventEmitter) error {
	var req schema.HostFixRdpRequest
	if err := readStdinJSON(&req); err != nil {
		// Allow empty stdin fallback using current H.264/AVC444 flags.
		st := winrdp.Inspect()
		req.EnableH264 = st.H264HardwareEnabled
		req.EnableAVC444 = st.AVC444Enabled
	}
	emitter.Progress("rdp_fix", 30, "正在检测共享模式并修复本机 Windows 远程桌面配置...")
	cfgRes, err := winrdp.Configure(true, req.EnableH264, req.EnableAVC444)
	if err != nil {
		return err
	}
	msg := "已修复本机远程桌面配置并启用强制 NLA。"
	if cfgRes.ForceGuestEnabled && !cfgRes.NLAEnforced {
		msg = "检测到「仅来宾」局域网共享模式 (forceguest=1)，已自动关闭 NLA 以恢复远程桌面兼容（保留 TLS 与 FRP 端到端加密）。"
	}
	emitter.Progress("done", 100, msg)
	emitter.Result(schema.HostFixRdpResult{
		ForceGuestEnabled: cfgRes.ForceGuestEnabled,
		NLAEnforced:       cfgRes.NLAEnforced,
		Message:           msg,
	}, msg)
	return nil
}

func cmdHostUninstall(emitter *schema.EventEmitter) error {
	if err := hostsvc.Uninstall(emitter); err != nil {
		return err
	}
	emitter.Result(map[string]any{"uninstalled": true}, "本机被控服务已卸载")
	return nil
}

func cmdHostRun(emitter *schema.EventEmitter) error {
	var cfg schema.LocalHostServiceConfig
	if err := readStdinJSON(&cfg); err != nil {
		return err
	}
	emitter.AddSecret(cfg.AuthToken)
	emitter.AddSecret(cfg.SecretKey)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return tunnel.RunHost(ctx, cfg, emitter)
}

func cmdVisitor(emitter *schema.EventEmitter) error {
	watchStdin := false
	for _, arg := range os.Args[2:] {
		if arg == "--watch-stdin" {
			watchStdin = true
		}
	}

	reader := bufio.NewReaderSize(os.Stdin, 64*1024)
	const maxWatchLineBytes = 256 * 1024
	readBoundedLine := func() (string, error) {
		var lineBuf strings.Builder
		for {
			chunk, isPrefix, err := reader.ReadLine()
			if len(chunk) > 0 {
				if lineBuf.Len()+len(chunk) > maxWatchLineBytes {
					// Discard rest of oversized line safely without OOM.
					for isPrefix && err == nil {
						_, isPrefix, err = reader.ReadLine()
					}
					return "", errors.New("stdin 控制行超过 256 KiB 上限")
				}
				lineBuf.Write(chunk)
			}
			if !isPrefix || err != nil {
				return lineBuf.String(), err
			}
		}
	}
	var req schema.VisitorRequest
	if watchStdin {
		line, err := readBoundedLine()
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("读取访客请求失败: %w", err)
		}
		cleaned := strings.TrimSpace(strings.TrimPrefix(line, "\uFEFF"))
		if err := json.Unmarshal([]byte(cleaned), &req); err != nil {
			return fmt.Errorf("解析访客请求 JSON 失败: %w", err)
		}
	} else {
		if err := readStdinJSON(&req); err != nil {
			return err
		}
	}
	emitter.AddSecret(req.Host.AuthToken)
	emitter.AddSecret(req.Host.SecretKey)

	sessionID := strings.TrimSpace(req.SessionID)
	if sessionID == "" {
		sessionID = telemetry.GenerateSessionID()
		req.SessionID = sessionID
	}
	telemPort := req.TelemetryPort
	if telemPort <= 0 {
		telemPort = req.Host.TelemetryPort
	}
	req.TelemetryPort = telemPort
	telemUpload := req.TelemetryEnabled && telemPort > 0
	telemRec := telemetry.NewRecorder(telemetry.Config{
		Role:          "visitor",
		AppVersion:    EngineVersion,
		SessionID:     sessionID,
		FilePath:      telemetry.DefaultVisitorLogPath(),
		MaxFileBytes:  2 * 1024 * 1024,
		MaxBackups:    4,
		UploadEnabled: telemUpload,
		RelayAddr:     req.Host.RelayAddr,
		TelemetryPort: telemPort,
		AuthToken:     req.Host.AuthToken,
		TlsCaCertPem:  req.Host.TlsCaCertPem,
		FlushInterval: 60 * time.Second,
		Secrets:       []string{req.Host.AuthToken, req.Host.SecretKey},
	})
	defer telemRec.Close(2000 * time.Millisecond)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	telemRec.StartPeriodicFlush(ctx)
	if telemUpload {
		go func() {
			select {
			case <-ctx.Done():
				return
			case <-time.After(15 * time.Second):
				telemRec.TriggerFlushAsync()
			}
		}()
	}

	if watchStdin {
		go func() {
			for {
				line, err := readBoundedLine()
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "event ") {
					telemRec.RecordRawJSONLine(strings.TrimPrefix(trimmed, "event "))
					if err != nil {
						stop()
						return
					}
					continue
				}
				if trimmed == "stop" || err != nil {
					stop()
					return
				}
			}
		}()
	}

	err := tunnel.RunVisitorWithTelemetry(ctx, req, emitter, telemRec)
	if err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	emitter.State("stopped", "", "", "", "隧道已安全关闭")
	return nil
}

func cmdShareEncode(emitter *schema.EventEmitter) error {
	var req schema.ShareEncodeRequest
	if err := readStdinJSON(&req); err != nil {
		return err
	}
	emitter.AddSecret(req.Passphrase)
	emitter.AddSecret(req.Host.AuthToken)
	emitter.AddSecret(req.Host.SecretKey)
	code, err := sharecode.Encode(req.Host, req.Passphrase)
	if err != nil {
		return err
	}
	emitter.Result(schema.ShareEncodeResponse{Code: code}, "已生成加密连接码")
	return nil
}

func cmdShareDecode(emitter *schema.EventEmitter) error {
	var req schema.ShareDecodeRequest
	if err := readStdinJSON(&req); err != nil {
		return err
	}
	emitter.AddSecret(req.Passphrase)
	bundle, err := sharecode.Decode(req.Code, req.Passphrase)
	if err != nil {
		return err
	}
	emitter.AddSecret(bundle.Host.AuthToken)
	emitter.AddSecret(bundle.Host.SecretKey)
	emitter.Result(schema.ShareDecodeResponse{Bundle: bundle}, "加密连接码解密成功")
	return nil
}

func cmdUpdateInspect(emitter *schema.EventEmitter) error {
	var req schema.UpdateInspectRequest
	if err := readStdinJSON(&req); err != nil {
		return err
	}
	res, err := selfupdate.InspectAndStage(req, emitter)
	if err != nil {
		return err
	}
	emitter.Result(res, res.Summary)
	return nil
}

func cmdSelfUpdate(emitter *schema.EventEmitter) error {
	var planPath string
	for i := 2; i < len(os.Args); i++ {
		if os.Args[i] == "--plan" && i+1 < len(os.Args) {
			planPath = os.Args[i+1]
			break
		}
		if strings.HasPrefix(os.Args[i], "--plan=") {
			planPath = strings.TrimPrefix(os.Args[i], "--plan=")
			break
		}
	}

	if strings.TrimSpace(planPath) != "" {
		if err := selfupdate.ExecutePlanFile(planPath); err != nil {
			return err
		}
		emitter.Result(map[string]any{"updated": true}, "离线升级完成")
		return nil
	}

	var plan schema.SelfUpdatePlan
	if err := readStdinJSON(&plan); err != nil {
		return err
	}
	if err := selfupdate.ExecutePlan(plan, selfupdate.ExecuteOptions{}); err != nil {
		return err
	}
	emitter.Result(map[string]any{"updated": true}, "离线升级完成")
	return nil
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "Usage: frdp-engine <version|inspect|deploy|undeploy|probe|host-status|host-setup|host-fix-rdp|host-legal-notice|host-telemetry|host-uninstall|host-service|host-run|visitor|share-encode|share-decode|update-inspect|self-update>")
}
