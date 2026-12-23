//go:build windows

package winrdp

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	regTermServerPath = `SYSTEM\CurrentControlSet\Control\Terminal Server`
	regRDPTcpPath     = `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`
	regTSPolicyPath   = `SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services`
	regLsaPath        = `SYSTEM\CurrentControlSet\Control\Lsa`
	regCurrentVerPath = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
)

var (
	modSlc                         = windows.NewLazySystemDLL("slc.dll")
	procSLGetWindowsInformationDwd = modSlc.NewProc("SLGetWindowsInformationDWORD")
)

func checkRDPHostLicenseAndPolicy() error {
	// 1. Check Windows Software Licensing policy (returns 0 on Windows Home editions where termsrv refuses to listen).
	if err := procSLGetWindowsInformationDwd.Find(); err == nil {
		if namePtr, perr := windows.UTF16PtrFromString("TerminalServices-RemoteConnectionManager-AllowRemoteConnections"); perr == nil {
			var allowed uint32
			r, _, _ := procSLGetWindowsInformationDwd.Call(
				uintptr(unsafe.Pointer(namePtr)),
				uintptr(unsafe.Pointer(&allowed)),
			)
			if r == 0 && allowed == 0 {
				return fmt.Errorf("当前 Windows 版本（如家庭版 Home）不支持作为原生远程桌面被控主机（系统授权禁止 TermService 监听 3389），请升级至专业版/企业版/工作站版")
			}
		}
	} else {
		// Fallback to EditionID registry check if slc.dll is unavailable.
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, regCurrentVerPath, registry.QUERY_VALUE); err == nil {
			edition, _, gerr := k.GetStringValue("EditionID")
			_ = k.Close()
			if gerr == nil && strings.HasPrefix(strings.ToLower(strings.TrimSpace(edition)), "core") {
				return fmt.Errorf("检测到当前系统为 Windows 家庭版 (%s)，微软未授权家庭版开启原生远程桌面主机服务（TermService 不会监听 3389）", edition)
			}
		}
	}

	// 2. Check Group Policy override (takes precedence over Control\Terminal Server).
	if gpoDeny, ok := readDWORD(registry.LOCAL_MACHINE, regTSPolicyPath, "fDenyTSConnections"); ok && gpoDeny == 1 {
		return fmt.Errorf("检测到组策略强制禁用了远程桌面（HKLM\\%s\\fDenyTSConnections=1），请先在组策略编辑器中解除该限制", regTSPolicyPath)
	}
	return nil
}

func waitLocalRDPListening(port int, timeout time.Duration) bool {
	if port <= 0 || port > 65535 {
		port = 3389
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	deadline := time.Now().Add(timeout)
	for {
		c, err := net.DialTimeout("tcp", addr, 400*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// IsForceGuestEnabled reports whether LSA "forceguest" is set to 1 (Guest-only LAN sharing model).
func IsForceGuestEnabled() bool {
	if v, ok := readDWORD(registry.LOCAL_MACHINE, regLsaPath, "forceguest"); ok {
		return v == 1
	}
	return false
}

// IsAdmin checks if the current process has elevated Administrator privileges.
func IsAdmin() bool {
	var sid *windows.SID
	err := windows.AllocateAndInitializeSid(
		&windows.SECURITY_NT_AUTHORITY,
		2,
		windows.SECURITY_BUILTIN_DOMAIN_RID,
		windows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0,
		&sid,
	)
	if err != nil {
		return false
	}
	defer windows.FreeSid(sid)
	member, err := windows.Token(0).IsMember(sid)
	return err == nil && member
}

// Inspect reads current Windows RDP, NLA, H.264 policies, TermService, and TUN adapters.
func Inspect() Status {
	st := Status{
		IsAdmin: IsAdmin(),
	}
	if host, err := os.Hostname(); err == nil {
		st.MachineName = host
	}
	if u, err := user.Current(); err == nil {
		parts := strings.Split(u.Username, `\`)
		st.CurrentUser = parts[len(parts)-1]
	}

	if v, ok := readDWORD(registry.LOCAL_MACHINE, regTermServerPath, "fDenyTSConnections"); ok {
		st.RDPEnabled = (v == 0)
	}
	if gpoDeny, ok := readDWORD(registry.LOCAL_MACHINE, regTSPolicyPath, "fDenyTSConnections"); ok {
		st.RDPEnabled = (gpoDeny == 0)
	}
	if v, ok := readDWORD(registry.LOCAL_MACHINE, regRDPTcpPath, "UserAuthentication"); ok {
		st.NLAEnabled = (v == 1)
	}
	if gpoNLA, ok := readDWORD(registry.LOCAL_MACHINE, regTSPolicyPath, "UserAuthentication"); ok {
		st.NLAEnabled = (gpoNLA == 1)
	}
	st.ForceGuestEnabled = IsForceGuestEnabled()
	if v, ok := readDWORD(registry.LOCAL_MACHINE, regTSPolicyPath, "AVCHardwareEncodePreferred"); ok {
		st.H264HardwareEnabled = (v == 1)
	}
	if v, ok := readDWORD(registry.LOCAL_MACHINE, regTSPolicyPath, "AVC444ModePreferred"); ok {
		st.AVC444Enabled = (v == 1)
	}

	st.TermServiceRunning = isServiceRunning("TermService")
	st.LockoutThreshold = queryLockoutThreshold()
	st.LocalIPs, st.TunProxyAdapters = inspectInterfaces()
	st.TunProxyDetected = len(st.TunProxyAdapters) > 0
	return st
}

// Configure enables Windows RDP, decides NLA based on LSA forceguest compatibility,
// configures H.264/AVC policies, and starts TermService. Requires Administrator privileges.
func Configure(enableRDP bool, enableH264 bool, enableAVC444 bool) (ConfigureResult, error) {
	res := ConfigureResult{
		ForceGuestEnabled: IsForceGuestEnabled(),
	}
	if !IsAdmin() {
		return res, fmt.Errorf("配置 Windows 远程桌面需要管理员权限（请以管理员身份运行）")
	}

	if enableRDP {
		// 0. Reject Windows Home editions and Group Policy blocks upfront rather than reporting false success.
		if err := checkRDPHostLicenseAndPolicy(); err != nil {
			return res, err
		}
		// 1. Enable Remote Desktop (fDenyTSConnections = 0)
		if err := writeDWORD(registry.LOCAL_MACHINE, regTermServerPath, "fDenyTSConnections", 0); err != nil {
			return res, fmt.Errorf("开启远程桌面失败: %w", err)
		}
		// 2. Decide NLA (UserAuthentication) based on LSA forceguest:
		//    - Classic mode (forceguest=0): enforce NLA (UserAuthentication = 1).
		//    - Guest-only LAN sharing (forceguest=1): set UserAuthentication = 0 so CredSSP/NLA
		//      does not fail with SEC_E_INTERNAL_ERROR (0x80090304), while keeping TLS negotiation enabled.
		enforceNLA := ShouldEnforceNLA(res.ForceGuestEnabled)
		userAuthVal := DesiredUserAuthentication(res.ForceGuestEnabled)
		if err := writeDWORD(registry.LOCAL_MACHINE, regRDPTcpPath, "UserAuthentication", userAuthVal); err != nil {
			if enforceNLA {
				return res, fmt.Errorf("强制开启 NLA 身份验证失败: %w", err)
			}
			return res, fmt.Errorf("调整 NLA 来宾共享兼容模式失败: %w", err)
		}
		res.NLAEnforced = enforceNLA
		if !enforceNLA {
			curLayer, exists := readDWORD(registry.LOCAL_MACHINE, regRDPTcpPath, "SecurityLayer")
			if nextLayer, shouldWrite := DesiredSecurityLayerWhenNonNLA(curLayer, exists); shouldWrite {
				_ = writeDWORD(registry.LOCAL_MACHINE, regRDPTcpPath, "SecurityLayer", nextLayer)
			}
		}
		// 3. Ensure TermService is Auto-Start, Running, and actually listening on 127.0.0.1:<rdpPort>.
		if err := ensureTermServiceRunning(); err != nil {
			return res, fmt.Errorf("启动 TermService 失败: %w", err)
		}
		rdpPort := QueryRDPPort()
		if !waitLocalRDPListening(rdpPort, 3*time.Second) {
			return res, fmt.Errorf("TermService 已启动，但本地 127.0.0.1:%d 未检测到 RDP 监听（请确认当前 Windows 版本支持远程桌面被控且端口未被占用）", rdpPort)
		}
		// Note: Because FRP forwards strictly over 127.0.0.1:3389, we intentionally do NOT open
		// external public firewall rules for 3389 unless already configured by the user.
	}

	if enableH264 {
		if err := writeDWORD(registry.LOCAL_MACHINE, regTSPolicyPath, "AVCHardwareEncodePreferred", 1); err != nil {
			return res, fmt.Errorf("配置 H.264/AVC 硬件编码策略失败: %w", err)
		}
		if err := writeDWORD(registry.LOCAL_MACHINE, regTSPolicyPath, "fEnableVirtualizedGraphics", 1); err != nil {
			return res, fmt.Errorf("配置图形加速策略失败: %w", err)
		}
	} else {
		// Explicitly set 0 so disabling H.264 hardware encode preference takes effect deterministically.
		_ = writeDWORD(registry.LOCAL_MACHINE, regTSPolicyPath, "AVCHardwareEncodePreferred", 0)
	}

	if enableAVC444 {
		if err := writeDWORD(registry.LOCAL_MACHINE, regTSPolicyPath, "AVC444ModePreferred", 1); err != nil {
			return res, fmt.Errorf("配置 AVC 444 图形模式失败: %w", err)
		}
	} else {
		// Explicitly set 0 so policy state is deterministic when toggled off.
		_ = writeDWORD(registry.LOCAL_MACHINE, regTSPolicyPath, "AVC444ModePreferred", 0)
	}

	return res, nil
}

// QueryRDPPort reads the configured Windows RDP listener port from registry (defaults to 3389).
func QueryRDPPort() int {
	if v, ok := readDWORD(registry.LOCAL_MACHINE, regRDPTcpPath, "PortNumber"); ok && v >= 1 && v <= 65535 {
		return int(v)
	}
	return 3389
}

func readDWORD(root registry.Key, path, name string) (uint32, bool) {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return 0, false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(name)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

func writeDWORD(root registry.Key, path, name string, val uint32) error {
	k, _, err := registry.CreateKey(root, path, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetDWordValue(name, val)
}

func isServiceRunning(name string) bool {
	// Use read-only SCM permissions so standard (non-admin) users accurately detect TermService.
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(scm)

	svcNamePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false
	}
	s, err := windows.OpenService(scm, svcNamePtr, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(s)

	var status windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(s, &status); err != nil {
		return false
	}
	return status.CurrentState == windows.SERVICE_RUNNING
}

func ensureTermServiceRunning() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService("TermService")
	if err != nil {
		return err
	}
	defer s.Close()

	cfg, err := s.Config()
	if err == nil && cfg.StartType != mgr.StartAutomatic {
		cfg.StartType = mgr.StartAutomatic
		_ = s.UpdateConfig(cfg)
	}
	st, err := s.Query()
	if err != nil {
		return err
	}
	if st.State == svc.Running {
		return nil
	}
	if st.State == svc.StopPending {
		stopDeadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(stopDeadline) {
			time.Sleep(300 * time.Millisecond)
			st, err = s.Query()
			if err != nil {
				return err
			}
			if st.State == svc.Stopped || st.State == svc.Running {
				break
			}
		}
		if st.State == svc.Running {
			return nil
		}
	}
	if st.State != svc.StartPending {
		if err := s.Start(); err != nil {
			return err
		}
	}
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		st, err = s.Query()
		if err == nil && st.State == svc.Running {
			return nil
		}
		time.Sleep(300 * time.Millisecond)
	}
	return fmt.Errorf("等待 TermService 启动超时")
}

var (
	modNetapi32          = windows.NewLazySystemDLL("netapi32.dll")
	procNetUserModalsGet = modNetapi32.NewProc("NetUserModalsGet")
	procNetApiBufferFree = modNetapi32.NewProc("NetApiBufferFree")
)

type userModalsInfo3 struct {
	LockoutDuration          uint32
	LockoutObservationWindow uint32
	LockoutThreshold         uint32
}

func queryLockoutThreshold() int {
	// Prefer native Win32 NetUserModalsGet (level 3) so results are independent of console
	// code pages (e.g. GBK/CP936 on Chinese Windows) and require no subprocess spawning.
	var info *userModalsInfo3
	r, _, _ := procNetUserModalsGet.Call(0, 3, uintptr(unsafe.Pointer(&info)))
	if r == 0 && info != nil {
		defer procNetApiBufferFree.Call(uintptr(unsafe.Pointer(info)))
		return int(info.LockoutThreshold)
	}

	cmd := exec.Command("net", "accounts")
	out, err := cmd.Output()
	if err != nil {
		return -1
	}
	return parseNetAccountsLockout(out)
}

func parseNetAccountsLockout(out []byte) int {
	re := regexp.MustCompile(`(?im)(?:Lockout threshold|锁定阈值)\s*[:：]\s*(\d+|Never|从不)`)
	matches := re.FindSubmatch(out)
	if len(matches) < 2 {
		return -1
	}
	val := strings.TrimSpace(string(matches[1]))
	if strings.EqualFold(val, "Never") || val == "从不" {
		return 0
	}
	n, err := strconv.Atoi(val)
	if err != nil {
		return -1
	}
	return n
}

func isVirtualTunInterfaceName(name string) bool {
	nameLower := strings.ToLower(strings.TrimSpace(name))
	return strings.Contains(nameLower, "meta") ||
		strings.Contains(nameLower, "clash") ||
		strings.Contains(nameLower, "mihomo") ||
		strings.Contains(nameLower, "wintun") ||
		strings.Contains(nameLower, "sing-box") ||
		strings.Contains(nameLower, "flclash") ||
		strings.Contains(nameLower, "nekoray") ||
		strings.Contains(nameLower, "v2ray") ||
		strings.Contains(nameLower, "tun")
}

func classifyInterfaceIPv4(v4 net.IP) (indicatesTun bool, isFakeTunIP bool) {
	if v4 == nil {
		return false, false
	}
	v4 = v4.To4()
	if v4 == nil {
		return false, false
	}
	isFakeTunIP = v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)
	indicatesTun = isFakeTunIP || (v4[0] == 172 && v4[1] == 19)
	return indicatesTun, isFakeTunIP
}

func inspectInterfaces() (ips []string, tunAdapters []string) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		isTun := isVirtualTunInterfaceName(iface.Name)

		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil {
				continue
			}
			ipStr := v4.String()
			indicatesTun, isFakeTunIP := classifyInterfaceIPv4(v4)
			if indicatesTun {
				isTun = true
			}
			if !strings.HasPrefix(ipStr, "169.254.") && !isFakeTunIP {
				ips = append(ips, fmt.Sprintf("%s (%s)", ipStr, iface.Name))
			}
		}
		if isTun {
			tunAdapters = append(tunAdapters, iface.Name)
		}
	}
	return ips, tunAdapters
}
