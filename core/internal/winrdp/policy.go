package winrdp

// Status describes the current Windows RDP, LSA sharing model, and network posture.
type Status struct {
	IsAdmin             bool
	MachineName         string
	CurrentUser         string
	RDPEnabled          bool
	NLAEnabled          bool
	ForceGuestEnabled   bool
	H264HardwareEnabled bool
	AVC444Enabled       bool
	TermServiceRunning  bool
	LockoutThreshold    int
	TunProxyDetected    bool
	TunProxyAdapters    []string
	LocalIPs            []string
}

// ConfigureResult reports how Configure adjusted NLA based on the host's LSA forceguest setting.
type ConfigureResult struct {
	ForceGuestEnabled bool
	NLAEnforced       bool
}

// ShouldEnforceNLA returns true when the host uses Classic local account auth (forceguest=0)
// and false when LSA forceguest=1 (Guest-only LAN sharing), because NLA CredSSP NTLM auth
// fails with SEC_E_INTERNAL_ERROR (0x80090304) under forceguest=1.
func ShouldEnforceNLA(forceGuestEnabled bool) bool {
	return !forceGuestEnabled
}

// DesiredUserAuthentication returns the RDP-Tcp UserAuthentication DWORD value (1=NLA, 0=non-NLA).
func DesiredUserAuthentication(forceGuestEnabled bool) uint32 {
	if ShouldEnforceNLA(forceGuestEnabled) {
		return 1
	}
	return 0
}

// DesiredSecurityLayerWhenNonNLA ensures TLS negotiation remains available when NLA is disabled
// for Guest-only LAN sharing compatibility: upgrades legacy 0 (RDP) to 1 (Negotiate) while
// preserving existing 1 (Negotiate) or 2 (SSL/TLS).
func DesiredSecurityLayerWhenNonNLA(currentLayer uint32, exists bool) (nextLayer uint32, shouldWrite bool) {
	if exists && currentLayer == 0 {
		return 1, true
	}
	return currentLayer, false
}
