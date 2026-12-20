package winrdp

import (
	"runtime"
	"testing"
)

func TestShouldEnforceNLA(t *testing.T) {
	if !ShouldEnforceNLA(false) {
		t.Fatalf("expected Classic mode (forceguest=0) to enforce NLA")
	}
	if ShouldEnforceNLA(true) {
		t.Fatalf("expected Guest-only mode (forceguest=1) to skip/disable NLA to prevent 0x80090304")
	}
}

func TestDesiredUserAuthentication(t *testing.T) {
	if got := DesiredUserAuthentication(false); got != 1 {
		t.Fatalf("forceguest=false: want UserAuthentication=1, got %d", got)
	}
	if got := DesiredUserAuthentication(true); got != 0 {
		t.Fatalf("forceguest=true: want UserAuthentication=0, got %d", got)
	}
}

func TestDesiredSecurityLayerWhenNonNLA(t *testing.T) {
	cases := []struct {
		name        string
		current     uint32
		exists      bool
		wantLayer   uint32
		wantRewrite bool
	}{
		{name: "legacy RDP 0 upgraded to Negotiate 1", current: 0, exists: true, wantLayer: 1, wantRewrite: true},
		{name: "Negotiate 1 preserved", current: 1, exists: true, wantLayer: 1, wantRewrite: false},
		{name: "SSL/TLS 2 preserved", current: 2, exists: true, wantLayer: 2, wantRewrite: false},
		{name: "missing key left untouched", current: 0, exists: false, wantLayer: 0, wantRewrite: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotLayer, gotWrite := DesiredSecurityLayerWhenNonNLA(tc.current, tc.exists)
			if gotLayer != tc.wantLayer || gotWrite != tc.wantRewrite {
				t.Fatalf("got (%d, %v), want (%d, %v)", gotLayer, gotWrite, tc.wantLayer, tc.wantRewrite)
			}
		})
	}
}

func TestInspectForceGuestMatchesHelper(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-only live registry inspection test")
	}
	st := Inspect()
	if st.ForceGuestEnabled != IsForceGuestEnabled() {
		t.Fatalf("Inspect().ForceGuestEnabled=%v disagrees with IsForceGuestEnabled()=%v", st.ForceGuestEnabled, IsForceGuestEnabled())
	}
}
