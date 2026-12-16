package scanner

import "testing"

func TestReBSSInterfaceNames(t *testing.T) {
	cases := []struct {
		line        string
		wantBSSID   string
		wantIface   string
		shouldMatch bool
	}{
		{
			line:        "BSS aa:bb:cc:dd:ee:ff(on wlan0)",
			wantBSSID:   "aa:bb:cc:dd:ee:ff",
			wantIface:   "wlan0",
			shouldMatch: true,
		},
		{
			line:        "BSS aa:bb:cc:dd:ee:ff (on wlan0)",
			wantBSSID:   "aa:bb:cc:dd:ee:ff",
			wantIface:   "wlan0",
			shouldMatch: true,
		},
		{
			line:        "BSS 00:11:22:33:44:55 (on wl-scan)",
			wantBSSID:   "00:11:22:33:44:55",
			wantIface:   "wl-scan",
			shouldMatch: true,
		},
		{
			line:        "BSS 00:11:22:33:44:55 (on wlan0.1)",
			wantBSSID:   "00:11:22:33:44:55",
			wantIface:   "wlan0.1",
			shouldMatch: true,
		},
		{
			line:        "BSS 00:11:22:33:44:55 (on wlp2s0)",
			wantBSSID:   "00:11:22:33:44:55",
			wantIface:   "wlp2s0",
			shouldMatch: true,
		},
		{
			line:        "not a bss line",
			shouldMatch: false,
		},
	}
	for _, tc := range cases {
		m := reBSS.FindStringSubmatch(tc.line)
		if tc.shouldMatch {
			if m == nil {
				t.Errorf("expected match for %q", tc.line)
				continue
			}
			if m[1] != tc.wantBSSID || m[2] != tc.wantIface {
				t.Errorf("%q: got bssid=%q iface=%q want %q %q",
					tc.line, m[1], m[2], tc.wantBSSID, tc.wantIface)
			}
		} else if m != nil {
			t.Errorf("unexpected match for %q: %v", tc.line, m)
		}
	}
}
