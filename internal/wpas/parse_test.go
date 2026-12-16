package wpas

import "testing"

func TestIfaceInLogLine(t *testing.T) {
	cases := []struct {
		line, iface string
		want        bool
	}{
		{"wlan0: Associated with aa:bb:cc:dd:ee:ff", "wlan0", true},
		{"wl-scan: Associated with aa:bb:cc:dd:ee:ff", "wl-scan", true},
		{"wlan0: Associated with aa:bb:cc:dd:ee:ff", "lan0", false},
		{"something about wlan0 without colon form", "wlan0", false},
		{"wlan0: Associated with aa:bb:cc:dd:ee:ff", "", false},
	}
	for _, tc := range cases {
		if got := ifaceInLogLine(tc.line, tc.iface); got != tc.want {
			t.Errorf("ifaceInLogLine(%q,%q)=%v want %v", tc.line, tc.iface, got, tc.want)
		}
	}
}

func TestAssociatedBSSID(t *testing.T) {
	line := "wlan0: Associated with aa:bb:cc:dd:ee:ff"
	if got := associatedBSSID(line); got != "AA:BB:CC:DD:EE:FF" {
		t.Fatalf("got %q", got)
	}
	// Trailing noise must not become the BSSID.
	line = "wl-scan: Associated with 00:11:22:33:44:55 (SSID 'home')"
	if got := associatedBSSID(line); got != "00:11:22:33:44:55" {
		t.Fatalf("got %q", got)
	}
}

func TestParseAssociated(t *testing.T) {
	ev := Parse("wlan0: Associated with aa:bb:cc:dd:ee:ff", "wlan0", "", "", false)
	if ev.Type != EvAssociated || ev.BSSID != "AA:BB:CC:DD:EE:FF" {
		t.Fatalf("got type=%v bssid=%q", ev.Type, ev.BSSID)
	}
	// Substring trap: iface "lan0" must not match "wlan0:".
	ev = Parse("wlan0: Associated with aa:bb:cc:dd:ee:ff", "lan0", "", "", false)
	if ev.Type != EvNone {
		t.Fatalf("expected EvNone for wrong iface, got %v", ev.Type)
	}
	ev = Parse("wl-scan: Associated with 00:11:22:33:44:55", "wl-scan", "", "", false)
	if ev.Type != EvAssociated || ev.BSSID != "00:11:22:33:44:55" {
		t.Fatalf("got type=%v bssid=%q", ev.Type, ev.BSSID)
	}
}
