package wps

import (
	"fmt"
	"strconv"
	"strings"
)

// IsFTE reports whether essid matches the FTE-XXXX pattern (4 hex digits).
func IsFTE(essid string) bool {
	e := strings.ToUpper(essid)
	if !strings.HasPrefix(e, "FTE-") {
		return false
	}
	suffix := e[len("FTE-"):]
	if len(suffix) != 4 {
		return false
	}
	for _, c := range suffix {
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// GenerateFTEPIN computes the WPS PIN for an FTE router.
//
// Formula (from vendor firmware):
//
//	pin7 = int(hex(MAC[0:4] + ESSID_suffix), 16) % 10^7
//	PIN  = pin7 * 10 + Checksum(pin7)
//
// where MAC[0:4] is the first 2 bytes (4 hex chars) of the MAC address and
// ESSID_suffix is the 4 hex digits after "FTE-".
//
// The caller must verify IsFTE(essid) before calling this.
func GenerateFTEPIN(mac, essid string) string {
	m := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(mac), ":", ""))
	if len(m) < 4 {
		return ""
	}
	e := strings.ToUpper(strings.TrimSpace(essid))
	if !strings.HasPrefix(e, "FTE-") || len(e) < len("FTE-")+4 {
		return ""
	}
	combined := m[:4] + e[len("FTE-") : len("FTE-")+4]
	v, err := strconv.ParseUint(combined, 16, 64)
	if err != nil {
		return ""
	}
	pin7 := v % 10000000
	return fmt.Sprintf("%07d%d", pin7, Checksum(int64(pin7)))
}

// essidConfirmsAlgo reports whether the ESSID provides additional
// corroboration for the given algorithm ID beyond the MAC match.
// This bumps the confidence level in the candidate table.
func essidConfirmsAlgo(algoID, essid string) bool {
	e := strings.ToUpper(strings.TrimSpace(essid))
	switch algoID {
	case "pinArcadyan":
		return strings.HasPrefix(e, "VODAFONE") || strings.HasPrefix(e, "EASYBOX") ||
			strings.HasPrefix(e, "ASTORIA") || strings.HasPrefix(e, "ARCB")
	case "pinASUS":
		return strings.HasPrefix(e, "ASUS")
	case "pinDLink":
		return strings.HasPrefix(e, "DLINK") || strings.HasPrefix(e, "DIR-")
	case "pinAirocon":
		return strings.HasPrefix(e, "AIROCON") || strings.HasPrefix(e, "ACER")
	default:
		return false
	}
}