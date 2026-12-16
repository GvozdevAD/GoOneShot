package wpas

import (
	"strconv"
	"strings"

	"GoOneShot/internal/ui"
)

// EventType is the kind of event recognized in a debug-log line.
type EventType int

const (
	EvNone EventType = iota
	EvBuildingM
	EvReceivedM
	EvWSCNack
	EvENonce
	EvPKR
	EvPKE
	EvAuthKey
	EvEHash1
	EvEHash2
	EvNetworkKey
	EvScanning
	EvWPSFail
	EvAuthenticating
	EvAuthenticated
	EvAssociating
	EvAssociated
	EvEapolStart
	EvIdentityRequest
	EvIdentityResponse
	EvSignalSelf
	EvSelectedBSS
	EvSignalOther
	EvWPSTimeout
	EvWPSLocked
)

// Event is a recognized event with extracted fields.
type Event struct {
	Type   EventType
	N      int    // WPS message M number
	Hex    string // hex payload
	SSID   string // decoded ESSID
	BSSID  string // MAC
	Signal string // signal level
	Noise  string // noise level
}

// Parse classifies a wpa_supplicant output line into an event.
// Check order mirrors the original elif cascade.
func Parse(line, iface, selfBSSID, targetBSSID string, pbcMode bool) Event {
	switch {
	case strings.HasPrefix(line, "WPS: "):
		return parseWPS(line)
	case strings.Contains(line, ": State: "):
		if strings.Contains(line, "-> SCANNING") {
			return Event{Type: EvScanning}
		}
	case strings.Contains(line, "WPS-FAIL"):
		return Event{Type: EvWPSFail}
	case strings.Contains(line, "WPS-TIMEOUT"):
		return Event{Type: EvWPSTimeout}
	case strings.Contains(line, "ap_setup_locked=1"):
		return Event{Type: EvWPSLocked}
	case strings.Contains(line, "Trying to authenticate with"):
		e := Event{Type: EvAuthenticating}
		if strings.Contains(line, "SSID") {
			e.SSID = extractSSID(line)
		}
		return e
	case strings.Contains(line, "Authentication response"):
		return Event{Type: EvAuthenticated}
	case strings.Contains(line, "Trying to associate with"):
		e := Event{Type: EvAssociating}
		if strings.Contains(line, "SSID") {
			e.SSID = extractSSID(line)
		}
		return e
	case strings.Contains(line, "Associated with") && ifaceInLogLine(line, iface):
		return Event{Type: EvAssociated, BSSID: associatedBSSID(line)}
	case strings.Contains(line, "EAPOL: txStart"):
		return Event{Type: EvEapolStart}
	case strings.Contains(line, "EAP entering state IDENTITY"):
		return Event{Type: EvIdentityRequest}
	case strings.Contains(line, "using real identity"):
		return Event{Type: EvIdentityResponse}
	case selfBSSID != "" && strings.Contains(line, selfBSSID) && strings.Contains(line, "level="):
		return Event{Type: EvSignalSelf, Signal: afterKey(line, "level=")}
	case pbcMode && strings.Contains(line, "selected BSS "):
		b := strings.ToUpper(strings.Fields(strings.Split(line, "selected BSS ")[1])[0])
		return Event{Type: EvSelectedBSS, BSSID: b}
	case targetBSSID != "" && strings.Contains(line, targetBSSID) && strings.Contains(line, "level="):
		e := Event{Type: EvSignalOther, Signal: afterKey(line, "level=")}
		if strings.Contains(line, "noise=") {
			e.Noise = afterKey(line, "noise=")
		}
		return e
	}
	return Event{Type: EvNone}
}

func parseWPS(line string) Event {
	switch {
	case strings.Contains(strings.ToLower(line), "setup locked"):
		return Event{Type: EvWPSLocked}
	case strings.Contains(line, "Building Message M"):
		s := strings.Split(line, "Building Message M")[1]
		n, _ := strconv.Atoi(strings.ReplaceAll(s, "D", ""))
		return Event{Type: EvBuildingM, N: n}
	case strings.Contains(line, "Received M"):
		n, _ := strconv.Atoi(strings.Split(line, "Received M")[1])
		return Event{Type: EvReceivedM, N: n}
	case strings.Contains(line, "Received WSC_NACK"):
		return Event{Type: EvWSCNack}
	case strings.Contains(line, "Enrollee Nonce") && strings.Contains(line, "hexdump"):
		return Event{Type: EvENonce, Hex: getHex(line)}
	case strings.Contains(line, "DH own Public Key") && strings.Contains(line, "hexdump"):
		return Event{Type: EvPKR, Hex: getHex(line)}
	case strings.Contains(line, "DH peer Public Key") && strings.Contains(line, "hexdump"):
		return Event{Type: EvPKE, Hex: getHex(line)}
	case strings.Contains(line, "AuthKey") && strings.Contains(line, "hexdump"):
		return Event{Type: EvAuthKey, Hex: getHex(line)}
	case strings.Contains(line, "E-Hash1") && strings.Contains(line, "hexdump"):
		return Event{Type: EvEHash1, Hex: getHex(line)}
	case strings.Contains(line, "E-Hash2") && strings.Contains(line, "hexdump"):
		return Event{Type: EvEHash2, Hex: getHex(line)}
	case strings.Contains(line, "Network Key") && strings.Contains(line, "hexdump"):
		return Event{Type: EvNetworkKey, Hex: getHex(line)}
	}
	return Event{Type: EvNone}
}

// ifaceInLogLine reports whether line is about iface. wpa_supplicant prefixes
// most driver lines with "<iface>: …". Matching requires an ifname token
// boundary so "lan0:" does not hit inside "wlan0:".
func ifaceInLogLine(line, iface string) bool {
	if iface == "" {
		return false
	}
	needle := iface + ":"
	if strings.HasPrefix(line, needle) {
		return true
	}
	for idx := 0; ; {
		i := strings.Index(line[idx:], needle)
		if i < 0 {
			return false
		}
		abs := idx + i
		if abs > 0 && (line[abs-1] == ' ' || line[abs-1] == '\t') {
			return true
		}
		idx = abs + 1
	}
}

// associatedBSSID extracts the MAC after "Associated with ".
func associatedBSSID(line string) string {
	const marker = "Associated with "
	idx := strings.Index(line, marker)
	if idx < 0 {
		return ""
	}
	fields := strings.Fields(line[idx+len(marker):])
	if len(fields) == 0 {
		return ""
	}
	return strings.ToUpper(fields[0])
}

func afterKey(line, key string) string {
	parts := strings.SplitN(line, key, 2)
	if len(parts) < 2 {
		return ""
	}
	return strings.Split(parts[1], " ")[0]
}

func getHex(line string) string {
	a := strings.SplitN(line, ":", 4)
	if len(a) < 3 {
		return ""
	}
	return strings.ToUpper(strings.ReplaceAll(a[2], " ", ""))
}

// extractSSID extracts an ESSID from a line like "... SSID 'name'".
func extractSSID(line string) string {
	parts := strings.Split(line, "'")
	if len(parts) < 3 {
		return ""
	}
	inner := strings.Join(parts[1:len(parts)-1], "'")
	return string(ui.UnescapeToBytes(inner))
}
