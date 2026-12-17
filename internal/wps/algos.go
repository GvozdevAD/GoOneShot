package wps

import (
	"strconv"
	"strings"
)

// PIN generation algorithm modes.
const (
	algoMAC    = 0
	algoEmpty  = 1
	algoStatic = 2
)

type wpsAlgo struct {
	id   string
	name string
	mode int
	gen  func(*NetworkAddress) int64
}

func static(v int64) func(*NetworkAddress) int64 {
	return func(*NetworkAddress) int64 { return v }
}

// algoList order matters: it defines priority in GetLikely/GetSuggested.
var algoList = []wpsAlgo{
	{"pin24", "24-bit PIN", algoMAC, pin24},
	{"pin28", "28-bit PIN", algoMAC, pin28},
	{"pin32", "32-bit PIN", algoMAC, pin32},
	{"pinDLink", "D-Link PIN", algoMAC, pinDLink},
	{"pinDLink1", "D-Link PIN +1", algoMAC, pinDLink1},
	{"pinASUS", "ASUS PIN", algoMAC, pinASUS},
	{"pinAirocon", "Airocon Realtek", algoMAC, pinAirocon},
	{"pinArcadyan", "Arcadyan EasyBox", algoMAC, pinArcadyan},
	{"pinEmpty", "Empty PIN", algoEmpty, static(0)},
	{"pinCisco", "Cisco", algoStatic, static(1234567)},
	{"pinBrcm1", "Broadcom 1", algoStatic, static(2017252)},
	{"pinBrcm2", "Broadcom 2", algoStatic, static(4626484)},
	{"pinBrcm3", "Broadcom 3", algoStatic, static(7622990)},
	{"pinBrcm4", "Broadcom 4", algoStatic, static(6232714)},
	{"pinBrcm5", "Broadcom 5", algoStatic, static(1086411)},
	{"pinBrcm6", "Broadcom 6", algoStatic, static(3195719)},
	{"pinAirc1", "Airocon 1", algoStatic, static(3043203)},
	{"pinAirc2", "Airocon 2", algoStatic, static(7141225)},
	{"pinDSL2740R", "DSL-2740R", algoStatic, static(6817554)},
	{"pinRealtek1", "Realtek 1", algoStatic, static(9566146)},
	{"pinRealtek2", "Realtek 2", algoStatic, static(9571911)},
	{"pinRealtek3", "Realtek 3", algoStatic, static(4856371)},
	{"pinUpvel", "Upvel", algoStatic, static(2085483)},
	{"pinUR814AC", "UR-814AC", algoStatic, static(4397768)},
	{"pinUR825AC", "UR-825AC", algoStatic, static(529417)},
	{"pinOnlime", "Onlime", algoStatic, static(9995604)},
	{"pinEdimax", "Edimax", algoStatic, static(3561153)},
	{"pinThomson", "Thomson", algoStatic, static(6795814)},
	{"pinHG532x", "HG532x", algoStatic, static(3425928)},
	{"pinH108L", "H108L", algoStatic, static(9422988)},
	{"pinONO", "CBN ONO", algoStatic, static(9575521)},
}

// --- MAC-based generation algorithms ---

func pin24(mac *NetworkAddress) int64 { return int64(mac.Integer & 0xFFFFFF) }
func pin28(mac *NetworkAddress) int64 { return int64(mac.Integer & 0xFFFFFFF) }
func pin32(mac *NetworkAddress) int64 { return int64(mac.Integer % 0x100000000) }

func pinDLink(mac *NetworkAddress) int64 {
	nic := mac.Integer & 0xFFFFFF
	pin := nic ^ 0x55AA55
	pin ^= ((pin & 0xF) << 4) +
		((pin & 0xF) << 8) +
		((pin & 0xF) << 12) +
		((pin & 0xF) << 16) +
		((pin & 0xF) << 20)
	pin %= 10000000
	if pin < 1000000 {
		pin += ((pin % 9) * 1000000) + 1000000
	}
	return int64(pin)
}

func pinDLink1(mac *NetworkAddress) int64 {
	return pinDLink(NewNetworkAddressInt(mac.Integer + 1))
}

func pinASUS(mac *NetworkAddress) int64 {
	b := mac.macBytes()
	var sb strings.Builder
	for i := 0; i < 7; i++ {
		div := 10 - (i+b[1]+b[2]+b[3]+b[4]+b[5])%7
		sb.WriteString(strconv.Itoa((b[i%6] + b[5]) % div))
	}
	v, _ := strconv.ParseInt(sb.String(), 10, 64)
	return v
}

// pinArcadyan implements the Vodafone EasyBox (Arcadyan/Astoria) default WPS PIN
// derivation, as disclosed by Stefan Viehböck (SEC Consult SA-20130805-0).
// The serial number suffix is the last 4 hex digits of the MAC as decimal,
// zero-padded to 5 digits.
func pinArcadyan(mac *NetworkAddress) int64 {
	b := mac.macBytes()
	// mac_int[i] = int(mac_str[i], 16): each of the 12 hex characters.
	m := []int{
		(b[0] >> 4) & 0xF, b[0] & 0xF,
		(b[1] >> 4) & 0xF, b[1] & 0xF,
		(b[2] >> 4) & 0xF, b[2] & 0xF,
		(b[3] >> 4) & 0xF, b[3] & 0xF,
		(b[4] >> 4) & 0xF, b[4] & 0xF,
		(b[5] >> 4) & 0xF, b[5] & 0xF,
	}
	// sn = 'R----%05i' % int(mac_str[8:12], 16) -> 5 decimal digits.
	snDigits := [5]int{}
	n := (b[4] << 8) | b[5]
	for i := 0; i < 5; i++ {
		snDigits[4-i] = n % 10
		n /= 10
	}
	k1 := (snDigits[1] + snDigits[2] + m[10] + m[11]) & 0xF
	k2 := (snDigits[3] + snDigits[4] + m[8] + m[9]) & 0xF
	hpin := [7]int{
		k1 ^ snDigits[4],
		k1 ^ snDigits[3],
		k2 ^ m[9],
		k2 ^ m[10],
		m[10] ^ snDigits[4],
		m[11] ^ snDigits[3],
		k1 ^ snDigits[2],
	}
	var pin int64
	for _, d := range hpin {
		pin = pin*16 + int64(d)
	}
	return pin % 10000000
}

func pinAirocon(mac *NetworkAddress) int64 {
	b := mac.macBytes()
	pin := ((b[0] + b[1]) % 10) +
		(((b[5] + b[0]) % 10) * 10) +
		(((b[4] + b[5]) % 10) * 100) +
		(((b[3] + b[4]) % 10) * 1000) +
		(((b[2] + b[3]) % 10) * 10000) +
		(((b[1] + b[2]) % 10) * 100000) +
		(((b[0] + b[1]) % 10) * 1000000)
	return int64(pin)
}
