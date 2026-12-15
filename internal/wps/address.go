// Package wps implements WPS PIN generation and MAC address representation.
// The package performs no I/O and is easy to unit-test.
package wps

import (
	"fmt"
	"strconv"
	"strings"
)

// NetworkAddress represents a MAC address in string and integer form.
type NetworkAddress struct {
	Integer uint64
	String  string
}

// NewNetworkAddress creates an address from a string like "00:11:22:33:44:55".
func NewNetworkAddress(mac string) *NetworkAddress {
	s := strings.ToUpper(strings.NewReplacer("-", ":", ".", ":").Replace(mac))
	integer := mac2int(s)
	return &NetworkAddress{Integer: integer, String: int2mac(integer)}
}

// NewNetworkAddressInt creates an address from an integer value.
func NewNetworkAddressInt(mac uint64) *NetworkAddress {
	return &NetworkAddress{Integer: mac, String: int2mac(mac)}
}

func mac2int(mac string) uint64 {
	clean := strings.ReplaceAll(mac, ":", "")
	v, _ := strconv.ParseUint(clean, 16, 64)
	return v
}

func int2mac(mac uint64) string {
	h := fmt.Sprintf("%012X", mac)
	parts := make([]string, 0, 6)
	for i := 0; i < 12; i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

// macBytes returns the 6 MAC bytes as []int (like split(':') in Python).
func (n *NetworkAddress) macBytes() []int {
	parts := strings.Split(n.String, ":")
	b := make([]int, len(parts))
	for i, p := range parts {
		v, _ := strconv.ParseInt(p, 16, 32)
		b[i] = int(v)
	}
	return b
}
