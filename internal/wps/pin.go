package wps

import (
	"fmt"
	"strings"
)

// Generator produces WPS PIN codes.
type Generator struct {
	algos map[string]wpsAlgo
}

// New initializes a generator with all known algorithms.
func New() *Generator {
	g := &Generator{algos: make(map[string]wpsAlgo, len(algoList))}
	for _, a := range algoList {
		g.algos[a.id] = a
	}
	return g
}

// Checksum is the standard WPS checksum algorithm.
func Checksum(pin int64) int64 {
	accum := int64(0)
	for pin > 0 {
		accum += 3 * (pin % 10)
		pin /= 10
		accum += pin % 10
		pin /= 10
	}
	return (10 - accum%10) % 10
}

// Generate returns a WPS PIN for the given algorithm and MAC address.
func (g *Generator) Generate(algo, mac string) string {
	na := NewNetworkAddress(mac)
	a, ok := g.algos[algo]
	if !ok {
		return ""
	}
	if algo == "pinEmpty" {
		return ""
	}
	pin := a.gen(na) % 10000000
	return fmt.Sprintf("%07d%d", pin, Checksum(pin))
}

// SuggestedPin is a suggested PIN with a human-readable description.
type SuggestedPin struct {
	ID   string
	Name string
	Pin  string
}

// GetAll returns all PINs for a MAC.
func (g *Generator) GetAll(mac string, getStatic bool) []SuggestedPin {
	var res []SuggestedPin
	for _, a := range algoList {
		if a.mode == algoStatic && !getStatic {
			continue
		}
		res = append(res, SuggestedPin{ID: a.id, Name: displayName(a), Pin: g.Generate(a.id, mac)})
	}
	return res
}

// GetSuggested returns OUI-matched suggested PINs.
func (g *Generator) GetSuggested(mac string) []SuggestedPin {
	var res []SuggestedPin
	for _, id := range g.suggest(mac) {
		a := g.algos[id]
		res = append(res, SuggestedPin{ID: id, Name: displayName(a), Pin: g.Generate(id, mac)})
	}
	return res
}

// GetSuggestedList returns only the PIN values for suggested algorithms.
func (g *Generator) GetSuggestedList(mac string) []string {
	var res []string
	for _, id := range g.suggest(mac) {
		res = append(res, g.Generate(id, mac))
	}
	return res
}

// GetLikely returns the most likely PIN, or "".
func (g *Generator) GetLikely(mac string) string {
	res := g.GetSuggestedList(mac)
	if len(res) > 0 {
		return res[0]
	}
	return ""
}

func displayName(a wpsAlgo) string {
	if a.mode == algoStatic {
		return "Static PIN — " + a.name
	}
	return a.name
}

// suggest picks algorithms by MAC prefix (priority order).
func (g *Generator) suggest(mac string) []string {
	m := strings.ToUpper(strings.ReplaceAll(mac, ":", ""))
	var res []string
	for _, entry := range suggestMasks {
		for _, mask := range entry.masks {
			if strings.HasPrefix(m, mask) {
				res = append(res, entry.id)
				break
			}
		}
	}
	return res
}
