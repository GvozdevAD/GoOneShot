package wps

import (
	"fmt"
	"sort"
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
	ID         string
	Name       string
	Pin        string
	Confidence string // "HIGH", "MED", "LOW" — how strongly the candidate is backed
	Reason     string // human-readable explanation (e.g. "MAC + ESSID", "MAC only", "static")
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

// GetSuggestedFull returns all candidate PINs for a target, enriched with
// confidence levels and FTE (ESSID-derived) candidates when an ESSID is known.
//
// The result is sorted: HIGH confidence first, then MED, then LOW.
//
//   - HIGH: FTE ESSID-derived PIN (when ESSID matches FTE-XXXX), or OUI-matched
//     algorithm confirmed by the ESSID
//   - MED:  OUI-matched algorithm (MAC match only)
//   - LOW:  remaining MAC-derived algorithms (no OUI match)
//
// With an empty essid this returns OUI-matched algorithms (MED) plus all other
// MAC-derived algorithms (LOW) — i.e. the union of the old GetSuggested and
// GetAll(mac, false).
func (g *Generator) GetSuggestedFull(mac, essid string) []SuggestedPin {
	essidUpper := strings.ToUpper(strings.TrimSpace(essid))
	var res []SuggestedPin

	// 1. FTE-specific: ESSID-derived PIN (highest confidence when ESSID matches).
	if IsFTE(essidUpper) {
		pin := GenerateFTEPIN(mac, essidUpper)
		if pin != "" {
			res = append(res, SuggestedPin{
				ID:         "pinFTE",
				Name:       "FTE Router (ESSID)",
				Pin:        pin,
				Confidence: "HIGH",
				Reason:     "MAC + ESSID formula",
			})
		}
	}

	// 2. OUI-matched algorithms from the existing suggestMasks table.
	for _, id := range g.suggest(mac) {
		a := g.algos[id]
		pin := g.Generate(id, mac)
		conf := "MED"
		reason := "MAC match"
		if essidConfirmsAlgo(id, essidUpper) {
			conf = "HIGH"
			reason = "MAC + ESSID confirm"
		}
		res = append(res, SuggestedPin{
			ID:         id,
			Name:       displayName(a),
			Pin:        pin,
			Confidence: conf,
			Reason:     reason,
		})
	}

	// 3. Remaining MAC-derived algorithms (not OUI-matched) — lower confidence.
	known := make(map[string]bool, len(res))
	for _, s := range res {
		known[s.ID] = true
	}
	for _, a := range algoList {
		if a.mode != algoMAC || known[a.id] {
			continue
		}
		res = append(res, SuggestedPin{
			ID:         a.id,
			Name:       displayName(a),
			Pin:        g.Generate(a.id, mac),
			Confidence: "LOW",
			Reason:     "MAC only (no OUI match)",
		})
	}

	// Sort by confidence: HIGH first, then MED, then LOW.
	sort.SliceStable(res, func(i, j int) bool {
		return confidenceRank(res[i].Confidence) < confidenceRank(res[j].Confidence)
	})
	return res
}

func confidenceRank(conf string) int {
	switch conf {
	case "HIGH":
		return 0
	case "MED":
		return 1
	default:
		return 2
	}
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
