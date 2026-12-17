package wps

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

const maxPinListSize = 10000 // warn threshold, not a hard cap

// DefaultPinList returns a small set of well-known default WPS PINs that are
// frequently left unchanged on consumer routers. Always available even when
// the user does not supply a file.
func DefaultPinList() []SuggestedPin {
	pins := []string{
		"12345670", // 1234567 + checksum 0
		"00000000",
		"20122012", // no checksum — kept intentionally (many "defaults" are broken)
		"11111111",
		"22222222",
		"33333333",
		"44444444",
		"55555555",
		"66666666",
		"77777777",
		"88888888",
		"99999999",
		"01234567",
		"16843210",
		"25836941",
		"11223344",
		"12121212",
		"12312312",
		"12341234",
		"11112222",
	}
	out := make([]SuggestedPin, 0, len(pins))
	for _, p := range pins {
		out = append(out, SuggestedPin{
			ID:         "pinlist",
			Name:       "Wordlist",
			Pin:        p,
			Confidence: "HIGH",
			Reason:     "embedded defaults",
		})
	}
	return out
}

// ParsePinLine normalises a single line from a PIN list file.
//
// Accepted formats (after trimming whitespace):
//   - 8-digit PIN  → validated against checksum; mismatch warns but is kept
//   - 7-digit PIN  → checksum digit appended automatically
//
// Returns:
//   - pin:  the normalised PIN string (or "" if rejected)
//   - ok:   true if the line produced a usable PIN
//   - warn: non-empty human-readable warning (e.g. bad checksum)
func ParsePinLine(line string) (pin string, ok bool, warn string) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
		return "", false, ""
	}
	if !isAllDigits(line) {
		return "", false, "not a numeric PIN"
	}
	switch len(line) {
	case 7:
		v, err := strconv.ParseInt(line, 10, 64)
		if err != nil {
			return "", false, "invalid 7-digit PIN"
		}
		return fmt.Sprintf("%s%d", line, Checksum(v)), true, ""
	case 8:
		v, err := strconv.ParseInt(line[:7], 10, 64)
		if err != nil {
			return "", false, "invalid 8-digit PIN"
		}
		expected := Checksum(v)
		if int64(line[7]-'0') != expected {
			// Many "default" PINs in the wild have broken checksums — keep them.
			return line, true, fmt.Sprintf("checksum mismatch (got %d, expected %d)", line[7]-'0', expected)
		}
		return line, true, ""
	default:
		return "", false, fmt.Sprintf("unsupported length %d (want 7 or 8)", len(line))
	}
}

// LoadPinList reads a PIN wordlist file and returns the parsed candidates.
// Blank lines and comment lines (starting with # or //) are skipped.
// Invalid lines are skipped; a warning is returned for each.
//
// If path is empty, only the embedded defaults are returned (no warnings).
// Returns (pins, warnings, error).
func LoadPinList(path string) ([]SuggestedPin, []string, error) {
	if path == "" {
		return DefaultPinList(), nil, nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("pinlist: %w", err)
	}

	lines := strings.Split(string(data), "\n")
	var (
		out   []SuggestedPin
		warns []string
	)
	for i, raw := range lines {
		pin, ok, warn := ParsePinLine(raw)
		if !ok {
			if warn != "" {
				warns = append(warns, fmt.Sprintf("line %d: skipped (%s)", i+1, warn))
			}
			continue
		}
		if warn != "" {
			warns = append(warns, fmt.Sprintf("line %d: %s (kept)", i+1, warn))
		}
		out = append(out, SuggestedPin{
			ID:         "pinlist",
			Name:       "Wordlist",
			Pin:        pin,
			Confidence: "HIGH",
			Reason:     "pinlist:" + path,
		})
	}

	if len(out) == 0 {
		return nil, warns, fmt.Errorf("pinlist: no valid PINs found in %s", path)
	}
	if len(out) > maxPinListSize {
		warns = append(warns, fmt.Sprintf("pinlist contains %d entries (large file — consider a smaller subset)", len(out)))
	}

	return out, warns, nil
}

func isAllDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return len(s) > 0
}