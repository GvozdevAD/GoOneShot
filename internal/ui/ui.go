// Package ui provides presentation helpers: input, color, truncation,
// and escape-sequence decoding for utility tool output.
package ui

import (
	"bufio"
	"os"
	"strconv"
	"strings"

	runewidth "github.com/mattn/go-runewidth"
)

var stdinReader = bufio.NewReader(os.Stdin)

// Readln prints a prompt and reads a line from stdin.
func Readln(prompt string) string {
	os.Stdout.WriteString(prompt)
	line, _ := stdinReader.ReadString('\n')
	return strings.TrimRight(line, "\r\n")
}

// Colored returns text colored with an ANSI code (green/red/yellow).
func Colored(text, color string) string {
	switch color {
	case "green":
		return "\033[92m" + text + "\033[00m"
	case "red":
		return "\033[91m" + text + "\033[00m"
	case "yellow":
		return "\033[93m" + text + "\033[00m"
	default:
		return text
	}
}

// Truncate shortens or pads a string to the given display width.
func Truncate(s string, length int) string {
	if runewidth.StringWidth(s) <= length {
		return runewidth.FillRight(s, length)
	}
	return runewidth.FillRight(runewidth.Truncate(s, length, "…"), length)
}

// UnescapeToBytes decodes escape sequences (\xNN, \n, \t, ...) into bytes.
// Equivalent to codecs.decode(s, 'unicode-escape').encode('latin1') in the original.
func UnescapeToBytes(s string) []byte {
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			out = append(out, s[i])
			continue
		}
		i++
		switch s[i] {
		case 'x':
			if i+2 < len(s) {
				if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
					out = append(out, byte(v))
					i += 2
					continue
				}
			}
			out = append(out, '\\', s[i])
		case 'n':
			out = append(out, '\n')
		case 't':
			out = append(out, '\t')
		case 'r':
			out = append(out, '\r')
		case '0':
			out = append(out, 0)
		case '\\':
			out = append(out, '\\')
		case '\'':
			out = append(out, '\'')
		case '"':
			out = append(out, '"')
		default:
			out = append(out, '\\', s[i])
		}
	}
	return out
}
