// Package ui provides presentation helpers: input, color, truncation,
// and escape-sequence decoding for utility tool output.
package ui

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"

	runewidth "github.com/mattn/go-runewidth"
)

var stdinReader = bufio.NewReader(os.Stdin)

// richOutput is true when colored/glyph output is appropriate: stdout is a
// terminal and NO_COLOR is not set. It can be forced off via SetRich (e.g. the
// --no-color flag), so colors never leak into pipes or log files.
var richOutput = detectRich()

func detectRich() bool {
	if _, ok := os.LookupEnv("NO_COLOR"); ok {
		return false
	}
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// SetRich forces rich (colored/glyph) output on or off.
func SetRich(v bool) { richOutput = v }

// Rich reports whether rich output is enabled.
func Rich() bool { return richOutput }

// Readln prints a prompt and reads a line from stdin.
func Readln(prompt string) string {
	os.Stdout.WriteString(prompt)
	line, _ := stdinReader.ReadString('\n')
	return strings.TrimRight(line, "\r\n")
}

var ansiCodes = map[string]string{
	"green":   "92",
	"red":     "91",
	"yellow":  "93",
	"cyan":    "96",
	"magenta": "95",
	"blue":    "94",
	"gray":    "90",
	"dim":     "2",
	"bold":    "1",
}

// Colored returns text wrapped in an ANSI color/style, or unchanged when rich
// output is disabled or the color is unknown.
func Colored(text, color string) string {
	code, ok := ansiCodes[color]
	if !richOutput || !ok {
		return text
	}
	return "\033[" + code + "m" + text + "\033[0m"
}

type tagStyle struct{ glyph, ascii, color string }

// Semantic prefix kinds used across the CLI.
const (
	Success = "success"
	Fail    = "fail"
	Warn    = "warn"
	Step    = "step"
	Info    = "info"
	Pixie   = "pixie"
	Ask     = "ask"
)

var tags = map[string]tagStyle{
	Success: {"✓", "[+]", "green"},
	Fail:    {"✗", "[-]", "red"},
	Warn:    {"!", "[!]", "yellow"},
	Step:    {"»", "[*]", "cyan"},
	Info:    {"·", "[i]", "gray"},
	Pixie:   {"✦", "[P]", "magenta"},
	Ask:     {"?", "[?]", "cyan"},
}

// Tag renders a semantic prefix: a colored glyph in rich mode, or a plain
// bracketed tag (e.g. "[+]") otherwise.
func Tag(kind string) string {
	t, ok := tags[kind]
	if !ok {
		return ""
	}
	if richOutput {
		return Colored(t.glyph, t.color)
	}
	return t.ascii
}

func line(kind, msg string) string { return Tag(kind) + " " + msg }

// Successf, Failf, Warnf, Stepf, Infof, Pixief print a tagged line to stdout.
func Successf(format string, a ...any) { fmt.Println(line(Success, fmt.Sprintf(format, a...))) }
func Failf(format string, a ...any)    { fmt.Println(line(Fail, fmt.Sprintf(format, a...))) }
func Warnf(format string, a ...any)    { fmt.Println(line(Warn, fmt.Sprintf(format, a...))) }
func Stepf(format string, a ...any)    { fmt.Println(line(Step, fmt.Sprintf(format, a...))) }
func Infof(format string, a ...any)    { fmt.Println(line(Info, fmt.Sprintf(format, a...))) }
func Pixief(format string, a ...any)   { fmt.Println(line(Pixie, fmt.Sprintf(format, a...))) }

// Prompt builds a tagged prompt string (no newline) for use with Readln.
func Prompt(kind, msg string) string { return line(kind, msg) }

// Signal colors a dBm value by strength (green/yellow/red). Non-numeric input
// is returned unchanged.
func Signal(s string) string {
	v, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return s
	}
	switch {
	case v >= -50:
		return Colored(s, "green")
	case v >= -70:
		return Colored(s, "yellow")
	default:
		return Colored(s, "red")
	}
}

// Box renders lines inside a titled frame (box-drawing in rich mode, ASCII
// otherwise). In rich mode the frame is tinted green (used for success output).
func Box(title string, lines []string) string {
	titleW := runewidth.StringWidth(title)
	contentW := titleW + 1
	for _, l := range lines {
		if w := runewidth.StringWidth(l); w > contentW {
			contentW = w
		}
	}
	w := contentW + 2

	tl, tr, bl, br, h, v := "+", "+", "+", "+", "-", "|"
	if richOutput {
		tl, tr, bl, br, h, v = "┌", "┐", "└", "┘", "─", "│"
	}

	var b strings.Builder
	head := h + " " + title + " "
	b.WriteString(tl + head + strings.Repeat(h, w-runewidth.StringWidth(head)) + tr + "\n")
	for _, l := range lines {
		pad := w - 1 - runewidth.StringWidth(l)
		if pad < 0 {
			pad = 0
		}
		b.WriteString(v + " " + l + strings.Repeat(" ", pad) + v + "\n")
	}
	b.WriteString(bl + strings.Repeat(h, w) + br)
	if richOutput {
		return Colored(b.String(), "green")
	}
	return b.String()
}

// Rule prints a dim horizontal divider to stdout.
func Rule() {
	ch := "-"
	if richOutput {
		ch = "─"
	}
	fmt.Println(Colored(strings.Repeat(ch, 72), "dim"))
}

// Table renders a bordered table. widths are the display width of each column;
// header and every row must supply len(widths) cells already padded/truncated
// to those widths (cells may contain ANSI color — it is not re-measured here).
func Table(widths []int, header []string, rows [][]string) string {
	tl, tr, bl, br := "+", "+", "+", "+"
	tj, mj, bj := "+", "+", "+"
	lj, rj := "+", "+"
	h, v := "-", "|"
	if richOutput {
		tl, tr, bl, br = "┌", "┐", "└", "┘"
		tj, mj, bj = "┬", "┼", "┴"
		lj, rj = "├", "┤"
		h, v = "─", "│"
	}

	border := func(left, mid, right string) string {
		var b strings.Builder
		b.WriteString(left)
		for i, w := range widths {
			b.WriteString(strings.Repeat(h, w+2))
			if i < len(widths)-1 {
				b.WriteString(mid)
			}
		}
		b.WriteString(right)
		return b.String()
	}
	row := func(cells []string) string {
		var b strings.Builder
		b.WriteString(v)
		for i := range widths {
			cell := ""
			if i < len(cells) {
				cell = cells[i]
			}
			b.WriteString(" " + cell + " " + v)
		}
		return b.String()
	}

	var b strings.Builder
	b.WriteString(border(tl, tj, tr) + "\n")
	b.WriteString(row(header) + "\n")
	b.WriteString(border(lj, mj, rj) + "\n")
	for _, r := range rows {
		b.WriteString(row(r) + "\n")
	}
	b.WriteString(border(bl, bj, br))
	return b.String()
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
