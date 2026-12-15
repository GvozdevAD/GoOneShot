// Package scanner scans Wi-Fi networks via `iw` and prints a WPS network table.
package scanner

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"GoOneShot/internal/report"
	"GoOneShot/internal/ui"
)

// weakSignalDbm is the level at or below which WPS is unlikely to complete, so
// selecting such a target prints a heads-up (the attack still runs).
const weakSignalDbm = -85

// Network is one access point from scan results.
type Network struct {
	BSSID        string
	ESSID        string
	HasESSID     bool
	Level        int
	SecurityType string
	WPS          string
	WPSLocked    bool
	Model        string
	ModelNumber  string
	DeviceName   string
}

// Scanner parses the output of `iw dev <iface> scan`.
type Scanner struct {
	iface       string
	vulnList    map[string]bool
	stored      map[[2]string]bool
	attempts    map[string]report.Attempt // uppercase BSSID -> aggregated history
	reverseScan bool
}

// New creates a scanner and loads the list of already known networks.
func New(iface string, vulnList []string, reverseScan bool) *Scanner {
	s := &Scanner{
		iface:       iface,
		vulnList:    make(map[string]bool),
		reverseScan: reverseScan,
	}
	for _, v := range vulnList {
		if v != "" {
			s.vulnList[v] = true
		}
	}
	cwd, _ := os.Getwd()
	reportsDir := filepath.Join(cwd, "reports")
	s.stored = report.LoadStored(reportsDir)
	s.attempts = report.LoadAttempts(reportsDir)
	return s
}

type matcher struct {
	re *regexp.Regexp
	fn func(res []string, nets *[]*Network)
}

func lastNet(nets *[]*Network) *Network { return (*nets)[len(*nets)-1] }

var (
	reBSS        = regexp.MustCompile(`^BSS (\S+)( )?\(on \w+\)`)
	reSSID       = regexp.MustCompile(`^SSID: (.*)`)
	reSignal     = regexp.MustCompile(`^signal: ([+-]?([0-9]*[.])?[0-9]+) dBm`)
	reCapability = regexp.MustCompile(`^(capability): (.+)`)
	reRSN        = regexp.MustCompile(`^(RSN):\t [*] Version: (\d+)`)
	reWPA        = regexp.MustCompile(`^(WPA):\t [*] Version: (\d+)`)
	reWPS        = regexp.MustCompile(`^WPS:\t [*] Version: (([0-9]*[.])?[0-9]+)`)
	reWPSLocked  = regexp.MustCompile(`^ [*] AP setup locked: (0x[0-9]+)`)
	reModel      = regexp.MustCompile(`^ [*] Model: (.*)`)
	reModelNum   = regexp.MustCompile(`^ [*] Model Number: (.*)`)
	reDevName    = regexp.MustCompile(`^ [*] Device name: (.*)`)
)

func handleSecurityType(res []string, nets *[]*Network) {
	n := lastNet(nets)
	sec := n.SecurityType
	switch res[1] {
	case "capability":
		if strings.Contains(res[2], "Privacy") {
			sec = "WEP"
		} else {
			sec = "Open"
		}
	default:
		switch sec {
		case "WEP":
			if res[1] == "RSN" {
				sec = "WPA2"
			} else if res[1] == "WPA" {
				sec = "WPA"
			}
		case "WPA":
			if res[1] == "RSN" {
				sec = "WPA/WPA2"
			}
		case "WPA2":
			if res[1] == "WPA" {
				sec = "WPA/WPA2"
			}
		}
	}
	n.SecurityType = sec
}

// scan returns a signal-sorted list of WPS networks, or nil.
func (s *Scanner) scan() []*Network {
	matchers := []matcher{
		{reBSS, func(res []string, nets *[]*Network) {
			*nets = append(*nets, &Network{SecurityType: "Unknown", BSSID: strings.ToUpper(res[1])})
		}},
		{reSSID, func(res []string, nets *[]*Network) {
			n := lastNet(nets)
			n.ESSID = string(ui.UnescapeToBytes(res[1]))
			n.HasESSID = true
		}},
		{reSignal, func(res []string, nets *[]*Network) {
			f, _ := strconv.ParseFloat(res[1], 64)
			lastNet(nets).Level = int(f)
		}},
		{reCapability, handleSecurityType},
		{reRSN, handleSecurityType},
		{reWPA, handleSecurityType},
		{reWPS, func(res []string, nets *[]*Network) {
			lastNet(nets).WPS = res[1]
		}},
		{reWPSLocked, func(res []string, nets *[]*Network) {
			flag, _ := strconv.ParseInt(res[1], 0, 64)
			if flag != 0 {
				lastNet(nets).WPSLocked = true
			}
		}},
		{reModel, func(res []string, nets *[]*Network) {
			lastNet(nets).Model = string(ui.UnescapeToBytes(res[1]))
		}},
		{reModelNum, func(res []string, nets *[]*Network) {
			lastNet(nets).ModelNumber = string(ui.UnescapeToBytes(res[1]))
		}},
		{reDevName, func(res []string, nets *[]*Network) {
			lastNet(nets).DeviceName = string(ui.UnescapeToBytes(res[1]))
		}},
	}

	out, _ := exec.Command("iw", "dev", s.iface, "scan").CombinedOutput()
	lines := strings.Split(string(out), "\n")
	var nets []*Network
	for _, line := range lines {
		if strings.HasPrefix(line, "command failed:") {
			ui.Warnf("Error: %s", line)
			return nil
		}
		line = strings.Trim(line, "\t")
		for _, m := range matchers {
			if res := m.re.FindStringSubmatch(line); res != nil {
				m.fn(res, &nets)
			}
		}
	}

	var filtered []*Network
	for _, n := range nets {
		if n.WPS != "" {
			filtered = append(filtered, n)
		}
	}
	if len(filtered) == 0 {
		return nil
	}

	sort.SliceStable(filtered, func(i, j int) bool {
		return filtered[i].Level > filtered[j].Level
	})
	return filtered
}

func (n *Network) essidOrHidden() string {
	if n.HasESSID {
		return n.ESSID
	}
	return "HIDDEN"
}

// printNetworks prints a table of discovered networks.
func (s *Scanner) printNetworks(networks []*Network) {
	if len(s.vulnList) > 0 {
		fmt.Printf("Network marks: %s | %s | %s\n",
			ui.Colored("Possibly vulnerable", "green"),
			ui.Colored("WPS locked", "red"),
			ui.Colored("Already stored", "yellow"))
	}
	fmt.Println("Networks list:")

	type item struct {
		n   int
		net *Network
	}
	items := make([]item, len(networks))
	for i, net := range networks {
		items[i] = item{i + 1, net}
	}
	if s.reverseScan {
		for i, j := 0, len(items)-1; i < j; i, j = i+1, j-1 {
			items[i], items[j] = items[j], items[i]
		}
	}

	widths := []int{4, 17, 22, 8, 4, 24, 16, 14}
	header := []string{
		ui.Truncate("#", widths[0]),
		ui.Truncate("BSSID", widths[1]),
		ui.Truncate("ESSID", widths[2]),
		ui.Truncate("Sec.", widths[3]),
		ui.Truncate("PWR", widths[4]),
		ui.Truncate("WSC device name", widths[5]),
		ui.Truncate("WSC model", widths[6]),
		ui.Truncate("Status", widths[7]),
	}
	for i := range header {
		header[i] = ui.Colored(header[i], "dim")
	}

	rows := make([][]string, 0, len(items))
	for _, it := range items {
		net := it.net
		model := strings.TrimSpace(fmt.Sprintf("%s %s", net.Model, net.ModelNumber))

		// Attack history for this BSSID, from least to most authoritative:
		// a recorded attempt < the beacon's lock bit < a stored password.
		statusText, statusColor := formatAttemptStatus(s.attempts[net.BSSID])
		if net.WPSLocked {
			statusText, statusColor = "locked", "red"
		}
		if s.stored[[2]string{net.BSSID, net.essidOrHidden()}] {
			statusText, statusColor = "cracked", "green"
		}

		cells := []string{
			ui.Truncate(fmt.Sprintf("%d)", it.n), widths[0]),
			ui.Truncate(net.BSSID, widths[1]),
			ui.Truncate(net.essidOrHidden(), widths[2]),
			ui.Truncate(net.SecurityType, widths[3]),
			ui.Truncate(strconv.Itoa(net.Level), widths[4]),
			ui.Truncate(net.DeviceName, widths[5]),
			ui.Truncate(model, widths[6]),
			ui.Truncate(statusText, widths[7]),
		}
		switch {
		case s.stored[[2]string{net.BSSID, net.essidOrHidden()}]:
			colorCells(cells, "yellow")
		case net.WPSLocked:
			colorCells(cells, "red")
		case len(s.vulnList) > 0 && s.vulnList[model]:
			colorCells(cells, "green")
		default:
			// Neutral row: tint only the signal cell by strength.
			cells[4] = ui.Signal(cells[4])
		}
		// The Status cell keeps its own green/red regardless of row tint.
		if statusColor != "" {
			cells[7] = ui.Colored(ui.Truncate(statusText, widths[7]), statusColor)
		}
		rows = append(rows, cells)
	}

	fmt.Println(ui.Table(widths, header, rows))
}

// colorCells tints every cell of a row with the same color.
func colorCells(cells []string, color string) {
	for i := range cells {
		cells[i] = ui.Colored(cells[i], color)
	}
}

// formatAttemptStatus builds a compact Status cell from journal history, e.g.
// "cracked", "weak×2", "failed M5", "failed×3 M4". Empty Attempt yields "".
func formatAttemptStatus(a report.Attempt) (text, color string) {
	if a.Result == "" && a.Count == 0 {
		return "", ""
	}
	label, color := a.Result, "red"
	switch a.Result {
	case "success":
		label, color = "cracked", "green"
	case "weak":
		color = "yellow"
	case "failed", "locked":
		color = "red"
	}
	if a.Result != "success" {
		if a.Count > 1 {
			label = fmt.Sprintf("%s×%d", label, a.Count)
		}
		if a.LastM > 0 {
			label = fmt.Sprintf("%s M%d", label, a.LastM)
		}
	}
	return label, color
}

// PromptNetwork shows networks and returns the selected BSSID.
func (s *Scanner) PromptNetwork() string {
	networks := s.scan()
	if len(networks) == 0 {
		ui.Failf("No WPS networks found.")
		return ""
	}
	s.printNetworks(networks)
	for {
		in := strings.ToLower(ui.Readln("Select target (press Enter to refresh): "))
		if in == "r" || in == "0" || in == "" {
			return s.PromptNetwork()
		}
		n, err := strconv.Atoi(in)
		if err == nil && n >= 1 && n <= len(networks) {
			sel := networks[n-1]
			if sel.Level <= weakSignalDbm {
				ui.Warnf("Selected AP has a weak signal (%d dBm) — WPS may not complete; move closer for best results", sel.Level)
			}
			if a, ok := s.attempts[sel.BSSID]; ok && a.Count > 0 {
				detail := fmt.Sprintf("Journal: %s, %d attempt(s)", a.Result, a.Count)
				if a.LastM > 0 {
					detail += fmt.Sprintf(", reached M%d", a.LastM)
				}
				if a.LastSeen != "" {
					detail += fmt.Sprintf(", last %s", a.LastSeen)
				}
				ui.Infof("%s", detail)
			}
			return sel.BSSID
		}
		fmt.Println("Invalid number")
	}
}
