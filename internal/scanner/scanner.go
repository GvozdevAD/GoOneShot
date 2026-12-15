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
	s.stored = report.LoadStored(filepath.Join(cwd, "reports"))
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
			fmt.Println("[!] Error:", line)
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
	fmt.Printf("%-4s %-18s %-25s %-8s %-4s %-27s %s\n",
		"#", "BSSID", "ESSID", "Sec.", "PWR", "WSC device name", "WSC model")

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

	for _, it := range items {
		net := it.net
		model := fmt.Sprintf("%s %s", net.Model, net.ModelNumber)
		parts := []string{
			ui.Truncate(fmt.Sprintf("%d)", it.n), 4),
			ui.Truncate(net.BSSID, 18),
			ui.Truncate(net.essidOrHidden(), 25),
			ui.Truncate(net.SecurityType, 8),
			ui.Truncate(strconv.Itoa(net.Level), 4),
			ui.Truncate(net.DeviceName, 27),
			model,
		}
		line := strings.Join(parts, " ")

		switch {
		case s.stored[[2]string{net.BSSID, net.essidOrHidden()}]:
			fmt.Println(ui.Colored(line, "yellow"))
		case net.WPSLocked:
			fmt.Println(ui.Colored(line, "red"))
		case len(s.vulnList) > 0 && s.vulnList[model]:
			fmt.Println(ui.Colored(line, "green"))
		default:
			fmt.Println(line)
		}
	}
}

// PromptNetwork shows networks and returns the selected BSSID.
func (s *Scanner) PromptNetwork() string {
	networks := s.scan()
	if len(networks) == 0 {
		fmt.Println("[-] No WPS networks found.")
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
			return networks[n-1].BSSID
		}
		fmt.Println("Invalid number")
	}
}
