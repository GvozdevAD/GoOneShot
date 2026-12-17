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
	"time"

	"GoOneShot/internal/report"
	"GoOneShot/internal/ui"
	"GoOneShot/internal/version"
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
	IsNew        bool // set when StableList appends a BSSID first seen this refresh
}

// Config controls scanner presentation and refresh behaviour.
type Config struct {
	ReverseScan bool
	// WatchEvery, when > 0, auto-rescans while waiting for a selection.
	WatchEvery time.Duration
	// StableList keeps previously seen BSSIDs in place and appends newcomers
	// at the bottom (so selection numbers do not jump between refreshes).
	StableList bool
	// Interrupted, when set, is polled during prompts so Ctrl-C can abort
	// cleanly (returns quit from PromptNetwork).
	Interrupted func() bool
}

// Scanner parses the output of `iw dev <iface> scan`.
type Scanner struct {
	iface       string
	vulnList    map[string]bool
	stored      map[[2]string]bool
	attempts    map[string]report.Attempt // uppercase BSSID -> aggregated history
	reverseScan bool
	watchEvery  time.Duration
	stableList  bool
	interrupted func() bool

	// stableOrder is the BSSID order when StableList is enabled.
	stableOrder []string
}

// New creates a scanner and loads the list of already known networks.
func New(iface string, vulnList []string, cfg Config) *Scanner {
	s := &Scanner{
		iface:       iface,
		vulnList:    make(map[string]bool),
		reverseScan: cfg.ReverseScan,
		watchEvery:  cfg.WatchEvery,
		stableList:  cfg.StableList,
		interrupted: cfg.Interrupted,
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
	reBSS = regexp.MustCompile(`^BSS (\S+)\s*\(on ([^\s)]+)\)`)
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

// rawScan runs `iw` once and returns WPS networks (unsorted), or nil on error/empty.
func (s *Scanner) rawScan() []*Network {
	spin := ui.StartSpinner("Scanning")
	out, err := exec.Command("iw", "dev", s.iface, "scan").CombinedOutput()
	spin.Stop()
	if err != nil {
		ui.Warnf("iw scan failed: %v (output: %s)", err, strings.TrimSpace(string(out)))
		return nil
	}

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
	return filtered
}

// mergeStable keeps prior BSSID order, updates fields from the fresh scan, and
// appends newly seen networks at the bottom.
func (s *Scanner) mergeStable(fresh []*Network) []*Network {
	byBSSID := make(map[string]*Network, len(fresh))
	for _, n := range fresh {
		byBSSID[n.BSSID] = n
	}

	known := make(map[string]bool, len(s.stableOrder))
	for _, bssid := range s.stableOrder {
		known[bssid] = true
	}

	var out []*Network
	for _, bssid := range s.stableOrder {
		if n, ok := byBSSID[bssid]; ok {
			n.IsNew = false
			out = append(out, n)
		}
		// Missing this scan: hide for now, keep slot in stableOrder so numbers
		// stay stable when it reappears.
	}

	var newcomers []*Network
	for _, n := range fresh {
		if known[n.BSSID] {
			continue
		}
		n.IsNew = true
		newcomers = append(newcomers, n)
	}
	sort.SliceStable(newcomers, func(i, j int) bool {
		return newcomers[i].Level > newcomers[j].Level
	})
	for _, n := range newcomers {
		s.stableOrder = append(s.stableOrder, n.BSSID)
	}
	return append(out, newcomers...)
}

// scan returns the network list ready for display (sorted or stable-merged).
func (s *Scanner) scan() []*Network {
	fresh := s.rawScan()
	if len(fresh) == 0 {
		return nil
	}
	if s.stableList {
		if len(s.stableOrder) == 0 {
			sort.SliceStable(fresh, func(i, j int) bool {
				return fresh[i].Level > fresh[j].Level
			})
			for _, n := range fresh {
				s.stableOrder = append(s.stableOrder, n.BSSID)
			}
			return fresh
		}
		return s.mergeStable(fresh)
	}
	sort.SliceStable(fresh, func(i, j int) bool {
		return fresh[i].Level > fresh[j].Level
	})
	return fresh
}

func (n *Network) essidOrHidden() string {
	if n.HasESSID {
		return n.ESSID
	}
	return "HIDDEN"
}

// printNetworks prints a table of discovered networks.
func (s *Scanner) printNetworks(networks []*Network) {
	fmt.Printf("%s %s\n",
		ui.Colored(version.Name, "cyan"),
		ui.Colored(version.Version, "dim"))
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
	if s.reverseScan && !s.stableList {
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

		statusText, statusColor := formatAttemptStatus(s.attempts[net.BSSID])
		if net.WPSLocked {
			statusText, statusColor = "locked", "red"
		}
		if s.stored[[2]string{net.BSSID, net.essidOrHidden()}] {
			statusText, statusColor = "cracked", "green"
		}
		if net.IsNew && statusText == "" {
			statusText, statusColor = "new", "cyan"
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
			cells[4] = ui.Signal(cells[4])
		}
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

func (s *Scanner) selectPrompt() string {
	if s.watchEvery > 0 {
		return "Select target (Enter=now, e=exit): "
	}
	return "Select target (Enter=refresh, e=exit): "
}

func countdownLabel(d time.Duration) string {
	sec := int((d + time.Second - 1) / time.Second) // ceil
	if sec < 0 {
		sec = 0
	}
	return ui.Colored(fmt.Sprintf("Auto-refresh in %ds", sec), "dim")
}

func isQuitCmd(in string) bool {
	switch strings.ToLower(strings.TrimSpace(in)) {
	case "e", "exit", "q", "quit":
		return true
	default:
		return false
	}
}

func (s *Scanner) wasInterrupted() bool {
	return s.interrupted != nil && s.interrupted()
}

// PromptNetwork shows networks and returns the selected BSSID.
// quit is true when the user asked to leave (e/exit/q/quit or Ctrl-C).
//
// Input comes from the process-wide ui.StdinLines reader so -l loops do not
// spawn orphan ReadLine goroutines that steal later keystrokes. Pending input
// always wins over --watch auto-refresh.
func (s *Scanner) PromptNetwork() (bssid, essid string, quit bool) {
	inputCh := ui.StdinLines()
	ui.DrainStdin()

	networks, ok := s.refreshList(false)
	if s.wasInterrupted() {
		return "", "", true
	}
	if !ok {
		return "", "", false
	}

	// With --watch: countdown lives on the line ABOVE the input prompt and is
	// rewritten in place (ANSI save/restore) so typed characters are not wiped.
	deadline := time.Now()
	promptShown := false
	scanning := false

	printPromptBlock := func() {
		if s.watchEvery > 0 {
			left := time.Until(deadline)
			if left < 0 {
				left = 0
			}
			fmt.Println(countdownLabel(left))
		}
		fmt.Print(s.selectPrompt())
		promptShown = true
	}
	updateCountdown := func() {
		if scanning || !promptShown || s.watchEvery <= 0 || !ui.Rich() {
			return
		}
		left := time.Until(deadline)
		if left < 0 {
			left = 0
		}
		ui.RewriteLineAbove(countdownLabel(left))
	}

	var watchTimer *time.Timer
	var watchC <-chan time.Time
	var countdownTick *time.Ticker
	if s.watchEvery > 0 {
		deadline = time.Now().Add(s.watchEvery)
		watchTimer = time.NewTimer(s.watchEvery)
		defer watchTimer.Stop()
		watchC = watchTimer.C
		countdownTick = time.NewTicker(time.Second)
		defer countdownTick.Stop()
	}
	printPromptBlock()

	armWatch := func() {
		if watchTimer == nil {
			return
		}
		deadline = time.Now().Add(s.watchEvery)
		if !watchTimer.Stop() {
			select {
			case <-watchTimer.C:
			default:
			}
		}
		watchTimer.Reset(s.watchEvery)
	}
	// After reprinting the prompt block, only re-arm the timer (countdown line
	// was just printed). After a kept prompt (invalid/empty handled elsewhere),
	// rewrite the existing countdown line.
	resetWatchKeepPrompt := func() {
		armWatch()
		updateCountdown()
	}
	poll := time.NewTicker(200 * time.Millisecond)
	defer poll.Stop()

	var countdownC <-chan time.Time
	if countdownTick != nil {
		countdownC = countdownTick.C
	}

	afterRefresh := func() {
		armWatch()
		printPromptBlock()
	}

	// applyLine handles one submitted line against the current networks list.
	// cont=true means keep prompting; otherwise bssid/quit are the result.
	applyLine := func(in string) (bssid, essid string, quit, cont bool) {
		in = strings.ToLower(strings.TrimSpace(in))
		if s.wasInterrupted() || isQuitCmd(in) {
			return "", "", true, false
		}
		if in == "" || in == "r" || in == "0" {
			scanning = true
			promptShown = false
			refreshed, ok := s.refreshList(s.watchEvery > 0)
			scanning = false
			if s.wasInterrupted() {
				return "", "", true, false
			}
			if ok {
				networks = refreshed
			}
			afterRefresh()
			return "", "", false, true
		}
		if b, e := s.pick(networks, in); b != "" {
			return b, e, false, false
		}
		fmt.Println("Invalid number")
		printPromptBlock()
		return "", "", false, true
	}

	for {
		if s.wasInterrupted() {
			return "", "", true
		}

		// Prefer any line the user already submitted over a watch tick.
		select {
		case in := <-inputCh:
			b, e, q, cont := applyLine(in)
			if q {
				return "", "", true
			}
			if !cont {
				return b, e, false
			}
			resetWatchKeepPrompt()
			continue
		default:
		}

		select {
		case <-poll.C:
			if s.wasInterrupted() {
				return "", "", true
			}
		case <-countdownC:
			updateCountdown()
		case in := <-inputCh:
			b, e, q, cont := applyLine(in)
			if q {
				return "", "", true
			}
			if !cont {
				return b, e, false
			}
			resetWatchKeepPrompt()
		case <-watchC:
			// Timer and Enter can race; if a line is already queued, take it.
			select {
			case in := <-inputCh:
				b, e, q, cont := applyLine(in)
				if q {
					return "", "", true
				}
				if !cont {
					return b, e, false
				}
				resetWatchKeepPrompt()
				continue
			default:
			}

			// Scan in the background so a number typed during the spinner still
			// selects from the list that was on screen (not lost to refresh).
			type scanRes struct {
				nets []*Network
				ok   bool
			}
			scanning = true
			promptShown = false
			done := make(chan scanRes, 1)
			go func() {
				n, ok := s.refreshList(true)
				done <- scanRes{n, ok}
			}()

			select {
			case in := <-inputCh:
				in = strings.ToLower(strings.TrimSpace(in))
				if s.wasInterrupted() || isQuitCmd(in) {
					<-done // let iw finish before we return
					scanning = false
					return "", "", true
				}
				if in == "" || in == "r" || in == "0" {
					// User asked to refresh while one is already running — wait.
					r := <-done
					scanning = false
					if r.ok {
						networks = r.nets
					}
					if s.wasInterrupted() {
						return "", "", true
					}
					afterRefresh()
					continue
				}
				if b, e := s.pick(networks, in); b != "" {
					<-done // release the interface before the attack starts
					scanning = false
					return b, e, false
				}
				fmt.Println("Invalid number")
				r := <-done
				scanning = false
				if r.ok {
					networks = r.nets
				}
				afterRefresh()
			case r := <-done:
				scanning = false
				if r.ok {
					networks = r.nets
				}
				if s.wasInterrupted() {
					return "", "", true
				}
				afterRefresh()
			}
		}
	}
}

// refreshList runs a scan and prints the table. clear clears the screen first
// (used for --watch redraws). ok is false when nothing was found (or interrupt).
func (s *Scanner) refreshList(clear bool) (networks []*Network, ok bool) {
	if clear {
		ui.ClearScreen()
	}
	networks = s.scan()
	if s.wasInterrupted() {
		return nil, false
	}
	if len(networks) == 0 {
		ui.Failf("No WPS networks found.")
		return nil, false
	}
	s.printNetworks(networks)
	return networks, true
}

func (s *Scanner) pick(networks []*Network, in string) (bssid, essid string) {
	n, err := strconv.Atoi(in)
	if err != nil || n < 1 || n > len(networks) {
		return "", ""
	}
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
	return sel.BSSID, sel.ESSID
}
