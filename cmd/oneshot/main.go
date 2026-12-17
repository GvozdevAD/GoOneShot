// Command oneshot — WPS Pixie Dust / online bruteforce (OneShot ported to Go).
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	assets "GoOneShot/embed"
	"GoOneShot/internal/attack"
	"GoOneShot/internal/scanner"
	"GoOneShot/internal/ui"
	"GoOneShot/internal/version"
	"GoOneShot/internal/wps"
)

func die(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(1)
}

func ifaceUp(iface string, down bool) bool {
	action := "up"
	if down {
		action = "down"
	}
	cmd := exec.Command("ip", "link", "set", iface, action)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stdout
	return cmd.Run() == nil
}

// loadVulnList reads a vuln-list file, or falls back to the embedded default.
func loadVulnList(path string) []string {
	if path != "" {
		if data, err := os.ReadFile(path); err == nil {
			return strings.Split(strings.TrimRight(string(data), "\n"), "\n")
		}
	}
	return strings.Split(strings.TrimRight(assets.VulnWSC, "\n"), "\n")
}

type options struct {
	iface       string
	bssid       string
	essid       string
	pin         string
	pinList     string
	pixieDust   bool
	pixieForce  bool
	showPixie   bool
	bruteforce  bool
	auto        bool
	pbc         bool
	delay       float64
	write       bool
	ifaceDown   bool
	vulnList    string
	loop        bool
	reverseScan bool
	mtkWifi     bool
	openwrt     bool
	verbose     bool
	noColor     bool
	watch       float64
	stableList  bool
}

func parseFlags() *options {
	o := &options{}
	fs := flag.NewFlagSet("oneshot", flag.ExitOnError)

	fs.StringVar(&o.iface, "i", "", "Name of the interface to use")
	fs.StringVar(&o.iface, "interface", "", "Name of the interface to use")
	fs.StringVar(&o.bssid, "b", "", "BSSID of the target AP")
	fs.StringVar(&o.bssid, "bssid", "", "BSSID of the target AP")
	fs.StringVar(&o.essid, "e", "", "ESSID (SSID) of the target AP — enables FTE PIN + confidence boost")
	fs.StringVar(&o.essid, "essid", "", "ESSID (SSID) of the target AP — enables FTE PIN + confidence boost")
	fs.StringVar(&o.pin, "p", "", "Use the specified pin (arbitrary string or 4/8 digit pin)")
	fs.StringVar(&o.pin, "pin", "", "Use the specified pin (arbitrary string or 4/8 digit pin)")
	fs.BoolVar(&o.pixieDust, "K", false, "Run Pixie Dust attack")
	fs.BoolVar(&o.pixieDust, "pixie-dust", false, "Run Pixie Dust attack")
	fs.BoolVar(&o.pixieForce, "F", false, "Run Pixiewps with --force option")
	fs.BoolVar(&o.pixieForce, "pixie-force", false, "Run Pixiewps with --force option")
	fs.BoolVar(&o.showPixie, "X", false, "Always print Pixiewps command")
	fs.BoolVar(&o.showPixie, "show-pixie-cmd", false, "Always print Pixiewps command")
	fs.BoolVar(&o.bruteforce, "B", false, "Run online bruteforce attack")
	fs.BoolVar(&o.bruteforce, "bruteforce", false, "Run online bruteforce attack")
	fs.BoolVar(&o.auto, "A", false, "Auto mode: Pixie Dust, then likely/default PINs")
	fs.BoolVar(&o.auto, "auto", false, "Auto mode: Pixie Dust, then likely/default PINs")
	fs.BoolVar(&o.pbc, "pbc", false, "Run WPS push button connection")
	fs.BoolVar(&o.pbc, "push-button-connect", false, "Run WPS push button connection")
	fs.Float64Var(&o.delay, "d", 0, "Set the delay between pin attempts")
	fs.Float64Var(&o.delay, "delay", 0, "Set the delay between pin attempts")
	fs.BoolVar(&o.write, "w", false, "Write credentials to the file on success")
	fs.BoolVar(&o.write, "write", false, "Write credentials to the file on success")
	fs.BoolVar(&o.ifaceDown, "iface-down", false, "Down network interface when the work is finished")
	fs.StringVar(&o.vulnList, "vuln-list", "", "Use custom file with vulnerable devices list")
	fs.StringVar(&o.pinList, "W", "", "PIN wordlist file (one PIN per line; 7-digit auto-checksummed)")
	fs.StringVar(&o.pinList, "pinlist", "", "PIN wordlist file (one PIN per line; 7-digit auto-checksummed)")
	fs.BoolVar(&o.loop, "l", false, "Run in a loop")
	fs.BoolVar(&o.loop, "loop", false, "Run in a loop")
	fs.BoolVar(&o.reverseScan, "r", false, "Reverse order of networks in the list")
	fs.BoolVar(&o.reverseScan, "reverse-scan", false, "Reverse order of networks in the list")
	fs.BoolVar(&o.mtkWifi, "mtk-wifi", false, "Activate MediaTek Wi-Fi interface driver on startup")
	fs.BoolVar(&o.openwrt, "openwrt", false, "OpenWrt mode: minimal wpa_supplicant config (no update_config, group=0)")
	fs.BoolVar(&o.verbose, "v", false, "Verbose output")
	fs.BoolVar(&o.verbose, "verbose", false, "Verbose output")
	fs.BoolVar(&o.noColor, "no-color", false, "Disable colored/glyph output")
	fs.Float64Var(&o.watch, "watch", 0, "Auto-refresh network list every N seconds (0=off)")
	fs.BoolVar(&o.stableList, "stable-list", false, "Keep network order stable; append newcomers at the bottom")

	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "%s %s — WPS Pixie Dust / bruteforce\n\n", version.Name, version.Version)
		fmt.Fprint(os.Stderr, usageText)
	}
	fs.Parse(os.Args[1:])
	if o.noColor {
		ui.SetRich(false)
	}
	if o.iface == "" {
		fs.Usage()
		die("\n" + ui.Tag(ui.Warn) + " Argument -i/--interface is required")
	}
	return o
}

const usageText = `Usage: oneshot -i <wlan0> [arguments]
       oneshot version

Required:
    -i, --interface=<wlan0>  Name of the interface to use

Optional:
    -b, --bssid=<mac>        BSSID of the target AP
    -e, --essid=<ssid>       ESSID (SSID) of the target AP — enables FTE PIN + confidence boost
    -p, --pin=<wps pin>      Use the specified pin (arbitrary string or 4/8 digit pin)
    -K, --pixie-dust         Run Pixie Dust attack
    -A, --auto               Auto mode: Pixie Dust, then likely/default PINs
    -B, --bruteforce         Run online bruteforce attack
    --pbc                    Run WPS push button connection

Advanced:
    -W, --pinlist=<file>     PIN wordlist file (one PIN per line; 7-digit auto-checksummed)
    -d, --delay=<n>          Delay between pin attempts [0]
    -w, --write              Write AP credentials to the file on success
    -F, --pixie-force        Run Pixiewps with --force option (bruteforce full range)
    -X, --show-pixie-cmd     Always print Pixiewps command
    --vuln-list=<filename>   Custom file with vulnerable devices list (default: embedded)
    --iface-down             Down network interface when the work is finished
    -l, --loop               Run in a loop
    -r, --reverse-scan       Reverse order of networks in the list
    --mtk-wifi               Activate MediaTek Wi-Fi interface driver on start/stop
    --openwrt                OpenWrt mode: minimal wpa_supplicant config (no update_config, group=0)
    -v, --verbose            Verbose output
    --no-color               Disable colored/glyph output
    --watch=<sec>            Auto-refresh network list every N seconds (e.g. 5)
    --stable-list            Keep list order; append new networks at the bottom
`

const wmtWifiPath = "/dev/wmtWifi"

func main() {
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "version", "--version", "-V":
			fmt.Println(version.Line())
			return
		}
	}

	args := parseFlags()

	if os.Geteuid() != 0 {
		die("Run it as root")
	}

	if args.mtkWifi {
		info, err := os.Stat(wmtWifiPath)
		if err != nil || info.Mode()&os.ModeCharDevice == 0 {
			die("Unable to activate MediaTek Wi-Fi interface device (--mtk-wifi): " +
				"/dev/wmtWifi does not exist or it is not a character device")
		}
		os.Chmod(wmtWifiPath, 0o644)
		os.WriteFile(wmtWifiPath, []byte("1"), 0o644)
	}

	if !ifaceUp(args.iface, false) {
		die(fmt.Sprintf("Unable to up interface \"%s\"", args.iface))
	}

	// Handle Ctrl-C: first press sets the interrupt flag (abort current
	// attempt / leave the select prompt); second press runs active cleanup
	// (stop wpa_supplicant) then exits.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT)
	go func() {
		for range sigCh {
			if attack.Interrupted() {
				fmt.Println("\nAborting…")
				attack.SetForceExit(true)
				attack.RunActiveCleanup()
				os.Exit(130)
			}
			attack.SetInterrupted(true)
			fmt.Println() // break mid-prompt line so the next message is clean
		}
	}()

	bssid := args.bssid
	essid := args.essid
	for {
		if attack.ForceExit() {
			break
		}
		attack.SetInterrupted(false)

		if args.pbc {
			companion, err := attack.New(args.iface, args.write, args.verbose, args.openwrt, bssid, "")
			if err != nil {
				die(err.Error())
			}
			attack.SetActiveCleanup(companion.Cleanup)
			ui.Rule()
			companion.SingleConnection("", "", false, true, false, false, false)
			attack.SetActiveCleanup(nil)
			companion.Cleanup()
		} else {
			if bssid == "" {
				// Scan with `iw` while no wpa_supplicant holds the interface,
				// otherwise the two race over nl80211 ("Device or resource
				// busy"). wpa_supplicant is started below, only once a target
				// is chosen.
				watchEvery := time.Duration(0)
				if args.watch > 0 {
					watchEvery = time.Duration(args.watch * float64(time.Second))
				}
				sc := scanner.New(args.iface, loadVulnList(args.vulnList), scanner.Config{
					ReverseScan: args.reverseScan,
					WatchEvery:  watchEvery,
					StableList:  args.stableList,
					Interrupted: attack.Interrupted,
				})
				if !args.loop {
					ui.Stepf("BSSID not specified (--bssid) — scanning for available networks")
				}
				var quit bool
				bssid, essid, quit = sc.PromptNetwork()
				if quit {
					ui.Infof("Exiting…")
					break
				}
			}

			if bssid != "" {
				companion, err := attack.New(args.iface, args.write, args.verbose, args.openwrt, bssid, essid)
				if err != nil {
					die(err.Error())
				}
				attack.SetActiveCleanup(companion.Cleanup)
				ui.Rule()
				if args.pinList != "" {
					pins, warns, err := wps.LoadPinList(args.pinList)
					if err != nil {
						die(err.Error())
					}
					companion.SetPinList(pins)
					ui.Infof("Loaded %d PIN(s) from wordlist", len(pins))
					for _, w := range warns {
						ui.Warnf("%s", w)
					}
				} else {
					companion.SetPinList(wps.DefaultPinList())
				}
				if args.bruteforce {
					companion.SmartBruteforce(bssid, args.pin, args.delay)
				} else if args.auto {
					companion.AutoPwn(bssid, args.showPixie, args.pixieForce)
				} else {
					companion.SingleConnection(bssid, args.pin, args.pixieDust, false,
						args.showPixie, args.pixieForce, false)
				}
				attack.SetActiveCleanup(nil)
				companion.Cleanup()
			} else if args.loop {
				// No networks found — usually the radio is briefly busy right
				// after a previous attempt. Pause before rescanning instead of
				// spinning and spamming errors.
				time.Sleep(2 * time.Second)
			} else {
				ui.Infof("No WPS networks found — exiting.")
			}
		}

		if !args.loop {
			break
		}
		if attack.Interrupted() || attack.ForceExit() {
			ui.Infof("Interrupted — exiting…")
			break
		}
		bssid = ""
	}

	if args.ifaceDown {
		ifaceUp(args.iface, true)
	}
	if args.mtkWifi {
		os.WriteFile(wmtWifiPath, []byte("0"), 0o644)
	}
}
