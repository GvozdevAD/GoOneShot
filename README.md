# GoOneShot

A Go port of [OneShot](https://github.com/Intek13x/OneShot) (WPS Pixie Dust / online bruteforce).
Builds into a single static binary with a modern CLI (colors, table, attempt journal, auto mode).

## Runtime dependencies (Linux only)
- `wpa_supplicant` (built with `CONFIG_WPS=y`)
- `pixiewps`
- `iw`
- run as `root`

## Install (Linux amd64 / arm64)
Downloads the latest GitHub Release binary, installs deps (`wpasupplicant`, `iw`, `wget`, tries `pixiewps`), and creates a `gooneshot` symlink in `/usr/local/bin`:

```bash
curl -fsSL https://raw.githubusercontent.com/GvozdevAD/GoOneShot/main/install.sh | sudo bash
# pin a version:
# curl -fsSL …/install.sh | sudo bash -s -- 0.1.0
```

Then: `sudo gooneshot -i wlan0 -A -l -w`

## Build
```bash
make build        # native → dist/oneshot
make linux        # static Linux amd64 → dist/oneshot-linux-amd64
make linux-arm    # static Linux arm64 → dist/oneshot-linux-arm64
make openwrt      # static arm64 for OpenWrt → dist/oneshot-openwrt-arm64
make release      # linux + linux-arm + checksums.txt
make test
```

`vulnwsc.txt` is embedded via `//go:embed` — the binary is self-contained.

Version lives in `VERSION` and is baked in at build time
(`-X GoOneShot/internal/version.Version=…`). The scan UI shows `goose <ver>`
above the table; `oneshot version` prints the same.

## CI / Releases
- Push / PR to `main` or `develop` → `go vet`, `go test`, build smoke.
- Tag **without** `v` prefix → GitHub Release with `oneshot-linux-amd64`, `oneshot-linux-arm64`, `checksums.txt`.

```bash
git tag -a 0.1.1 -m "0.1.1"
git push origin 0.1.1
```

## Quick examples
```bash
# Pixie Dust with interactive scan
sudo ./dist/oneshot -i wlan0 -K

# Pixie Dust against a known BSSID
sudo ./dist/oneshot -i wlan0 -b 00:90:4C:C1:AC:21 -K -w

# Auto: Pixie → vendor/likely PINs (recommended)
sudo ./dist/oneshot -i wlan0 -A -l -w

# Auto + live list refresh (every 5s) + stable numbering
sudo ./dist/oneshot -i wlan0 -A -l -w --watch 5 --stable-list
# At the select prompt: Enter=refresh, number=attack, e/exit/q=quit
# Ctrl-C once aborts current step; Ctrl-C twice forces exit

# Online bruteforce (tries likely PINs first, then blind sweep)
sudo ./dist/oneshot -i wlan0 -b <mac> -B -w

# WPS push button
sudo ./dist/oneshot -i wlan0 --pbc

# OpenWrt / no color
sudo ./dist/oneshot -i wlan0 -A --openwrt --no-color
```

## Flags

### Attack modes
| Flag | Description |
|------|-------------|
| `-K, --pixie-dust` | Pixie Dust attack |
| `-A, --auto` | Auto pipeline: Pixie Dust, then OUI/MAC candidate PINs |
| `-B, --bruteforce` | Online PIN bruteforce (likely PINs first, then `0000→9999`) |
| `--pbc` | WPS push-button connection |
| `-b, --bssid=<mac>` | Target BSSID (skip scan) |
| `-p, --pin=<pin>` | Use a specific PIN |
| `-W, --pinlist=<file>` | PIN wordlist (one PIN/line; 7-digit auto-checksummed; `#` comments). Replaces embedded defaults when provided. Used in `-A` and `-B` likely-PIN phases. |

### Scan / UI
| Flag | Description |
|------|-------------|
| `-i, --interface=<if>` | **Required.** Wireless interface |
| `-l, --loop` | After an attempt, return to scan |
| `-r, --reverse-scan` | Reverse network list order |
| `--watch=<sec>` | Auto-refresh the network table every N seconds (`0`=off) |
| `--stable-list` | Keep row numbers stable; append new APs at the bottom (`new`) |
| `--no-color` | Disable colors/glyphs (also respects `NO_COLOR`) |
| `-v, --verbose` | Verbose wpa_supplicant debug on stderr |

### Persistence / extras
| Flag | Description |
|------|-------------|
| `-w, --write` | Save cracked credentials to `reports/stored.txt` + `stored.csv` |
| `-d, --delay=<n>` | Delay (seconds) between bruteforce PIN attempts |
| `-F, --pixie-force` | Run pixiewps with `--force` (full key-space); auto also retries with `--force` if needed |
| `-X, --show-pixie-cmd` | Always print the pixiewps command line |
| `--vuln-list=<file>` | Custom vulnerable-device list (default: embedded) |
| `--iface-down` | Bring the interface down on exit |
| `--mtk-wifi` | Toggle `/dev/wmtWifi` on start/stop |
| `--openwrt` | Minimal wpa_supplicant config for OpenWrt |

## Network table `Status` column
| Status | Meaning |
|--------|---------|
| *(empty)* | Not tried yet |
| `new` | Just appeared (with `--stable-list`) |
| `cracked` | PSK recovered (sticky) |
| `failed` / `failed×N` / `failed M5` | Tried; optional count and last WPS M-message |
| `weak` / `weak×N` | Associated but WPS never progressed (usually signal) |
| `locked` | WPS locked on the AP |

Selecting a target with history also prints a short journal line (result, attempts, last M, time).

Weak signal (≤ −85 dBm) prints a warning before the attack; the attack still runs.

## Saved data
| Path | Contents |
|------|----------|
| `reports/stored.txt` / `stored.csv` | Cracked credentials (needs `-w`) |
| `reports/attempts.csv` | Attempt journal (always; no secrets) — result, LastM |
| `~/.OneShot/pixiewps/*.run` | Saved Pixie PIN for resume |
| `~/.OneShot/sessions/*.run` | Bruteforce session mask |

## Project layout
```
cmd/oneshot/      CLI, main loop, iface up/down, SIGINT
internal/
  wps/            PIN generation (pure logic) + tests
  wpas/           wpa_supplicant: socket, process, event parser
  pixie/          Pixie Dust data + pixiewps runner
  attack/         companion, single/auto/bruteforce, watchdog
  scanner/        iw scan, table, watch/stable list
  report/         credentials + attempt journal
  ui/             colors, tags, table, spinner, box
embed/            go:embed (vulnwsc.txt)
```

### Dependency graph
```
cmd/oneshot → attack, scanner, ui, embed
attack      → wps, wpas, pixie, report, ui
scanner     → ui, report
wpas        → ui
wps, pixie, report, ui — leaf packages
```

## License
[MIT](LICENSE) — see `LICENSE` for the full text.

## Intended use
For auditing **your own** networks and for learning only. Unauthorized access to
networks you do not own or have explicit permission to test is illegal. The
authors are not responsible for misuse.
