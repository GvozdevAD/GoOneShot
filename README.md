# GoOneShot

A Go port of [OneShot](../OneShot/oneshot.py) (WPS Pixie Dust / online bruteforce).
It mirrors the original logic and builds into a single static binary.

## Runtime dependencies (same as the original, Linux only)
- `wpa_supplicant` (built with `CONFIG_WPS=y`)
- `pixiewps`
- `iw`
- run as `root`

## Build
```bash
make build        # native → ./oneshot
make linux        # static Linux amd64 binary
make linux-arm    # static Linux arm64 binary
make test         # go test ./...
# or manually:
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o oneshot ./cmd/oneshot
```

`vulnwsc.txt` is embedded via `//go:embed`, so the binary is self-contained
(no sidecar file required).

## Usage
```bash
sudo ./oneshot -i wlan0 -K                      # Pixie Dust with network scan
sudo ./oneshot -i wlan0 -b 00:90:4C:C1:AC:21 -K # Pixie Dust against a BSSID
sudo ./oneshot -i wlan0 -b <mac> -B -p 1234     # online bruteforce
sudo ./oneshot -i wlan0 --pbc                   # WPS push button
```

CLI flags match the original (`-i -b -p -K -B --pbc -d -w -F -X --vuln-list
--iface-down -l -r --mtk-wifi -v`). Both short (`-i`) and long (`--interface`)
forms are supported.

## Project layout
```
cmd/oneshot/      entrypoint: CLI, main loop, iface up/down, SIGINT
internal/
  wps/            PIN generation (pure logic, no I/O) + tests
  wpas/           wpa_supplicant wrapper: socket, process, event parser
  pixie/          Pixie Dust data and pixiewps runner
  attack/         orchestrator (companion) + single/bruteforce + state
  scanner/        WiFiScanner based on iw
  report/         .txt/.csv/.run persistence, known-network loading
  ui/             input, color, truncation, SSID decoding
embed/            go:embed static data (vulnwsc.txt)
```

### Dependency graph (acyclic)
```
cmd/oneshot → attack, scanner, ui, embed
attack      → wps, wpas, pixie, report, ui
scanner     → ui, report
wpas        → ui
wps, pixie, report, ui — leaf packages
```

## Intended use
For auditing your own networks and learning only.
