// Package version holds the CLI brand and build version.
package version

// Name is the product brand shown in the UI (binary may still be oneshot).
const Name = "goose"

// Version is set at link time:
//
//	-ldflags "-X GoOneShot/internal/version.Version=0.1.1"
//
// Default matches VERSION when built via make; plain `go build` leaves "dev".
var Version = "dev"

// Line returns a plain "goose 0.1.1" string (no ANSI).
func Line() string {
	return Name + " " + Version
}
