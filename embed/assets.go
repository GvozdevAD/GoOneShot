// Package assets embeds static resources into the binary.
package assets

import _ "embed"

// VulnWSC is the embedded list of devices vulnerable to Pixie Dust (vulnwsc.txt).
//
//go:embed vulnwsc.txt
var VulnWSC string
