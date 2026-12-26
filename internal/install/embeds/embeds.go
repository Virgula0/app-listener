// Package embeds holds the catalog compiled into the binary.
package embeds

import _ "embed"

// Catalog is the compiled catalog of github.com/Virgula0/app-listener-catalog: `make catalog-dev`
// writes it, never edit it by hand.
//
//go:embed catalog.json
var Catalog []byte
