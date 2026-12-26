// Package embeds holds the catalog compiled into the binary.
package embeds

import _ "embed"

// Catalog is the compiled catalog of github.com/Virgula0/app-listener-catalog: `make catalog-dev`
// writes it, never edit it by hand.
//
//go:embed catalog.json
var Catalog []byte

// Index and Signature are the signed index pinning Catalog (`make catalog-sync`). After
// `make catalog-dev` they pin the release before it instead.
var (
	//go:embed index.json
	Index []byte
	//go:embed index.json.sig
	Signature []byte
)
