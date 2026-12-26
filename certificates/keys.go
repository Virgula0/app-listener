package certificates

import (
	"crypto/ed25519"
	"crypto/x509"
	_ "embed"
	"encoding/pem"
	"errors"
	"fmt"
)

//go:embed app-listener-release.pub
var ReleasePublicKeyPEM []byte

// CatalogPublicKeyPEM signs only the catalog's index, never a binary.
//
//go:embed app-listener-catalog.pub
var CatalogPublicKeyPEM []byte

// ParsePublicKey parses a PEM SPKI Ed25519 public key.
func ParsePublicKey(pemBytes []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ed, ok := pub.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("unexpected public key type %T", pub)
	}
	return ed, nil
}
