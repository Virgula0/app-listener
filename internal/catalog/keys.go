//go:build !ci

package catalog

import (
	"crypto/ed25519"
	"fmt"

	"github.com/Virgula0/app-listener/certificates"
)

// releases is where the catalog's releases are: fixed, never taken from what is downloaded.
func releases() string { return defaultReleases }

func trustedKeys() ([]ed25519.PublicKey, error) {
	pub, err := certificates.ParsePublicKey(certificates.CatalogPublicKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("parsing the embedded catalog public key: %w", err)
	}
	return []ed25519.PublicKey{pub}, nil
}
