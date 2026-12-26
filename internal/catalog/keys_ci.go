//go:build ci

package catalog

import (
	"crypto/ed25519"
	"fmt"
	"os"

	"github.com/Virgula0/app-listener/certificates"
)

// The integration suite signs its own releases and serves them itself. Compiled only with -tags ci,
// which release builds never set.
const (
	testKeyEnv      = "APPLISTENER_TEST_CATALOG_KEY"
	testReleasesEnv = "APPLISTENER_TEST_CATALOG_URL"
)

func releases() string {
	if u := os.Getenv(testReleasesEnv); u != "" {
		return u
	}
	return defaultReleases
}

func trustedKeys() ([]ed25519.PublicKey, error) {
	texts := [][]byte{certificates.CatalogPublicKeyPEM}
	if p := os.Getenv(testKeyEnv); p != "" {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		texts = append(texts, data)
	}
	var keys []ed25519.PublicKey
	for _, t := range texts {
		pub, err := certificates.ParsePublicKey(t)
		if err != nil {
			return nil, fmt.Errorf("parsing a catalog public key: %w", err)
		}
		keys = append(keys, pub)
	}
	return keys, nil
}
