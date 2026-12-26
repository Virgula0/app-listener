package catalog

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Virgula0/app-listener/certificates"
)

// ReadDir verifies the release whose three files are in dir: the index's signature, then the catalog
// against the newest version the index lists.
func ReadDir(dir string) (*Index, []byte, error) {
	pub, err := certificates.ParsePublicKey(certificates.CatalogPublicKeyPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing the embedded catalog public key: %w", err)
	}
	return readDir(dir, pub)
}

func readDir(dir string, pub ed25519.PublicKey) (*Index, []byte, error) {
	var files [3][]byte
	for i, name := range []string{IndexFile, SignatureFile, CatalogFile} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, nil, err
		}
		files[i] = data
	}
	ix, err := readIndex(files[0], files[1], pub)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", dir, err)
	}
	if err := ix.Newest().Matches(files[2]); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", dir, err)
	}
	return ix, files[2], nil
}
