package catalog

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
)

// ReadDir verifies the release whose three files are in dir: the index's signature, then the catalog
// against the newest version the index lists.
func ReadDir(dir string) (*Index, []byte, error) {
	keys, err := trustedKeys()
	if err != nil {
		return nil, nil, err
	}
	return readDir(dir, keys...)
}

func readDir(dir string, keys ...ed25519.PublicKey) (*Index, []byte, error) {
	var files [3][]byte
	for i, name := range []string{IndexFile, SignatureFile, CatalogFile} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, nil, err
		}
		files[i] = data
	}
	ix, err := readIndex(files[0], files[1], keys...)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", dir, err)
	}
	if err := ix.Newest().Matches(files[2]); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", dir, err)
	}
	return ix, files[2], nil
}
