// Package catalog reads the signed index of catalog releases (github.com/Virgula0/app-listener-catalog).
// The index is the only signed file: it pins every catalog by its hash.
package catalog

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// A release's files.
const (
	CatalogFile   = "catalog.json"
	IndexFile     = "index.json"
	SignatureFile = "index.json.sig"
)

// maxCatalogSize bounds what a client downloads for one catalog.
const maxCatalogSize = 8 << 20

var (
	versionRe    = regexp.MustCompile(`^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$`)
	prereleaseRe = regexp.MustCompile(`^\d{8}-\d{6}$`)
	sha256Re     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Index lists every published catalog, oldest first.
type Index struct {
	// Serial grows by one at each release, so a client can refuse an older index.
	Serial   int64     `json:"serial"`
	Versions []Release `json:"versions"`
}

// Release is one catalog version.
type Release struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	Requires
}

// Requires is the oldest app-listener a catalog works with, both empty for any that reads its format.
type Requires struct {
	// MinApp is a stable version, X.Y.Z.
	MinApp string `json:"min_app,omitzero"`
	// MinPrerelease is the YYYYMMDD-HHMMSS of a pre-release's tag.
	MinPrerelease string `json:"min_prerelease,omitzero"`
}

// Check refuses a requirement on one channel alone: the other would take a catalog it can't enforce.
func (r Requires) Check() error {
	switch {
	case (r.MinApp == "") != (r.MinPrerelease == ""):
		return errors.New("set both min_app and min_prerelease, or neither")
	case r.MinApp != "" && !versionRe.MatchString(r.MinApp):
		return fmt.Errorf("min_app %q is not X.Y.Z", r.MinApp)
	case r.MinPrerelease != "" && !prereleaseRe.MatchString(r.MinPrerelease):
		return fmt.Errorf("min_prerelease %q is not YYYYMMDD-HHMMSS", r.MinPrerelease)
	}
	return nil
}

// readIndex checks data's signature, then decodes it: nothing unsigned is parsed.
func readIndex(data, sig []byte, keys ...ed25519.PublicKey) (*Index, error) {
	if !slices.ContainsFunc(keys, func(pub ed25519.PublicKey) bool { return ed25519.Verify(pub, data, sig) }) {
		return nil, errors.New("catalog index: the signature does not match the catalog public key")
	}
	var ix Index
	if err := json.Unmarshal(data, &ix, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("catalog index: %w", err)
	}
	if err := ix.check(); err != nil {
		return nil, fmt.Errorf("catalog index: %w", err)
	}
	return &ix, nil
}

func (ix *Index) check() error {
	if ix.Serial < 1 || len(ix.Versions) == 0 {
		return errors.New("no serial or no version")
	}
	for i := range ix.Versions {
		r := &ix.Versions[i]
		switch {
		case !versionRe.MatchString(r.Version):
			return fmt.Errorf("version %q is not X.Y.Z", r.Version)
		case i > 0 && compareVersions(r.Version, ix.Versions[i-1].Version) <= 0:
			return fmt.Errorf("version %s is listed after %s", r.Version, ix.Versions[i-1].Version)
		case !sha256Re.MatchString(r.SHA256):
			return fmt.Errorf("%s: sha256 %q is not 64 hex digits", r.Version, r.SHA256)
		case r.Size < 1 || r.Size > maxCatalogSize:
			return fmt.Errorf("%s: size %d", r.Version, r.Size)
		}
		if err := r.Check(); err != nil {
			return fmt.Errorf("%s: %w", r.Version, err)
		}
	}
	return nil
}

// Newest is the last catalog released.
func (ix *Index) Newest() *Release { return &ix.Versions[len(ix.Versions)-1] }

// Matches checks that data is the catalog r pins.
func (r *Release) Matches(data []byte) error {
	if got := sum(data); int64(len(data)) != r.Size || got != r.SHA256 {
		return fmt.Errorf("catalog %s: the index pins sha256 %s (%d bytes), the file is %s (%d bytes)",
			r.Version, r.SHA256, r.Size, got, len(data))
	}
	return nil
}

// Add returns the index that also lists data, the catalog version; ix is nil for the first release.
func (ix *Index) Add(version string, req Requires, data []byte) (*Index, error) {
	next := &Index{Serial: 1}
	if ix != nil {
		next = &Index{Serial: ix.Serial + 1, Versions: slices.Clone(ix.Versions)}
	}
	next.Versions = append(next.Versions, Release{Version: version, SHA256: sum(data), Size: int64(len(data)), Requires: req})
	if err := next.check(); err != nil {
		return nil, fmt.Errorf("catalog index: %w", err)
	}
	return next, nil
}

func sum(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// compareVersions compares two versions versionRe matched.
func compareVersions(a, b string) int {
	return slices.Compare(versionParts(a), versionParts(b))
}

func versionParts(v string) []int {
	out := make([]int, 0, 3)
	for p := range strings.SplitSeq(v, ".") {
		n, _ := strconv.Atoi(p) // digits, by versionRe
		out = append(out, n)
	}
	return out
}
