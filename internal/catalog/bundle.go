package catalog

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Bundle is one release as a client keeps it: the raw signed bytes, so every load checks the
// signature, the hash and the catalog again.
type Bundle struct {
	Version string
	// Index and Signature are the signed index that listed Version, Catalog the file it pins.
	Index, Signature, Catalog []byte
}

// Verify checks b's signature, that its index lists b.Version and that b.Catalog is what it pins.
func (b *Bundle) Verify() (*Index, *Release, error) {
	ix, err := ReadIndex(b.Index, b.Signature)
	if err != nil {
		return nil, nil, err
	}
	i := slices.IndexFunc(ix.Versions, func(r Release) bool { return r.Version == b.Version })
	if i < 0 {
		return nil, nil, fmt.Errorf("catalog %s is not in its signed index", b.Version)
	}
	r := &ix.Versions[i]
	if err := r.Matches(b.Catalog); err != nil {
		return nil, nil, err
	}
	return ix, r, nil
}

// ReadIndex decodes an index one of the catalog's keys signed.
func ReadIndex(data, sig []byte) (*Index, error) {
	keys, err := trustedKeys()
	if err != nil {
		return nil, err
	}
	return readIndex(data, sig, keys...)
}

// Pick returns the newest release of format major that app (constants.Version) can use, nil when none
// is. blocked is the newest release of all when app is too old for it, else nil.
func (ix *Index) Pick(major, app string) (best, blocked *Release) {
	for i := len(ix.Versions) - 1; i >= 0 && best == nil; i-- {
		r := &ix.Versions[i]
		if m, _, _ := strings.Cut(r.Version, "."); m == major && r.RunsOn(app) == nil {
			best = r
		}
	}
	if newest := ix.Newest(); best != newest {
		blocked = newest
	}
	return best, blocked
}

var (
	stableAppRe     = regexp.MustCompile(`^v?(\d{1,9}\.\d{1,9}\.\d{1,9})$`)
	prereleaseAppRe = regexp.MustCompile(`^pre-(\d{8})(?:-(\d{6}))?-[0-9a-f]{7}$`)
)

// RunsOn refuses an app older than r asks for. A build that is no release (dev) passes: only the
// format can be checked for it.
func (r Requires) RunsOn(app string) error {
	if r.MinApp == "" {
		return nil
	}
	if m := stableAppRe.FindStringSubmatch(app); len(m) == 2 {
		if compareVersions(m[1], r.MinApp) < 0 {
			return fmt.Errorf("it needs app-listener %s or newer, this is %s", r.MinApp, app)
		}
		return nil
	}
	if m := prereleaseAppRe.FindStringSubmatch(app); len(m) == 3 {
		// A tag without a time counts as midnight: the older reading.
		if m[2] == "" {
			m[2] = "000000"
		}
		if m[1]+"-"+m[2] < r.MinPrerelease {
			return fmt.Errorf("it needs the app-listener pre-release of %s or newer, this is %s", r.MinPrerelease, app)
		}
	}
	return nil
}

// Newer reports whether version a is above b. A malformed one is never above anything.
func Newer(a, b string) bool {
	switch {
	case !versionRe.MatchString(a):
		return false
	case !versionRe.MatchString(b):
		return true
	}
	return compareVersions(a, b) > 0
}

// ErrOldIndex: the index is older than one this host has already seen.
var ErrOldIndex = errors.New("the catalog index is older than the last one seen here")

// CheckSerial refuses an index behind highest, the highest serial seen: a replayed old release.
func (ix *Index) CheckSerial(highest int64) error {
	if ix.Serial < highest {
		return fmt.Errorf("%w (serial %d, seen %d)", ErrOldIndex, ix.Serial, highest)
	}
	return nil
}
