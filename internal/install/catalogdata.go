package install

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/Virgula0/app-listener/internal/catalog"
	"github.com/Virgula0/app-listener/internal/install/embeds"
)

// CatalogMajor is the catalog format this binary reads: the MAJOR of a catalog's version.
const CatalogMajor = "1"

// everyEvent, alone in a catalog event list, grants every event. An empty or missing list is
// refused, so a slip can't grant them.
const everyEvent = "*"

var catalogVersion = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$`)

type catalogFile struct {
	Version string `json:"version"`
	catalog.Requires
	Entries []CandidateDir `json:"entries"`
}

// DecodeCatalog reads a compiled catalog. It refuses the whole catalog, never one entry, for a field
// or value this binary doesn't know and for anything checkCatalog refuses.
func DecodeCatalog(data []byte) (*Catalog, error) {
	var f catalogFile
	if err := json.Unmarshal(data, &f, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("catalog: %w", err)
	}
	v := catalogVersion.FindStringSubmatch(f.Version)
	if len(v) != 4 || v[1] != CatalogMajor {
		return nil, fmt.Errorf("catalog: version %q: this app-listener reads format %s only", f.Version, CatalogMajor)
	}
	if err := f.Check(); err != nil {
		return nil, fmt.Errorf("catalog: %w", err)
	}
	var errs []error
	for i := range f.Entries {
		if err := f.Entries[i].readEvents(); err != nil {
			errs = append(errs, fmt.Errorf("catalog: %s: %w", f.Entries[i].ID, err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	c, err := NewCatalog(f.Entries)
	if err != nil {
		return nil, fmt.Errorf("catalog: %w", err)
	}
	c.version, c.requires = f.Version, f.Requires
	if err := checkCatalog(c); err != nil {
		return nil, err
	}
	return c, nil
}

// readEvents turns each ["*"] of c's event lists into nil (every event) and refuses an empty list.
func (c *CandidateDir) readEvents() error {
	lists := []map[string][]string{c.Whitelist, c.ConfigReaders}
	for _, nested := range []map[string]map[string][]string{c.ScopedWhitelist, c.Narrowed, c.Readable} {
		for _, m := range nested {
			lists = append(lists, m)
		}
	}
	for _, m := range lists {
		for bin, events := range m {
			switch {
			case len(events) == 0:
				return fmt.Errorf("%s has no event list", bin)
			case slices.Equal(events, []string{everyEvent}):
				m[bin] = nil
			}
		}
	}
	return nil
}

// embedded is the catalog in the binary: the oldest one a process ever works with.
var embedded = func() *Catalog {
	c, err := DecodeCatalog(embeds.Catalog)
	if err != nil {
		panic(err) // compiled in, so a build bug: every test of the package fails
	}
	return c
}()

// Embedded is the catalog compiled into this binary.
func Embedded() *Catalog { return embedded }

// EmbeddedBundle is Embedded as the signed release it came from; its Verify fails for a
// `make catalog-dev` build.
func EmbeddedBundle() *catalog.Bundle {
	return &catalog.Bundle{Version: embedded.version, Index: embeds.Index, Signature: embeds.Signature, Catalog: embeds.Catalog}
}
