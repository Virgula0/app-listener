package daemonconfig

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// MaxInodes bounds for [settings] max_inodes. Below the floor a typical config's populate fills the
// map, and every inode it can't hold is guarded by the ancestor walk alone (degraded coverage); the
// ceiling keeps the preallocated map from taking hundreds of MiB of kernel memory.
const (
	MaxInodesFloor   = 1 << 15
	MaxInodesCeiling = 1 << 22
)

// [settings] catalog_updates: what the daemon does with a new catalog release.
const (
	// CatalogUpdatesAuto applies one that gives no program access here, and keeps any other for a yes.
	CatalogUpdatesAuto = "auto"
	// CatalogUpdatesNotify keeps every one for a yes.
	CatalogUpdatesNotify = "notify"
	// CatalogUpdatesOff never looks for one.
	CatalogUpdatesOff = "off"
)

// CatalogUpdateMode is the catalog_updates in force.
func (cfg *Config) CatalogUpdateMode() string { return cmp.Or(cfg.CatalogUpdates, CatalogUpdatesAuto) }

// applySetting parses one `key: value` line of a [settings] block. Unknown or repeated keys fail:
// a misspelled setting must not silently keep the default.
func applySetting(cfg *Config, line string, lineNo int) error {
	key, value, ok := strings.Cut(line, ":")
	key, value = strings.TrimSpace(key), strings.TrimSpace(value)
	if !ok || key == "" || value == "" {
		return fmt.Errorf("daemon config line %d: a [settings] line is `key: value`, got %q", lineNo, line)
	}
	switch key {
	case "max_inodes":
		return applyMaxInodes(cfg, value, lineNo)
	case "catalog_updates":
		if cfg.CatalogUpdates != "" {
			return fmt.Errorf("daemon config line %d: duplicate catalog_updates", lineNo)
		}
		if !slices.Contains([]string{CatalogUpdatesAuto, CatalogUpdatesNotify, CatalogUpdatesOff}, value) {
			return fmt.Errorf("daemon config line %d: catalog_updates is auto, notify or off, not %q", lineNo, value)
		}
		cfg.CatalogUpdates = value
		return nil
	}
	return fmt.Errorf("daemon config line %d: unknown setting %q", lineNo, key)
}

func applyMaxInodes(cfg *Config, value string, lineNo int) error {
	if cfg.MaxInodes != 0 {
		return fmt.Errorf("daemon config line %d: duplicate max_inodes", lineNo)
	}
	n, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return fmt.Errorf("daemon config line %d: max_inodes %q is not a number", lineNo, value)
	}
	if n < MaxInodesFloor || n > MaxInodesCeiling {
		return fmt.Errorf("daemon config line %d: max_inodes %d is outside %d..%d", lineNo, n,
			MaxInodesFloor, MaxInodesCeiling)
	}
	cfg.MaxInodes = uint32(n)
	return nil
}
