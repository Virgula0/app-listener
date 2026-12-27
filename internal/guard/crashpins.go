package guard

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// EphemeralPinPath is the PinPrefix resource of the guard a start holds on root while it unlocks it.
func EphemeralPinPath(root string) string { return "ephemeral:" + root }

// PinnedGuardOver reports whether pins under base still guard path or a directory above it. With no
// daemon running, a run that ended without a clean stop left them: they enforce until the next start
// or reboot. For telling the user, never a policy input.
func PinnedGuardOver(base, path string) (bool, error) {
	if base == "" {
		return false, nil // no pinning here: a dead daemon's guards are gone
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("reading pin base %s: %w", base, err)
	}
	names := make(map[string]bool, len(entries))
	for _, e := range entries {
		names[e.Name()] = true
	}
	fileOpen := strings.ReplaceAll(hookFileOpen, "_", "-")
	for name := range names {
		gen := genOfPinFile(name)
		if gen == "" || name != sharedPinName(gen)+fileOpen {
			continue
		}
		if genGuardsOver(names, gen, path) {
			return true, nil
		}
	}
	return false, nil
}

// genGuardsOver reports whether gen left a resource pin for path or a directory above it.
func genGuardsOver(names map[string]bool, gen, path string) bool {
	for p := filepath.Clean(path); ; p = filepath.Dir(p) {
		for _, res := range []string{p, EphemeralPinPath(p)} {
			if names[filepath.Base(PinPrefix("/", gen, res))+ResIDPinName] {
				return true
			}
		}
		if p == filepath.Dir(p) {
			return false
		}
	}
}
