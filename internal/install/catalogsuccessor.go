package install

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
)

// CheckSuccessor refuses next as the release after prev when a host that took prev would keep access
// next takes away (its refresh keeps a line whose file exists unless Retired names it), or would hold
// a section next no longer knows.
func CheckSuccessor(prev, next *Catalog) error {
	var errs []error
	known := map[string]bool{}
	for i := range next.entries {
		for _, k := range next.entries[i].locationKeys() {
			known[k] = true
		}
	}
	for i := range prev.entries {
		old := &prev.entries[i]
		cur := next.Entry(old.ID)
		if cur == nil {
			errs = append(errs, fmt.Errorf("%s is gone: an entry is never deleted, set `removed`", old.ID))
			continue
		}
		if cur.Name != old.Name {
			errs = append(errs, fmt.Errorf("%s was named %q: a name never changes", old.ID, old.Name))
		}
		if old.Services != "" && cur.Services != old.Services {
			// systemd.ServicePause finds what to stop by it before a vault is encrypted or decrypted.
			errs = append(errs, fmt.Errorf("%s no longer names the services %s: they would keep running over its vault", old.ID, old.Services))
		}
		for _, k := range old.locationKeys() {
			if !known[k] {
				errs = append(errs, fmt.Errorf("%s no longer has %s: hosts that guard it would lose its rules", old.ID, k))
			}
		}
		for _, err := range slices.Concat(checkDropped(old, cur), checkRemovedRules(old, cur)) {
			errs = append(errs, fmt.Errorf("%s: %w", old.ID, err))
		}
	}
	return errors.Join(errs...)
}

// checkDropped wants every line and `retired` pattern of old in cur, or retired there.
func checkDropped(old, cur *CandidateDir) []error {
	var errs []error
	binaries := slices.Collect(maps.Keys(cur.Whitelist))
	for _, p := range slices.Sorted(maps.Keys(old.Whitelist)) {
		switch {
		case covered(p, binaries) || covered(p, cur.Retired) || slices.Contains(crashReporters, filepath.Base(p)):
		case covered(p, cur.LibDirWriters):
			// Retired would drop its lib_binary line too, so no refresh could take the access back.
			errs = append(errs, fmt.Errorf("%s moved from whitelist to lib_dir_writers: hosts would keep its whitelist line", p))
		default:
			errs = append(errs, fmt.Errorf("whitelist dropped %s: list it in retired", p))
		}
	}
	live := slices.Concat(binaries, cur.LibDirWriters)
	for _, p := range old.LibDirWriters {
		if !covered(p, live) && !covered(p, cur.Retired) {
			errs = append(errs, fmt.Errorf("lib_dir_writers dropped %s: list it in retired", p))
		}
	}
	for _, p := range old.Retired {
		if !covered(p, cur.Retired) && !covered(p, live) {
			errs = append(errs, fmt.Errorf("retired dropped %s: hosts that skipped a release still have it", p))
		}
	}
	return errs
}

// checkRemovedRules: a removed entry's launch rules stay as long as the binary they restrict does.
func checkRemovedRules(old, cur *CandidateDir) []error {
	if cur.Removed == "" {
		return nil
	}
	var errs []error
	for p := range cur.Whitelist {
		name := filepath.Base(p)
		for i := range old.LaunchRules[name] {
			rule := &old.LaunchRules[name][i]
			if !slices.ContainsFunc(cur.LaunchRules[name], func(r daemonconfig.LaunchRule) bool { return reflect.DeepEqual(r, *rule) }) {
				errs = append(errs, fmt.Errorf("a removed entry keeps its launch rules: %s lost %+v", name, *rule))
			}
		}
	}
	return errs
}

// covered reports whether one of patterns matches everything pattern does. It may miss one that
// does, never the reverse: a '*' stands for nothing and for more than any run of '?' reaches.
func covered(pattern string, patterns []string) bool {
	return slices.ContainsFunc(patterns, func(p string) bool {
		if p == pattern {
			return true
		}
		for _, star := range []string{"", strings.Repeat("\x01", 256)} {
			probe := strings.NewReplacer("*", star, "?", "\x01").Replace(pattern)
			if ok, err := filepath.Match(p, probe); !ok || err != nil {
				return false
			}
		}
		return true
	})
}

// Diff lists what changed since prev, one "- " or "+ " line per value. It walks the JSON, so a field
// added later can't be left out.
func (cat *Catalog) Diff(prev *Catalog) ([]string, error) {
	old, err := prev.flat()
	if err != nil {
		return nil, err
	}
	cur, err := cat.flat()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, l := range slices.Sorted(maps.Keys(old)) {
		if !cur[l] {
			out = append(out, "- "+l)
		}
	}
	for _, l := range slices.Sorted(maps.Keys(cur)) {
		if !old[l] {
			out = append(out, "+ "+l)
		}
	}
	// By entry and field, the old value before the new one ('+' sorts before '-').
	slices.SortStableFunc(out, func(a, b string) int { return strings.Compare(a[2:], b[2:]) })
	return out, nil
}

// flat is the catalog as one line per value: `<id>: <field> <key>: <value>`.
func (cat *Catalog) flat() (map[string]bool, error) {
	out := map[string]bool{}
	for i := range cat.entries {
		e := &cat.entries[i]
		data, err := json.Marshal(e, json.FormatNilSliceAsNull(true))
		if err != nil {
			return nil, err
		}
		var v map[string]any
		if err := json.Unmarshal(data, &v); err != nil {
			return nil, err
		}
		if err := flatten(e.ID+":", v, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func flatten(at string, v any, out map[string]bool) error {
	switch v := v.(type) {
	case map[string]any:
		for k, item := range v {
			if err := flatten(at+" "+k, item, out); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range v {
			if err := addValue(at, item, out); err != nil {
				return err
			}
		}
	case nil: // a nil event list
		out[at+" every event"] = true
	default:
		return addValue(at, v, out)
	}
	return nil
}

// addValue quotes strings: a seed's text may hold line breaks.
func addValue(at string, v any, out map[string]bool) error {
	text, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		return err
	}
	out[at+" "+string(text)] = true
	return nil
}
