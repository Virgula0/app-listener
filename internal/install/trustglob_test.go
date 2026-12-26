package install

import (
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/guard"
)

func TestTrustGlobs_SplitsFixedRootAndName(t *testing.T) {
	e := CandidateDir{
		Whitelist: map[string][]string{
			"%HOME%/.local/share/Steam/steamapps/common/*/files/bin/wineserver": nil,
			"%HOME%/.local/bin/claude": nil, // fixed path: trusted on first use, not reserved
			"/opt/*/bin/fsnotifier":    nil, // root-owned tree
		},
		LibDirWriters: []string{
			"%HOME%/.local/share/Steam/steamapps/common/*/files/bin/wineserver", // duplicate
			"%HOME%/.local/share/Steam/steamrt64/pv-runtime/*/pressure-vessel/bin/pressure-vessel-*",
		},
	}
	got := e.TrustGlobs("u", "/home/u")
	want := []TrustGlob{
		{Home: "/home/u", Fixed: []string{".local", "share", "Steam", "steamapps", "common"}, Name: "wineserver"},
		{Home: "/home/u", Fixed: []string{".local", "share", "Steam", "steamrt64", "pv-runtime"}, Name: "pressure-vessel-*"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("TrustGlobs:\n got %+v\nwant %+v", got, want)
	}
	if r := got[0].Root(); r != "/home/u/.local/share/Steam/steamapps/common" {
		t.Fatalf("Root = %s", r)
	}
}

func TestReservedLibGlobs(t *testing.T) {
	e := CandidateDir{ReservedLibs: []string{"%HOME%/.config/app/*.so", "%HOME%/.config/app/lib*", "/opt/app/*.so"}}
	got := e.ReservedLibGlobs("u", "/home/u")
	want := []TrustGlob{
		{Home: "/home/u", Fixed: []string{".config", "app"}, Name: "*.so", Lib: true},
		{Home: "/home/u", Fixed: []string{".config", "app"}, Name: "lib*", Lib: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ReservedLibGlobs:\n got %+v\nwant %+v", got, want)
	}
	if len(e.TrustGlobs("u", "/home/u")) != 0 {
		t.Fatal("library patterns must not become whitelist trust globs")
	}
}

// Every catalog glob that grants trust from outside its own guarded tree must be enforceable by
// the trust object, and the whole set must fit its fixed-size maps.
func TestCatalogTrustGlobsAreReservable(t *testing.T) {
	const home = "/home/u"
	names := make(map[string]bool)
	bits := make(map[string]bool) // mirrors globBuilder's keys: library bits are per entry
	affixes := make(map[string]bool)
	for i := range Current().Entries() {
		e := &Current().Entries()[i]
		for _, p := range e.ReservedLibs {
			// A wildcard dir would silently widen the root to its fixed prefix.
			if !strings.HasPrefix(p, "%HOME%/") || strings.ContainsAny(filepath.Dir(p), "*?[") {
				t.Errorf("%s: library pattern %s needs a wildcard-free %%HOME%% directory", e.Name, p)
			}
		}
		for _, g := range slices.Concat(e.TrustGlobs("u", home), e.ReservedLibGlobs("u", home),
			e.ReservedNameGlobs("u", home), e.AnchoredNameGlobs("u", home)) {
			if inOwnTree(e, g.Root()) {
				continue
			}
			if _, _, ok := guard.ParseGlobName(g.Name); !ok {
				t.Errorf("%s: %s/%s is neither exact, prefix* nor *suffix", e.Name, g.Root(), g.Name)
			}
			for _, c := range g.Fixed {
				if _, _, ok := guard.ParseGlobName(c); !ok {
					t.Errorf("%s: fixed component %q of %s is not reservable", e.Name, c, g.Root())
				}
			}
			names[g.Name] = true
			if g.Lib || g.Input {
				bits[e.Name+"\x00"+g.Name] = true
			} else {
				bits[g.Name] = true
			}
			if strings.HasPrefix(g.Name, "*") {
				affixes["s"+string(rune(len(g.Name)-1))] = true
			} else if strings.HasSuffix(g.Name, "*") {
				affixes["p"+string(rune(len(g.Name)-1))] = true
			}
		}
	}
	if len(bits) > 64 {
		t.Errorf("%d reserved name bits; guard_trust.bpf.c has 64", len(bits))
	}
	if len(affixes) > 8 {
		t.Errorf("%d prefix/suffix shapes; guard_trust.bpf.c probes at most 8", len(affixes))
	}
	if !names["steamwebhelper"] || !names["Discord"] || !names["*.node"] || !names["action.script"] {
		t.Errorf("expected the Steam and Discord globs to be reserved, got %v", names)
	}
}

// inOwnTree: root lies in a tree the entry guards. With WatchRelPaths only those subtrees are
// guarded; the RelPath is just their encryption root.
func inOwnTree(e *CandidateDir, root string) bool {
	guarded := e.PathsFor("/home/u", "u")
	if len(e.WatchRelPaths) > 0 {
		guarded = nil
		for _, rel := range e.WatchRelPaths {
			guarded = append(guarded, filepath.Join("/home/u", rel))
		}
	}
	for _, p := range guarded {
		if ok, _ := filepath.Match(p, root); ok || strings.HasPrefix(root, p+"/") {
			return true
		}
	}
	return false
}

func TestOwnsPath(t *testing.T) {
	var steam, discord *CandidateDir
	for i := range Current().Entries() {
		switch Current().Entries()[i].Name {
		case "Steam":
			steam = &Current().Entries()[i]
		case "Discord":
			discord = &Current().Entries()[i]
		}
	}
	cases := []struct {
		e    *CandidateDir
		path string
		want bool
	}{
		{steam, "/home/u/.local/share/Steam/config", true},
		{steam, "/home/u/.local/share/Steam/userdata/42/config/localconfig.vdf", true},
		{steam, "/home/u/.local/share/Steam/steamapps/common/SteamLinuxRuntime_sniper", true}, // lib_dir
		{steam, "/home/u/.local/share/Steam/steamapps/common/evil", false},
		{steam, "/home/other/.local/share/Steam/config", false},
		{discord, "/home/u/.config/discord", true},
		{discord, "/home/u/.config/discord/Local State", true},
	}
	for _, c := range cases {
		if got := c.e.OwnsPath("u", "/home/u", c.path); got != c.want {
			t.Errorf("%s OwnsPath(%s) = %v, want %v", c.e.Name, c.path, got, c.want)
		}
	}
}
