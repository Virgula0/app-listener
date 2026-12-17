package daemonconfig

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// scopedFixture is a vault with two watch paths and a sibling dir no `watch:` names, plus two
// binaries outside it.
func scopedFixture(t *testing.T) (dir, app, handler string) {
	t.Helper()
	dir = t.TempDir()
	for _, d := range []string{"Local Storage", "Crashpad/sub", "other"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	bin := t.TempDir()
	app, handler = filepath.Join(bin, "Discord"), filepath.Join(bin, "chrome_crashpad_handler")
	for _, f := range []string{app, handler} {
		if err := os.WriteFile(f, []byte("\x7fELF"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir, app, handler
}

func resourceAt(t *testing.T, cfg *Config, path string) *Resource {
	t.Helper()
	for i := range cfg.Resources {
		if cfg.Resources[i].Path == path {
			return &cfg.Resources[i]
		}
	}
	t.Fatalf("no resource %s in %+v", path, cfg.Resources)
	return nil
}

func rulePaths(rules []BinaryRule) []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, r.Path)
	}
	return out
}

// A scoped_binary line whitelists its binary on the one watch path it names, events kept; every other
// watch path of the section keeps the shared whitelist alone. The line may precede its `watch:`.
func TestScopedBinaryOnlyItsWatchPath(t *testing.T) {
	dir, app, handler := scopedFixture(t)
	crashpad, storage := filepath.Join(dir, "Crashpad"), filepath.Join(dir, "Local Storage")
	cfg, err := Parse([]byte(`[watch "` + dir + `"]
scoped_binary "` + crashpad + `" "` + handler + `" OPEN,READ,STAT
watch: "` + storage + `"
watch: "` + crashpad + `"
"` + app + `"
need_encryption: false
`))
	if err != nil {
		t.Fatal(err)
	}
	if got := rulePaths(resourceAt(t, cfg, storage).Binaries); !slices.Equal(got, []string{app}) {
		t.Errorf("%s whitelists %v, want only %s", storage, got, app)
	}
	cp := resourceAt(t, cfg, crashpad)
	if got := rulePaths(cp.Binaries); !slices.Equal(got, []string{app, handler}) {
		t.Fatalf("%s whitelists %v, want %s and %s", crashpad, got, app, handler)
	}
	want := []ebpf.EventType{ebpf.EventOpen, ebpf.EventRead, ebpf.EventStat}
	if got := cp.Binaries[1].Events; !slices.Equal(got, want) {
		t.Errorf("scoped events = %v, want %v", got, want)
	}
	// The marker keeps a catalog refresh from promoting the line to the section's whitelist.
	if cp.Binaries[0].Scoped || !cp.Binaries[1].Scoped {
		t.Errorf("Scoped = %v, %v; want false, true", cp.Binaries[0].Scoped, cp.Binaries[1].Scoped)
	}
}

// An unreadable scoped binary is deferred on its own watch path only (fail closed until it resolves).
func TestScopedBinaryDeferredOnItsWatchPath(t *testing.T) {
	dir, app, _ := scopedFixture(t)
	crashpad, storage := filepath.Join(dir, "Crashpad"), filepath.Join(dir, "Local Storage")
	missing := filepath.Join(t.TempDir(), "chrome_crashpad_handler")
	cfg, err := Parse([]byte(`[watch "` + dir + `"]
watch: "` + storage + `"
watch: "` + crashpad + `"
"` + app + `"
scoped_binary "` + crashpad + `" "` + missing + `"
need_encryption: false
`))
	if err != nil {
		t.Fatal(err)
	}
	if got := rulePaths(resourceAt(t, cfg, crashpad).PendingBinaries); !slices.Equal(got, []string{missing}) {
		t.Errorf("%s defers %v, want %s", crashpad, got, missing)
	}
	if got := resourceAt(t, cfg, storage).PendingBinaries; len(got) != 0 {
		t.Errorf("%s defers %v, want nothing", storage, got)
	}
}

// Every scope that would not land on exactly one declared watch path of its own section is a parse
// error: silently dropping or widening the line would change who reads the tree.
func TestScopedBinaryRefused(t *testing.T) {
	dir, app, handler := scopedFixture(t)
	crashpad, storage := filepath.Join(dir, "Crashpad"), filepath.Join(dir, "Local Storage")
	group := `[watch "` + dir + `"]
watch: "` + storage + `"
watch: "` + crashpad + `"
"` + app + `"
need_encryption: false
`
	for name, conf := range map[string]string{
		"undeclared watch path": group + `scoped_binary "` + filepath.Join(dir, "other") + `" "` + handler + `"`,
		"outside the section":   group + `scoped_binary "/elsewhere" "` + handler + `"`,
		"unclean scope":         group + `scoped_binary "` + dir + `/Crashpad/../Crashpad" "` + handler + `"`,
		"no binary":             group + `scoped_binary "` + crashpad + `"`,
		"bad events":            group + `scoped_binary "` + crashpad + `" "` + handler + `" BOGUS`,
		"duplicate":             group + strings.Repeat(`scoped_binary "`+crashpad+`" "`+handler+"\"\n", 2),
		"also in the whitelist": group + `scoped_binary "` + crashpad + `" "` + app + `"`,
		"ungrouped section": `[watch "` + crashpad + `"]` + "\nneed_encryption: false\n" +
			`scoped_binary "` + crashpad + `" "` + handler + `"`,
		"narrow section": group + `[narrow "` + crashpad + `/sub"]` + "\n" +
			`scoped_binary "` + crashpad + `" "` + handler + `"`,
		"libraries block": `[libraries x]` + "\n" + `scoped_binary "` + crashpad + `" "` + handler + `"`,
	} {
		if _, err := Parse([]byte(conf + "\n")); err == nil {
			t.Errorf("%s: parsed, want an error:\n%s", name, conf)
		}
	}
}

// In a section guarding its whole tree, a scoped_binary subdirectory is its own nested resource
// (the innermost owns its inodes): the section's lines plus the scoped one. The section itself never
// lists the scoped binary.
func TestScopedBinaryWholeTreeSubtree(t *testing.T) {
	dir, app, handler := scopedFixture(t)
	crashpad := filepath.Join(dir, "Crashpad")
	cfg, err := Parse([]byte(`[watch "` + dir + `"]
"` + app + `"
scoped_binary "` + crashpad + `" "` + handler + `" OPEN,READ,STAT
need_encryption: false
`))
	if err != nil {
		t.Fatal(err)
	}
	if got := rulePaths(resourceAt(t, cfg, dir).Binaries); !slices.Equal(got, []string{app}) {
		t.Errorf("%s whitelists %v, want only %s", dir, got, app)
	}
	cp := resourceAt(t, cfg, crashpad)
	if cp.NarrowOf != dir || !cp.Scope || cp.Readable || cp.ReadOnly {
		t.Errorf("%s: NarrowOf %q Scope %v Readable %v ReadOnly %v, want a scope of %s", crashpad, cp.NarrowOf,
			cp.Scope, cp.Readable, cp.ReadOnly, dir)
	}
	if cp.EncryptionRootOrPath() != dir {
		t.Errorf("%s: encryption root %s, want its section's %s", crashpad, cp.EncryptionRootOrPath(), dir)
	}
	if got := rulePaths(cp.Binaries); !slices.Equal(got, []string{app, handler}) {
		t.Fatalf("%s whitelists %v, want %s and %s", crashpad, got, app, handler)
	}
	if cp.Binaries[0].Scoped || !cp.Binaries[1].Scoped {
		t.Errorf("Scoped = %v, %v; want false, true", cp.Binaries[0].Scoped, cp.Binaries[1].Scoped)
	}
	if got := len(cfg.EncryptionGroups()); got != 1 {
		t.Errorf("%d encryption groups, want the section's one", got)
	}
}

// A missing scope is dropped with a warning: its files follow the section's stricter whitelist.
func TestScopedBinaryWholeTreeMissingScope(t *testing.T) {
	dir, app, handler := scopedFixture(t)
	missing := filepath.Join(dir, "gone")
	cfg, err := Parse([]byte(`[watch "` + dir + `"]
"` + app + `"
scoped_binary "` + missing + `" "` + handler + `"
need_encryption: false
`))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range cfg.Resources {
		if r.Path == missing || slices.Contains(rulePaths(r.Binaries), handler) {
			t.Errorf("%s: %+v, want no resource whitelisting the handler", r.Path, r)
		}
	}
}

// A scope invisible in a locked vault is deferred, and dropped (never fatal) if it still doesn't
// validate after unlock.
func TestScopedBinaryWholeTreePendingScope(t *testing.T) {
	dir, app, handler := scopedFixture(t)
	missing := filepath.Join(dir, "Crashpad-locked")
	cfg, err := Parse([]byte(`[watch "` + dir + `"]
"` + app + `"
scoped_binary "` + missing + `" "` + handler + `"
need_encryption: true
`))
	if err != nil {
		t.Fatal(err)
	}
	if r := resourceAt(t, cfg, missing); !r.PathPending || !r.Scope {
		t.Fatalf("%s: PathPending %v Scope %v, want a deferred scope", missing, r.PathPending, r.Scope)
	}
	if err := ResolvePendingPaths(cfg); err != nil {
		t.Fatalf("a scope missing after unlock must be dropped, not fatal: %v", err)
	}
	for _, r := range cfg.Resources {
		if r.Path == missing {
			t.Errorf("%s kept after unlock", missing)
		}
	}
}

// Scopes of a whole-tree section that would widen anything but one subtree, or nest a level deeper
// than one, are refused.
func TestScopedBinaryWholeTreeRefused(t *testing.T) {
	dir, app, handler := scopedFixture(t)
	crashpad := filepath.Join(dir, "Crashpad")
	head := `[watch "` + dir + `"]` + "\n\"" + app + "\"\nneed_encryption: false\n"
	for name, conf := range map[string]string{
		"the section itself":    head + `scoped_binary "` + dir + `" "` + handler + `"`,
		"outside the section":   head + `scoped_binary "/elsewhere" "` + handler + `"`,
		"also in the whitelist": head + `scoped_binary "` + crashpad + `" "` + app + `"`,
		"duplicate":             head + strings.Repeat(`scoped_binary "`+crashpad+`" "`+handler+"\"\n", 2),
		"inside a narrow": head + `scoped_binary "` + crashpad + `/sub" "` + handler + `"` + "\n" +
			`[narrow "` + crashpad + `"]` + "\n\"" + app + "\"",
		"a narrow inside it": head + `scoped_binary "` + crashpad + `" "` + handler + `"` + "\n" +
			`[narrow "` + crashpad + `/sub"]` + "\n\"" + app + "\"",
		"same path as a narrow": head + `scoped_binary "` + crashpad + `" "` + handler + `"` + "\n" +
			`[narrow "` + crashpad + `"]` + "\n\"" + app + "\"",
	} {
		if _, err := Parse([]byte(conf + "\n")); err == nil {
			t.Errorf("%s: parsed, want an error:\n%s", name, conf)
		}
	}
}
