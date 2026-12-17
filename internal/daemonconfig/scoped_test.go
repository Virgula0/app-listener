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
