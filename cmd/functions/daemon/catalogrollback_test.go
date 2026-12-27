package daemon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/binledger"
	"github.com/Virgula0/app-listener/internal/catalog"
	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/install"
)

// rollbackFixture runs catalog 1.99.0, which edit made of the embedded one and which has a launch rule
// for tool, and has a rollback to the embedded one approved.
type rollbackFixture struct {
	*catalogRefresher
	e            *fakeEngine
	l            *fakeCatalogs
	older, newer *install.Catalog
	home, tool   string
}

type entry = map[string]any

var toolRule = []any{entry{"words": []string{"--remote-debugging-port"}}}

func newRollback(t *testing.T, edit func(tool string, entries []any) []any) *rollbackFixture {
	t.Helper()
	r, _, _, _, e := discordRefreshFixture(t)
	users, _ := r.listUsers()
	f := &rollbackFixture{catalogRefresher: r, e: e, older: r.cat, home: users[0].Home, tool: filepath.Join(t.TempDir(), "newtool")}
	if err := os.WriteFile(f.tool, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	var doc entry
	if err := json.Unmarshal(install.EmbeddedBundle().Catalog, &doc); err != nil {
		t.Fatal(err)
	}
	doc["version"] = "1.99.0"
	doc["entries"] = edit(f.tool, doc["entries"].([]any))
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if f.newer, err = install.DecodeCatalog(data); err != nil {
		t.Fatal(err)
	}
	f.cat = f.newer
	f.l = &fakeCatalogs{engine: e, settled: "1.99.0", active: "1.99.0", approved: &binledger.StoredCatalog{
		Bundle: catalog.Bundle{Version: f.older.Version()}, State: binledger.CatalogApproved, Rollback: true}}
	r.ledger = f.l
	old := loadCatalog
	t.Cleanup(func() { loadCatalog = old })
	loadCatalog = func(*catalog.Bundle) (*install.Catalog, error) { return f.older, nil }
	return f
}

// discordRuns gives the Discord entry tool, and any field of more.
func discordRuns(more entry) func(string, []any) []any {
	return func(tool string, entries []any) []any {
		for _, v := range entries {
			if m := v.(entry); m["id"] == "discord" {
				m["whitelist"].(entry)[tool] = []string{"*"}
				m["launch_rules"].(entry)["newtool"] = toolRule
				for k, val := range more {
					m[k] = val
				}
			}
		}
		return entries
	}
}

func newEntry(fields entry) func(string, []any) []any {
	return func(tool string, entries []any) []any {
		e := entry{"id": "newapp", "name": "New app", "whitelist": entry{tool: []string{"*"}}, "launch_rules": entry{"newtool": toolRule}}
		for k, v := range fields {
			e[k] = v
		}
		if e["ports"] != nil || e["runtime_dir"] != nil {
			e["whitelist"] = entry{tool: []string{"CONNECT", "MKNOD"}} // they need an event list
		}
		return append(entries, e)
	}
}

// load makes text (added to the Discord section) the running config.
func (f *rollbackFixture) load(t *testing.T, text string) {
	t.Helper()
	if err := os.WriteFile(f.configPath, []byte(string(f.cfg.Raw)+text), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := daemonconfig.Load(f.configPath)
	if err != nil {
		t.Fatal(err)
	}
	f.cfg = cfg
}

func (f *rollbackFixture) lists(t *testing.T, line string) bool {
	t.Helper()
	text, err := os.ReadFile(f.configPath)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Contains(string(text), line)
}

func TestRollbackLeavesNoProgramWithoutItsRules(t *testing.T) {
	for name, c := range map[string]struct {
		edit func(string, []any) []any
		conf func(f *rollbackFixture) string
		keep string // a line that must stay
	}{
		"section both know": {discordRuns(nil), func(f *rollbackFixture) string { return f.tool + "\n/usr/bin/true\n" }, "/usr/bin/true"},
		"section only the newer knows": {newEntry(entry{"rel_paths": []string{".newapp"}}),
			func(f *rollbackFixture) string {
				return "\n[watch " + f.home + "/.newapp]\nneed_encryption: false\n" + f.tool + "\n/usr/bin/true\n"
			}, "/.newapp]"},
		"section of another entry": {discordRuns(entry{"id": "discord-moved"}), func(f *rollbackFixture) string { return f.tool + "\n" }, "/discord]"},
		"folder missing": {newEntry(entry{"rel_paths": []string{".gone"}}),
			func(f *rollbackFixture) string { return "\n[watch " + f.home + "/.gone]\n" + f.tool + "\n" }, "/.gone]"},
		"home not mounted": {newEntry(entry{"rel_paths": []string{".gone"}}),
			func(f *rollbackFixture) string { return "\n[watch " + f.home + "/not-mounted/.gone]\n" + f.tool + "\n" }, "/.gone]"},
		"port": {newEntry(entry{"ports": []int{4242}}),
			func(f *rollbackFixture) string { return "\n[port tcp/4242]\n" + f.tool + "\n/usr/bin/true\n" }, "/usr/bin/true"},
		"secret": {newEntry(entry{"secret": "newapp", "secret_matches": []string{"a=b"}}),
			func(f *rollbackFixture) string {
				return "\n[secret newapp]\nmatch a=b\n" + f.tool + "\n\n[secret_service]\nprovider " + install.SecretProvider + "\n"
			}, "[secret newapp]"},
		"runtime": {newEntry(entry{"runtime_dir": "newapp", "runtime_if": ".newapp"}),
			func(f *rollbackFixture) string {
				return "\n[watch /run/user/0/newapp]\nruntime: true\n" + f.tool + "\n"
			}, "/newapp]"},
		"nested narrow": {discordRuns(nil), func(f *rollbackFixture) string {
			return f.tool + "\n/usr/bin/true\n\n[narrow " + f.home + "/.config/discord/sentry]\n" + f.tool + "\n/usr/bin/true\n"
		}, "/sentry]"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRollback(t, c.edit)
			mkdirs(t, filepath.Join(f.home, ".newapp"))
			f.load(t, c.conf(f))
			f.applyWaiting()
			if f.l.active != f.older.Version() || f.l.settled != f.older.Version() {
				t.Fatalf("not rolled back: active %s, note %q, why %q", f.l.active, f.l.note, f.l.why)
			}
			if f.lists(t, f.tool) || !f.lists(t, c.keep) {
				text, _ := os.ReadFile(f.configPath)
				t.Errorf("must drop %s and keep %s:\n%s", f.tool, c.keep, text)
			}
			if _, err := daemonconfig.Load(f.configPath); err != nil {
				t.Errorf("the daemon can't load it: %v", err)
			}
		})
	}
}

// A line neither catalog names is the operator's: a rollback leaves it as it was before the update.
func TestRollbackKeepsTheOperatorsOwnSection(t *testing.T) {
	f := newRollback(t, discordRuns(nil))
	mkdirs(t, filepath.Join(f.home, "own"))
	section := "\n[watch " + f.home + "/own]\nneed_encryption: false\n" + f.tool + "\n"
	f.load(t, section)
	f.applyWaiting()
	if f.l.active != f.older.Version() || !f.lists(t, section) {
		t.Errorf("active %s, note %q; the operator's section must stay", f.l.active, f.l.note)
	}
}

// Killed at any step, the next start must never have the older catalog in use with the newer one's
// program still in daemon.conf, and must end rolled back.
func TestRollbackCutShortAnywhere(t *testing.T) {
	type state struct {
		step, active, settled, conf string
		waiting                     bool
	}
	f := newRollback(t, discordRuns(nil))
	f.load(t, f.tool+"\n")
	var states []state
	snap := func(step string) {
		text, _ := os.ReadFile(f.configPath)
		states = append(states, state{step, f.l.active, f.l.settled, string(text), f.l.approved != nil})
	}
	f.e.onStep = func(step string) {
		snap("at " + step)
		if strings.HasPrefix(step, "store") { // committed, nothing after it done
			snap("after " + step)
			last := &states[len(states)-1]
			last.active, last.waiting = f.older.Version(), false
		}
	}
	f.applyWaiting()
	snap("done")
	if len(states) < 6 {
		t.Fatalf("only %d states: %+v", len(states), states)
	}
	for _, s := range states {
		if s.active == f.older.Version() && strings.Contains(s.conf, f.tool) {
			t.Errorf("%s: %s is still in daemon.conf without its rules", s.step, f.tool)
		}
		if err := os.WriteFile(f.configPath, []byte(s.conf), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := daemonconfig.Load(f.configPath)
		if err != nil {
			t.Fatal(err)
		}
		e := &fakeEngine{t: t, confPath: f.configPath}
		l := &fakeCatalogs{engine: e, active: s.active, settled: s.settled}
		if s.waiting {
			l.approved = &binledger.StoredCatalog{Bundle: catalog.Bundle{Version: f.older.Version()}, State: binledger.CatalogApproved, Rollback: true}
		}
		cat := f.newer
		if s.active == f.older.Version() {
			cat = f.older
		}
		r := &catalogRefresher{configPath: f.configPath, cfg: cfg, cat: cat, engine: e, ledger: l, settled: catalogSettled(l, cat),
			editActive: f.editActive, done: make(chan struct{}), listUsers: f.listUsers, listAccounts: f.listAccounts}
		e.onReload = func(c *install.Catalog, cfg *daemonconfig.Config) { r.cat, r.cfg = c, cfg }
		r.refresh()
		if l.active != f.older.Version() || l.settled != f.older.Version() || f.lists(t, f.tool) {
			t.Errorf("%s, then a start: active %s, settled %s, listed %v, note %q", s.step, l.active, l.settled, f.lists(t, f.tool), l.note)
		}
	}
}

func TestRollbackUndoesAFailure(t *testing.T) {
	for name, c := range map[string]struct {
		fail func(*rollbackFixture)
		undo []string // the steps after tighten
	}{
		"not stored":     {func(f *rollbackFixture) { f.l.failActivate = os.ErrPermission }, []string{"store OLD", "restore 1.99.0"}},
		"reload refused": {func(f *rollbackFixture) { f.e.failReload = 1 }, []string{"store OLD", "reload OLD", "reject OLD", "restore 1.99.0"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRollback(t, discordRuns(nil))
			f.load(t, f.tool+"\n")
			c.fail(f)
			f.e.onStep = func(step string) {
				if step == "reject "+f.older.Version() && f.lists(t, f.tool) {
					t.Error("the newer program is back before the newer catalog is")
				}
			}
			before, _ := os.ReadFile(f.configPath)
			f.applyWaiting()
			want := []string{"tighten 1.99.0+" + f.older.Version()}
			for _, s := range c.undo {
				want = append(want, strings.Replace(s, "OLD", f.older.Version(), 1))
			}
			if !slices.Equal(f.e.steps, want) {
				t.Errorf("steps %q, want %q", f.e.steps, want)
			}
			if after, _ := os.ReadFile(f.configPath); string(after) != string(before) || f.l.active != "1.99.0" {
				t.Errorf("active %s, daemon.conf:\n%s", f.l.active, after)
			}
		})
	}
}
