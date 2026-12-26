package install

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	inst "github.com/Virgula0/app-listener/internal/install"
	"github.com/Virgula0/app-listener/internal/wizard"
)

func facultativeUser(t *testing.T) inst.User {
	t.Helper()
	return inst.User{Name: "tester", UID: uint32(os.Getuid()), GID: uint32(os.Getgid()), Home: t.TempDir(),
		Shell: "/bin/bash"}
}

func TestListFacultativesIgnoresDaemonConf(t *testing.T) {
	u := facultativeUser(t)
	if u.UID == 0 {
		t.Skip("the ssh-agent facultative is never offered for root")
	}
	if err := os.MkdirAll(filepath.Join(u.Home, ".config", "opencode"), 0o700); err != nil {
		t.Fatal(err)
	}
	items, err := listFacultatives(&daemonconfig.Config{}, []inst.User{u, {Name: "root", Home: t.TempDir()}})
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("want the ssh-agent and the Bun facultative for tester and none for root, got %+v", items)
	}
	if items[0].kind != facultativeSSHAgent || items[0].sshGuarded || items[0].installed {
		t.Errorf("ssh-agent: %+v, want offered, unguarded, not installed", items[0])
	}
	if items[1].kind != facultativeBunTmpdir || !slices.Equal(items[1].launchers, []string{"opencode"}) {
		t.Errorf("Bun: %+v, want the opencode launcher from the app found in the home", items[1])
	}
}

func TestListFacultativesMarksGuardedSSH(t *testing.T) {
	u := facultativeUser(t)
	if u.UID == 0 {
		t.Skip("the ssh-agent facultative is never offered for root")
	}
	cfg := &daemonconfig.Config{Resources: []daemonconfig.Resource{{Path: filepath.Join(u.Home, ".ssh")}}}
	items, err := listFacultatives(cfg, []inst.User{u})
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || !items[0].sshGuarded {
		t.Fatalf("got %+v, want one ssh-agent facultative marked guarded", items)
	}
	if strings.Contains(items[0].label(), "AddKeysToAgent") {
		t.Errorf("label %q promises an edit of a guarded ~/.ssh/config", items[0].label())
	}
}

func TestInstallSSHAgentFacultative(t *testing.T) {
	prevDirs, prevCtl := systemUserUnitDirs, userSystemctl
	t.Cleanup(func() { systemUserUnitDirs, userSystemctl = prevDirs, prevCtl })
	systemUserUnitDirs = nil // the host's enabled agents would prompt
	userSystemctl = func(string, ...string) error { return nil }
	for _, guarded := range []bool{false, true} {
		u := facultativeUser(t)
		if u.UID == 0 {
			t.Skip("installSSHAgent skips root")
		}
		if err := os.Mkdir(filepath.Join(u.Home, ".ssh"), 0o700); err != nil {
			t.Fatal(err)
		}
		f := facultative{kind: facultativeSSHAgent, user: u, sshGuarded: guarded}
		if err := installFacultatives(&daemonconfig.Config{}, []facultative{f}); err != nil {
			t.Fatalf("guarded=%v: %v", guarded, err)
		}
		if _, err := os.Stat(inst.SSHAgentUnitPath(u.Home)); err != nil {
			t.Errorf("guarded=%v: unit not installed: %v", guarded, err)
		}
		if !inst.HasSSHAgentEnv(u) {
			t.Errorf("guarded=%v: SSH_AUTH_SOCK block missing", guarded)
		}
		_, err := os.Stat(filepath.Join(u.Home, ".ssh", "config"))
		if guarded != os.IsNotExist(err) {
			t.Errorf("guarded=%v: ~/.ssh/config stat err=%v, want it written only when unguarded", guarded, err)
		}
	}
}

// Claude Code found in a home offers the system-wide policy once, never over another managed
// policy's pin.
func TestListFacultativesOffersClaudePolicy(t *testing.T) {
	u := facultativeUser(t)
	claudeManagedDir = t.TempDir()
	t.Cleanup(func() { claudeManagedDir = inst.ClaudeManagedDir })
	claude := func() []facultative {
		t.Helper()
		items, err := listFacultatives(&daemonconfig.Config{}, []inst.User{u})
		if err != nil {
			t.Fatal(err)
		}
		var out []facultative
		for _, f := range items {
			if f.kind == facultativeClaudePolicy {
				out = append(out, f)
			}
		}
		return out
	}
	if got := claude(); len(got) != 0 {
		t.Fatalf("no Claude Code, no policy: %+v", got)
	}
	if err := os.MkdirAll(filepath.Join(u.Home, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	got := claude()
	if len(got) != 1 || got[0].installed || !strings.Contains(got[0].label(), inst.ClaudePolicyPath(claudeManagedDir)) {
		t.Fatalf("got %+v, want one uninstalled policy naming its drop-in", got)
	}
	p := inst.ClaudePolicyPath(claudeManagedDir)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, inst.ClaudePolicy(""), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := claude(); len(got) != 1 || !got[0].installed {
		t.Fatalf("got %+v, want it marked installed", got)
	}
	corp := filepath.Join(claudeManagedDir, "managed-settings.json")
	if err := os.WriteFile(corp, []byte(`{"env":{"ANTHROPIC_BASE_URL":"https://llm.corp"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := claude(); len(got) != 0 {
		t.Fatalf("an organization's pin must not be overridden: %+v", got)
	}
}

// A browser found in a home offers its file:// policy, never over an organization's policy that
// lets file:// through.
func TestListFacultativesOffersBrowserPolicy(t *testing.T) {
	u := facultativeUser(t)
	browserPolicyRoot = t.TempDir()
	t.Cleanup(func() { browserPolicyRoot = "/" })
	browsers := func() []facultative {
		t.Helper()
		items, err := listFacultatives(&daemonconfig.Config{}, []inst.User{u})
		if err != nil {
			t.Fatal(err)
		}
		var out []facultative
		for _, f := range items {
			if f.kind == facultativeBrowserPolicy {
				out = append(out, f)
			}
		}
		return out
	}
	if got := browsers(); len(got) != 0 {
		t.Fatalf("no browser, no policy: %+v", got)
	}
	if err := os.MkdirAll(filepath.Join(u.Home, ".config", "chromium"), 0o700); err != nil {
		t.Fatal(err)
	}
	got := browsers()
	if len(got) != 1 || got[0].installed || got[0].browser.Browser != "Chromium" ||
		!strings.Contains(got[0].label(), got[0].browser.Path(browserPolicyRoot)) {
		t.Fatalf("got %+v, want one uninstalled Chromium policy naming its file", got)
	}
	if err := got[0].browser.Install(browserPolicyRoot); err != nil {
		t.Fatal(err)
	}
	if got := browsers(); len(got) != 1 || !got[0].installed {
		t.Fatalf("got %+v, want it marked installed", got)
	}
	if _, _, err := got[0].browser.Remove(browserPolicyRoot); err != nil {
		t.Fatal(err)
	}
	corp := filepath.Join(filepath.Dir(got[0].browser.Path(browserPolicyRoot)), "corp.json")
	if err := os.MkdirAll(filepath.Dir(corp), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(corp, []byte(`{"URLAllowlist":["file:///srv"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := browsers(); len(got) != 0 {
		t.Fatalf("an organization's file:// exception must not be overridden: %+v", got)
	}
}

func TestAskBunTmpdirUsersAsksOnlyForWhatIsMissing(t *testing.T) {
	u := facultativeUser(t)
	cat, err := inst.NewCatalog(append(slices.Clone(inst.Current().Entries()), inst.CandidateDir{ID: "foo", Name: "foo",
		RelPaths: []string{".foo"}, BunLaunchers: []string{"foo"}}))
	if err != nil {
		t.Fatal(err)
	}
	prev := inst.Use(cat)
	t.Cleanup(func() { inst.Use(prev) })
	opencode, foo := filepath.Join(u.Home, ".config", "opencode"), filepath.Join(u.Home, ".foo")
	for _, d := range []string{opencode, foo} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	only := func(paths ...string) *daemonconfig.Config {
		cfg := &daemonconfig.Config{}
		for _, p := range paths {
			cfg.Resources = append(cfg.Resources, daemonconfig.Resource{Path: p})
		}
		return cfg
	}
	ui := &confirmUI{answer: true}
	defer wizard.Use(ui)()
	ask := func(cfg, added *daemonconfig.Config) []bunUser {
		t.Helper()
		ui.asked = nil
		got, err := askBunTmpdirUsers(cfg, added, []inst.User{u})
		if err != nil {
			t.Fatal(err)
		}
		if err := setupBunTmpdir(got); err != nil {
			t.Fatal(err)
		}
		return got
	}

	if got := ask(only(opencode), only()); len(got) != 0 || len(ui.asked) != 0 {
		t.Fatalf("nothing added: got %+v, asked %q", got, ui.asked)
	}
	// Both apps sit in the home, so the first redirect already wraps foo's launcher too.
	if got := ask(only(opencode), only(opencode)); len(got) != 1 ||
		!slices.Equal(got[0].Launchers, []string{"foo", "opencode"}) || len(ui.asked) != 1 {
		t.Fatalf("first redirect: got %+v, asked %q", got, ui.asked)
	}
	if got := ask(only(opencode, foo), only(foo)); len(got) != 0 || len(ui.asked) != 0 {
		t.Errorf("redirect current: got %+v, asked %q; want no question", got, ui.asked)
	}

	// A launcher the block lacks: one question to update it, then it is current.
	if _, err := inst.EnsureBunLauncherEnv(u, []string{"opencode"}); err != nil {
		t.Fatal(err)
	}
	got := ask(only(opencode, foo), only(foo))
	if len(got) != 1 || len(ui.asked) != 1 || !strings.HasPrefix(ui.asked[0], "Update") {
		t.Fatalf("stale block: got %+v, asked %q; want one update question", got, ui.asked)
	}
	if !bunRedirectCurrent(u, []string{"foo", "opencode"}) {
		t.Error("the accepted update must wrap both launchers")
	}
}

// A missing entry would only stop the policy from being offered, silently.
func TestClaudePolicyEntryExists(t *testing.T) {
	if inst.Current().Entry(claudeEntry) == nil {
		t.Errorf("no catalog entry %q", claudeEntry)
	}
}
