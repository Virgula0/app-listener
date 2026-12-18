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

func TestAskBunTmpdirUsersSkipsInstalledRedirect(t *testing.T) {
	u := facultativeUser(t)
	app := filepath.Join(u.Home, ".config", "opencode")
	if err := os.MkdirAll(app, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &daemonconfig.Config{Resources: []daemonconfig.Resource{{Path: app}}}
	ui := &confirmUI{answer: true}
	defer wizard.Use(ui)()

	got, err := askBunTmpdirUsers(cfg, []inst.User{u})
	if err != nil || len(got) != 1 || len(ui.asked) != 1 {
		t.Fatalf("not installed: got %+v, %v, asked %q; want one question, accepted", got, err, ui.asked)
	}
	if err := setupBunTmpdir(got); err != nil {
		t.Fatal(err)
	}
	ui.asked = nil
	got, err = askBunTmpdirUsers(cfg, []inst.User{u})
	if err != nil || len(got) != 0 || len(ui.asked) != 0 {
		t.Errorf("installed: got %+v, %v, asked %q; want no question and nothing to set up", got, err, ui.asked)
	}
}
