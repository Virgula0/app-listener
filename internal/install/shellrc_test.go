package install

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func rcUser(t *testing.T, shell string) User {
	t.Helper()
	return User{Name: "tester", UID: uint32(os.Getuid()), GID: uint32(os.Getgid()), Home: t.TempDir(), Shell: shell}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestEnsureSSHAgentEnvAppendsOnceAndRemoveRestores(t *testing.T) {
	u := rcUser(t, "/usr/bin/zsh")
	rc := filepath.Join(u.Home, ".zshrc")
	const orig = "alias ll='ls -l'\nexport EDITOR=vim" // no trailing newline
	if err := os.WriteFile(rc, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	for range 2 {
		if _, err := EnsureSSHAgentEnv(u); err != nil {
			t.Fatal(err)
		}
	}
	got := readFile(t, rc)
	if strings.Count(got, rcBegin) != 1 || !strings.Contains(got, "ssh-agent/socket") {
		t.Fatalf("expected exactly one block, got:\n%s", got)
	}
	if !strings.HasPrefix(got, orig+"\n") {
		t.Fatalf("existing content altered:\n%s", got)
	}

	changed, err := RemoveSSHAgentEnv(u)
	if err != nil || len(changed) != 1 {
		t.Fatalf("remove: changed=%v err=%v", changed, err)
	}
	if got := readFile(t, rc); got != orig+"\n" {
		t.Fatalf("remove did not restore the file: %q", got)
	}
	if changed, _ := RemoveSSHAgentEnv(u); len(changed) != 0 {
		t.Fatalf("second remove must be a no-op, changed %v", changed)
	}
}

func TestEnsureSSHAgentEnvRewritesEarlierReleaseBlock(t *testing.T) {
	u := rcUser(t, "/usr/bin/zsh")
	rc := filepath.Join(u.Home, ".zshrc")
	old := rcBlock(rcBegin, rcEnd, `export SSH_AUTH_SOCK="${SSH_AUTH_SOCK:-${XDG_RUNTIME_DIR:-/run/user/1000}/ssh-agent.socket}"`)
	if err := os.WriteFile(rc, []byte("alias ll='ls -l'\n\n"+old+"export EDITOR=vim\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if changed, err := EnsureSSHAgentEnv(u); err != nil || len(changed) != 1 {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	got := readFile(t, rc)
	want := "alias ll='ls -l'\nexport EDITOR=vim\n\n" + rcTargets(u)[0].Block
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	if changed, _ := EnsureSSHAgentEnv(u); len(changed) != 0 {
		t.Fatalf("a current block must be left alone, changed %v", changed)
	}
}

func TestEnsureSSHAgentEnvOverridesForeignSSHAuthSockInLoginProfile(t *testing.T) {
	u := rcUser(t, "/bin/bash")
	profile := filepath.Join(u.Home, ".bash_profile")
	const orig = "[[ -f ~/.bashrc ]] && . ~/.bashrc\nexport SSH_AUTH_SOCK=\"${XDG_RUNTIME_DIR}/ssh-agent.socket\"\n" +
		". \"$HOME/.cargo/env\"\n"
	if err := os.WriteFile(profile, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	if SSHAgentEnvCurrent(u) {
		t.Fatal("current before any block was written")
	}
	changed, err := EnsureSSHAgentEnv(u)
	if err != nil || len(changed) != 2 {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if got := readFile(t, profile); got != orig+"\n"+rcTargets(u)[0].Block {
		t.Fatalf("block must follow the user's own SSH_AUTH_SOCK:\n%s", got)
	}
	if !SSHAgentEnvCurrent(u) {
		t.Fatal("not current right after EnsureSSHAgentEnv")
	}
	if changed, _ := EnsureSSHAgentEnv(u); len(changed) != 0 {
		t.Fatalf("second ensure must be a no-op, changed %v", changed)
	}
	if _, err := RemoveSSHAgentEnv(u); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, profile); got != orig {
		t.Fatalf("remove did not restore the profile: %q", got)
	}
}

func TestEnsureSSHAgentEnvMovesBlockBelowALaterUserSetting(t *testing.T) {
	u := rcUser(t, "/bin/bash")
	rc := filepath.Join(u.Home, ".bashrc")
	if _, err := EnsureSSHAgentEnv(u); err != nil {
		t.Fatal(err)
	}
	const later = "export SSH_AUTH_SOCK=$HOME/.my-agent.sock\n"
	f, err := os.OpenFile(rc, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(later); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if SSHAgentEnvCurrent(u) {
		t.Fatal("a user setting after the block must make it stale")
	}
	if changed, err := EnsureSSHAgentEnv(u); err != nil || len(changed) != 1 {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if got := readFile(t, rc); got != later+"\n"+rcTargets(u)[0].Block {
		t.Fatalf("block not moved last:\n%s", got)
	}
}

func TestEnsureSSHAgentEnvCreatesLoginShellRCOnly(t *testing.T) {
	u := rcUser(t, "/bin/bash")
	changed, err := EnsureSSHAgentEnv(u)
	if err != nil || len(changed) != 1 || filepath.Base(changed[0]) != ".bashrc" {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if _, err := os.Stat(filepath.Join(u.Home, ".zshrc")); !os.IsNotExist(err) {
		t.Fatalf(".zshrc must not be created for a bash user: %v", err)
	}
}

func TestFishDedicatedFileRemovedWithItsBlock(t *testing.T) {
	u := rcUser(t, "/usr/bin/fish")
	changed, err := EnsureSSHAgentEnv(u)
	if err != nil || len(changed) != 1 {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if _, err := RemoveSSHAgentEnv(u); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(changed[0]); !os.IsNotExist(err) {
		t.Fatalf("dedicated fish file should be deleted: %v", err)
	}
}

func TestEnsureSSHAgentEnvRefusesForeignOwnedTarget(t *testing.T) {
	u := rcUser(t, "/bin/bash")
	u.UID++ // rc is owned by the test user, not u
	rc := filepath.Join(u.Home, ".bashrc")
	if err := os.WriteFile(rc, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureSSHAgentEnv(u); err == nil {
		t.Fatal("expected refusal for a file not owned by the user")
	}
	if got := readFile(t, rc); got != "x\n" {
		t.Fatalf("file modified: %q", got)
	}
}

func TestRemoveSSHAgentEnvUnterminatedBlockIsLeftAlone(t *testing.T) {
	u := rcUser(t, "/bin/bash")
	rc := filepath.Join(u.Home, ".bashrc")
	orig := "a\n" + rcBegin + "\nexport X=1\n"
	if err := os.WriteFile(rc, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RemoveSSHAgentEnv(u); err == nil {
		t.Fatal("expected an error for an unterminated block")
	}
	if got := readFile(t, rc); got != orig {
		t.Fatalf("file modified: %q", got)
	}
}

func TestEnsureAddKeysToAgentPrependsAndRemoveRestores(t *testing.T) {
	u := rcUser(t, "/bin/bash")
	if err := os.Mkdir(filepath.Join(u.Home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(u.Home, ".ssh", "config")
	const orig = "Host work\n  User me\n"
	if err := os.WriteFile(cfg, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, _, err := EnsureAddKeysToAgent(u); err != nil {
			t.Fatal(err)
		}
	}
	got := readFile(t, cfg)
	if !strings.HasPrefix(got, rcBegin+"\nAddKeysToAgent yes\n"+rcEnd+"\n") || !strings.HasSuffix(got, orig) ||
		strings.Count(got, rcBegin) != 1 {
		t.Fatalf("block must be first, once, original intact:\n%s", got)
	}
	if _, err := RemoveSSHAgentEnv(u); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, cfg); got != orig {
		t.Fatalf("remove did not restore the config: %q", got)
	}
}

func TestEnsureAddKeysToAgentKeepsUsersOwnSettingAndCreatesFile(t *testing.T) {
	u := rcUser(t, "/bin/bash")
	if err := os.Mkdir(filepath.Join(u.Home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(u.Home, ".ssh", "config")
	const orig = "Host *\n  addkeystoagent confirm\n"
	if err := os.WriteFile(cfg, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, changed, err := EnsureAddKeysToAgent(u); err != nil || changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if got := readFile(t, cfg); got != orig {
		t.Fatalf("user's config modified: %q", got)
	}

	if err := os.Remove(cfg); err != nil {
		t.Fatal(err)
	}
	if _, changed, err := EnsureAddKeysToAgent(u); err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if fi, err := os.Stat(cfg); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("created config must be 0600: %v %v", fi, err)
	}
	if _, err := RemoveSSHAgentEnv(u); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cfg); !os.IsNotExist(err) {
		t.Fatalf("created-by-us config should be deleted on removal: %v", err)
	}
}

func TestEnsureAddKeysToAgentNeverCreatesSSHDir(t *testing.T) {
	u := rcUser(t, "/bin/bash")
	if _, changed, err := EnsureAddKeysToAgent(u); err != nil || changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if _, err := os.Stat(filepath.Join(u.Home, ".ssh")); !os.IsNotExist(err) {
		t.Fatalf("~/.ssh must not be created: %v", err)
	}
}

func TestEnsureBunLauncherEnvAppendsOnceAndRemoveRestores(t *testing.T) {
	u := rcUser(t, "/usr/bin/zsh")
	rc := filepath.Join(u.Home, ".zshrc")
	const orig = "alias ll='ls -l'"
	if err := os.WriteFile(rc, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := EnsureBunLauncherEnv(u, []string{"opencode"}); err != nil {
			t.Fatal(err)
		}
	}
	got := readFile(t, rc)
	if strings.Count(got, bunRCBegin) != 1 {
		t.Fatalf("expected exactly one bun block:\n%s", got)
	}
	wantFn := `opencode() { TMPDIR="` + BunTmpDir(u.Home) + `" command opencode "$@"; }`
	if !strings.Contains(got, wantFn) {
		t.Fatalf("wrapper function missing:\n%s", got)
	}
	if !strings.HasPrefix(got, orig+"\n") {
		t.Fatalf("existing content altered:\n%s", got)
	}

	changed, err := RemoveBunLauncherEnv(u)
	if err != nil || len(changed) != 1 {
		t.Fatalf("remove: changed=%v err=%v", changed, err)
	}
	if got := readFile(t, rc); got != orig+"\n" {
		t.Fatalf("remove did not restore the file: %q", got)
	}
}

func TestEnsureBunLauncherEnvRewritesBlockForANewLauncher(t *testing.T) {
	u := rcUser(t, "/usr/bin/zsh")
	rc := filepath.Join(u.Home, ".zshrc")
	if _, err := EnsureBunLauncherEnv(u, []string{"opencode"}); err != nil {
		t.Fatal(err)
	}
	const tail = "alias ll='ls -l'\n"
	if err := os.WriteFile(rc, []byte(readFile(t, rc)+tail), 0o600); err != nil {
		t.Fatal(err)
	}
	both := []string{"foo", "opencode"}
	if !BunLauncherEnvCurrent(u, []string{"opencode"}) || BunLauncherEnvCurrent(u, both) {
		t.Fatal("current must hold for the written set only")
	}

	if changed, err := EnsureBunLauncherEnv(u, both); err != nil || len(changed) != 1 {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	got := readFile(t, rc)
	if strings.Count(got, bunRCBegin) != 1 || !strings.Contains(got, "foo() {") ||
		!strings.Contains(got, "opencode() {") || !strings.HasSuffix(got, tail) {
		t.Fatalf("want one block wrapping both, the user's line kept:\n%s", got)
	}
	if !BunLauncherEnvCurrent(u, both) {
		t.Error("the rewritten block must count as current")
	}
}

// The ssh-agent and bun blocks carry distinct markers, so adding/removing one leaves the other.
func TestBunAndSSHBlocksCoexist(t *testing.T) {
	u := rcUser(t, "/bin/bash")
	rc := filepath.Join(u.Home, ".bashrc")
	if err := os.WriteFile(rc, []byte("# rc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureSSHAgentEnv(u); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureBunLauncherEnv(u, []string{"opencode"}); err != nil {
		t.Fatal(err)
	}
	got := readFile(t, rc)
	if !strings.Contains(got, rcBegin) || !strings.Contains(got, bunRCBegin) {
		t.Fatalf("both blocks expected:\n%s", got)
	}
	if _, err := RemoveBunLauncherEnv(u); err != nil {
		t.Fatal(err)
	}
	got = readFile(t, rc)
	if strings.Contains(got, bunRCBegin) {
		t.Fatalf("bun block not removed:\n%s", got)
	}
	if !strings.Contains(got, "ssh-agent/socket") {
		t.Fatalf("ssh-agent block must survive bun removal:\n%s", got)
	}
}

func TestEnsureBunTmpDirCreates0700(t *testing.T) {
	u := rcUser(t, "/bin/bash")
	dir, err := EnsureBunTmpDir(u)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("want a 0700 dir, got %v", fi.Mode())
	}
	if _, err := EnsureBunTmpDir(u); err != nil { // idempotent
		t.Fatalf("second call: %v", err)
	}
}
