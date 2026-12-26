package install

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/fscrypt"
	inst "github.com/Virgula0/app-listener/internal/install"
)

// TestAskSSHAgentUsersNoGuardedSSH: when no user's ~/.ssh is in the
// config, the ssh-agent step is a silent no-op — no prompt, no error.
func TestAskSSHAgentUsersNoGuardedSSH(t *testing.T) {
	cfgText := "[watch]\npath = " + t.TempDir() + "\nneed_encryption: false\n"
	cfg, err := validateConfigText(cfgText)
	if err != nil {
		t.Fatalf("parsing config: %v", err)
	}
	users, err := askSSHAgentUsers(cfg)
	if err != nil || len(users) != 0 {
		t.Errorf("askSSHAgentUsers must be a no-op when no ~/.ssh is guarded: users=%v err=%v", users, err)
	}
}

// TestGroupCandidates verifies the installer collapses the per-path
// candidates of one resource (issue #51) into a single TUI group, ordered
// by first appearance, and that selecting a group yields every path.
func TestGroupCandidates(t *testing.T) {
	u := inst.User{Name: "alice", Home: "/home/alice"}
	cands := []inst.Candidate{
		{User: u, Entry: inst.CandidateDir{Name: "Claude Code"}, Path: "/home/alice/.claude"},
		{User: u, Entry: inst.CandidateDir{Name: "SSH"}, Path: "/home/alice/.ssh"},
		{User: u, Entry: inst.CandidateDir{Name: "Claude Code"}, Path: "/home/alice/.config/claude"},
	}
	groups := groupCandidates(cands)
	if len(groups) != 2 {
		t.Fatalf("got %d groups, want 2: %+v", len(groups), groups)
	}
	if len(groups[0].candidates) != 2 || groups[0].candidates[1].Path != "/home/alice/.config/claude" {
		t.Errorf("Claude Code group not merged in order: %+v", groups[0].candidates)
	}
	if !strings.Contains(groups[0].label, "[2 locations]") || !strings.Contains(groups[0].label, "(user alice)") {
		t.Errorf("group label = %q", groups[0].label)
	}
	if len(groups[1].candidates) != 1 || strings.Contains(groups[1].label, "locations]") {
		t.Errorf("single-path group should not show a location count: %q", groups[1].label)
	}
}

// TestEnsureInstalledBinary is the regression test for issue #44: the wizard
// never recompiles. A missing binary is deployed by copying the running
// executable into place; an already-installed binary is left untouched.
func TestEnsureInstalledBinary(t *testing.T) {
	orig := installedBinaryPath
	defer func() { installedBinaryPath = orig }()

	dir := t.TempDir()
	installedBinaryPath = filepath.Join(dir, "app-listener")

	// Missing: the running test binary is copied into place, no error.
	if err := ensureInstalledBinary(); err != nil {
		t.Fatalf("ensureInstalledBinary with no binary deployed: %v", err)
	}
	deployed, err := os.Stat(installedBinaryPath)
	if err != nil {
		t.Fatalf("binary was not deployed: %v", err)
	}
	if deployed.Mode().Perm() != 0o700 {
		t.Fatalf("deployed binary mode = %o, want 700", deployed.Mode().Perm())
	}

	// Already installed: left untouched (sentinel content survives).
	if err := os.WriteFile(installedBinaryPath, []byte("SENTINEL"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ensureInstalledBinary(); err != nil {
		t.Fatalf("ensureInstalledBinary on a deployed binary: %v", err)
	}
	got, err := os.ReadFile(installedBinaryPath)
	if err != nil || string(got) != "SENTINEL" {
		t.Fatalf("existing binary was overwritten: content = %q (err %v)", got, err)
	}
}

// Covers the binary-identity preflight's three outcomes: nothing installed (defer to
// ensureInstalledBinary), the installed binary IS this process's exe (same inode; the normal
// deployed-symlink case), and a DIFFERENT file at the install path (a rebuilt standalone binary
// against an existing install), which used to fail only at the last step (writing the password
// hash) with a confusing "operation not permitted".
func TestCheckRunningBinaryMatchesInstalled(t *testing.T) {
	orig := installedBinaryPath
	defer func() { installedBinaryPath = orig }()

	dir := t.TempDir()
	installedBinaryPath = filepath.Join(dir, "app-listener")

	if err := checkRunningBinaryMatchesInstalled(); err != nil {
		t.Fatalf("nothing installed yet should be a no-op: %v", err)
	}

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if resolved, resolveErr := filepath.EvalSymlinks(self); resolveErr == nil {
		self = resolved
	}

	if err := os.Link(self, installedBinaryPath); err != nil {
		t.Skipf("cannot hard-link the test binary into %s (%v) — likely a cross-device temp dir", dir, err)
	}
	if err := checkRunningBinaryMatchesInstalled(); err != nil {
		t.Fatalf("installed binary is this same file (same inode): %v", err)
	}
	if err := os.Remove(installedBinaryPath); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(installedBinaryPath, []byte("a different binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	err = checkRunningBinaryMatchesInstalled()
	if err == nil {
		t.Fatal("expected an error for an installed binary that is not this process's own exe")
	}
	if !strings.Contains(err.Error(), "install binary") {
		t.Errorf("error should point at the fix (install binary / app-listener update): %v", err)
	}
}

// TestAskEncryptionSkipsNeedEncryptionFalse verifies that a resource
// declared need_encryption: false in the config never triggers the
// encryption question: the directory is not added to toEncrypt, the config
// text is not rewritten, and no interactive prompt is shown (a prompt would
// block on stdin and fail this test instead).
func TestAskEncryptionSkipsNeedEncryptionFalse(t *testing.T) {
	dir := t.TempDir()

	cfgText := "[watch]\npath = " + dir + "\nneed_encryption: false\n"
	cfg, err := validateConfigText(cfgText)
	if err != nil {
		t.Fatalf("parsing config: %v", err)
	}

	text, toEncrypt, err := askEncryption(fscrypt.New(), cfgText, cfg)
	if err != nil {
		t.Fatalf("askEncryption: %v", err)
	}
	if len(toEncrypt) != 0 {
		t.Errorf("toEncrypt = %v, want none for need_encryption: false", toEncrypt)
	}
	if text != cfgText {
		t.Errorf("config text must be left untouched, got:\n%s", text)
	}
	if strings.Contains(text, "need_encryption: true") {
		t.Errorf("config text must keep need_encryption: false, got:\n%s", text)
	}
}

// Regression for the fscrypt-setup preflight: statting a real directory must not panic (os.Stat
// returns *syscall.Stat_t, which the preflight must accept). The collector returns no
// prerequisites, runnable Prereq commands, or a terminal classified error, never a panic.
func TestCollectFilesystemPrereqsNoPanic(t *testing.T) {
	dir := t.TempDir()

	cfgText := "[watch]\npath = " + dir + "\nneed_encryption: true\n"
	cfg, err := validateConfigText(cfgText)
	if err != nil {
		t.Fatalf("parsing config: %v", err)
	}

	prereqs, err := collectFilesystemPrereqs(fscrypt.New(), cfg)
	if err != nil && !strings.Contains(err.Error(), "fscrypt") {
		t.Errorf("unexpected error from prereq collection: %v", err)
	}
	for _, p := range prereqs {
		if len(p.Argv) == 0 || p.Title == "" || p.Reason == "" {
			t.Errorf("malformed prereq: %+v", p)
		}
	}
}

// TestCollectFilesystemPrereqsSkipsRegularFiles: a single-file resource is
// encrypted by the package's own userspace vault, never the kernel fscrypt
// ioctl (FS_IOC_SET_ENCRYPTION_POLICY cannot target a standalone regular
// file — see internal/fscrypt/filevault.go), so it must never generate a
// `tune2fs`/`fscrypt setup` prerequisite.
func TestCollectFilesystemPrereqsSkipsRegularFiles(t *testing.T) {
	file := filepath.Join(t.TempDir(), "registry.vdf")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgText := "[watch]\npath = " + file + "\nneed_encryption: true\n"
	cfg, err := validateConfigText(cfgText)
	if err != nil {
		t.Fatalf("parsing config: %v", err)
	}

	prereqs, err := collectFilesystemPrereqs(fscrypt.New(), cfg)
	if err != nil {
		t.Fatalf("collectFilesystemPrereqs on a regular-file resource must never error: %v", err)
	}
	if len(prereqs) != 0 {
		t.Errorf("regular-file resource produced prerequisites: %+v", prereqs)
	}
}

// Regression for the missing SIGHUP delivery: the first live implementation patched daemon.conf and
// returned without delivering it, so the daemon kept the old whitelist silently. Live mode must
// deliver the reload exactly when the config was written, and skip it when the refreshed config
// matches.
func TestApplyLiveRefreshDeliversReload(t *testing.T) {
	orig := deliverReload
	defer func() { deliverReload = orig }()

	var calls []bool
	deliverReload = func(configChanged bool) error {
		calls = append(calls, configChanged)
		return nil
	}

	if err := applyLiveRefresh(true); err != nil {
		t.Fatalf("applyLiveRefresh(true): %v", err)
	}
	if len(calls) != 1 || calls[0] != true {
		t.Fatalf("a written config must be delivered via reload, calls=%v", calls)
	}

	if err := applyLiveRefresh(false); err != nil {
		t.Fatalf("applyLiveRefresh(false): %v", err)
	}
	if len(calls) != 1 {
		t.Fatalf("an unchanged config must not trigger a reload, calls=%v", calls)
	}
}

// groupedDiscordConf builds a grouped [watch <root>] config for a synthetic
// Discord layout under home, returning the config text and its parsed form.
// The whitelist glob (%HOME%/.config/discord/*/Discord) matches app-1.0.0.
func groupedDiscordConf(t *testing.T, home string) (string, *daemonconfig.Config) {
	t.Helper()
	root := filepath.Join(home, ".config", "discord")
	lsDir := filepath.Join(root, "Local Storage")
	cookies := filepath.Join(root, "Cookies")
	appBin := filepath.Join(root, "app-1.0.0", "Discord")
	for _, d := range []string{lsDir, filepath.Dir(appBin)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{cookies, appBin} {
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	confText := inst.GenerateConf([]inst.Section{{
		Path:            root,
		Allow:           []inst.BinaryRule{{Path: "/usr/bin/stale-entry"}},
		Encrypt:         true,
		ExtraWatchPaths: []string{lsDir, cookies},
	}}, nil)
	cfg, err := validateConfigText(confText)
	if err != nil {
		t.Fatalf("generated grouped config does not parse: %v", err)
	}
	return confText, cfg
}

// Regression (pacman-hook breaker): `install catalog refresh` addressed a grouped section's
// whitelist by its first watch sub-path, which has no [watch] header, so SetSectionWhitelist failed
// "section not found" and (non-live) left the daemon stopped. It must address the section by its
// encryption root, re-expand the shared whitelist and keep the `watch:` structure.
func TestPatchCatalogSectionGroupedConfig(t *testing.T) {
	home := t.TempDir()
	confText, cfg := groupedDiscordConf(t, home)
	root := filepath.Join(home, ".config", "discord")
	appBin := filepath.Join(root, "app-1.0.0", "Discord")

	groups := cfg.EncryptionGroups()
	if len(groups) != 1 {
		t.Fatalf("want 1 encryption group, got %d", len(groups))
	}
	r := groups[0]
	if r.EncryptionRootOrPath() == r.Path {
		t.Fatalf("test needs a grouped resource: root %q == watch path %q", r.EncryptionRootOrPath(), r.Path)
	}

	users := []inst.User{{Name: "tester", Home: home}}
	updated, _, patched, err := inst.Current().RefreshSection(confText, r, users,
		inst.RefreshOptions{Scan: vaultScan(fscrypt.New(), false)})
	if err != nil {
		t.Fatalf("refreshing a grouped config: %v", err)
	}
	if !patched {
		t.Fatal("the Discord catalog entry must match its own encryption root")
	}
	if strings.Contains(updated, "/usr/bin/stale-entry") {
		t.Errorf("stale whitelist entry survived the refresh:\n%s", updated)
	}
	if !strings.Contains(updated, appBin) {
		t.Errorf("re-expanded whitelist missing %s:\n%s", appBin, updated)
	}
	if !strings.Contains(updated, `watch: "`+filepath.Join(root, "Local Storage")+`"`) ||
		!strings.Contains(updated, `watch: "`+filepath.Join(root, "Cookies")+`"`) {
		t.Errorf("group watch directives were erased:\n%s", updated)
	}

	confPath := filepath.Join(t.TempDir(), "daemon.conf")
	if err := os.WriteFile(confPath, []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	reparsed, err := daemonconfig.Load(confPath)
	if err != nil {
		t.Fatalf("refreshed grouped config does not parse: %v", err)
	}
	var watched int
	appDir := filepath.Dir(appBin)
	for _, res := range reparsed.Resources {
		if res.EncryptionRoot != root {
			t.Errorf("resource %s lost its encryption root: %+v", res.Path, res)
		}
		if res.ReadOnly {
			// The app-* version dir: read-only code tree in the vault, written by Discord (issue #79).
			if res.Path != appDir || !slices.ContainsFunc(res.Binaries, func(b daemonconfig.BinaryRule) bool {
				return b.Path == appBin
			}) {
				t.Errorf("lib_dir %s: want %s written by %s: %+v", res.Path, appDir, appBin, res.Binaries)
			}
			continue
		}
		watched++
		if len(res.Binaries) != 1 || res.Binaries[0].Path != appBin {
			t.Errorf("resource %s: shared whitelist not applied: %+v", res.Path, res.Binaries)
		}
	}
	if watched != 2 {
		t.Fatalf("want 2 grouped resources after refresh, got %+v", reparsed.Resources)
	}
}

// Regression for a daemon startup crash: a fresh Discord config dir creates only some of the
// catalog's WatchRelPaths, and the installer emitted a `watch:` for every one. ResolvePendingPaths
// (internal/daemonconfig) treats a grouped watch path still missing after unlock as FATAL by design
// (fail closed), so the fix belongs at config-generation time: a missing path is never proposed, as
// for a plain candidate.
func TestSectionsFromCandidatesSkipsMissingWatchSubPaths(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".config", "discord")
	existing := filepath.Join(root, "Local Storage")
	if err := os.MkdirAll(existing, 0o755); err != nil {
		t.Fatal(err)
	}
	// Every other Discord WatchRelPaths entry (IndexedDB, Cookies, ...) is
	// deliberately left absent, as on a freshly created Discord profile.

	u := inst.User{Name: "tester", Home: home}
	candidates := []inst.Candidate{{User: u, Entry: discordCatalogEntry(t), Path: root}}

	sections := sectionsFromCandidates(candidates)
	if len(sections) != 1 {
		t.Fatalf("want 1 section, got %d", len(sections))
	}
	if !reflect.DeepEqual(sections[0].ExtraWatchPaths, []string{existing}) {
		t.Errorf("ExtraWatchPaths = %v, want only the existing sub-path %q", sections[0].ExtraWatchPaths, existing)
	}

	confText := inst.GenerateConf(sections, nil)
	cfg, err := validateConfigText(confText)
	if err != nil {
		t.Fatalf("generated config does not parse: %v", err)
	}
	for _, r := range cfg.Resources {
		if r.PathPending {
			t.Errorf("resource %s must not be left PathPending: a missing watch sub-path must never reach the config", r.Path)
		}
	}
	if err := daemonconfig.ResolvePendingPaths(cfg); err != nil {
		t.Errorf("ResolvePendingPaths must never fail on a freshly generated config: %v", err)
	}
}

// discordCatalogEntry returns the real Discord catalog entry, failing the
// test if it's ever removed or renamed.
func discordCatalogEntry(t *testing.T) inst.CandidateDir {
	t.Helper()
	for _, e := range inst.Current().Entries() {
		if e.Name == "Discord" {
			return e
		}
	}
	t.Fatal("Discord catalog entry not found")
	return inst.CandidateDir{}
}

// TestGroupedSectionAddressedByEncryptionRoot documents why askEncryption /
// the catalog refresh must address a grouped section by its encryption root:
// the config text has ONE [watch <root>] header, so a text patch keyed on a
// watch sub-path fails "section not found" — the exact FATAL the installer
// hit on a grouped Discord config.
func TestGroupedSectionAddressedByEncryptionRoot(t *testing.T) {
	home := t.TempDir()
	confText, cfg := groupedDiscordConf(t, home)
	r := cfg.EncryptionGroups()[0]
	if r.EncryptionRootOrPath() == r.Path {
		t.Fatalf("test needs a grouped resource: root == watch path %q", r.Path)
	}

	if _, err := inst.SetNeedEncryption(confText, r.EncryptionRootOrPath(), false); err != nil {
		t.Errorf("SetNeedEncryption keyed on the encryption root must succeed: %v", err)
	}
	if _, err := inst.SetNeedEncryption(confText, r.Path, false); err == nil {
		t.Error("SetNeedEncryption keyed on a watch sub-path must fail (no section header): regression guard for the installer FATAL")
	}
}

// SetSectionWhitelist must replace ONLY whitelist-entry lines and preserve `watch:` group
// directives (erasing them would silently unwatch the grouped trees); the refreshed config must
// parse back into the grouped resources with shared whitelist and encryption root intact.
func TestSetSectionWhitelistPreservesGroupStructure(t *testing.T) {
	vault := t.TempDir()
	lsDir := filepath.Join(vault, "Local Storage")
	if err := os.MkdirAll(lsDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vault, "Cookies"), []byte("sqlite"), 0600); err != nil {
		t.Fatal(err)
	}
	appBin := filepath.Join(vault, "app-1.0.155", "Discord")
	if err := os.MkdirAll(filepath.Dir(appBin), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(appBin, []byte("ELF"), 0755); err != nil {
		t.Fatal(err)
	}

	conf := `[watch ` + vault + `]

watch: ` + lsDir + `
watch: ` + filepath.Join(vault, "Cookies") + `

` + appBin + `

need_encryption: true
`
	fresh := []inst.BinaryRule{{Path: appBin}}

	updated, err := inst.SetSectionWhitelist(conf, vault, fresh)
	if err != nil {
		t.Fatalf("SetSectionWhitelist: %v", err)
	}
	if !strings.Contains(updated, "watch: "+lsDir) ||
		!strings.Contains(updated, "watch: "+filepath.Join(vault, "Cookies")) {
		t.Errorf("group watch directives were erased:\n%s", updated)
	}
	if strings.Contains(updated, "/usr/bin/old-binary") {
		t.Errorf("stale whitelist entry survived:\n%s", updated)
	}

	// The refreshed config must still parse into the grouped resources with
	// their shared whitelist and encryption root intact.
	confPath := filepath.Join(t.TempDir(), "daemon.conf")
	if err := os.WriteFile(confPath, []byte(updated), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := daemonconfig.Load(confPath)
	if err != nil {
		t.Fatalf("refreshed config does not parse: %v", err)
	}
	if len(cfg.Resources) != 2 {
		t.Errorf("want 2 grouped resources after refresh, got %+v", cfg.Resources)
	}
	for _, r := range cfg.Resources {
		if r.EncryptionRoot != vault {
			t.Errorf("resource %s lost its encryption root: %+v", r.Path, r)
		}
		if len(r.Binaries) != 1 || r.Binaries[0].Path != appBin {
			t.Errorf("resource %s: whitelist not applied: %+v", r.Path, r.Binaries)
		}
	}
}

// TestSoftenAutomatedRefreshErr: the pacman/apt hooks and the boot-time
// refresh unit pass --yes and must not report failure just because the
// installed config has no catalog-managed section. Interactive callers do.
func TestSoftenAutomatedRefreshErr(t *testing.T) {
	if err := softenAutomatedRefreshErr(inst.ErrNoCatalogMatch, true); err != nil {
		t.Errorf("automated caller: inst.ErrNoCatalogMatch must be softened to nil, got %v", err)
	}
	if err := softenAutomatedRefreshErr(inst.ErrNoCatalogMatch, false); err == nil {
		t.Error("interactive caller: inst.ErrNoCatalogMatch must surface")
	}
	other := errors.New("vault locked")
	if err := softenAutomatedRefreshErr(other, true); err != other {
		t.Errorf("unrelated errors must pass through even for automated callers, got %v", err)
	}
	if err := softenAutomatedRefreshErr(nil, true); err != nil {
		t.Errorf("nil in, nil out, got %v", err)
	}
}

// TestGeneratedLibraryBlockRoundTrips feeds the installer's [libraries]
// output through the daemon's own parser: the block's lib_dir must come out as
// a read-only resource written by the block's lib_binary alone — never by the
// application's watch-section whitelist, and never reaching the protected
// section.
func TestGeneratedLibraryBlockRoundTrips(t *testing.T) {
	home := t.TempDir()
	secret := filepath.Join(home, "config")
	runtime := filepath.Join(home, "steamrt64")
	writer := filepath.Join(runtime, "pv", "bin", "pressure-vessel-wrap")
	client := filepath.Join(home, "steam")
	for _, d := range []string{secret, filepath.Dir(writer)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{writer, client} {
		if err := os.WriteFile(f, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	confText := inst.GenerateConf(
		[]inst.Section{{Path: secret, Allow: []inst.BinaryRule{{Path: client}}}},
		[]inst.LibraryBlock{{Name: "Steam (alice)", LibDirs: []string{runtime}, LibWriters: []string{writer}}},
	)
	cfg, err := validateConfigText(confText)
	if err != nil {
		t.Fatalf("generated config with a [libraries] block does not parse: %v\n%s", err, confText)
	}

	has := func(r *daemonconfig.Resource, p string) bool {
		for _, b := range r.Binaries {
			if b.Path == p {
				return true
			}
		}
		return false
	}
	var lib, sec *daemonconfig.Resource
	for i := range cfg.Resources {
		switch cfg.Resources[i].Path {
		case runtime:
			lib = &cfg.Resources[i]
		case secret:
			sec = &cfg.Resources[i]
		}
	}
	if lib == nil || sec == nil {
		t.Fatalf("want the protected section and the lib_dir, got %+v", cfg.Resources)
	}
	if !lib.ReadOnly || !has(lib, writer) {
		t.Errorf("lib_dir must be read-only and written by its block's lib_binary: %+v", lib)
	}
	if has(lib, client) {
		t.Errorf("the watch section's whitelist leaked into the [libraries] lib_dir")
	}
	if has(sec, writer) {
		t.Errorf("the lib_binary leaked into the protected section's whitelist")
	}
}

// A [port] section's path is an anchor the daemon makes at start: before the first start it doesn't
// exist, and it can never carry an fscrypt policy, so the encryption check must not stat it.
func TestVerifyEncryptionStateSkipsPortAnchors(t *testing.T) {
	cfgText := "[port tcp/65000]\n\n[watch]\npath = " + t.TempDir() + "\nneed_encryption: false\n"
	cfg, err := validateConfigText(cfgText)
	if err != nil {
		t.Fatalf("parsing config: %v", err)
	}
	if err := verifyEncryptionState(fscrypt.New(), cfg); err != nil {
		t.Fatalf("verifyEncryptionState: %v", err)
	}
}

// The wizard writes Discord's crash handler as a scoped_binary on Crashpad, the database it opens at
// start: the config gives it Crashpad and none of the profile's other trees.
func TestSectionsFromCandidatesScopesDiscordCrashpadHandler(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".config", "discord")
	crashpad, storage := filepath.Join(root, "Crashpad"), filepath.Join(root, "Local Storage")
	app := filepath.Join(root, "app-1.0.175")
	for _, d := range []string{crashpad, storage, app} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	discord, handler := filepath.Join(app, "Discord"), filepath.Join(app, "chrome_crashpad_handler")
	for _, f := range []string{discord, handler} {
		if err := os.WriteFile(f, []byte("\x7fELF"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	u := inst.User{Name: "tester", Home: home}
	sections := sectionsFromCandidates([]inst.Candidate{{User: u, Entry: discordCatalogEntry(t), Path: root}})
	cfg, err := validateConfigText(inst.GenerateConf(sections, nil))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range cfg.Resources {
		hasHandler := slices.ContainsFunc(r.Binaries, func(b daemonconfig.BinaryRule) bool { return b.Path == handler })
		if want := r.Path == crashpad; hasHandler != want {
			t.Errorf("%s: handler whitelisted=%v, want %v", r.Path, hasHandler, want)
		}
	}
}

// A location guarded whole gets its crash handler as a scoped_binary on its Crashpad, made at install
// when missing: the config gives the handler Crashpad and nothing else of the location.
func TestSectionsFromCandidatesScopesWholeTreeCrashpadHandler(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".config", "WholeApp")
	crashpad, bin := filepath.Join(root, "Crashpad"), filepath.Join(home, "opt", "wholeapp")
	for _, d := range []string{filepath.Join(root, "User"), bin} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	app, handler := filepath.Join(bin, "wholeapp"), filepath.Join(bin, "chrome_crashpad_handler")
	for _, f := range []string{app, handler} {
		if err := os.WriteFile(f, []byte("\x7fELF"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	entry := inst.CandidateDir{Name: "Whole-tree test app", RelPaths: []string{".config/WholeApp"},
		Whitelist: map[string][]string{"%HOME%/opt/wholeapp/wholeapp": nil},
		ScopedWhitelist: map[string]map[string][]string{
			".config/WholeApp/Crashpad": {"%HOME%/opt/wholeapp/chrome_crashpad_handler": nil},
		}}
	u := inst.User{Name: "tester", Home: home}
	sections := sectionsFromCandidates([]inst.Candidate{{User: u, Entry: entry, Path: root}})
	cfg, err := validateConfigText(inst.GenerateConf(sections, nil))
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, r := range cfg.Resources {
		hasHandler := slices.ContainsFunc(r.Binaries, func(b daemonconfig.BinaryRule) bool { return b.Path == handler })
		hasApp := slices.ContainsFunc(r.Binaries, func(b daemonconfig.BinaryRule) bool { return b.Path == app })
		switch r.Path {
		case root, crashpad:
			seen++
			if want := r.Path == crashpad; hasHandler != want || !hasApp {
				t.Errorf("%s: handler whitelisted=%v (want %v), app=%v", r.Path, hasHandler, want, hasApp)
			}
		}
	}
	if seen != 2 {
		t.Errorf("want the location and its Crashpad guarded, got %+v", cfg.Resources)
	}
}
