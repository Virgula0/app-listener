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
)

// TestParseSectionWhitelist covers the helper backing the live refresh's
// empty-whitelist safety check: only the binary directives of the requested
// [watch] section are returned, never directives of a following section.
func TestParseSectionWhitelist(t *testing.T) {
	conf := `[watch /a]
/usr/bin/one
need_encryption: true
/usr/bin/two READ,WRITE

[watch /b]
/usr/bin/three
`
	got := ParseSectionWhitelist(conf, "/a")
	want := []string{"/usr/bin/one", "/usr/bin/two"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ParseSectionWhitelist(/a) = %v, want %v", got, want)
	}

	if got := ParseSectionWhitelist(conf, "/b"); !reflect.DeepEqual(got, []string{"/usr/bin/three"}) {
		t.Errorf("ParseSectionWhitelist(/b) = %v, want [/usr/bin/three]", got)
	}

	if got := ParseSectionWhitelist(conf, "/missing"); got != nil {
		t.Errorf("ParseSectionWhitelist(/missing) = %v, want nil", got)
	}
}

// TestLiveEmptyWhitelistRejected is the regression test for the live
// refresh's fail-closed contract: a re-scan that comes back empty for a
// previously-populated encrypted resource must be refused (the vault is
// locked, or this installer binary is not the running daemon's) instead of
// persisting a silently shrunk whitelist.
func TestLiveEmptyWhitelistRejected(t *testing.T) {
	if !LiveEmptyWhitelistRejected(true, true, 0, 3) {
		t.Error("live empty re-scan of a previously-populated encrypted resource must be rejected")
	}
	if LiveEmptyWhitelistRejected(true, false, 0, 3) {
		t.Error("the stopped flow has its own unlock/re-lock contract: not a live rejection")
	}
	if LiveEmptyWhitelistRejected(false, true, 0, 3) {
		t.Error("non-encrypted resources may legitimately end up empty (uninstalled binary)")
	}
	if LiveEmptyWhitelistRejected(true, true, 2, 3) {
		t.Error("a non-empty re-scan must never be rejected")
	}
	if LiveEmptyWhitelistRejected(true, true, 0, 0) {
		t.Error("a section that was already empty stays in deny-everything mode: nothing to protect")
	}
}

// A section whose old lines are all scripts (they never match) refreshes to empty, while one with
// an unreadable line still looks locked and is refused.
func TestRefreshCatalogLiveEmptyIgnoresScriptLines(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".config", "discord")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "launcher")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	empty := func(_ *daemonconfig.Resource, _ func() []BinaryRule) ([]BinaryRule, bool, error) {
		return nil, true, nil
	}
	refresh := func(lines ...string) (string, error) {
		conf := "[watch " + root + "]\nneed_encryption: true\n" + strings.Join(lines, "\n") + "\n"
		confPath := filepath.Join(t.TempDir(), "daemon.conf")
		if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := daemonconfig.Load(confPath)
		if err != nil {
			t.Fatal(err)
		}
		text, _, err := Current().Refresh(conf, cfg, []User{{Name: "u", Home: home}},
			RefreshOptions{Live: true, Scan: empty})
		return text, err
	}
	text, err := refresh(script)
	if err != nil {
		t.Fatalf("a script-only section must refresh: %v", err)
	}
	if strings.Contains(text, script) {
		t.Errorf("the script line survived the refresh:\n%s", text)
	}
	if _, err := refresh(script, filepath.Join(root, "locked", "Discord")); err == nil {
		t.Error("an unreadable line must still make an empty live re-scan refuse")
	}
}

func TestRefreshCatalogReportsVersionBump(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".config", "discord")
	for _, p := range []string{filepath.Join(root, "sentry"), filepath.Join(root, "0.0.2")} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	newBin := filepath.Join(root, "0.0.2", "Discord")
	if err := os.WriteFile(newBin, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldBin := filepath.Join(root, "0.0.1", "Discord")
	conf := "[watch " + root + "]\nneed_encryption: false\n" + oldBin + "\n"
	confPath := filepath.Join(t.TempDir(), "daemon.conf")
	if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := daemonconfig.Load(confPath)
	if err != nil {
		t.Fatal(err)
	}
	plain := func(_ *daemonconfig.Resource, expand func() []BinaryRule) ([]BinaryRule, bool, error) {
		return expand(), false, nil
	}
	text, changes, err := Current().Refresh(conf, cfg, []User{{Name: "u", Home: home}},
		RefreshOptions{Live: true, Scan: plain})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, newBin) || strings.Contains(text, oldBin) {
		t.Errorf("the refreshed section must name the new version only:\n%s", text)
	}
	want := []SectionChange{{Section: root, Admitted: []string{newBin}, Dropped: []string{oldBin}}}
	if !reflect.DeepEqual(changes, want) {
		t.Errorf("changes = %+v, want %+v", changes, want)
	}
}

// The refresh keeps a symlink line as the link, never adding the target the parse resolved it to:
// that target would stay whitelisted after the link moves on.
func TestRefreshCatalogKeepsSymlinkLineNotTarget(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".claude")
	versions := filepath.Join(home, ".local", "share", "claude", "versions")
	bin := filepath.Join(home, ".local", "bin")
	for _, p := range []string{root, versions, bin} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range []string{"1", "2"} {
		if err := os.WriteFile(filepath.Join(versions, v), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(bin, "claude")
	if err := os.Symlink(filepath.Join(versions, "1"), link); err != nil {
		t.Fatal(err)
	}
	conf := "[watch " + root + "]\nneed_encryption: false\n" + link + "\n"
	confPath := filepath.Join(t.TempDir(), "daemon.conf")
	if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := daemonconfig.Load(confPath)
	if err != nil {
		t.Fatal(err)
	}
	plain := func(_ *daemonconfig.Resource, expand func() []BinaryRule) ([]BinaryRule, bool, error) {
		return expand(), false, nil
	}
	refresh := func() (string, []SectionChange) {
		text, changes, err := Current().Refresh(conf, cfg, []User{{Name: "u", Home: home}},
			RefreshOptions{Live: true, KeepExisting: true, Scan: plain})
		if err != nil {
			t.Fatal(err)
		}
		return text, changes
	}
	if text, changes := refresh(); strings.Contains(text, versions) || len(changes) != 0 {
		t.Fatalf("the link's target was written as a line (changes %+v):\n%s", changes, text)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(versions, "2"), link); err != nil {
		t.Fatal(err)
	}
	if text, changes := refresh(); strings.Contains(text, versions) || len(changes) != 0 {
		t.Fatalf("after the link moved, a target was written as a line (changes %+v):\n%s", changes, text)
	}
}

func TestRefreshCatalogUserSectionsOnly(t *testing.T) {
	dir := t.TempDir()
	conf := "[watch " + dir + "]\nneed_encryption: false\n/usr/bin/true\n"
	confPath := filepath.Join(t.TempDir(), "daemon.conf")
	if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := daemonconfig.Load(confPath)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = Current().Refresh(conf, cfg, nil, RefreshOptions{Live: true})
	if !errors.Is(err, ErrNoCatalogMatch) {
		t.Fatalf("a config without catalog sections: err = %v, want ErrNoCatalogMatch", err)
	}
}

func TestRefreshCatalogAdmitVetsOnlyNewLines(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".config", "discord")
	var bins []string
	for _, v := range []string{"0.0.1", "0.0.2"} {
		if err := os.MkdirAll(filepath.Join(root, v), 0o755); err != nil {
			t.Fatal(err)
		}
		bins = append(bins, filepath.Join(root, v, "Discord"))
		if err := os.WriteFile(bins[len(bins)-1], []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	listed, added := bins[0], bins[1]
	conf := "[watch " + root + "]\nneed_encryption: false\n" + listed + "\n"
	confPath := filepath.Join(t.TempDir(), "daemon.conf")
	if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := daemonconfig.Load(confPath)
	if err != nil {
		t.Fatal(err)
	}
	plain := func(_ *daemonconfig.Resource, expand func() []BinaryRule) ([]BinaryRule, bool, error) {
		return expand(), false, nil
	}
	var asked []string
	refuse := func(_ User, b BinaryRule) bool {
		asked = append(asked, b.Path)
		return false
	}
	text, changes, err := Current().Refresh(conf, cfg, []User{{Name: "u", Home: home}},
		RefreshOptions{Live: true, Scan: plain, Admit: refuse})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(asked, []string{added}) {
		t.Errorf("Admit was asked about %v; want only the line the section doesn't list yet", asked)
	}
	if !strings.Contains(text, listed) || strings.Contains(text, added) {
		t.Errorf("a refused new line must stay out and a listed one in:\n%s", text)
	}
	if len(changes) != 0 {
		t.Errorf("changes = %+v, want none", changes)
	}
}

// staleDiscordLibConf is a Discord config whose [libraries] block still names app-1, removed by the
// updater, beside the installed app-2 and a hand-written writer that never existed.
func staleDiscordLibConf(t *testing.T, home string, encrypt bool) (conf string, cfg *daemonconfig.Config) {
	t.Helper()
	root := filepath.Join(home, ".config", "discord")
	lsDir := filepath.Join(root, "Local Storage")
	for _, d := range []string{lsDir, filepath.Join(root, "app-2")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "app-2", "Discord"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	conf = GenerateConf([]Section{{
		Path: root, Allow: []BinaryRule{{Path: filepath.Join(root, "app-2", "Discord")}}, Encrypt: encrypt,
		ExtraWatchPaths: []string{lsDir},
	}}, []LibraryBlock{{
		Name:    "Discord (u)",
		LibDirs: []string{filepath.Join(root, "app-1"), filepath.Join(root, "app-2")},
		LibWriters: []string{filepath.Join(root, "app-1", "Discord"), filepath.Join(root, "app-2", "Discord"),
			filepath.Join(home, "opt", "hand-written")},
	}})
	confPath := filepath.Join(t.TempDir(), "daemon.conf")
	if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := daemonconfig.Load(confPath)
	if err != nil {
		t.Fatal(err)
	}
	return conf, cfg
}

// A catalog-pattern lib_binary that is a script never matches: every refresh drops it, while a
// hand-written one stays (the daemon only warns about it).
func TestRefreshCatalogDropsScriptLibWriters(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".config", "discord")
	conf, cfg := staleDiscordLibConf(t, home, false)
	catalogScript := filepath.Join(root, "app-2", "Discord")
	handWritten := filepath.Join(home, "opt", "hand-written")
	if err := os.MkdirAll(filepath.Dir(handWritten), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{catalogScript, handWritten} {
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	plain := func(_ *daemonconfig.Resource, expand func() []BinaryRule) ([]BinaryRule, bool, error) {
		return expand(), false, nil
	}
	for _, keep := range []bool{false, true} {
		text, _, err := Current().Refresh(conf, cfg, []User{{Name: "u", Home: home}},
			RefreshOptions{Live: true, KeepExisting: keep, Scan: plain})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(text, `lib_binary "`+catalogScript+`"`) {
			t.Errorf("KeepExisting=%v: the catalog script writer survived:\n%s", keep, text)
		}
		if !strings.Contains(text, `lib_binary "`+handWritten+`"`) {
			t.Errorf("KeepExisting=%v: the hand-written writer was dropped:\n%s", keep, text)
		}
	}
}

func TestRefreshCatalogPrunesVanishedAppVersionLibLines(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".config", "discord")
	conf, cfg := staleDiscordLibConf(t, home, false)
	plain := func(_ *daemonconfig.Resource, expand func() []BinaryRule) ([]BinaryRule, bool, error) {
		return expand(), false, nil
	}
	text, changes, err := Current().Refresh(conf, cfg, []User{{Name: "u", Home: home}},
		RefreshOptions{Live: true, KeepExisting: true, Scan: plain})
	if err != nil {
		t.Fatal(err)
	}
	gone := []string{filepath.Join(root, "app-1"), filepath.Join(root, "app-1", "Discord")}
	for _, p := range gone {
		if strings.Contains(text, `"`+p+`"`) {
			t.Errorf("vanished %s survived the refresh:\n%s", p, text)
		}
	}
	for _, p := range []string{filepath.Join(root, "app-2"), filepath.Join(root, "app-2", "Discord"),
		filepath.Join(home, "opt", "hand-written")} {
		if !strings.Contains(text, `"`+p+`"`) {
			t.Errorf("%s was dropped:\n%s", p, text)
		}
	}
	if len(changes) != 1 || !reflect.DeepEqual(changes[0].Dropped, gone) {
		t.Errorf("changes = %+v, want the app-1 lines dropped", changes)
	}

	// The install CLI rebuilds from the catalog and may scan a vault it relocks: it never prunes.
	text, _, err = Current().Refresh(conf, cfg, []User{{Name: "u", Home: home}},
		RefreshOptions{Live: true, Scan: plain})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, `lib_dir "`+filepath.Join(root, "app-1")+`"`) {
		t.Errorf("a non-daemon refresh pruned a lib line:\n%s", text)
	}
}

// An encrypted section showing no app-* dir looks locked: every lib line stays.
func TestRefreshCatalogKeepsLibLinesOfLockedLookingVault(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".config", "discord")
	conf, cfg := staleDiscordLibConf(t, home, true)
	if err := os.RemoveAll(filepath.Join(root, "app-2")); err != nil {
		t.Fatal(err)
	}
	locked := func(_ *daemonconfig.Resource, _ func() []BinaryRule) ([]BinaryRule, bool, error) {
		return []BinaryRule{{Path: "/bin/sh"}}, true, nil
	}
	text, _, err := Current().Refresh(conf, cfg, []User{{Name: "u", Home: home}},
		RefreshOptions{Live: true, KeepExisting: true, Scan: locked})
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"app-1", "app-2"} {
		if !strings.Contains(text, `lib_dir "`+filepath.Join(root, v)+`"`) ||
			!strings.Contains(text, `lib_binary "`+filepath.Join(root, v, "Discord")+`"`) {
			t.Errorf("%s lib lines pruned from a locked-looking vault:\n%s", v, text)
		}
	}
}

// A Retired pattern is a line an older catalog produced that is unsafe to keep (Steam's Wine
// preloader let `wine cmd` read the tree): every refresh drops it from the whitelist and the
// [libraries] block, though its file exists and no current pattern produces it. An old lib_dir
// stays: a reload refuses to drop a live one, and would reject the whole refreshed config.
func TestRefreshCatalogDropsRetiredLines(t *testing.T) {
	home := t.TempDir()
	steam := filepath.Join(home, ".local/share/Steam")
	cfgDir := filepath.Join(steam, "config")
	helper := filepath.Join(steam, "ubuntu12_64/steamwebhelper")
	proton := filepath.Join(steam, "steamapps/common/Proton 11.0")
	preloader := filepath.Join(proton, "files/lib/wine/x86_64-unix/wine-preloader")
	ge := filepath.Join(steam, "compatibilitytools.d")
	steamui := filepath.Join(steam, "steamui")
	for _, d := range []string{cfgDir, filepath.Dir(helper), filepath.Dir(preloader), ge, steamui} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{helper, preloader} {
		if err := os.WriteFile(f, []byte("\x7fELF"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	conf := GenerateConf([]Section{{Path: cfgDir, Allow: []BinaryRule{{Path: helper}, {Path: preloader}}}},
		[]LibraryBlock{{Name: "Steam (u)", LibDirs: []string{steamui, filepath.Join(proton, "files/lib"), ge},
			LibWriters: []string{helper, preloader}}})
	confPath := filepath.Join(t.TempDir(), "daemon.conf")
	if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := daemonconfig.Load(confPath)
	if err != nil {
		t.Fatal(err)
	}
	plain := func(_ *daemonconfig.Resource, expand func() []BinaryRule) ([]BinaryRule, bool, error) {
		return expand(), false, nil
	}
	for _, keep := range []bool{true, false} {
		text, _, err := Current().Refresh(conf, cfg, []User{{Name: "u", Home: home}},
			RefreshOptions{Live: true, KeepExisting: keep, Scan: plain})
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{preloader} {
			if strings.Contains(text, `"`+p+`"`) {
				t.Errorf("KeepExisting=%v: retired %s survived the refresh:\n%s", keep, p, text)
			}
		}
		for _, l := range []string{`"` + helper + `"`, `lib_dir "` + steamui + `"`, `lib_binary "` + helper + `"`,
			`lib_dir "` + filepath.Join(proton, "files/lib") + `"`, `lib_dir "` + ge + `"`} {
			if !strings.Contains(text, l) {
				t.Errorf("KeepExisting=%v: %s was dropped:\n%s", keep, l, text)
			}
		}
	}
}

// A crash handler line an older catalog wrote goes at the next refresh, in any entry and directory.
func TestRefreshCatalogDropsCrashReporters(t *testing.T) {
	home := t.TempDir()
	prof := filepath.Join(home, ".config/discord")
	app := filepath.Join(prof, "0.0.99")
	if err := os.MkdirAll(app, 0o755); err != nil {
		t.Fatal(err)
	}
	discord, handler := filepath.Join(app, "Discord"), filepath.Join(app, "chrome_crashpad_handler")
	for _, f := range []string{discord, handler} {
		if err := os.WriteFile(f, []byte("\x7fELF"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	conf := GenerateConf([]Section{{Path: prof, Allow: []BinaryRule{{Path: discord}, {Path: handler}}}}, nil)
	confPath := filepath.Join(t.TempDir(), "daemon.conf")
	if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := daemonconfig.Load(confPath)
	if err != nil {
		t.Fatal(err)
	}
	plain := func(_ *daemonconfig.Resource, expand func() []BinaryRule) ([]BinaryRule, bool, error) {
		return expand(), false, nil
	}
	for _, keep := range []bool{true, false} {
		text, _, err := Current().Refresh(conf, cfg, []User{{Name: "u", Home: home}},
			RefreshOptions{Live: true, KeepExisting: keep, Scan: plain})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(text, handler) {
			t.Errorf("KeepExisting=%v: %s survived the refresh:\n%s", keep, handler, text)
		}
		if !strings.Contains(text, discord) {
			t.Errorf("KeepExisting=%v: Discord itself was dropped:\n%s", keep, text)
		}
	}
}

// discordVault is a Discord profile whose Crashpad and Local Storage are guarded watch paths of one
// section listing Discord and its crash handler: the handler line an older catalog wrote.
func discordVault(t *testing.T, scopedLines string) (home, conf, discord, handler, crashpad, storage string) {
	t.Helper()
	home = t.TempDir()
	prof := filepath.Join(home, ".config/discord")
	app := filepath.Join(prof, "app-1.0.175")
	crashpad, storage = filepath.Join(prof, "Crashpad"), filepath.Join(prof, "Local Storage")
	for _, d := range []string{app, crashpad, storage} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	discord, handler = filepath.Join(app, "Discord"), filepath.Join(app, "chrome_crashpad_handler")
	for _, f := range []string{discord, handler} {
		if err := os.WriteFile(f, []byte("\x7fELF"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	conf = "[watch \"" + prof + "\"]\nwatch: \"" + storage + "\"\nwatch: \"" + crashpad + "\"\n\"" + discord +
		"\"\n\"" + handler + "\"\n" + scopedLines + "need_encryption: false\n"
	return home, conf, discord, handler, crashpad, storage
}

func parsedAt(t *testing.T, text, path string) []string {
	t.Helper()
	cfg, err := daemonconfig.Parse([]byte(text))
	if err != nil {
		t.Fatalf("refreshed config does not parse: %v\n%s", err, text)
	}
	for i := range cfg.Resources {
		if r := &cfg.Resources[i]; r.Path == path {
			var out []string
			for _, b := range append(r.Binaries, r.PendingBinaries...) {
				out = append(out, b.Path)
			}
			return out
		}
	}
	t.Fatalf("no resource %s:\n%s", path, text)
	return nil
}

// Discord's crash handler opens its own --database (Crashpad) at start and Discord aborts (SIGTRAP)
// when it can't: the refresh whitelists it on Crashpad alone, never on the section's other trees,
// and still drops a crash reporter scoped anywhere else.
func TestRefreshCatalogScopesDiscordCrashpadHandler(t *testing.T) {
	plain := func(_ *daemonconfig.Resource, expand func() []BinaryRule) ([]BinaryRule, bool, error) {
		return expand(), false, nil
	}
	for _, tc := range []struct {
		legacy bool
		keep   bool
	}{{true, true}, {true, false}, {false, true}, {false, false}} {
		keep := tc.keep
		home, conf, discord, handler, crashpad, storage := discordVault(t, "")
		if !tc.legacy {
			// A hand-written crash reporter scoped to a token store goes like any crash reporter line.
			conf = strings.Replace(conf, "\""+handler+"\"\n", "scoped_binary \""+storage+"\" \""+handler+"\"\n", 1)
		}
		cfg, err := daemonconfig.Parse([]byte(conf))
		if err != nil {
			t.Fatal(err)
		}
		text, _, err := Current().Refresh(conf, cfg, []User{{Name: "u", Home: home}},
			RefreshOptions{Live: true, KeepExisting: keep, Scan: plain})
		if err != nil {
			t.Fatalf("KeepExisting=%v: %v", keep, err)
		}
		if got := parsedAt(t, text, crashpad); !reflect.DeepEqual(got, []string{discord, handler}) {
			t.Errorf("KeepExisting=%v: Crashpad whitelists %v, want Discord and its handler:\n%s", keep, got, text)
		}
		if got := parsedAt(t, text, storage); !reflect.DeepEqual(got, []string{discord}) {
			t.Errorf("KeepExisting=%v: Local Storage whitelists %v, want Discord alone:\n%s", keep, got, text)
		}
		if n := strings.Count(text, handler); n != 1 {
			t.Errorf("KeepExisting=%v: %s on %d lines, want one scoped line:\n%s", keep, handler, n, text)
		}
		// Idempotent: a second refresh of the result changes nothing.
		cfg2, err := daemonconfig.Parse([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		again, _, err := Current().Refresh(text, cfg2, []User{{Name: "u", Home: home}},
			RefreshOptions{Live: true, KeepExisting: keep, Scan: plain})
		if err != nil || again != text {
			t.Errorf("KeepExisting=%v: second refresh err=%v changed\n%s\ninto\n%s", keep, err, text, again)
		}
	}
}

// A scoped line is written only for a watch path the section declares (else the config would not
// parse), and a refused admission keeps it out like any new whitelist line.
func TestRefreshCatalogScopedLineNeedsWatchPathAndAdmission(t *testing.T) {
	plain := func(_ *daemonconfig.Resource, expand func() []BinaryRule) ([]BinaryRule, bool, error) {
		return expand(), false, nil
	}
	home, conf, _, handler, crashpad, _ := discordVault(t, "")
	unscoped := strings.Replace(conf, "watch: \""+crashpad+"\"\n", "", 1)
	cfg, err := daemonconfig.Parse([]byte(unscoped))
	if err != nil {
		t.Fatal(err)
	}
	text, _, err := Current().Refresh(unscoped, cfg, []User{{Name: "u", Home: home}},
		RefreshOptions{Live: true, KeepExisting: true, Scan: plain})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, handler) {
		t.Errorf("handler written with no Crashpad watch path:\n%s", text)
	}

	cfg, err = daemonconfig.Parse([]byte(conf))
	if err != nil {
		t.Fatal(err)
	}
	refuse := func(_ User, b BinaryRule) bool { return filepath.Base(b.Path) != "chrome_crashpad_handler" }
	text, _, err = Current().Refresh(conf, cfg, []User{{Name: "u", Home: home}},
		RefreshOptions{Live: true, KeepExisting: true, Scan: plain, Admit: refuse})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, handler) {
		t.Errorf("refused admission still scoped the handler:\n%s", text)
	}
}

// wholeTreeEntry adds to the catalog an Electron app whose location is guarded whole and whose crash
// handler is scoped to its Crashpad, the shape of the VS Code entries (whose binaries are system
// paths a test can't make).
func wholeTreeEntry(t *testing.T) {
	t.Helper()
	cat, err := NewCatalog(append(slices.Clone(Current().Entries()), CandidateDir{ID: "whole-app", Name: "Whole-tree test app",
		RelPaths:  []string{".config/WholeApp"},
		Whitelist: map[string][]string{"%HOME%/opt/wholeapp/wholeapp": nil},
		ScopedWhitelist: map[string]map[string][]string{
			".config/WholeApp/Crashpad": {"%HOME%/opt/wholeapp/chrome_crashpad_handler": nil},
		}}))
	if err != nil {
		t.Fatal(err)
	}
	saved := Use(cat)
	t.Cleanup(func() { Use(saved) })
}

func wholeTreeVault(t *testing.T, handlerLine bool) (home, conf, app, handler, prof, crashpad string) {
	t.Helper()
	home = t.TempDir()
	prof = filepath.Join(home, ".config/WholeApp")
	crashpad = filepath.Join(prof, "Crashpad")
	bin := filepath.Join(home, "opt/wholeapp")
	for _, d := range []string{filepath.Join(prof, "User"), bin} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	app, handler = filepath.Join(bin, "wholeapp"), filepath.Join(bin, "chrome_crashpad_handler")
	for _, f := range []string{app, handler} {
		if err := os.WriteFile(f, []byte("\x7fELF"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	conf = "[watch \"" + prof + "\"]\n\"" + app + "\"\n"
	if handlerLine {
		conf += "\"" + handler + "\"\n"
	}
	return home, conf + "need_encryption: false\n", app, handler, prof, crashpad
}

// A location guarded whole gets its crash handler on its Crashpad subtree alone: the daemon's refresh
// makes a missing Crashpad first (the handler can't), and a legacy whole-tree handler line goes.
func TestRefreshCatalogScopesWholeTreeCrashpadHandler(t *testing.T) {
	wholeTreeEntry(t)
	plain := func(_ *daemonconfig.Resource, expand func() []BinaryRule) ([]BinaryRule, bool, error) {
		return expand(), false, nil
	}
	for _, legacy := range []bool{true, false} {
		home, conf, app, handler, prof, crashpad := wholeTreeVault(t, legacy)
		cfg, err := daemonconfig.Parse([]byte(conf))
		if err != nil {
			t.Fatal(err)
		}
		users := []User{{Name: "u", Home: home}}
		text, _, err := Current().Refresh(conf, cfg, users, RefreshOptions{Live: true, KeepExisting: true, Scan: plain})
		if err != nil {
			t.Fatalf("legacy=%v: %v", legacy, err)
		}
		if fi, err := os.Lstat(crashpad); err != nil || !fi.IsDir() {
			t.Fatalf("legacy=%v: Crashpad not made: %v", legacy, err)
		}
		if got := parsedAt(t, text, prof); !reflect.DeepEqual(got, []string{app}) {
			t.Errorf("legacy=%v: the location whitelists %v, want the app alone:\n%s", legacy, got, text)
		}
		if got := parsedAt(t, text, crashpad); !reflect.DeepEqual(got, []string{app, handler}) {
			t.Errorf("legacy=%v: Crashpad whitelists %v, want the app and its handler:\n%s", legacy, got, text)
		}
		if n := strings.Count(text, handler); n != 1 {
			t.Errorf("legacy=%v: %s on %d lines, want one scoped line:\n%s", legacy, handler, n, text)
		}
		cfg2, err := daemonconfig.Parse([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		again, _, err := Current().Refresh(text, cfg2, users, RefreshOptions{Live: true, KeepExisting: true, Scan: plain})
		if err != nil || again != text {
			t.Errorf("legacy=%v: second refresh err=%v changed\n%s\ninto\n%s", legacy, err, text, again)
		}
	}
}

// `install catalog refresh` (no KeepExisting) makes nothing in the tree: without a Crashpad it writes
// no scoped line, which would not parse.
func TestRefreshCatalogWholeTreeScopeNeedsItsDirectory(t *testing.T) {
	wholeTreeEntry(t)
	plain := func(_ *daemonconfig.Resource, expand func() []BinaryRule) ([]BinaryRule, bool, error) {
		return expand(), false, nil
	}
	home, conf, _, handler, _, _ := wholeTreeVault(t, false)
	cfg, err := daemonconfig.Parse([]byte(conf))
	if err != nil {
		t.Fatal(err)
	}
	text, _, err := Current().Refresh(conf, cfg, []User{{Name: "u", Home: home}}, RefreshOptions{Live: true, Scan: plain})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, handler) {
		t.Errorf("handler written with no Crashpad:\n%s", text)
	}
}

// A non-live refresh re-locks the vault before patching: a [readable] inside it must be judged by
// what the unlocked scan saw, not by the locked view (where every plaintext name is gone). A target
// that is really missing is still dropped.
func TestRefreshCatalogKeepsReadableOfRelockedVault(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".local", "share", "Steam", "config")
	pad := filepath.Join(root, "virtualgamepadinfo.txt")
	steam := filepath.Join(home, ".local", "share", "Steam", "ubuntu12_32", "steam")
	for _, d := range []string{root, filepath.Dir(steam)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(steam, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pad, []byte("pads"), 0o644); err != nil {
		t.Fatal(err)
	}
	allow := []BinaryRule{{Path: steam}}
	conf := GenerateConf([]Section{{Path: root, Allow: allow, Encrypt: true,
		Narrows: []NarrowSection{{Path: pad, Allow: allow, Readable: true}}}}, nil)
	confPath := filepath.Join(t.TempDir(), "daemon.conf")
	if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := daemonconfig.Load(confPath)
	if err != nil {
		t.Fatal(err)
	}
	s := root + ".locked"
	relocking := func(_ *daemonconfig.Resource, expand func() []BinaryRule) ([]BinaryRule, bool, error) {
		fresh := expand()
		return fresh, true, os.Rename(root, s) // the locked view: no plaintext name resolves
	}
	text, _, err := Current().Refresh(conf, cfg, []User{{Name: "u", Home: home}}, RefreshOptions{Scan: relocking})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "[readable") || !strings.Contains(text, pad) {
		t.Errorf("the [readable] of a re-locked vault was dropped:\n%s", text)
	}

	if err := os.Rename(s, root); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(pad); err != nil {
		t.Fatal(err)
	}
	plain := func(_ *daemonconfig.Resource, expand func() []BinaryRule) ([]BinaryRule, bool, error) {
		return expand(), true, nil
	}
	text, _, err = Current().Refresh(conf, cfg, []User{{Name: "u", Home: home}}, RefreshOptions{Scan: plain})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, "[readable") {
		t.Errorf("a [readable] whose target is gone survived:\n%s", text)
	}
}

// The installer (and `catalog diff`), the CLI's refresh and the daemon's (KeepExisting) write a
// section's whitelist in one order: else each run of one proposes reordering what another wrote.
func TestRefreshCatalogOrderStable(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".local", "share", "Steam", "config")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"steamrt64/gameoverlayui", "steamrt64/steam", "steamrt64/steamwebhelper",
		"ubuntu12_32/gameoverlayui", "ubuntu12_32/steam", "ubuntu12_64/steamwebhelper"} {
		p := filepath.Join(home, ".local", "share", "Steam", rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	users := []User{{Name: "u", Home: home}}
	entry, user := Current().ResolveEntry(root, users)
	if entry == nil {
		t.Fatal("setup: no catalog entry for Steam's config")
	}
	// What the installer and `catalog diff` write (steps.go).
	allow := (&Candidate{User: *user, Entry: *entry, Path: root}).FilterExistingWhitelist()
	conf := GenerateConf([]Section{{Path: root, Allow: allow}}, nil)
	confPath := filepath.Join(t.TempDir(), "daemon.conf")
	if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := daemonconfig.Load(confPath)
	if err != nil {
		t.Fatal(err)
	}
	plain := func(_ *daemonconfig.Resource, expand func() []BinaryRule) ([]BinaryRule, bool, error) {
		return expand(), false, nil
	}
	cli, _, err := Current().Refresh(conf, cfg, users, RefreshOptions{Scan: plain})
	if err != nil {
		t.Fatal(err)
	}
	daemon, _, err := Current().Refresh(conf, cfg, users, RefreshOptions{Live: true, KeepExisting: true, Scan: plain})
	if err != nil {
		t.Fatal(err)
	}
	if cli != daemon {
		t.Errorf("the CLI and the daemon refresh disagree:\n%s", UnifiedDiff(daemon, cli))
	}
	if !slices.IsSorted(ParseSectionWhitelist(cli, root)) {
		t.Errorf("the refreshed whitelist is not in path order:\n%s", cli)
	}
	if got, want := ParseSectionWhitelist(cli, root), ParseSectionWhitelist(conf, root); !slices.Equal(got, want) {
		t.Errorf("a refresh rewrites the installer's whitelist:\ninstaller %q\nrefresh   %q", want, got)
	}
}
