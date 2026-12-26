package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/install"
)

// discordRefreshFixture: a Discord section naming version 0.0.1 while only 0.0.2 is installed.
func discordRefreshFixture(t *testing.T) (r *catalogRefresher, confPath, oldBin, newBin string, engine *fakeEngine) {
	t.Helper()
	home := t.TempDir()
	root := filepath.Join(home, ".config", "discord")
	mkdirs(t, filepath.Join(root, "sentry"), filepath.Join(root, "0.0.2"))
	newBin = filepath.Join(root, "0.0.2", "Discord")
	if err := os.WriteFile(newBin, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldBin = filepath.Join(root, "0.0.1", "Discord")
	confPath = filepath.Join(t.TempDir(), "daemon.conf")
	conf := "[watch " + root + "]\nneed_encryption: false\n" + oldBin + "\n"
	if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := daemonconfig.Load(confPath)
	if err != nil {
		t.Fatal(err)
	}
	engine = &fakeEngine{t: t, confPath: confPath}
	r = &catalogRefresher{
		configPath: confPath, cfg: cfg, cat: install.Current(), engine: engine, ledger: &fakeCatalogs{}, settled: true,
		editActive: func() bool { return false }, done: make(chan struct{}),
		listUsers: func() ([]install.User, error) { return []install.User{{Name: "u", Home: home}}, nil },
		listAccounts: func() ([]install.User, error) {
			return []install.User{{Name: "u", Home: home}, {Name: "away", Home: home + "/not-mounted"}}, nil
		},
	}
	return r, confPath, oldBin, newBin, engine
}

func TestRefreshOnceAppliesAndReloads(t *testing.T) {
	r, confPath, oldBin, newBin, engine := discordRefreshFixture(t)
	if err := r.refreshOnce(install.Current(), r.cfg, "test"); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(confPath)
	if !strings.Contains(string(got), newBin) || strings.Contains(string(got), oldBin) {
		t.Fatalf("daemon.conf must name the installed version only:\n%s", got)
	}
	if engine.reloads != 1 {
		t.Fatalf("%d reloads, want 1", engine.reloads)
	}
}

func TestRefreshOnceSkipsAConfigChangedSinceLoad(t *testing.T) {
	r, confPath, _, _, engine := discordRefreshFixture(t)
	edited := append(append([]byte(nil), r.cfg.Raw...), []byte("# operator edit\n")...)
	if err := os.WriteFile(confPath, edited, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.refreshOnce(install.Current(), r.cfg, "test"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(confPath); string(got) != string(edited) || engine.reloads != 0 {
		t.Fatalf("an unreloaded operator edit must be left alone: reloads=%d file=\n%s", engine.reloads, got)
	}
}

func TestRefreshOnceRestoresTheFileWhenTheReloadFails(t *testing.T) {
	r, confPath, _, _, engine := discordRefreshFixture(t)
	before := append([]byte(nil), r.cfg.Raw...)
	engine.failReload = 1
	if err := r.refreshOnce(install.Current(), r.cfg, "test"); err == nil {
		t.Fatal("a failed reload must be reported")
	}
	if got, _ := os.ReadFile(confPath); string(got) != string(before) {
		t.Fatalf("daemon.conf must keep describing the running config:\n%s", got)
	}
}

func TestRefreshOnceKeepsOperatorLinesAndSkipsNoOps(t *testing.T) {
	r, confPath, oldBin, newBin, engine := discordRefreshFixture(t)
	// An operator's own line the catalog doesn't produce, and the installed version already listed:
	// nothing the refresh would change.
	conf := strings.Replace(string(r.cfg.Raw), oldBin, `"`+newBin+`"`+"\n/usr/bin/true", 1)
	if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := daemonconfig.Load(confPath)
	if err != nil {
		t.Fatal(err)
	}
	r.cfg = cfg
	if err := r.refreshOnce(install.Current(), cfg, "test"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(confPath); string(got) != conf || engine.reloads != 0 {
		t.Fatalf("a refresh with nothing to admit or drop must not touch the file nor reload: reloads=%d\n%s",
			engine.reloads, got)
	}
}

func TestRefreshAdmitsHomeMatchesAndRootPlacedNamesOnly(t *testing.T) {
	home := t.TempDir()
	u := install.User{Name: "u", Home: home}
	if !refreshAdmits(u, install.BinaryRule{Path: filepath.Join(home, ".local", "bin", "app")}) {
		t.Error("a match in the section user's home is the refresh's own rules to vet")
	}
	if !refreshAdmits(u, install.BinaryRule{Path: "/usr/bin/true"}) {
		t.Error("a root-placed system binary must be admitted")
	}
	if os.Geteuid() == 0 {
		return
	}
	other := t.TempDir()
	link := filepath.Join(other, "java")
	if err := os.Symlink("/usr/bin/true", link); err != nil {
		t.Fatal(err)
	}
	if refreshAdmits(u, install.BinaryRule{Path: link}) {
		t.Error("a user-placed link to a root-owned binary outside the home must not be admitted")
	}
}
