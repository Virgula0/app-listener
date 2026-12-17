package install

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var gnupgEntry = CandidateDir{Name: "gnupg", Narrowed: map[string]map[string][]string{
	"private-keys-v1.d": {"gpg-agent": nil},
	"openpgp-revocs.d":  {"gpg": {"MKNOD", "WRITE"}},
}}

// gnupgHome makes <tmp>/.gnupg with only private-keys-v1.d (openpgp-revocs.d missing).
func gnupgHome(t *testing.T) (User, string) {
	t.Helper()
	home := t.TempDir()
	dir := filepath.Join(home, ".gnupg")
	if err := os.MkdirAll(filepath.Join(dir, "private-keys-v1.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	return User{Name: "u", Home: home, UID: uint32(os.Getuid()), GID: uint32(os.Getgid())}, dir //nolint:gosec // test ids
}

var gnupgAllow = []BinaryRule{{Path: "/usr/bin/gpg"}, {Path: "/usr/bin/gpg-agent"},
	{Path: "/usr/bin/gpgconf", Events: []string{"READ", "STAT"}}}

func TestGeneratedNarrowsLoad(t *testing.T) {
	_, dir := gnupgHome(t)
	narrows := gnupgEntry.NarrowSectionsFor(dir, gnupgAllow)
	if len(narrows) != 1 || narrows[0].Path != filepath.Join(dir, "private-keys-v1.d") {
		t.Fatalf("a missing narrow must be skipped: %+v", narrows)
	}
	cfg := mustParse(t, GenerateConf([]Section{{Path: dir, Allow: gnupgAllow, Narrows: narrows}}, nil))
	if len(cfg.Resources) != 2 || cfg.Resources[1].NarrowOf != dir {
		t.Fatalf("resources = %+v", cfg.Resources)
	}
	lines := slices.Concat(cfg.Resources[1].Binaries, cfg.Resources[1].PendingBinaries)
	if len(lines) != 1 || filepath.Base(lines[0].Path) != "gpg-agent" {
		t.Fatalf("narrow lines = %+v", lines)
	}
}

func TestSeedNarrowedMakesMissingDirs(t *testing.T) {
	u, dir := gnupgHome(t)
	if err := gnupgEntry.SeedNarrowed(u, dir); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(filepath.Join(dir, "openpgp-revocs.d"))
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("seeded: %v %v", fi, err)
	}
	if got := gnupgEntry.NarrowSectionsFor(dir, gnupgAllow); len(got) != 2 {
		t.Fatalf("narrows = %+v", got)
	}
	if err := gnupgEntry.SeedNarrowed(u, "/etc/x"); err != nil {
		t.Fatalf("a system location seeds nothing: %v", err)
	}
}

func TestNarrowAllowIntersectsEvents(t *testing.T) {
	got := narrowAllow(gnupgAllow, map[string][]string{"gpgconf": {"READ", "WRITE"}, "gpg": {"MKNOD"}, "ssh": nil})
	want := []BinaryRule{{Path: "/usr/bin/gpg", Events: []string{"MKNOD"}},
		{Path: "/usr/bin/gpgconf", Events: []string{"READ"}}}
	if !slices.EqualFunc(got, want, func(a, b BinaryRule) bool { return a.Path == b.Path && slices.Equal(a.Events, b.Events) }) {
		t.Fatalf("got %+v", got)
	}
	if got := narrowAllow(gnupgAllow, map[string][]string{"gpgconf": {"WRITE"}}); len(got) != 0 {
		t.Fatalf("no shared event = no line: %+v", got)
	}
}

// A refresh that drops a parent line must not leave a [narrow] the parser refuses.
func TestSyncNarrowsKeepsConfigLoadable(t *testing.T) {
	u, dir := gnupgHome(t)
	hand := filepath.Join(dir, "sshcontrol.d")
	if err := os.Mkdir(hand, 0o700); err != nil {
		t.Fatal(err)
	}
	old := GenerateConf([]Section{{Path: dir, Allow: gnupgAllow,
		Narrows: gnupgEntry.NarrowSectionsFor(dir, gnupgAllow)}}, nil) +
		"\n[narrow \"" + hand + "\"]\n# hand-written\n\"/usr/bin/gpg-agent\"\n\"/usr/bin/gpgconf\" READ,WRITE\n"
	mustParse(t, strings.Replace(old, "READ,WRITE", "READ", 1))
	if err := gnupgEntry.SeedNarrowed(u, dir); err != nil {
		t.Fatal(err)
	}

	fresh := []BinaryRule{{Path: "/usr/bin/gpg", Events: []string{"MKNOD", "STAT"}}, {Path: "/usr/bin/gpgconf",
		Events: []string{"READ"}}}
	text, err := SetSectionWhitelist(old, dir, fresh)
	if err != nil {
		t.Fatal(err)
	}
	text = SyncNarrows(text, dir, &gnupgEntry, fresh, nil)
	cfg := mustParse(t, text)
	byPath := map[string][]string{}
	for _, r := range cfg.Resources {
		for _, b := range slices.Concat(r.Binaries, r.PendingBinaries) {
			ev := make([]string, len(b.Events))
			for i, e := range b.Events {
				ev[i] = e.String()
			}
			byPath[r.Path] = append(byPath[r.Path], filepath.Base(b.Path)+":"+strings.Join(ev, ","))
		}
	}
	for p, want := range map[string][]string{
		filepath.Join(dir, "private-keys-v1.d"): nil,
		filepath.Join(dir, "openpgp-revocs.d"):  {"gpg:MKNOD"},
		hand:                                    {"gpgconf:READ"},
	} {
		if !slices.Equal(byPath[p], want) {
			t.Errorf("%s: %v, want %v\n%s", p, byPath[p], want, text)
		}
	}
	if !strings.Contains(text, "# hand-written") {
		t.Errorf("a hand-written narrow's comments are kept:\n%s", text)
	}
	if again := SyncNarrows(text, dir, &gnupgEntry, fresh, nil); again != text {
		t.Errorf("not idempotent:\n%s\n---\n%s", text, again)
	}
}

var steamLikeEntry = CandidateDir{Name: "steamish", Readable: map[string]map[string][]string{
	"virtualgamepadinfo.txt": {"steam": nil},
	"libraryfolders.vdf":     {"steam": nil},
}}

var steamLikeAllow = []BinaryRule{{Path: "/usr/bin/steam"}, {Path: "/usr/bin/steamwebhelper"},
	{Path: "/opt/steam", Events: []string{"READ"}}}

func TestGeneratedReadableLoads(t *testing.T) {
	dir := t.TempDir()
	pad := filepath.Join(dir, "virtualgamepadinfo.txt")
	if err := os.WriteFile(pad, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	lib := filepath.Join(dir, "libraryfolders.vdf")
	if err := os.WriteFile(lib, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(lib, filepath.Join(dir, "x")); err != nil {
		t.Fatal(err)
	}
	sections := steamLikeEntry.NarrowSectionsFor(dir, steamLikeAllow)
	if len(sections) != 1 || sections[0].Path != pad || !sections[0].Readable {
		t.Fatalf("only the single-link file is readable: %+v", sections)
	}
	text := GenerateConf([]Section{{Path: dir, Allow: steamLikeAllow, Narrows: sections}}, nil)
	if !strings.Contains(text, "[readable ") {
		t.Fatalf("no [readable] header:\n%s", text)
	}
	cfg := mustParse(t, text)
	if len(cfg.Resources) != 2 || !cfg.Resources[1].Readable || cfg.Resources[1].NarrowOf != dir {
		t.Fatalf("resources = %+v", cfg.Resources)
	}
	lines := slices.Concat(cfg.Resources[1].Binaries, cfg.Resources[1].PendingBinaries)
	if len(lines) != 1 || filepath.Base(lines[0].Path) != "steam" {
		t.Fatalf("readable lines = %+v", lines)
	}
}

// A refresh drops the entry's [readable] whose file is gone, keeps a hand-written one, and adds it
// back once the file exists.
func TestSyncNarrowsReadableFollowsTarget(t *testing.T) {
	dir := t.TempDir()
	pad := filepath.Join(dir, "virtualgamepadinfo.txt")
	if err := os.WriteFile(pad, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	hand := filepath.Join(dir, "hand.txt")
	if err := os.WriteFile(hand, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	text := GenerateConf([]Section{{Path: dir, Allow: steamLikeAllow,
		Narrows: steamLikeEntry.NarrowSectionsFor(dir, steamLikeAllow)}}, nil) +
		"\n[readable \"" + hand + "\"]\n\"/usr/bin/steam\"\n"
	mustParse(t, text)

	if err := os.Remove(pad); err != nil {
		t.Fatal(err)
	}
	gone := SyncNarrows(text, dir, &steamLikeEntry, steamLikeAllow, nil)
	if strings.Contains(gone, pad) || !strings.Contains(gone, hand) {
		t.Fatalf("vanished target must go, hand-written one stay:\n%s", gone)
	}
	if err := os.WriteFile(pad, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	back := SyncNarrows(gone, dir, &steamLikeEntry, steamLikeAllow, nil)
	if cfg := mustParse(t, back); len(cfg.Resources) != 3 {
		t.Fatalf("resources = %+v\n%s", cfg.Resources, back)
	}
}
