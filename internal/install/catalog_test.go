package install

import (
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
)

// TestCatalogSanity verifies the master list is well-formed: every entry
// has a name, exactly one non-empty of RelPaths/AbsPaths/RuntimeDir/Ports/Secret, absolute
// whitelist binaries, WatchRelPaths only with a single RelPaths entry, and
// no two entries probe the same path.
func TestCatalogSanity(t *testing.T) {
	seen := make(map[string]string)
	for _, entry := range Current().Entries() {
		if entry.Name == "" {
			t.Errorf("entry with empty name: %+v", entry)
		}
		set := 0
		for _, n := range []int{len(entry.RelPaths), len(entry.AbsPaths), len(entry.RuntimeDir), len(entry.Ports), len(entry.Secret)} {
			if n > 0 {
				set++
			}
		}
		if set != 1 {
			t.Errorf("entry %q must set exactly one of RelPaths, AbsPaths, RuntimeDir, Ports or Secret", entry.Name)
		}
		for _, p := range entry.Ports {
			if p >= 32768 {
				t.Errorf("entry %q: port %d is in the default ephemeral range, which the daemon refuses", entry.Name, p)
			}
			if prev, ok := seen[daemonconfig.PortAnchor(p)]; ok {
				t.Errorf("duplicate catalog port %d (%s and %s)", p, prev, entry.Name)
			}
			seen[daemonconfig.PortAnchor(p)] = entry.Name
		}
		for bin, events := range entry.Whitelist {
			for _, e := range events {
				if len(entry.Ports) > 0 && e != "CONNECT" && e != "MKNOD" {
					t.Errorf("entry %q: %s %s: a port entry takes CONNECT and MKNOD only", entry.Name, bin, e)
				}
			}
		}
		if entry.IsRuntime() && (entry.RuntimeIf == "" || filepath.IsAbs(entry.RuntimeIf) ||
			strings.Contains(entry.RuntimeDir, "/")) {
			t.Errorf("entry %q: RuntimeDir must be one name and RuntimeIf home-relative", entry.Name)
		}
		for _, p := range entry.RelPaths {
			if p == "" || filepath.IsAbs(p) {
				t.Errorf("entry %q: RelPaths entry %q must be a non-empty home-relative path", entry.Name, p)
			}
		}
		for _, p := range entry.AbsPaths {
			if !filepath.IsAbs(p) {
				t.Errorf("entry %q: AbsPaths entry %q must be absolute", entry.Name, p)
			}
		}
		if len(entry.WatchRelPaths) > 0 && len(entry.RelPaths) != 1 {
			t.Errorf("entry %q: WatchRelPaths is only valid with exactly one RelPaths entry (has %d)", entry.Name, len(entry.RelPaths))
		}
		for _, key := range slices.Concat(entry.RelPaths, entry.AbsPaths) {
			if prev, ok := seen[key]; ok {
				t.Errorf("duplicate catalog path %q (%s and %s)", key, prev, entry.Name)
			}
			seen[key] = entry.Name
		}
		for bin := range entry.Whitelist {
			if !isAbsoluteCandidate(bin) {
				t.Errorf("entry %q: whitelist path %q is not absolute (use %%HOME%%/ or %%USER%%/ for home-relative paths)", entry.Name, bin)
			}
		}
	}
	if len(Current().Entries()) < 30 {
		t.Errorf("catalog unexpectedly small: %d entries", len(Current().Entries()))
	}
}

// TestCatalogMergedResources pins the multi-location entries introduced for
// issue #51: one Name, one shared whitelist, several watch roots. The old
// per-location names must be gone.
func TestCatalogMergedResources(t *testing.T) {
	want := map[string][]string{
		"Claude Code":   {".claude", ".config/claude"},
		"Azure CLI":     {".azure", ".config/azure"},
		"GNOME keyring": {".local/share/keyrings", ".keyring"},
		"Zed editor":    {".config/zed", ".local/share/zed"},
		"Steam": {".local/share/Steam/config", ".local/share/Steam/userdata/*/config/localconfig.vdf", ".steam/registry.vdf",
			".local/share/Steam/local.vdf"},
	}
	for name, paths := range want {
		var e *CandidateDir
		for i := range Current().Entries() {
			if Current().Entries()[i].Name == name {
				e = &Current().Entries()[i]
				break
			}
		}
		if e == nil {
			t.Errorf("merged entry %q not found in catalog", name)
			continue
		}
		if !reflect.DeepEqual(e.RelPaths, paths) {
			t.Errorf("%s: RelPaths = %v, want %v", name, e.RelPaths, paths)
		}
	}
	gone := []string{
		"Claude Code config", "Azure CLI config", "GNOME keyring (legacy)",
		"Zed editor data", "Steam (legacy home)",
		"Steam client config (accounts/credentials)",
	}
	for i := range Current().Entries() {
		if slices.Contains(gone, Current().Entries()[i].Name) {
			t.Errorf("entry %q should have been merged away", Current().Entries()[i].Name)
		}
	}
}

// isAbsoluteCandidate reports whether a whitelist path is system-absolute
// or expands to an absolute path via the %HOME%/%USER% placeholders.
func isAbsoluteCandidate(bin string) bool {
	return strings.HasPrefix(bin, "/") ||
		strings.HasPrefix(bin, "%HOME%/") ||
		strings.HasPrefix(bin, "%USER%/")
}

// A maintainer must have a lib_dir of its entry below its directory (only those are committed), and
// be a reserved name: only the app may write the script the daemon runs.
func TestCatalogMaintainers(t *testing.T) {
	for _, c := range Current().Entries() {
		if c.Maintainer == "" {
			continue
		}
		script := maintainerHooks[c.Maintainer]
		root := filepath.Dir(script) + "/"
		if !slices.ContainsFunc(c.LibDirRelPaths, func(d string) bool { return strings.HasPrefix(d, root) }) {
			t.Errorf("%s: no lib_dir below the maintainer %s", c.Name, script)
		}
		if !slices.Contains(c.ReservedNames, "%HOME%/"+script) {
			t.Errorf("%s: the maintainer %s is not a reserved name", c.Name, script)
		}
	}
}

// TestCatalogHasWireGuardSystemEntry verifies the /etc/wireguard entry
// from the original ssh-guard template config is present at system level.
func TestCatalogHasWireGuardSystemEntry(t *testing.T) {
	found := false
	for _, entry := range Current().Entries() {
		if slices.Contains(entry.AbsPaths, "/etc/wireguard") {
			found = true
			for bin := range entry.Whitelist {
				if bin == "/usr/bin/nmcli" {
					return
				}
			}
			t.Errorf("/etc/wireguard entry missing /usr/bin/nmcli whitelist: %v", entry.Whitelist)
		}
	}
	if !found {
		t.Error("/etc/wireguard is not in the catalog")
	}
}

// TestPathsFor verifies placeholder expansion in candidate paths, for both
// a single-location and a multi-location entry.
func TestPathsFor(t *testing.T) {
	single := CandidateDir{RelPaths: []string{".config/opencode"}}
	if got := single.PathsFor("/home/alice", "alice"); len(got) != 1 || got[0] != "/home/alice/.config/opencode" {
		t.Errorf("PathsFor = %q", got)
	}
	multi := CandidateDir{RelPaths: []string{".claude", ".config/claude"}}
	want := []string{"/home/alice/.claude", "/home/alice/.config/claude"}
	if got := multi.PathsFor("/home/alice", "alice"); !reflect.DeepEqual(got, want) {
		t.Errorf("PathsFor = %q, want %q", got, want)
	}
}

// TestExpandWhitelist verifies %USER% placeholders are replaced and the
// input whitelist is not mutated, and that events are carried through.
func TestExpandWhitelist(t *testing.T) {
	entry := CandidateDir{Whitelist: map[string][]string{
		"/home/%USER%/.local/bin/opencode": {"READ", "WRITE"},
		"/usr/bin/ssh":                     nil,
	}}
	got := entry.ExpandWhitelist("bob", "/home/bob")
	if len(got) != 2 {
		t.Fatalf("len = %d", len(got))
	}
	if got[0].Path != "/home/bob/.local/bin/opencode" {
		t.Errorf("got[0].Path = %q", got[0].Path)
	}
	if len(got[0].Events) != 2 {
		t.Errorf("events not preserved: %v", got[0].Events)
	}
	if entry.Whitelist["/home/%USER%/.local/bin/opencode"][0] != "READ" {
		t.Errorf("source whitelist mutated: %v", entry.Whitelist)
	}
}

// TestSSHWhitelistIncludesDaemon verifies the .ssh entry whitelists sshd
// (the OpenSSH server binary), which must be allowed to read a user's
// authorized_keys to accept public-key logins while the directory is
// guarded.
func TestSSHWhitelistIncludesDaemon(t *testing.T) {
	var entry *CandidateDir
	for i := range Current().Entries() {
		if slices.Contains(Current().Entries()[i].RelPaths, ".ssh") {
			entry = &Current().Entries()[i]
			break
		}
	}
	if entry == nil {
		t.Fatal(".ssh entry not found in catalog")
	}
	found := false
	for bin := range entry.Whitelist {
		if bin == "/usr/bin/sshd" || bin == "/usr/sbin/sshd" {
			found = true
			events := entry.Whitelist[bin]
			if len(events) != 1 || events[0] != "READ" {
				t.Errorf("sshd must be READ-only, got %v", events)
			}
		}
	}
	if !found {
		t.Fatal(".ssh whitelist does not include sshd: public-key logins would be denied while guarded")
	}
	if events := entry.Whitelist["/usr/bin/ssh"]; !slices.Equal(events, []string{"READ", "WRITE", "DELETE", "RENAME", "HARDLINK", "MKNOD", "CONNECT"}) {
		t.Errorf("/usr/bin/ssh must be READ,WRITE,DELETE,RENAME,HARDLINK,MKNOD,CONNECT, got %v", events)
	}
}

// TestRuntimeEntriesNeverDeleteRoot: a DELETE grant to a binary a caller can steer into removing
// the runtime root (rmdir) would let the user recreate it unguarded.
func TestRuntimeEntriesNeverDeleteRoot(t *testing.T) {
	for _, e := range Current().Entries() {
		if !e.IsRuntime() {
			continue
		}
		for _, bin := range []string{"/usr/lib/systemd/systemd", "/usr/bin/gpgconf", "/usr/bin/rmdir", "/usr/bin/mkdir"} {
			if slices.Contains(e.Whitelist[bin], "DELETE") {
				t.Errorf("%s: %s must not get DELETE", e.Name, bin)
			}
		}
		for bin, events := range e.Whitelist {
			if events == nil {
				t.Errorf("%s: %s needs an explicit event list", e.Name, bin)
			}
		}
	}
}

// TestSSHWhitelistIncludesModularDaemon verifies the .ssh entry whitelists
// the modular OpenSSH server helpers (OpenSSH >= 9.8 splits sshd into a
// dispatcher plus sshd-auth/sshd-session, the processes that actually open
// authorized_keys). Both the Debian (/usr/lib/openssh) and Arch
// (/usr/lib/ssh) layouts must be present and READ-only, like sshd itself.
func TestSSHWhitelistIncludesModularDaemon(t *testing.T) {
	var entry *CandidateDir
	for i := range Current().Entries() {
		if slices.Contains(Current().Entries()[i].RelPaths, ".ssh") {
			entry = &Current().Entries()[i]
			break
		}
	}
	if entry == nil {
		t.Fatal(".ssh entry not found in catalog")
	}
	required := []string{
		"/usr/lib/openssh/sshd-auth", "/usr/lib/ssh/sshd-auth",
		"/usr/lib/openssh/sshd-session", "/usr/lib/ssh/sshd-session",
	}
	// sftp-server serves any file its client names: an sftp -D session reads the keys.
	for _, bin := range []string{"/usr/lib/openssh/sftp-server", "/usr/lib/ssh/sftp-server"} {
		if _, ok := entry.Whitelist[bin]; ok {
			t.Errorf(".ssh whitelists %s", bin)
		}
	}
	for _, bin := range required {
		events, ok := entry.Whitelist[bin]
		if !ok {
			t.Errorf(".ssh whitelist is missing %s: public-key logins would be denied while guarded", bin)
			continue
		}
		if len(events) != 1 || events[0] != "READ" {
			t.Errorf("%s must be READ-only, got %v", bin, events)
		}
	}
}

// TestGHWhitelistIncludesCommonPaths verifies the .config/gh entry covers
// the common gh install layouts, in particular the user-local
// ~/.local/bin path used by Webi and manual installs (gh would otherwise
// be denied access to its own config while the directory is guarded).
func TestGHWhitelistIncludesCommonPaths(t *testing.T) {
	var entry *CandidateDir
	for i := range Current().Entries() {
		if slices.Contains(Current().Entries()[i].RelPaths, ".config/gh") {
			entry = &Current().Entries()[i]
			break
		}
	}
	if entry == nil {
		t.Fatal(".config/gh entry not found in catalog")
	}
	required := []string{
		"/usr/bin/gh",
		"/usr/local/bin/gh",
		"%HOME%/.local/bin/gh",
		"/home/linuxbrew/.linuxbrew/bin/gh",
		"/snap/bin/gh",
	}
	for _, bin := range required {
		if _, ok := entry.Whitelist[bin]; !ok {
			t.Errorf(".config/gh whitelist is missing %s: gh at that path would be denied access to its config while guarded", bin)
		}
	}
}

// TestDiscoverOnlyExisting verifies that only paths that really exist in
// the user's home are proposed.
func TestDiscoverOnlyExisting(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".config", "opencode"), 0o700); err != nil {
		t.Fatal(err)
	}

	user := User{Name: "tester", Home: home}
	got := Current().Discover(user)

	paths := make(map[string]bool)
	for _, c := range got {
		paths[c.Path] = true
	}
	if !paths[filepath.Join(home, ".ssh")] {
		t.Error("expected .ssh to be discovered")
	}
	if !paths[filepath.Join(home, ".config", "opencode")] {
		t.Error("expected .config/opencode to be discovered")
	}
	if paths[filepath.Join(home, ".aws")] {
		t.Error("unexpected .aws: directory does not exist")
	}
}

// TestDiscoverPerUserHomes verifies the catalog is probed for EVERY
// selected user: two users with the same critical directory (e.g. .ssh)
// each get their own per-user candidate path.
func TestDiscoverPerUserHomes(t *testing.T) {
	homeA := t.TempDir()
	homeB := t.TempDir()
	for _, home := range []string{homeA, homeB} {
		if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	users := []User{{Name: "alice", Home: homeA}, {Name: "bob", Home: homeB}}

	got := map[string]User{}
	for _, c := range Current().DiscoverForUsers(users) {
		if slices.Contains(c.Entry.RelPaths, ".ssh") {
			got[c.Path] = c.User
		}
	}
	if u, ok := got[filepath.Join(homeA, ".ssh")]; !ok || u.Name != "alice" {
		t.Errorf("missing alice's .ssh (got %v)", got)
	}
	if u, ok := got[filepath.Join(homeB, ".ssh")]; !ok || u.Name != "bob" {
		t.Errorf("missing bob's .ssh (got %v)", got)
	}
}

// TestDiscoverForUsersDeduplicates verifies the same path is proposed only
// once, even when the same user is passed twice.
func TestDiscoverForUsersDeduplicates(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".gnupg"), 0o700); err != nil {
		t.Fatal(err)
	}
	user := User{Name: "tester", Home: home}
	got := Current().DiscoverForUsers([]User{user, user})
	seen := map[string]bool{}
	for _, c := range got {
		if seen[c.Path] {
			t.Errorf("duplicate candidate %s", c.Path)
		}
		seen[c.Path] = true
	}
	if !seen[filepath.Join(home, ".gnupg")] {
		t.Error("expected .gnupg to be discovered")
	}
}

// TestDiscoverSystemOnlyAbsolute verifies system-level entries are probed
// outside the per-user loop and never leak into per-user discovery.
func TestDiscoverSystemOnlyAbsolute(t *testing.T) {
	home := t.TempDir()
	user := User{Name: "tester", Home: home}

	for _, c := range Current().Discover(user) {
		if c.Entry.IsSystem() {
			t.Errorf("per-user Discover returned system entry %s", c.Path)
		}
	}
	for _, c := range Current().DiscoverSystem() {
		if !c.Entry.IsSystem() {
			t.Errorf("DiscoverSystem returned per-user entry %s", c.Path)
		}
		if !slices.Contains(c.Entry.AbsPaths, c.Path) {
			t.Errorf("DiscoverSystem path %q not among AbsPaths %v", c.Path, c.Entry.AbsPaths)
		}
	}
}

// TestFilterExistingWhitelist verifies that non-existent binaries and "#!" scripts are
// dropped from the generated whitelist, while discovery still sees the script.
func TestFilterExistingWhitelist(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing-bin")
	if err := os.WriteFile(existing, []byte("\x7fELF\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "launcher")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	c := Candidate{
		User: User{Name: "tester", Home: "/home/tester"},
		Entry: CandidateDir{Whitelist: map[string][]string{
			existing:                      nil,
			script:                        nil,
			"/definitely/not/here/binary": nil,
		}},
	}
	got := c.FilterExistingWhitelist()
	if len(got) != 1 || got[0].Path != existing {
		t.Fatalf("FilterExistingWhitelist = %v, want [%s]", got, existing)
	}
	if len(got[0].Events) != 0 {
		t.Errorf("existing binary should have no event restriction: %v", got[0].Events)
	}
	if n := len(c.existingWhitelist()); n != 2 {
		t.Errorf("existingWhitelist has %d lines, want 2: discovery must still see the script", n)
	}
}

func TestFilterExistingWhitelistSkipsOpaqueMulticall(t *testing.T) {
	dir := t.TempDir()
	bb := filepath.Join(dir, "wget")
	marker := []byte("v xoBysuB") // busybox marker, reversed so this test binary doesn't carry it
	slices.Reverse(marker)
	if err := os.WriteFile(bb, append([]byte("\x7fELF...."), marker...), 0o755); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(dir, "tool")
	if err := os.WriteFile(plain, []byte("\x7fELF\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	c := Candidate{User: User{Name: "tester", Home: "/home/tester"},
		Entry: CandidateDir{Whitelist: map[string][]string{bb: nil, plain: nil}}}
	got := c.FilterExistingWhitelist()
	if len(got) != 1 || got[0].Path != plain {
		t.Errorf("FilterExistingWhitelist = %v, want [%s]: a multicall the daemon drops is never written", got, plain)
	}
}

// TestExpandWhitelistUsesPasswdHome verifies the %HOME% fix: whitelist
// paths must expand to the real /etc/passwd home directory, never to a
// path derived from the username (a login name whose home differs, e.g.
// user "pwn3r" living in /home/angelo, must not produce /home/pwn3r).
func TestExpandWhitelistUsesPasswdHome(t *testing.T) {
	home := t.TempDir()
	c := Candidate{
		User: User{Name: "pwn3r", Home: home},
		Entry: CandidateDir{Whitelist: map[string][]string{
			"%HOME%/.local/bin/opencode":       nil,
			"%HOME%/.config/discord/*/Discord": {"READ", "WRITE"},
		}},
	}
	got := c.Entry.ExpandWhitelist(c.User.Name, c.User.Home)
	if len(got) != 2 {
		t.Fatalf("ExpandWhitelist returned %d entries, want 2: %v", len(got), got)
	}
	for _, r := range got {
		if strings.HasPrefix(r.Path, "/home/pwn3r") {
			t.Errorf("whitelist path %q derived from the username instead of the passwd home", r.Path)
		}
		if !strings.HasPrefix(r.Path, home) {
			t.Errorf("whitelist path %q does not live under the passwd home %s", r.Path, home)
		}
	}
	// Sorted output: "%HOME%/.config/discord/*/Discord" sorts before
	// "%HOME%/.local/bin/opencode", and it is the entry with events.
	if len(got[0].Events) != 2 || got[0].Events[0] != "READ" {
		t.Errorf("glob pattern events not preserved: %v", got[0].Events)
	}
}

// TestCatalogWhitelistNoUsernameHomeGuard prevents a regression to the
// /home/%USER% pattern, which breaks on systems where the login name does
// not match the home directory basename.
func TestCatalogWhitelistNoUsernameHomePrefix(t *testing.T) {
	for _, entry := range Current().Entries() {
		for bin := range entry.Whitelist {
			if strings.HasPrefix(bin, "/home/%USER%") {
				t.Errorf("entry %q: whitelist %q must use %%HOME%%/, never /home/%%USER%%/", entry.Name, bin)
			}
		}
	}
}

// TestFilterExistingWhitelistGlob verifies that glob patterns in the
// whitelist are expanded to every existing match (versioned app dirs like
// ~/.config/discord/app-*/Discord) and that non-matching patterns produce
// no entries.
func TestFilterExistingWhitelistGlob(t *testing.T) {
	home := t.TempDir()
	mk := func(rel ...string) {
		p := filepath.Join(append([]string{home}, rel...)...)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("ELF"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mk(".config/discord/app-1.0.150/Discord")
	mk(".config/discord/app-2.0.0/Discord")

	c := Candidate{
		User: User{Name: "tester", Home: home},
		Entry: CandidateDir{Whitelist: map[string][]string{
			"%HOME%/.config/discord/*/Discord":                 {"READ", "WRITE"},
			"%HOME%/.config/discord/no-such-version-*/Discord": nil,
		}},
	}
	got := c.FilterExistingWhitelist()
	want := []string{
		filepath.Join(home, ".config/discord/app-1.0.150/Discord"),
		filepath.Join(home, ".config/discord/app-2.0.0/Discord"),
	}
	if len(got) != len(want) {
		t.Fatalf("FilterExistingWhitelist = %v, want %v", got, want)
	}
	for i := range want {
		if got[i].Path != want[i] {
			t.Errorf("entry[%d] = %q, want %q", i, got[i].Path, want[i])
		}
		if len(got[i].Events) != 2 {
			t.Errorf("entry[%d] events = %v, want the glob pattern's events inherited", i, got[i].Events)
		}
	}
}

// A wildcard dir, or a fixed dir missing at the last reload, is creatable by any same-user process:
// a symlink there must not pull a binary from outside its parent into the whitelist.
func TestFilterExistingWhitelistSymlinkEscape(t *testing.T) {
	home := t.TempDir()
	outside := t.TempDir()
	write := func(p string) {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("ELF"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, name string) {
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(home, ".config/discord/app-1.0.0/Discord"))
	write(filepath.Join(outside, "evil/Discord"))
	link(filepath.Join(outside, "evil"), filepath.Join(home, ".config/discord/evil"))
	write(filepath.Join(outside, "bin/claude"))
	link(filepath.Join(outside, "bin"), filepath.Join(home, ".local/bin"))
	write(filepath.Join(home, ".other/share/bin/gemini"))
	link(filepath.Join(home, ".other/share/bin"), filepath.Join(home, ".other/bin"))

	c := Candidate{
		User: User{Name: "tester", Home: home},
		Entry: CandidateDir{Whitelist: map[string][]string{
			"%HOME%/.config/discord/*/Discord": nil,
			"%HOME%/.local/bin/claude":         nil,
			"%HOME%/.other/bin/gemini":         nil,
		}},
	}
	var got []string
	for _, r := range c.FilterExistingWhitelist() {
		got = append(got, r.Path)
	}
	want := []string{
		filepath.Join(home, ".config/discord/app-1.0.0/Discord"),
		filepath.Join(home, ".other/bin/gemini"), // symlink resolving inside its parent
	}
	if !slices.Equal(got, want) {
		t.Errorf("FilterExistingWhitelist = %v, want %v", got, want)
	}

	entry := CandidateDir{LibDirWriters: []string{"%HOME%/.config/discord/*/Discord", "%HOME%/.local/bin/claude"}}
	if ws := entry.ExpandLibDirWriters("tester", home); !slices.Equal(ws, want[:1]) {
		t.Errorf("ExpandLibDirWriters = %v, want %v", ws, want[:1])
	}
}

// TestFilterExistingWhitelistMixed verifies a whitelist mixing a concrete
// path and a glob keeps the existing concrete path and every glob match.
func TestFilterExistingWhitelistMixed(t *testing.T) {
	home := t.TempDir()
	bin := filepath.Join(home, "real-bin")
	if err := os.WriteFile(bin, []byte("ELF"), 0o755); err != nil {
		t.Fatal(err)
	}
	app := filepath.Join(home, "apps", "v1", "tool")
	if err := os.MkdirAll(filepath.Dir(app), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(app, []byte("ELF"), 0o755); err != nil {
		t.Fatal(err)
	}

	c := Candidate{
		User: User{Name: "tester", Home: home},
		Entry: CandidateDir{Whitelist: map[string][]string{
			bin:                   nil,
			"%HOME%/apps/*/tool":  {"READ"},
			"/definitely/missing": nil,
		}},
	}
	got := c.FilterExistingWhitelist()
	// Sorted output: the glob match apps/v1/tool sorts before real-bin.
	if len(got) != 2 {
		t.Fatalf("FilterExistingWhitelist = %v, want 2 entries", got)
	}
	if got[0].Path != app || len(got[0].Events) != 1 || got[0].Events[0] != "READ" {
		t.Errorf("glob match = %+v, want %s with [READ]", got[0], app)
	}
	if got[1].Path != bin || len(got[1].Events) != 0 {
		t.Errorf("concrete binary = %+v, want %s with no events", got[1], bin)
	}
}

// TestDiscordNarrowedWatches verifies the Discord catalog entry generates
// the narrowed watch set: the sensitive subtrees (token stores, crash
// dumps) are guarded while the update workspace (app dirs, installer.db)
// stays out of the guarded set for the self-updating wrapper.
func TestDiscordNarrowedWatches(t *testing.T) {
	var discord *CandidateDir
	for i := range Current().Entries() {
		if Current().Entries()[i].Name == "Discord" {
			discord = &Current().Entries()[i]
			break
		}
	}
	if discord == nil {
		t.Fatal("Discord catalog entry not found")
	}
	if len(discord.RelPaths) != 1 || discord.RelPaths[0] != ".config/discord" {
		t.Errorf("RelPaths = %q, want [.config/discord] (the encryption root)", discord.RelPaths)
	}
	want := []string{
		".config/discord/Local Storage",
		".config/discord/Session Storage",
		".config/discord/IndexedDB",
		".config/discord/WebStorage",
		".config/discord/Service Worker",
		".config/discord/Cookies",
		".config/discord/Local State",
		".config/discord/Crashpad",
		".config/discord/blob_storage",
		".config/discord/sentry",
	}
	if !reflect.DeepEqual(discord.WatchRelPaths, want) {
		t.Errorf("WatchRelPaths = %v, want %v", discord.WatchRelPaths, want)
	}
	// The update workspace must NOT be watched: planting binaries there is
	// the updater's job (the wrapper writes the vault root freely).
	for _, watched := range discord.WatchRelPaths {
		if strings.Contains(watched, "app-") || strings.Contains(watched, "installer") {
			t.Errorf("update workspace %q must not be watched", watched)
		}
	}
}

// Regression for a daemon startup crash: a fresh Discord install creates only some WatchRelPaths
// (e.g. "IndexedDB" may be missing) and ExtraWatchPathsFor returned all unconditionally. The config
// then declared a `watch:` that never resolves, and ResolvePendingPaths (daemonconfig.go) treats a
// grouped watch path missing after unlock as fatal by design ("silently dropping it would leave a
// declared-protected directory unguarded"). A missing sub-path must never reach the generated
// config, like a plain RelPaths candidate Discover doesn't propose.
func TestExtraWatchPathsForSkipsMissing(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".config", "discord")
	existing := filepath.Join(root, "Local Storage")
	if err := os.MkdirAll(existing, 0o755); err != nil {
		t.Fatal(err)
	}
	// "Cookies" and every other WatchRelPaths entry deliberately left absent.

	entry := CandidateDir{
		RelPaths: []string{".config/discord"},
		WatchRelPaths: []string{
			".config/discord/Local Storage",
			".config/discord/Cookies",
		},
	}
	got := entry.ExtraWatchPathsFor(home, "someuser")
	want := []string{existing}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ExtraWatchPathsFor = %v, want %v (missing sub-paths must be dropped)", got, want)
	}
}

// TestExpandLibDirWritersGlob verifies that a lib-dir writer pattern is
// matched against the filesystem and that only REAL executables survive:
// globbing a whole helper directory (the intended use, since a runtime's tool
// set grows with every update) also matches subdirectories, and a directory
// inode can never be a process's exe.
func TestExpandLibDirWritersGlob(t *testing.T) {
	home := t.TempDir()
	toolDir := filepath.Join(home, "runtime", "libexec", "steam-runtime-tools-0")
	if err := os.MkdirAll(filepath.Join(toolDir, "shaders"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	tool := filepath.Join(toolDir, "x86_64-linux-gnu-capsule-capture-libs")
	if err := os.WriteFile(tool, []byte("ELF"), 0o755); err != nil {
		t.Fatalf("write: %v", err)
	}

	entry := CandidateDir{LibDirWriters: []string{
		"%HOME%/runtime/libexec/steam-runtime-tools-0/*",
		"%HOME%/runtime/does-not-exist",
	}}
	got := entry.ExpandLibDirWriters("alice", home)
	if len(got) != 1 || got[0] != tool {
		t.Errorf("ExpandLibDirWriters = %v, want exactly [%s] "+
			"(the 'shaders' directory and the missing path must be dropped)", got, tool)
	}
}

// TestSteamLibDirWritersCoverItsOwnBinaries: in the [libraries] block form a
// lib_dir inherits no whitelist, so every Steam binary that writes state
// beside itself inside a runtime tree must be an explicit writer. Missing
// steamwebhelper (CEF's .cef-initialize-sentinel in ubuntu12_64) stopped Steam
// from starting at all.
func TestSteamLibDirWritersCoverItsOwnBinaries(t *testing.T) {
	var steam *CandidateDir
	for i := range Current().Entries() {
		if Current().Entries()[i].Name == "Steam" {
			steam = &Current().Entries()[i]
		}
	}
	if steam == nil {
		t.Fatal("no Steam catalog entry")
	}
	home := t.TempDir()
	var want []string
	for _, rel := range []string{
		".local/share/Steam/ubuntu12_32/steam",
		".local/share/Steam/ubuntu12_64/steamwebhelper",
		".local/share/Steam/ubuntu12_64/gameoverlayui",
	} {
		p := filepath.Join(home, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("ELF"), 0o755); err != nil {
			t.Fatal(err)
		}
		want = append(want, p)
	}
	got := strings.Join(steam.ExpandLibDirWriters("alice", home), "\n")
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("Steam lib_binary writers miss %s; got:\n%s", w, got)
		}
	}
}

// TestSteamLibDirsExcludeScoutRuntime: the legacy scout runtime
// ("SteamLinuxRuntime", no suffix) holds no whitelisted program, only
// libraries for native games that are never trust-checked, and its entry
// point must create symlinks under var/ on every launch. Guarding it made
// native scout games exit instantly; the container runtimes stay guarded.
func TestSteamLibDirsExcludeScoutRuntime(t *testing.T) {
	var steam *CandidateDir
	for i := range Current().Entries() {
		if Current().Entries()[i].Name == "Steam" {
			steam = &Current().Entries()[i]
		}
	}
	if steam == nil {
		t.Fatal("no Steam catalog entry")
	}
	home := t.TempDir()
	common := filepath.Join(home, ".local/share/Steam/steamapps/common")
	for _, d := range []string{"SteamLinuxRuntime", "SteamLinuxRuntime_soldier", "SteamLinuxRuntime_sniper", "SteamLinuxRuntime_4"} {
		if err := os.MkdirAll(filepath.Join(common, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	got := map[string]bool{}
	for _, d := range steam.ExpandLibDirs("alice", home) {
		got[d] = true
	}
	if got[filepath.Join(common, "SteamLinuxRuntime")] {
		t.Errorf("the scout runtime must not be a lib_dir")
	}
	for _, d := range []string{"SteamLinuxRuntime_soldier", "SteamLinuxRuntime_sniper", "SteamLinuxRuntime_4"} {
		if !got[filepath.Join(common, d)] {
			t.Errorf("container runtime %s must stay a lib_dir", d)
		}
	}
}

// TestSteamLibDirsLeaveProtonOut: no Proton build is a lib_dir (no whitelisted binary loads Wine,
// and GE-Proton's script writes inside its own folder). linux32 is covered for the overlay's
// steamclient.so.
func TestSteamLibDirsLeaveProtonOut(t *testing.T) {
	var steam *CandidateDir
	for i := range Current().Entries() {
		if Current().Entries()[i].Name == "Steam" {
			steam = &Current().Entries()[i]
		}
	}
	home := t.TempDir()
	steamDir := filepath.Join(home, ".local/share/Steam")
	proton := filepath.Join(steamDir, "steamapps/common/Proton 11.0")
	ge := filepath.Join(steamDir, "compatibilitytools.d/GE-Proton10-1")
	for _, d := range []string{filepath.Join(proton, "files/lib"), filepath.Join(ge, "files/lib"),
		filepath.Join(steamDir, "linux32")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	got := map[string]bool{}
	for _, d := range steam.ExpandLibDirs("alice", home) {
		got[d] = true
	}
	for _, d := range []string{filepath.Join(proton, "files/lib"), proton, filepath.Dir(ge), ge} {
		if got[d] {
			t.Errorf("%s must not be a lib_dir", d)
		}
	}
	if !got[filepath.Join(steamDir, "linux32")] {
		t.Errorf("linux32 must be a lib_dir (the overlay loads linux32/steamclient.so)")
	}
}

// The daemon reserves a lib dir glob's tail as exact names (reserveLibDirTail): a second wildcard
// there could not be reserved, leaving a creatable component the refresh would adopt.
func TestCatalogLibDirGlobsHaveOneWildcard(t *testing.T) {
	for i := range Current().Entries() {
		for _, g := range Current().Entries()[i].LibDirGlobs("u", "/home/u") {
			for _, c := range g.Tail {
				if strings.ContainsAny(c, "*?[") {
					t.Errorf("%s: lib dir %s/%s/%s has a wildcard after the first", Current().Entries()[i].Name, g.Root(),
						g.Name, strings.Join(g.Tail, "/"))
				}
			}
		}
	}
}

// A match whose directory name carries `"` + newline would write its tail as config lines.
func TestFilterExistingWhitelistSkipsUnsafeName(t *testing.T) {
	home := t.TempDir()
	for _, dir := range []string{"0.0.1", "0.0.2\"\nneed_encryption: true\n#"} {
		p := filepath.Join(home, ".config", "discord", dir, "Discord")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("ELF"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	c := Candidate{
		User:  User{Name: "tester", Home: home},
		Entry: CandidateDir{Whitelist: map[string][]string{"%HOME%/.config/discord/*/Discord": nil}},
	}
	got := c.FilterExistingWhitelist()
	want := filepath.Join(home, ".config", "discord", "0.0.1", "Discord")
	if len(got) != 1 || got[0].Path != want {
		t.Errorf("FilterExistingWhitelist = %v, want only [%s]", got, want)
	}
}

func TestSystemWhitelistKeepsOnlyAbsolutePatterns(t *testing.T) {
	e := CandidateDir{Whitelist: map[string][]string{
		"/opt/*/jbr/bin/java":     nil,
		"/usr/bin/ssh":            {"READ"},
		"%HOME%/.local/bin/x":     nil,
		"/home/%USER%/bin/y":      nil,
		"%HOME%/.config/d/*/Disc": nil,
	}}
	got := e.SystemWhitelist()
	if len(got) != 2 || got[0].Path != "/opt/*/jbr/bin/java" || got[1].Path != "/usr/bin/ssh" ||
		len(got[1].Events) != 1 {
		t.Fatalf("SystemWhitelist = %+v, want the two absolute patterns with their events", got)
	}
}

// App code and updater inputs that whitelisted processes run or trust are read-only to everything
// but the app (issue #79); npm is gone because its whitelist was node itself.
func TestCatalogGuardsAppCodeAndUpdaterInputs(t *testing.T) {
	byName := map[string]*CandidateDir{}
	for i := range Current().Entries() {
		byName[Current().Entries()[i].Name] = &Current().Entries()[i]
	}
	if _, ok := byName["npm data"]; ok {
		t.Error("the npm entry whitelists node: any `node -e` reads it")
	}
	wantLibDirs := map[string]string{
		"Discord":                 ".config/discord/app-*",
		"VS Code config":          ".vscode",
		"VS Code Insiders config": ".vscode-insiders",
		"VSCodium config":         ".vscode-oss",
		"Antigravity":             ".antigravity",
		"Antigravity IDE":         ".antigravity-ide",
		"JetBrains IDEs":          ".local/share/JetBrains",
		"Steam":                   ".local/share/Steam/package",
	}
	for name, dir := range wantLibDirs {
		e := byName[name]
		if e == nil {
			t.Errorf("catalog entry %q missing", name)
			continue
		}
		if !slices.Contains(e.LibDirRelPaths, dir) {
			t.Errorf("%s: %s is not a read-only lib_dir: %v", name, dir, e.LibDirRelPaths)
		}
	}
	d := byName["Discord"]
	for _, in := range []string{"%HOME%/.config/discord/settings.json", "%HOME%/.config/discord/installer.db"} {
		if !slices.Contains(d.ReservedNames, in) {
			t.Errorf("Discord updater input %s is not reserved: %v", in, d.ReservedNames)
		}
	}
	if !slices.Contains(d.LibDirWriters, "/usr/share/discord/updater_bootstrap") {
		t.Errorf("Discord's bootstrap must stay able to create the first app dir: %v", d.LibDirWriters)
	}
}

func TestSeedMissingMakesCodeDirsGuardable(t *testing.T) {
	home := t.TempDir()
	agent := filepath.Join(home, ".pi", "agent")
	if err := os.MkdirAll(agent, 0o700); err != nil {
		t.Fatal(err)
	}
	pi := catalogEntry(t, "pi coding agent")
	u := User{Name: "u", UID: uint32(os.Getuid()), GID: uint32(os.Getgid()), Home: home}
	if err := pi.SeedMissing(u); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(filepath.Join(agent, "extensions")); err != nil || !st.IsDir() || st.Mode().Perm() != 0o700 {
		t.Fatalf("extensions not seeded as a 0700 dir: %v %v", st, err)
	}
	if b, err := os.ReadFile(filepath.Join(agent, "trust.json")); err != nil || string(b) != "{}\n" {
		t.Fatalf("trust.json not seeded empty: %q %v", b, err)
	}
	got := pi.ExtraWatchPathsFor(home, "u")
	for _, want := range []string{"extensions", "trust.json"} {
		if !slices.Contains(got, filepath.Join(agent, want)) {
			t.Errorf("%s seeded but not watched: %v", want, got)
		}
	}
	// An existing one is left alone.
	if err := os.WriteFile(filepath.Join(agent, "trust.json"), []byte(`{"/p": true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := pi.SeedMissing(u); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(agent, "trust.json")); string(b) != `{"/p": true}` {
		t.Errorf("an existing trust.json was rewritten: %q", b)
	}
}

func TestSeedMissingRefusesSymlinkedParent(t *testing.T) {
	home, elsewhere := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".pi"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(home, ".pi", "agent")); err != nil {
		t.Fatal(err)
	}
	pi := catalogEntry(t, "pi coding agent")
	if err := pi.SeedMissing(User{Name: "u", Home: home}); err == nil {
		t.Fatal("seeded through a symlinked parent")
	}
	if ents, _ := os.ReadDir(elsewhere); len(ents) != 0 {
		t.Errorf("wrote through the symlink: %v", ents)
	}
}

func TestSeedWatchPathsAreWatched(t *testing.T) {
	for _, e := range Current().Entries() {
		for rel := range e.SeedWatchPaths {
			if !slices.Contains(e.WatchRelPaths, rel) {
				t.Errorf("%s: seed %s is not a WatchRelPaths entry", e.Name, rel)
			}
		}
	}
}

// pi runs, in its own process, every extension in these: they must be guarded with its secrets.
func TestPiCodeLoadersGuarded(t *testing.T) {
	pi := catalogEntry(t, "pi coding agent")
	for _, rel := range []string{".pi/agent/extensions", ".pi/agent/npm", ".pi/agent/git", ".pi/agent/trust.json"} {
		if !slices.Contains(pi.WatchRelPaths, rel) {
			t.Errorf("pi: %s is not watched", rel)
		}
	}
	for _, rel := range []string{".pi/agent/extensions", ".pi/agent/trust.json", ".pi/agent/models.json",
		".pi/agent/settings.json"} {
		if _, ok := pi.SeedWatchPaths[rel]; !ok {
			t.Errorf("pi: %s is not seeded: one made after install would be unguarded", rel)
		}
	}
}

// Codex reads its base URL from config.toml and from a .env beside it: both guarded from install on,
// so a caller can't create one the daemon doesn't watch.
func TestCodexConfigFilesSeeded(t *testing.T) {
	codex := catalogEntry(t, "OpenAI Codex CLI")
	for _, rel := range []string{".codex/config.toml", ".codex/.env"} {
		if v, ok := codex.SeedWatchPaths[rel]; !ok || v == "" {
			t.Errorf("codex: %s is not seeded as a file", rel)
		}
	}
}

func catalogEntry(t *testing.T, name string) CandidateDir {
	t.Helper()
	for i := range Current().Entries() {
		if Current().Entries()[i].Name == name {
			return Current().Entries()[i]
		}
	}
	t.Fatalf("no catalog entry %q", name)
	return CandidateDir{}
}

func TestRuntimeServersGateTheOffer(t *testing.T) {
	i := slices.IndexFunc(Current().Entries(), func(c CandidateDir) bool { return c.Name == "GCR SSH agent socket" })
	if i < 0 {
		t.Fatal("no GCR SSH agent socket entry")
	}
	saved := Current().Entries()[i].RuntimeServers
	t.Cleanup(func() { Current().Entries()[i].RuntimeServers = saved })
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	users := []User{{Name: "u", UID: 4242, Home: home}}
	offered := func() bool {
		return slices.ContainsFunc(Current().DiscoverRuntime(users), func(c Candidate) bool { return c.Entry.Name == Current().Entries()[i].Name })
	}
	Current().Entries()[i].RuntimeServers = []string{filepath.Join(home, "missing")}
	if offered() {
		t.Fatal("offered without its server installed")
	}
	server := filepath.Join(home, "gcr-ssh-agent")
	if err := os.WriteFile(server, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	Current().Entries()[i].RuntimeServers = []string{filepath.Join(home, "missing"), server}
	if !offered() {
		t.Fatal("not offered with its server installed")
	}
}

// A rule sits beside the binary it judges: its key is the basename of one of the entry's lines
// (whitelist or scoped).
func TestCatalogLaunchRulesKeyedByWhitelistBasename(t *testing.T) {
	for _, entry := range Current().Entries() {
		lines := slices.Collect(maps.Keys(entry.Whitelist))
		for _, scoped := range entry.ScopedWhitelist {
			lines = slices.AppendSeq(lines, maps.Keys(scoped))
		}
		for name, rules := range entry.LaunchRules {
			if len(rules) == 0 || !slices.ContainsFunc(lines, func(p string) bool { return filepath.Base(p) == name }) {
				t.Errorf("%s: launch rules for %q, no whitelisted binary of that name (or no rule)", entry.Name, name)
			}
			for _, r := range rules {
				for _, w := range r.Words {
					if _, err := daemonconfig.LaunchWordForms(w); err != nil {
						t.Errorf("%s: %v", entry.Name, err)
					}
				}
			}
		}
	}
	a := Current().LaunchRules("aws")
	a[0].Words = []string{"mine"}
	if Current().LaunchRules("aws")[0].Words[0] == "mine" {
		t.Fatal("CatalogLaunchRules must return a copy")
	}
}

// Apps whose own binary hands out the secret to whoever starts it, so no whitelist protects it:
// docker reads config.json on every command; age -e re-encrypts its identity; bitcoind under another
// HOME loads the real walletdir and serves listdescriptors over its caller's RPC, and prints a
// cookie its config includes. Proposing them would offer a false sense of protection.
func TestCatalogLeavesOutSelfDisclosingApps(t *testing.T) {
	out := []string{"docker", "age", "bitcoind", "bitcoin-qt", "bitcoin-cli", "bitcoin-tx", "bitcoin-node",
		"bitcoin-gui", "litecoind", "litecoin-qt", "litecoin-cli",
		// rclone copies or cats any file (its config too), kubectl create --from-file and helm --set-file
		// print one, chezmoi cat/archive print its source state, openvpn's auth-user-pass sends a file's
		// lines to the caller's server, lnd and lightningd run on the real datadir for their caller.
		"rclone", "kubectl", "oc", "helm", "chezmoi", "openvpn", "lnd", "lncli", "lightningd", "lightning-cli",
		// solana spends with the plaintext id.json for whoever runs it, in more commands than rules can name.
		"solana", "solana-keygen",
		// dbeaver's picocli expands @argfiles, so `-translate-sql-script dialect,<file>` (prints the
		// file) hides from every argv rule; its OSGi configuration area sits in unguarded ~/.eclipse.
		"dbeaver",
		// forge script and chisel run their caller's Solidity: vm.readFile reads what its foundry.toml allows.
		"forge", "chisel"}
	// Foundry whitelisted its tools through a bin/* glob, which names none of them.
	dirOut := []string{".foundry"}
	// adb push sends any file adb reads (~/.android/adbkey) to a device the caller connected; adb stays
	// the client of its own port.
	fileOut := []string{"adb"}
	for i := range Current().Entries() {
		c := &Current().Entries()[i]
		for p := range c.Whitelist {
			if slices.Contains(out, filepath.Base(p)) || len(c.Ports) == 0 && slices.Contains(fileOut, filepath.Base(p)) {
				t.Errorf("%s whitelists %s", c.Name, p)
			}
		}
		for _, rel := range c.RelPaths {
			if slices.Contains(dirOut, rel) {
				t.Errorf("%s guards %s", c.Name, rel)
			}
		}
	}
}

// Every Windows program Proton runs has Wine's preloader as its exe, so trusting a Wine binary trusts
// `wine cmd /c type` (read) and `echo >` into a lib_dir a whitelisted binary runs code from (write).
func TestCatalogTrustsNoWineBinary(t *testing.T) {
	wine := []string{"wine", "wine64", "wine-preloader", "wine64-preloader", "wineserver"}
	for i := range Current().Entries() {
		c := &Current().Entries()[i]
		for p := range c.Whitelist {
			if slices.Contains(wine, filepath.Base(p)) {
				t.Errorf("%s whitelists %s", c.Name, p)
			}
		}
		for _, p := range c.LibDirWriters {
			if slices.Contains(wine, filepath.Base(p)) {
				t.Errorf("%s lets %s write its lib_dirs", c.Name, p)
			}
		}
	}
}

// A Retired pattern must match no line the entry still produces, or every refresh drops what it adds.
func TestCatalogRetiredPatternsAreNotProduced(t *testing.T) {
	for i := range Current().Entries() {
		c := &Current().Entries()[i]
		var live []string
		for p := range c.Whitelist {
			live = append(live, p)
		}
		live = append(live, c.LibDirWriters...)
		for _, rel := range c.LibDirRelPaths {
			live = append(live, "%HOME%/"+rel)
		}
		for _, r := range c.Retired {
			for _, l := range live {
				if ok, err := filepath.Match(r, l); err != nil || ok {
					t.Errorf("%s: retired %s matches its own pattern %s (err %v)", c.Name, r, l, err)
				}
			}
		}
	}
}

// Extension loaders, env and config flags that redirect an agent's token or load a config of its
// caller's choosing, a multicall's embedded tools, and a browser's headless and remote-control switches.
func TestCatalogAgentLaunchRules(t *testing.T) {
	// The remote-dev and Code With Me hosts serve the IDE, editor included, to whoever holds the join
	// link they print; qodana, duplocate and dump-shared-index write out what they read of a project.
	jetbrainsWant := []daemonconfig.LaunchRule{deny("installPlugins"), deny("ideScript"), deny("mcpServer"),
		deny("inspect"), deny("installFrontendPlugins"), deny("remoteDevHost"), deny("serverMode"),
		deny("splitMode"), deny("rdserver-headless"), deny("cwmHost"), deny("cwmHostNoLobby"), deny("qodana"),
		deny("duplocate"), deny("dump-shared-index")}
	has := func(name string, want daemonconfig.LaunchRule) bool {
		return slices.ContainsFunc(Current().LaunchRules(name), func(r daemonconfig.LaunchRule) bool {
			return r.Env == want.Env && r.Argv0 == want.Argv0 && slices.Equal(r.Words, want.Words) && !r.Warn &&
				r.FoldCase == want.FoldCase && r.EitherDash == want.EitherDash
		})
	}
	for name, rules := range map[string][]daemonconfig.LaunchRule{
		"pi": {deny("-e"), deny("--extension"), {Env: "PI_CODING_AGENT_DIR"}},
		"opencode": {{Env: "OPENCODE_CONFIG"}, {Env: "OPENCODE_CONFIG_DIR"}, {Env: "OPENCODE_CONFIG_CONTENT"},
			deny("debug"), deny("db"), deny("export"), deny("serve"), deny("web"), deny("acp"),
			deny("--port"), deny("--hostname"), deny("--mdns"), deny("--cors")},
		"codex": {{Env: "OPENAI_BASE_URL"}},
		// ssh globs the user config's relative Includes against HOME.
		"ssh": {{Env: "HOME"}},
		"claude": {{Argv0: "rg"}, {Argv0: "ugrep"}, {Argv0: "ug"}, {Argv0: "bfs"}, {Env: "ARGV0"},
			{Env: "ANTHROPIC_BASE_URL"}, {Env: "CLAUDE_CODE_ARGS_FROM_ENV"}, deny("--settings"), deny("--args-from-env")},
		"idea":   jetbrainsWant,
		"studio": jetbrainsWant,
		// --command runs an editor command (open_file, select_all, copy: the file on the clipboard).
		"sublime_text": flagRules(false, "--command"),
		// .NET host and runtime knobs that load the caller's code into the process.
		"wassabee": {{Env: "DOTNET_STARTUP_HOOKS"}, {Env: "DOTNET_ADDITIONAL_DEPS"}, {Env: "DOTNET_DiagnosticPorts"},
			{Env: "COMPlus_DiagnosticPorts"}, {Env: "DOTNET_BUNDLE_EXTRACT_BASE_DIR"}},
		"firefox": {{Words: []string{"-headless"}, FoldCase: true, EitherDash: true},
			{Words: []string{"-remote-debugging-port"}, FoldCase: true, EitherDash: true},
			{Words: []string{"-MOZ_LOG"}, EitherDash: true}, {Env: "MOZ_HEADLESS"},
			// Chrome JS or a XUL app of the caller's (-xpcshell, -app, XUL_APP_FILE); MOZ_LOG's older
			// names log cookie headers too.
			{Words: []string{"-xpcshell"}, FoldCase: true, EitherDash: true},
			{Words: []string{"-app"}, FoldCase: true, EitherDash: true},
			{Env: "XUL_APP_FILE"}, {Env: "MOZ_LOG_MODULES"}, {Env: "NSPR_LOG_MODULES"}},
	} {
		for _, want := range rules {
			if !has(name, want) {
				t.Errorf("%s has no deny rule %+v: %+v", name, want, Current().LaunchRules(name))
			}
		}
	}
}

// A Narrowed spec naming no whitelisted binary, or an event its line lacks, would silently grant less
// than written (narrowAllow drops it).
func TestCatalogNarrowedNameWhitelistedBinaries(t *testing.T) {
	for i := range Current().Entries() {
		e := &Current().Entries()[i]
		for rel, spec := range nestedSpecs(e) {
			if filepath.IsAbs(rel) || filepath.Clean(rel) != rel || strings.HasPrefix(rel, "..") {
				t.Errorf("%s: narrowed path %q is not a clean relative path", e.Name, rel)
			}
			for base, events := range spec {
				found := false
				for path, parent := range e.Whitelist {
					if filepath.Base(path) != base {
						continue
					}
					found = true
					if _, ok := intersectEvents(parent, events); !ok || (len(parent) > 0 && len(events) == 0) {
						t.Errorf("%s: %s in %s asks for more than %s may do", e.Name, base, rel, path)
					}
					for _, ev := range events {
						if len(parent) > 0 && !slices.Contains(parent, ev) {
							t.Errorf("%s: %s may not %s in the location", e.Name, base, ev)
						}
					}
				}
				if !found {
					t.Errorf("%s: narrowed %s names %s, which the entry doesn't whitelist", e.Name, rel, base)
				}
			}
		}
	}
}

// nestedSpecs is e's Narrowed and Readable specs; a path in both is reported.
func nestedSpecs(e *CandidateDir) map[string]map[string][]string {
	out := maps.Clone(e.Narrowed)
	if out == nil {
		out = map[string]map[string][]string{}
	}
	for rel, spec := range e.Readable {
		if _, dup := out[rel]; dup {
			out[rel+" (narrowed and readable)"] = nil
		}
		out[rel] = spec
	}
	return out
}

// A Readable spec names whole lines: no event list, and only binaries the location gives every event.
func TestCatalogReadableNamesUnrestrictedLines(t *testing.T) {
	for i := range Current().Entries() {
		e := &Current().Entries()[i]
		for rel, spec := range e.Readable {
			for base, events := range spec {
				if len(events) > 0 {
					t.Errorf("%s: readable %s gives %s an event list", e.Name, rel, base)
				}
				for path, parent := range e.Whitelist {
					if filepath.Base(path) == base && len(parent) > 0 {
						t.Errorf("%s: readable %s names %s, restricted to %v in the location", e.Name, rel, path, parent)
					}
				}
			}
		}
	}
}

// Steam's readable file is the one every game's SDL reads; its credentials, and libraryfolders.vdf
// (saved by temp + rename, which a [readable] root refuses), stay under the full whitelist.
func TestCatalogSteamReadable(t *testing.T) {
	e := catalogEntry(t, "Steam")
	got := slices.Sorted(maps.Keys(e.Readable))
	if want := []string{"virtualgamepadinfo.txt"}; !slices.Equal(got, want) {
		t.Fatalf("Steam readable = %v, want %v", got, want)
	}
	for _, secret := range []string{"config.vdf", "loginusers.vdf", "registry.vdf", "localconfig.vdf", "local.vdf"} {
		if _, ok := e.Readable[secret]; ok {
			t.Errorf("%s is a credential file", secret)
		}
	}
}

// Steam's debugger switches: the marker file and steam_dev.cfg are read from the unguarded Steam
// root, so only Steam may create them; the flags are refused on the client's own argv.
func TestCatalogSteamDebugInputs(t *testing.T) {
	e := catalogEntry(t, "Steam")
	for _, n := range []string{".cef-enable-remote-debugging", "steam_dev.cfg"} {
		if !slices.Contains(e.ReservedNames, "%HOME%/.local/share/Steam/"+n) {
			t.Errorf("%s is not reserved: %v", n, e.ReservedNames)
		}
	}
	rules := Current().LaunchRules("steam")
	for _, f := range []string{"-cef-enable-debugging", "-devtools-port", "-opendevtools", "-dev"} {
		if !slices.ContainsFunc(rules, func(r daemonconfig.LaunchRule) bool {
			return slices.Equal(r.Words, []string{f}) && r.EitherDash && r.Env == "" && !r.Warn
		}) {
			t.Errorf("steam %s is not refused: %v", f, rules)
		}
	}
}

// Only the sign-in folder: the games' Wine prefixes sit beside it, and Wine or WebKit's shared
// network process on the whitelist would hand the token to any program.
func TestCatalogEpicGames(t *testing.T) {
	bins := []string{"/usr/bin/EpicGamesLauncher", "/usr/lib/epic-games-launcher/bin/EpicGamesLauncher"}
	e, secret := catalogEntry(t, "Epic Games Launcher"), catalogEntry(t, "Epic Games Launcher token (keyring)")
	if !slices.Equal(e.RelPaths, []string{".local/share/com.epicgames.eglv2/auth"}) {
		t.Errorf("guards %v", e.RelPaths)
	}
	for _, c := range []CandidateDir{e, secret} {
		if got := slices.Sorted(maps.Keys(c.Whitelist)); !slices.Equal(got, bins) {
			t.Errorf("%s whitelists %v, want %v", c.Name, got, bins)
		}
	}
	if !slices.Equal(secret.SecretMatches, []string{"service=com.epicgames.eglv2.*"}) {
		t.Errorf("keyring items: %v", secret.SecretMatches)
	}
	rules := Current().LaunchRules("EpicGamesLauncher")
	for _, f := range []string{"-debugtools", "-debugtoolsaccess"} {
		if !slices.ContainsFunc(rules, func(r daemonconfig.LaunchRule) bool {
			return slices.Equal(r.Words, []string{f}) && r.EitherDash && r.FoldCase && !r.Warn
		}) {
			t.Errorf("%s is not refused: %v", f, rules)
		}
	}
	for _, env := range []string{"EGL_DEBUG_TOOLS", "WEBKIT_INSPECTOR_SERVER", "WEBKIT_INSPECTOR_HTTP_SERVER", "HOME", "XDG_DATA_HOME"} {
		if !slices.ContainsFunc(rules, func(r daemonconfig.LaunchRule) bool { return r.Env == env && !r.Warn }) {
			t.Errorf("%s is not refused: %v", env, rules)
		}
	}
}

// Steam's own programs run in a container it builds in a user namespace; nothing else that prints a
// secret may share the exemption, which goes by basename.
func TestCatalogOwnMountsIsSteamsOnly(t *testing.T) {
	exempt := func(name string) bool {
		return slices.ContainsFunc(Current().LaunchRules(name), func(r daemonconfig.LaunchRule) bool { return r.OwnMounts })
	}
	for _, name := range []string{"steam", "steamwebhelper", "gameoverlayui", "lsof", "pressure-vessel-wrap", "pv-adverb",
		"srt-bwrap", "x86_64-linux-gnu-capsule-capture-libs"} {
		if !exempt(name) {
			t.Errorf("%s would be refused in Steam's container", name)
		}
	}
	steam := catalogEntry(t, "Steam")
	for i := range Current().Entries() {
		for p := range Current().Entries()[i].Whitelist {
			if _, own := steam.Whitelist[p]; !own && Current().Entries()[i].Name != "Steam" && exempt(filepath.Base(p)) {
				t.Errorf("%s: %s is exempt", Current().Entries()[i].Name, p)
			}
		}
		for name := range Current().Entries()[i].LaunchRules {
			if name != "steam" && exempt(name) {
				t.Errorf("%s: %s has launch rules and is exempt", Current().Entries()[i].Name, name)
			}
		}
	}
	for _, name := range []string{"", "bash", "ssh", "steam.sh", "xsteam", "pv", "srt"} {
		if exempt(name) {
			t.Errorf("%q is exempt", name)
		}
	}
}

// Every browser's main binary carries its profile anchors: bare names that fit the kernel's key.
func TestCatalogBrowserProfileAnchors(t *testing.T) {
	for name, want := range map[string]string{"firefox": "user.js", "firefox-bin": "user.js", "chrome": "SingletonLock",
		"chromium": "SingletonLock", "brave": "SingletonLock"} {
		rules := Current().LaunchRules(name)
		if !slices.ContainsFunc(rules, func(r daemonconfig.LaunchRule) bool { return r.Profile == want }) {
			t.Errorf("%s: no %s profile anchor", name, want)
		}
		for _, r := range rules {
			if r.Profile != "" && (strings.ContainsRune(r.Profile, '/') || len(r.Profile) >= 64) {
				t.Errorf("%s: anchor %q must be a file name under 64 bytes", name, r.Profile)
			}
		}
	}
}

func TestAgentSocketsIn(t *testing.T) {
	for root, want := range map[string][]string{
		"/run/user/1000/gcr":       {"/run/user/1000/gcr/ssh"},
		"/run/user/1000/ssh-agent": {"/run/user/1000/ssh-agent/socket"},
		"/run/user/1000/gnupg":     {"/run/user/1000/gnupg/S.gpg-agent.ssh"},
		"/home/u/.gnupg":           {"/home/u/.gnupg/S.gpg-agent.ssh"},
		"/home/u/.1password":       {"/home/u/.1password/agent.sock"},
		"/home/u/gcr":              nil, "/home/u/.ssh": nil, "/run/user/1000/keyring": nil,
	} {
		if got := Current().AgentSocketsIn(root); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", root, got, want)
		}
	}
}

// No entry whitelists a crash reporter (crashReporters): Chromium's handler copies the file
// --attachment names into its database, Firefox's reporter uploads the "minidump" it is given.
func TestCatalogWhitelistsNoCrashReporter(t *testing.T) {
	for i := range Current().Entries() {
		for path := range Current().Entries()[i].Whitelist {
			if slices.Contains(crashReporters, filepath.Base(path)) {
				t.Errorf("%s: %s whitelisted", Current().Entries()[i].Name, path)
			}
		}
	}
}

// Firefox starts each content process as firefox-bin with these words: a rule on one marks every tab.
func TestFirefoxChildArgsNotDenied(t *testing.T) {
	for _, w := range []string{"-contentproc", "-greomni", "-appomni", "-appDir", "-childID", "-isForBrowser"} {
		for _, r := range Current().LaunchRules("firefox-bin") {
			if len(r.Words) > 0 && strings.EqualFold(strings.TrimLeft(r.Words[0], "-"), strings.TrimLeft(w, "-")) {
				t.Errorf("firefox-bin denies %s, which Firefox passes to its own children", w)
			}
		}
	}
}

// Each app that loads code from a home-relative dir is refused a HOME or XDG dir of its caller's.
func TestCatalogHomeRelocationRules(t *testing.T) {
	for name, envs := range map[string][]string{
		"code":          {"HOME", "XDG_CONFIG_HOME", "VSCODE_EXTENSIONS", "VSCODE_PORTABLE", "VSCODE_APPDATA"},
		"code-insiders": {"HOME", "VSCODE_EXTENSIONS"}, "codium": {"HOME", "VSCODE_EXTENSIONS"},
		"cursor": {"HOME", "VSCODE_EXTENSIONS"}, "antigravity": {"HOME"}, "antigravity-ide": {"HOME"},
		"idea": {"HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME"}, "goland": {"XDG_DATA_HOME"},
		"studio": {"XDG_CACHE_HOME"},
		"gh":     {"GH_CONFIG_DIR", "HOME", "XDG_CONFIG_HOME"}, "Discord": {"HOME", "XDG_CONFIG_HOME"}, "gnome-keyring-daemon": {"HOME", "XDG_DATA_HOME"}, "discord-canary": {"XDG_CONFIG_HOME"}, "insomnia": {"XDG_CONFIG_HOME"},
	} {
		rules := Current().LaunchRules(name)
		for _, env := range envs {
			if !slices.ContainsFunc(rules, func(r daemonconfig.LaunchRule) bool { return r.Env == env && !r.Warn }) {
				t.Errorf("%s has no env rule on %s: %+v", name, env, rules)
			}
		}
	}
}

func TestCatalogGhConfigRules(t *testing.T) {
	rules := Current().LaunchRules("gh")
	for _, words := range [][]string{{"config", "set"}, {"config", "get", "oauth_token"}} {
		if !slices.ContainsFunc(rules, func(r daemonconfig.LaunchRule) bool {
			return slices.Equal(r.Words, words) && !r.Warn
		}) {
			t.Errorf("gh has no deny rule on %v: %+v", words, rules)
		}
	}
}

// The binary that reads each app's files where its packages install it, not only its launcher.
func TestCatalogWhitelistsInstalledBinaries(t *testing.T) {
	for name, path := range map[string]string{
		"Brave profile":       "/opt/brave.com/brave/brave",
		"Insomnia API client": "/opt/Insomnia/insomnia",
		"Zed editor":          "/usr/lib/zed/zed-editor",
	} {
		if _, ok := catalogEntry(t, name).Whitelist[path]; !ok {
			t.Errorf("%s does not whitelist %s", name, path)
		}
	}
}

// bw keeps its vault, and the tokens that sync it, in ~/.config/Bitwarden CLI. Only the native
// binary reads it: snap's /snap/bin/bw is snap itself, which runs every snap.
func TestCatalogBitwardenCLI(t *testing.T) {
	bw := catalogEntry(t, "Bitwarden CLI")
	if !slices.Contains(bw.RelPaths, ".config/Bitwarden CLI") {
		t.Errorf("Bitwarden CLI guards %v, not its data dir", bw.RelPaths)
	}
	for _, p := range []string{"/usr/local/bin/bw", "%HOME%/.local/bin/bw"} {
		if _, ok := bw.Whitelist[p]; !ok {
			t.Errorf("Bitwarden CLI does not whitelist %s", p)
		}
	}
	for p := range bw.Whitelist {
		if strings.HasPrefix(p, "/snap/") {
			t.Errorf("Bitwarden CLI whitelists %s: snap runs every snap", p)
		}
	}
}

// A scope is one of the entry's watch paths, or a subtree of one of its locations when it guards
// them whole, and its binary no whitelist line: the daemon refuses the config otherwise.
func TestCatalogScopedWhitelistOnOwnWatchPaths(t *testing.T) {
	for _, entry := range Current().Entries() {
		for rel, bins := range entry.ScopedWhitelist {
			grouped := len(entry.WatchRelPaths) > 0
			inside := slices.ContainsFunc(entry.RelPaths, func(loc string) bool {
				return strings.HasPrefix(rel, loc+"/")
			})
			if grouped && !slices.Contains(entry.WatchRelPaths, rel) || !grouped && !inside {
				t.Errorf("%s: scoped to %s, not one of its WatchRelPaths or inside a location", entry.Name, rel)
			}
			for bin := range bins {
				if _, dup := entry.Whitelist[bin]; dup {
					t.Errorf("%s: %s is scoped to %s and whitelisted everywhere", entry.Name, bin, rel)
				}
			}
		}
	}
}

// Chromium-based apps abort when their crash handler can't open its --database: each entry guarding a
// whole profile scopes its handler to that subtree alone, never its whole location.
func TestCatalogScopesCrashpadHandler(t *testing.T) {
	want := map[string][]string{
		"VS Code config":          {".config/Code/Crashpad"},
		"VS Code Insiders config": {".config/Code - Insiders/Crashpad"},
		"VSCodium config":         {".config/VSCodium/Crashpad"},
		"Antigravity":             {".config/Antigravity/Crashpad", ".config/antigravity/Crashpad"},
		"Antigravity IDE":         {".config/Antigravity IDE/Crashpad"},
		"Google Chrome profile":   {".config/google-chrome/Crash Reports"},
		"Chromium profile":        {".config/chromium/Crash Reports"},
		"Brave profile":           {".config/BraveSoftware/Brave-Browser/Crash Reports"},
	}
	for _, entry := range Current().Entries() {
		rels, ok := want[entry.Name]
		if !ok {
			continue
		}
		delete(want, entry.Name)
		if got := slices.Sorted(maps.Keys(entry.ScopedWhitelist)); !slices.Equal(got, rels) {
			t.Errorf("%s: scopes %v, want %v", entry.Name, got, rels)
		}
		for _, rel := range rels {
			bins := entry.ScopedWhitelist[rel]
			if len(bins) == 0 {
				continue
			}
			for bin := range bins {
				if filepath.Base(bin) != "chrome_crashpad_handler" {
					t.Errorf("%s: %s scoped to %s, want only crash handlers", entry.Name, bin, rel)
				}
			}
		}
		for bin := range entry.Whitelist {
			if filepath.Base(bin) == "chrome_crashpad_handler" {
				t.Errorf("%s: %s whitelisted on the whole location", entry.Name, bin)
			}
		}
	}
	for name := range want {
		t.Errorf("no catalog entry %q", name)
	}
	// Discord's rules judge every whitelisted handler by basename.
	if rules := Current().LaunchRules("chrome_crashpad_handler"); len(rules) == 0 {
		t.Error("no launch rules for chrome_crashpad_handler")
	}
}
