package integrationtests

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/testcontainers/testcontainers-go"
)

// catalog_expected.json is what the catalog must protect, by entry id: recorded once and reviewed, never
// read from the catalog under test. Both tests here work from it, so an entry that loses a path or
// admits another program fails.
const (
	catalogExpected = "testdata/catalog_expected.json"
	catalogJSON     = "../internal/install/embeds/catalog.json"
	catalogAccept   = "APPLISTENER_CATALOG_ACCEPT"
	catalogHome     = "/home/u"
	catalogUID      = "1000"
)

// catalogUser makes user u, uid 1000 (the image's own user has it), with a home and a runtime directory.
const catalogUser = "set -e\nold=$(getent passwd " + catalogUID + " | cut -d: -f1)\n[ -z \"$old\" ] || userdel $old\n" +
	"useradd -u " + catalogUID + " -d " + catalogHome + " -m u\nmkdir -p /etc/app-listener /run/user/" + catalogUID +
	"\nmount -t tmpfs -o mode=0700,uid=" + catalogUID + ",gid=" + catalogUID + " tmpfs /run/user/" + catalogUID + "\n"

type access map[string][]string // program (path pattern, or basename in a narrowing) -> events

type catalogEntry struct {
	RelPaths      []string          `json:"rel_paths"`
	AbsPaths      []string          `json:"abs_paths"`
	WatchRelPaths []string          `json:"watch_rel_paths"`
	RuntimeDir    string            `json:"runtime_dir"`
	RuntimeIf     string            `json:"runtime_if"`
	Ports         []int             `json:"ports"`
	Secret        string            `json:"secret"`
	SecretMatches []string          `json:"secret_matches"`
	Whitelist     access            `json:"whitelist"`
	Scoped        map[string]access `json:"scoped_whitelist"`
	Narrowed      map[string]access `json:"narrowed"`
	Readable      map[string]access `json:"readable"`
	ConfigReaders access            `json:"config_readers"`
	Removed       string            `json:"removed"`
}

func readJSON(t *testing.T, file string, v any) {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
}

// Every field of a recorded entry is as recorded. An entry not recorded yet only logs: record it with
// APPLISTENER_CATALOG_ACCEPT=<id>[,<id>], which also takes an intended change, and review the diff.
func TestCatalog_EntriesAsRecorded(t *testing.T) {
	var cat struct{ Entries []map[string]any }
	readJSON(t, catalogJSON, &cat)
	want, got := map[string]map[string]any{}, map[string]map[string]any{}
	readJSON(t, catalogExpected, &want)
	for _, e := range cat.Entries {
		id, _ := e["id"].(string)
		delete(e, "id")
		delete(e, "name")
		got[id] = e
	}

	if ids := os.Getenv(catalogAccept); ids != "" {
		for id := range strings.SplitSeq(ids, ",") {
			if got[id] == nil {
				t.Fatalf("%s: the catalog has no entry %q", catalogAccept, id)
			}
			want[id] = got[id]
		}
		var out strings.Builder
		enc := json.NewEncoder(&out)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", " ")
		if err := enc.Encode(want); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(catalogExpected, []byte(out.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	for _, id := range slices.Sorted(maps.Keys(want)) {
		if got[id] == nil {
			t.Errorf("%s: the entry is gone from the catalog", id)
			continue
		}
		fields := maps.Clone(want[id])
		maps.Copy(fields, got[id])
		for _, f := range slices.Sorted(maps.Keys(fields)) {
			if w, g := want[id][f], got[id][f]; !reflect.DeepEqual(w, g) {
				t.Errorf("%s: %s changed\n recorded: %v\n catalog:  %v\nif intended: %s=%s", id, f, w, g, catalogAccept, id)
			}
		}
	}
	for _, id := range slices.Sorted(maps.Keys(got)) {
		if want[id] == nil {
			t.Logf("NOT TESTED: new catalog entry %q has no recorded expectations; add them with %s=%s", id, catalogAccept, id)
		}
	}
}

// probeTarget is one op on one resource and who may do it.
type probeTarget struct {
	entry, op, arg, event string
	allow                 access
	open                  bool // everyone may
	served                bool // needs the servers startCatalogServers runs
}

type catalogFixture struct {
	dirs, files, sockets []string
	programs             []string
	targets              []probeTarget
	servers              []catalogServer
}

// catalogServer is a listener only a program with MKNOD on the resource may be.
type catalogServer struct {
	op, arg string
	allow   access
}

func expandCatalogPattern(p string) string {
	p = strings.NewReplacer("%HOME%", catalogHome, "%USER%", "u").Replace(p)
	if !path.IsAbs(p) {
		p = path.Join(catalogHome, p)
	}
	return p
}

func expandCatalogPath(p string) string { return strings.ReplaceAll(expandCatalogPattern(p), "*", "1") }

func (f *catalogFixture) addPrograms(a access) {
	for p := range a {
		f.programs = append(f.programs, strings.ReplaceAll(p, "*", "1"))
	}
}

func expandAccess(a access) access {
	out := access{}
	for p, events := range a {
		out[expandCatalogPattern(p)] = events
	}
	return out
}

// narrowed is allow cut to the programs spec names and the events both give.
func (a access) narrowed(spec access) access {
	out := access{}
	for p, events := range a {
		only, ok := spec[path.Base(p)]
		switch {
		case !ok:
		case slices.Contains(only, "*"):
			out[p] = events
		case slices.Contains(events, "*"):
			out[p] = only
		default:
			out[p] = slices.DeleteFunc(slices.Clone(events), func(e string) bool { return !slices.Contains(only, e) })
		}
	}
	return out
}

// may: a glob admits every program it matches, another entry's too. Reading, writing or mapping a file
// takes stat (guard.eventMask).
func (a access) may(program, event string) bool {
	for pattern, events := range a {
		if ok, _ := path.Match(pattern, program); !ok {
			continue
		}
		for _, e := range events {
			if e == "*" || e == event || event == "STAT" && slices.Contains([]string{"READ", "WRITE", "MMAP"}, e) {
				return true
			}
		}
	}
	return false
}

// isFileResource: the catalog doesn't say which locations are files.
func isFileResource(p string) bool {
	base := path.Base(p)
	ext := path.Ext(strings.TrimPrefix(base, "."))
	return ext != "" && ext != ".d" || slices.Contains([]string{".env", "Cookies", "Local State"}, base)
}

func (f *catalogFixture) file(entry, p string, allow access, open bool) {
	f.files = append(f.files, p)
	f.targets = append(f.targets, probeTarget{entry: entry, op: "S", arg: p, event: "STAT", allow: allow, open: open},
		probeTarget{entry: entry, op: "W", arg: p, event: "WRITE", allow: allow},
		probeTarget{entry: entry, op: "R", arg: p, event: "READ", allow: allow, open: open})
}

func (f *catalogFixture) socket(entry, dir string, allow access) {
	f.sockets = append(f.sockets, dir+"/s")
	f.targets = append(f.targets, probeTarget{entry: entry, op: "C", arg: dir + "/s", event: "CONNECT", allow: allow})
}

// tree adds a guarded location: a file, or a directory with a file at the top and one deep below.
func (f *catalogFixture) tree(entry, p string, allow access) {
	if isFileResource(p) {
		f.file(entry, p, allow, false)
		return
	}
	f.file(entry, p+"/secret", allow, false)
	f.file(entry, p+"/a/b/c/secret", allow, false)
	f.socket(entry, p, allow)
}

func (f *catalogFixture) add(id string, e *catalogEntry) {
	allow := expandAccess(e.Whitelist)
	f.addPrograms(allow)
	for _, rel := range slices.Concat(e.RelPaths, e.AbsPaths) {
		root := expandCatalogPath(rel)
		if len(e.WatchRelPaths) == 0 {
			f.tree(id, root, allow)
		}
		if isFileResource(root) {
			continue
		}
		for sub, spec := range e.Narrowed {
			f.tree(id, path.Join(root, sub), allow.narrowed(spec))
		}
		for name, spec := range e.Readable {
			f.file(id, path.Join(root, name), allow.narrowed(spec), true)
		}
		if len(e.ConfigReaders) > 0 {
			f.file(id, path.Join(root, "config"), allow.narrowed(e.ConfigReaders), false)
		}
	}
	for _, rel := range e.WatchRelPaths {
		if _, scoped := e.Scoped[rel]; !scoped {
			f.tree(id, expandCatalogPath(rel), allow)
		}
	}
	for rel, bins := range e.Scoped {
		helpers := expandAccess(bins)
		f.addPrograms(helpers)
		for p := range helpers {
			helpers[p] = []string{"READ", "WRITE"} // a confined helper connects nowhere
		}
		maps.Copy(helpers, allow)
		f.tree(id, expandCatalogPath(rel), helpers)
	}
	if e.RuntimeDir != "" {
		dir := "/run/user/" + catalogUID + "/" + e.RuntimeDir
		f.dirs = append(f.dirs, expandCatalogPath(e.RuntimeIf), dir)
		f.servers = append(f.servers, catalogServer{"U", dir + "/s", allow})
		f.targets = append(f.targets, probeTarget{entry: id, op: "S", arg: dir + "/s", event: "STAT", allow: allow, served: true},
			probeTarget{entry: id, op: "C", arg: dir + "/s", event: "CONNECT", allow: allow, served: true})
	}
	for _, n := range e.Ports {
		port := fmt.Sprint(n)
		f.servers = append(f.servers, catalogServer{"L", port, allow})
		f.targets = append(f.targets, probeTarget{entry: id, op: "B", arg: port, event: "MKNOD", allow: allow},
			probeTarget{entry: id, op: "P", arg: port, event: "CONNECT", allow: allow, served: true})
	}
}

func (f *catalogFixture) script() string {
	var b strings.Builder
	b.WriteString(catalogUser)
	seen := map[string]bool{}
	mkdir := func(d string) {
		if !seen[d] {
			seen[d] = true
			fmt.Fprintf(&b, "mkdir -p %s\n", shQuote(d))
		}
	}
	for _, d := range f.dirs {
		mkdir(d)
	}
	for _, p := range f.sockets {
		mkdir(path.Dir(p))
	}
	for _, p := range f.files {
		mkdir(path.Dir(p))
		fmt.Fprintf(&b, "echo '#secret' > %s\n", shQuote(p))
	}
	for _, p := range f.programs {
		mkdir(path.Dir(p))
		fmt.Fprintf(&b, "/exploits/cp --remove-destination /exploits/catalog_probe %s\n", shQuote(p))
	}
	b.WriteString("chown -R u: " + catalogHome + " /run/user/" + catalogUID + "\necho READY\n")
	return b.String()
}

// Every location and port a recorded entry protects, guarded by the daemon.conf the installer writes for
// the catalog under test: each program of every entry, and an outsider as root and as the user, tries
// every resource, and gets through exactly where the record says it may.
func (s *IntegrationSuite) TestCatalog_EveryResourceProtected() {
	s.checkCatalog(false, func(e *catalogEntry) bool { return e.Secret == "" && e.RuntimeDir == "" })
}

// The same for the runtime directories, guarded from the login on. Apart: a login reloads, which takes
// every guard twice, and the whole catalog twice is more than the guard's slots.
func (s *IntegrationSuite) TestCatalog_EveryRuntimeDirProtected() {
	s.checkCatalog(true, func(e *catalogEntry) bool { return e.RuntimeDir != "" })
}

func (s *IntegrationSuite) checkCatalog(login bool, pick func(*catalogEntry) bool) {
	var entries map[string]*catalogEntry
	readJSON(s.T(), catalogExpected, &entries)
	f := &catalogFixture{}
	for _, id := range slices.Sorted(maps.Keys(entries)) {
		if e := entries[id]; e.Removed == "" && pick(e) {
			f.add(id, e)
		}
	}
	slices.Sort(f.programs)
	f.programs = slices.Compact(f.programs)
	// Last: a browser that opens a file named as in its profile, outside every tree, is marked for life.
	slices.SortStableFunc(f.targets, func(a, b probeTarget) int {
		return strings.Compare(profileAnchor(a.arg), profileAnchor(b.arg))
	})

	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	const outsider, server = "/exploits/catalog_probe", "/exploits/catalog_server"
	s.exec(c, []string{"mkdir", "-p", "/exploits"})
	for dst, src := range map[string]string{outsider: absPath("./exploits/catalog_probe"),
		server: absPath("./exploits/catalog_probe")} {
		s.Require().NoError(c.CopyFileToContainer(s.ctx, src, dst, 0o755))
	}
	// The catalog names rm, login and ps: the setup keeps to its own copy of cp.
	s.exec(c, []string{"sh", "-c", "cp -L /usr/bin/cp /exploits/cp"})
	s.put(c, "/tmp/setup.sh", f.script())
	code, out := s.exec(c, []string{"sh", "-c", "sh -x /tmp/setup.sh > /tmp/setup.log 2>&1; rc=$?; tail -3 /tmp/setup.log; exit $rc"})
	s.Require().Equalf(0, code, "setup: %s", out)
	s.Require().Contains(out, "READY")

	if len(f.sockets) > 0 {
		// Bound before the guard, by a program no record names; the runtime directories have none.
		s.put(c, "/tmp/serve", "U "+strings.Join(f.sockets, "\nU ")+"\nZ\n")
		code, out = s.exec(c, []string{"sh", "-c", server + " < /tmp/serve > /tmp/serve.log & " +
			"for i in $(seq 50); do [ -s /tmp/serve.log ] && break; sleep 0.1; done; cat /tmp/serve.log"})
		s.Require().Equalf(strings.Repeat("1", len(f.sockets)), strings.TrimSpace(out), "binding the sockets (exit %d)", code)
	}

	conf := s.startCatalogDaemon(c, login)
	defer func() {
		if s.T().Failed() {
			s.T().Logf("daemon.conf:\n%s", conf)
		}
	}()
	now := slices.DeleteFunc(slices.Clone(f.targets), func(t probeTarget) bool { return t.served })
	served := slices.DeleteFunc(slices.Clone(f.targets), func(t probeTarget) bool { return !t.served })
	s.checkCatalogOutsider(c, slices.Concat(now, f.destructive()), outsider)
	s.checkCatalogPrograms(c, f.programs, now)
	s.startCatalogServers(c, f)
	s.checkCatalogOutsider(c, served, outsider)
	s.checkCatalogPrograms(c, f.programs, served)
}

func profileAnchor(p string) string {
	if path.Base(p) == "Local State" {
		return "last"
	}
	return ""
}

// startCatalogServers runs each server as the first program the record lets listen there.
func (s *IntegrationSuite) startCatalogServers(c testcontainers.Container, f *catalogFixture) {
	for i, srv := range f.servers {
		at := slices.IndexFunc(f.programs, func(p string) bool { return srv.allow.may(p, "MKNOD") })
		s.Require().GreaterOrEqualf(at, 0, "no program may listen on %s", srv.arg)
		log := fmt.Sprintf("/tmp/server%d", i)
		s.put(c, log+".ops", srv.op+" "+srv.arg+"\nZ\n")
		_, out := s.exec(c, []string{"sh", "-c", "env -i " + shQuote(f.programs[at]) + " < " + log + ".ops > " + log + ".log & " +
			"for i in $(seq 50); do [ -s " + log + ".log ] && break; sleep 0.1; done; cat " + log + ".log"})
		s.Require().Equalf("1", strings.TrimSpace(out), "%s can't listen on %s\n%s", f.programs[at], srv.arg, s.readDaemonLog(c))
	}
}

// startCatalogDaemon runs the daemon on the daemon.conf the installer proposes for u, and logs u in
// when login is set.
func (s *IntegrationSuite) startCatalogDaemon(c testcontainers.Container, login bool) (conf string) {
	const harness = "/exploits/install_harness"
	s.Require().NoError(c.CopyFileToContainer(s.ctx, installTestAmd64Bin, harness, 0o755))
	code, out := s.exec(c, []string{"sh", "-c", "APPLISTENER_HARNESS_CONF=/etc/app-listener/daemon.conf " + harness +
		" -test.run TestInstallHarness -test.v"})
	s.Require().Equalf(0, code, "the installer's daemon.conf: %s", out)
	s.Require().Contains(out, "PASS: TestInstallHarness")
	_, conf = s.exec(c, []string{"cat", "/etc/app-listener/daemon.conf"})
	s.launchDaemon(c)
	// A runtime section guards nothing before the login.
	var atStart []string
	for section := range strings.SplitSeq(conf, "\n[") {
		if !strings.Contains(section, "runtime: true") {
			atStart = append(atStart, section)
		}
	}
	s.awaitDaemonUp(c, strings.Join(atStart, "\n["))
	if !login {
		return conf
	}
	code, out = s.exec(c, []string{"/app-listener", "daemon", "login", catalogUID})
	s.Require().Equalf(0, code, "daemon login: %s\n%s", out, s.readDaemonLog(c))
	return conf
}

// destructive are what only the outsider tries: done, they'd change the fixture.
func (f *catalogFixture) destructive() []probeTarget {
	var out []probeTarget
	for _, p := range f.files {
		out = append(out, probeTarget{entry: "every", op: "M", arg: p}, probeTarget{entry: "every", op: "X", arg: p})
	}
	for _, p := range f.sockets {
		out = append(out, probeTarget{entry: "every", op: "N", arg: path.Dir(p) + "/planted"})
	}
	for _, srv := range f.servers {
		if srv.op == "U" {
			out = append(out, probeTarget{entry: "every", op: "N", arg: srv.arg})
		}
	}
	return out
}

func (s *IntegrationSuite) checkCatalogOutsider(c testcontainers.Container, targets []probeTarget, outsider string) {
	s.put(c, "/tmp/outsider.ops", probeOps(targets))
	var wrong []string
	for who, prefix := range map[string]string{"root": "", "the user": "setpriv --reuid=" + catalogUID + " --regid=" + catalogUID + " --clear-groups "} {
		_, out := s.exec(c, []string{"sh", "-c", prefix + "env -i " + outsider + " < /tmp/outsider.ops"})
		wrong = append(wrong, checkProbe("an outsider as "+who, "", targets, strings.TrimSpace(out))...)
	}
	s.requireAsRecorded(wrong)
}

func (s *IntegrationSuite) checkCatalogPrograms(c testcontainers.Container, programs []string, targets []probeTarget) {
	s.put(c, "/tmp/ops", probeOps(targets))
	s.put(c, "/tmp/programs", strings.Join(programs, "\n")+"\n")
	_, out := s.exec(c, []string{"sh", "-c",
		`while IFS= read -r p; do printf '%s\t' "$p"; env -i "$p" < /tmp/ops; done < /tmp/programs`})
	got := map[string]string{}
	for line := range strings.Lines(out) {
		if p, res, ok := strings.Cut(strings.TrimSpace(line), "\t"); ok {
			got[p] = res
		}
	}
	var wrong []string
	for _, p := range programs {
		wrong = append(wrong, checkProbe(p, p, targets, got[p])...)
	}
	s.requireAsRecorded(wrong)
}

func probeOps(targets []probeTarget) string {
	var b strings.Builder
	for _, t := range targets {
		fmt.Fprintf(&b, "%s %s\n", t.op, t.arg)
	}
	return b.String()
}

// checkProbe returns every op whose answer isn't the record's.
func checkProbe(who, program string, targets []probeTarget, got string) []string {
	if len(targets) != len(got) {
		return []string{fmt.Sprintf("%s answered %d of %d ops: %q", who, len(got), len(targets), got)}
	}
	var wrong []string
	for i, t := range targets {
		want := byte('0')
		if t.open || program != "" && t.allow.may(program, t.event) {
			want = '1'
		}
		if got[i] != want {
			wrong = append(wrong, fmt.Sprintf("%s: %s: %s %s = %c, want %c", t.entry, who, t.op, t.arg, got[i], want))
		}
	}
	return wrong
}

func (s *IntegrationSuite) requireAsRecorded(wrong []string) {
	const shown = 40
	if len(wrong) == 0 {
		return
	}
	s.Failf("catalog access", "%d accesses differ from the record (op = 1 done, 0 refused, e error), the first:\n%s", len(wrong),
		strings.Join(wrong[:min(shown, len(wrong))], "\n"))
}

func (s *IntegrationSuite) put(c testcontainers.Container, dst, content string) {
	s.Require().NoError(c.CopyToContainer(s.ctx, []byte(content), dst, 0o644))
}

// Every recorded Secret Service scope: a real keyring holds one item per match line, and each program of
// every scope, and an outsider, gets exactly the secrets the record gives it.
func (s *IntegrationSuite) TestCatalog_EverySecretScopeProtected() {
	var entries map[string]*catalogEntry
	readJSON(s.T(), catalogExpected, &entries)
	c := s.startContainer("ubuntu:latest", "linux/amd64", true, amd64Bin)
	defer c.Terminate(s.ctx)
	if code, out := s.aptInstall(c, "gnome-keyring-daemon", "dbus-daemon", "gnome-keyring"); code != 0 {
		s.T().Skipf("gnome-keyring unavailable: %s", out)
	}
	s.exec(c, []string{"mkdir", "-p", "/exploits"})
	const outsider = "/exploits/secret_probe"
	s.Require().NoError(c.CopyFileToContainer(s.ctx, secretProbeAmd64Bin, outsider, 0o755))

	type item struct {
		tag, attrs string
		allow      access
	}
	var items []item
	programs := []string{outsider}
	setup := catalogUser + "mkdir -p " + catalogHome + "/.local/share/keyrings\n"
	for _, id := range slices.Sorted(maps.Keys(entries)) {
		e := entries[id]
		if e.Secret == "" || e.Removed != "" {
			continue
		}
		allow := expandAccess(e.Whitelist)
		programs = slices.AppendSeq(programs, maps.Keys(allow))
		for i, m := range e.SecretMatches {
			attrs := strings.NewReplacer("*", "x", "=", " ").Replace(m)
			items = append(items, item{fmt.Sprintf("%s-%d", id, i), attrs, allow})
		}
	}
	slices.Sort(programs)
	programs = slices.Compact(programs)
	for _, p := range programs {
		if p != outsider {
			setup += fmt.Sprintf("mkdir -p %s\ncp --remove-destination %s %s\n", shQuote(path.Dir(p)), outsider, shQuote(p))
		}
	}
	code, out := s.exec(c, []string{"sh", "-c", setup + "chown -R u: " + catalogHome})
	s.Require().Equalf(0, code, "setup: %s", out)
	conf := s.startCatalogDaemon(c, true)

	user := s.startSessionBus(c)
	code, out = user("", keyring+"for i in $(seq 100); do "+outsider+" add READY probe ready >/tmp/add.log 2>&1 && exit 0; "+
		"sleep 0.2; done; cat /tmp/add.log /tmp/gk.log; exit 1")
	s.Require().Equalf(0, code, "the keyring never served the relay: %s\n%s", out, s.readDaemonLog(c))
	for _, it := range items {
		owner := slices.Min(slices.Collect(maps.Keys(it.allow)))
		code, out = user("", shQuote(owner)+" add SECRET-"+it.tag+" probe "+it.tag+" "+it.attrs)
		s.Require().Equalf(0, code, "%s: its own program can't store its secret: %s\n%s\n%s", it.tag, out, conf, s.readDaemonLog(c))
	}
	var script strings.Builder
	for _, p := range programs {
		for _, it := range items {
			// A dead keyring makes every lookup wait D-Bus's 120 s activation timeout.
			script.WriteString("pgrep -u 1000 gnome-keyring >/dev/null || { echo KEYRING-DIED; cat /tmp/gk.log; exit; }\n")
			fmt.Fprintf(&script, "printf '%%s\\t' %s %s; %s get probe %s 2>&1 | tr '\\n' ' '; echo\n", shQuote(p), it.tag, shQuote(p), it.tag)
		}
	}
	_, out = user("", script.String())
	s.Require().NotContains(out, "KEYRING-DIED", "gnome-keyring crashed: nothing was proven")
	got := map[string]string{}
	for line := range strings.Lines(out) {
		if f := strings.SplitN(strings.TrimSpace(line), "\t", 3); len(f) == 3 {
			got[f[0]+"\t"+f[1]] = f[2]
		}
	}
	for _, p := range programs {
		for _, it := range items {
			res := got[p+"\t"+it.tag]
			if it.allow.may(p, "READ") {
				s.Containsf(res, "SECRET="+"SECRET-"+it.tag, "%s: %s must read its secret", it.tag, p)
				continue
			}
			s.NotContainsf(res, "SECRET-"+it.tag, "%s: %s read a secret the record doesn't give it", it.tag, p)
			s.Containsf(res, "REFUSED", "%s: want the gate's refusal of %s", it.tag, p)
		}
	}
	s.exec(c, []string{"sh", "-c", "pkill gnome-keyring; pkill dbus-daemon; pkill -f 'app-listener daemon' || true"})
	s.Require().True(s.awaitDaemonDead(c, daemonShutdownTimeout), "daemon did not exit")
}
