package explain

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/episode"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
)

const (
	keyPath = "/home/u/.ssh/id_ed25519"
	day     = int64(24 * time.Hour)
	t0      = 1_800_000_000 * int64(time.Second)
)

var (
	npm     = forensics.ProcKey{BootID: "b1", PID: 10, StartTime: 100}
	node    = forensics.ProcKey{BootID: "b1", PID: 11, StartTime: 200}
	nodeExe = forensics.InodeKey{Dev: 259, Ino: 1838}
)

// stealer: npm forks node, node reads the key, three bypass classes are denied, then it sends.
// withKTime false drops the kernel clock, as guard rows of older datasets have none.
func stealer(withKTime bool) []forensics.Record {
	r := func(id int64, kind forensics.Kind, op string, ms int64, p forensics.ProcKey) forensics.Record {
		rec := forensics.Record{ID: id, Kind: kind, Op: op, Wall: t0 + ms*int64(time.Millisecond), Proc: p,
			Exe: nodeExe, ExePath: "/usr/bin/node", Outcome: forensics.OutcomeAllowed}
		if withKTime {
			rec.KTime = uint64(1_000_000_000 + ms*int64(time.Millisecond))
		}
		return rec
	}
	execNpm := r(1, forensics.KindLineage, "EXEC", 0, npm)
	execNpm.Exe, execNpm.ExePath = forensics.InodeKey{Dev: 259, Ino: 9}, "/usr/bin/npm"
	fork := r(2, forensics.KindLineage, "FORK", 10, node)
	fork.Parent = npm
	read := r(4, forensics.KindGuard, "READ", 120, node)
	read.File, read.Path, read.Resource, read.Bytes = forensics.InodeKey{Dev: 259, Ino: 77}, keyPath, "ssh", 411
	recs := []forensics.Record{execNpm, fork, r(3, forensics.KindLineage, "EXEC", 20, node), read}
	for i, hook := range []string{"open_by_handle_at", "io_uring", "copy_file_range"} {
		d := r(int64(5+i), forensics.KindGuard, "OPEN", int64(150+i), node)
		d.File, d.Path, d.Resource, d.Outcome, d.Hook = read.File, keyPath, "ssh", forensics.OutcomeDenied, hook
		recs = append(recs, d)
	}
	send := r(8, forensics.KindNet, "SEND", 402, node)
	send.Endpoint, send.Proto, send.Bytes = "1.2.3.4:443", 6, 4100
	return append(recs, send)
}

func explainOf(t *testing.T, recs []forensics.Record, history rules.History) doc.Finding {
	t.Helper()
	eps := episode.Build(recs, episode.Options{})
	if len(eps) == 0 {
		t.Fatal("no episode")
	}
	ep := eps[0]
	hits := rules.Evaluate(&ep, recs, rules.Options{History: history})
	if len(hits) == 0 {
		t.Fatalf("no rule hit on episode %+v", ep)
	}
	return Build(&ep, recs, hits, Options{FindingID: 4821, Dataset: "ds1"})
}

func history() rules.History {
	return rules.NewHistory(nil, doc.Window{From: t0 - 41*day, To: t0})
}

func factCiting(f doc.Finding, ids ...int64) *doc.Fact {
	for i := range f.Facts {
		if slices.Equal(f.Facts[i].Evidence, ids) {
			return &f.Facts[i]
		}
	}
	return nil
}

func TestExplain_FactsCiteEvents(t *testing.T) {
	recs := stealer(true)
	f := explainOf(t, recs, history())

	inEpisode := map[int64]bool{}
	for _, id := range f.Episode.Records {
		inEpisode[id] = true
	}
	for _, fact := range f.Facts {
		if len(fact.Evidence) == 0 {
			t.Fatalf("fact %q cites nothing", fact.Text)
		}
		for _, id := range fact.Evidence {
			if !inEpisode[id] {
				t.Fatalf("fact %q cites record %d outside the episode", fact.Text, id)
			}
		}
	}
	read := factCiting(f, 4)
	if read == nil || !strings.Contains(read.Text, "read 411 B of "+keyPath) || read.Outcome != forensics.OutcomeAllowed {
		t.Fatalf("read fact %+v in %+v", read, f.Facts)
	}
	send := factCiting(f, 4, 8)
	if send == nil || !strings.Contains(send.Text, "sent 4100 B to 1.2.3.4:443") ||
		!strings.Contains(send.Text, "282ms after") || strings.Contains(send.Text, "about") {
		t.Fatalf("send fact %+v: want exact bytes and an exact 282ms interval (both have KTime)", send)
	}
	for _, id := range []int64{5, 6, 7} {
		d := factCiting(f, id)
		if d == nil || d.Outcome != forensics.OutcomeDenied || !strings.Contains(d.Text, "denied") ||
			strings.Contains(d.Text, "read 411") {
			t.Fatalf("denied fact for record %d: %+v", id, d)
		}
	}
	if f.Severity != doc.SeverityHigh || !slices.Equal(f.Sources, []doc.Source{doc.SourceRule}) ||
		f.ID != 4821 || f.Dataset != "ds1" || f.Schema != doc.SchemaVersion || f.Score != 0 {
		t.Fatalf("header %+v", f)
	}
	if !slices.Equal(f.Lineage, []string{"npm", "node"}) {
		t.Fatalf("lineage %v, want [npm node]", f.Lineage)
	}
	if len(f.Timeline) != len(f.Episode.Records) || len(f.Graph.Edges) == 0 {
		t.Fatalf("timeline %d entries for %d records, %d edges", len(f.Timeline), len(f.Episode.Records), len(f.Graph.Edges))
	}

	wall := explainOf(t, stealer(false), history())
	if s := factCiting(wall, 4, 8); s == nil || !strings.Contains(s.Text, "about 282ms after") {
		t.Fatalf("send fact without KTime %+v: want the interval stated as about", s)
	}
}

func TestExplain_InferenceLabelled(t *testing.T) {
	f := explainOf(t, stealer(true), history())
	if len(f.Inferences) == 0 {
		t.Fatal("no inference")
	}
	for _, in := range f.Inferences {
		if !strings.HasPrefix(in.Text, InferencePrefix) || in.Unverifiable == "" || len(in.Evidence) == 0 {
			t.Fatalf("inference %+v: want the %q prefix, what is unverifiable, and its evidence", in, InferencePrefix)
		}
	}
	for _, s := range append(factTexts(f), reasonTexts(f)...) {
		for _, w := range []string{"likely", "possible", "probably", InferencePrefix} {
			if strings.Contains(strings.ToLower(s), strings.ToLower(w)) {
				t.Fatalf("observed line %q carries inference wording %q", s, w)
			}
		}
	}
}

func TestExplain_NeverSeenStatesWindow(t *testing.T) {
	f := explainOf(t, stealer(true), history())
	r := reasonOf(f, rules.DetectorSecretThenNewEndpoint)
	if r == nil || r.Window != (doc.Window{From: t0 - 41*day, To: t0}) || !strings.Contains(r.Text, "never") ||
		!strings.Contains(r.Text, "41 days") ||
		!strings.Contains(r.Text, time.Unix(0, t0-41*day).UTC().Format(time.DateOnly)) ||
		!strings.Contains(r.Text, time.Unix(0, t0).UTC().Format(time.DateOnly)) {
		t.Fatalf("reason %+v: want a never-seen claim stating its 41-day window and its dates", r)
	}

	bare := explainOf(t, stealer(true), nil)
	for _, rs := range bare.Reasons {
		if strings.Contains(rs.Text, "never") && rs.Window == (doc.Window{}) {
			t.Fatalf("reason %+v claims never seen without a window", rs)
		}
	}
	if r := reasonOf(bare, rules.DetectorSecretThenNewEndpoint); r == nil || !strings.Contains(r.Text, "no history") {
		t.Fatalf("reason without history %+v: want it to say no history was available", r)
	}
}

func reasonOf(f doc.Finding, detector string) *doc.Reason {
	for i := range f.Reasons {
		if f.Reasons[i].Detector == detector {
			return &f.Reasons[i]
		}
	}
	return nil
}

func factTexts(f doc.Finding) []string {
	var out []string
	for _, x := range f.Facts {
		out = append(out, x.Text)
	}
	return out
}

func reasonTexts(f doc.Finding) []string {
	var out []string
	for _, x := range f.Reasons {
		out = append(out, x.Text)
	}
	return out
}

// TestExplain_TitleFromFactsOnly: every clause of the title is the text of a fact, minus its pid.
func TestExplain_TitleFromFactsOnly(t *testing.T) {
	check := func(name string, f doc.Finding, want ...string) {
		t.Helper()
		head, body, ok := strings.Cut(f.Title, ": ")
		if !ok || head != "node" {
			t.Fatalf("%s: title %q, want it to start with the actor %q", name, f.Title, "node: ")
		}
		for clause := range strings.SplitSeq(body, ", then ") {
			if !slices.ContainsFunc(f.Facts, func(x doc.Fact) bool { return strings.Contains(x.Text, clause) }) {
				t.Fatalf("%s: title clause %q is not a fact; facts %v", name, clause, factTexts(f))
			}
		}
		for _, w := range want {
			if !strings.Contains(f.Title, w) {
				t.Fatalf("%s: title %q lacks %q", name, f.Title, w)
			}
		}
	}
	check("stealer", explainOf(t, stealer(true), history()), "read 411 B of "+keyPath, "sent 4100 B to 1.2.3.4:443")

	denied := slices.DeleteFunc(stealer(true), func(r forensics.Record) bool { return r.Op == "SEND" || r.Op == "READ" })
	check("denied only", explainOf(t, denied, history()), "attempted", ": denied")
}

func TestExplain_RenameOverOwnExeWorded(t *testing.T) {
	recs := stealer(true)[:4]
	v := recs[3]
	v.ID, v.Kind, v.Op, v.Hook, v.Wall = 9, forensics.KindFile, "RENAME", rules.RenameVictimHook, v.Wall+1
	v.File, v.Path, v.Dest, v.Resource, v.Bytes = nodeExe, "/usr/bin/node", "/tmp/x", "", 0
	f := explainOf(t, append(recs, v), history())
	r := reasonOf(f, rules.DetectorSelfDelete)
	if r == nil {
		t.Fatalf("no self-delete reason in %v", reasonTexts(f))
	}
	if strings.Contains(r.Text, "unlinked") || !strings.Contains(r.Text, "replaced") {
		t.Fatalf("reason %q: a rename over the exe must be worded as a replacement, not an unlink", r.Text)
	}
	for _, s := range factTexts(f) {
		if strings.Contains(s, "RENAME") {
			t.Fatalf("fact %q: the victim record must be worded, not shown as a raw op", s)
		}
	}
}

// firefoxTree: a browser started before the dataset (no EXEC); only its monitor records carry the
// exe path, the guard and network ones name the thread. guardFirst puts the unsized guard copy of
// the read before the monitor's sized one instead of after it.
func firefoxTree(guardFirst bool) []forensics.Record {
	ff := forensics.ProcKey{BootID: "b1", PID: 40, StartTime: 400}
	ffExe := forensics.InodeKey{Dev: 259, Ino: 4040}
	const places = "/home/u/.mozilla/firefox/p/places.sqlite"
	file := forensics.InodeKey{Dev: 259, Ino: 88}
	rec := func(id int64, kind forensics.Kind, op string, ms int64, comm string) forensics.Record {
		return forensics.Record{ID: id, Kind: kind, Op: op, Wall: t0 + ms*int64(time.Millisecond), Proc: ff,
			Exe: ffExe, Comm: comm, Outcome: forensics.OutcomeAllowed}
	}
	mon := rec(1, forensics.KindFile, "READ", 100, "Socket Thread")
	mon.ExePath, mon.File, mon.Path, mon.Resource, mon.Bytes, mon.Hook = "/usr/lib/firefox/firefox", file, places,
		"firefox", 32768, "vfs_read"
	grd := rec(2, forensics.KindGuard, "READ", 100, "Socket Thread")
	grd.File, grd.Path, grd.Resource, grd.Hook = file, places, "firefox", "file_permission"
	if guardFirst {
		grd.ID, mon.ID = 1, 2
		grd, mon = mon, grd
	}
	conn := rec(3, forensics.KindNet, "CONNECT", 160, "DNS Resolver #1")
	conn.Endpoint, conn.Proto = "93.184.215.14:443", 6
	return []forensics.Record{mon, grd, conn}
}

func TestExplain_TitleNamesExeNotThread(t *testing.T) {
	for _, guardFirst := range []bool{false, true} {
		f := explainOf(t, firefoxTree(guardFirst), history())
		if !strings.HasPrefix(f.Title, "firefox: ") {
			t.Errorf("guardFirst=%v: title %q, want the exe name, not a thread name", guardFirst, f.Title)
		}
		if !strings.Contains(f.Title, "read 32768 B of") {
			t.Errorf("guardFirst=%v: title %q cites the unsized copy of a read whose size is known",
				guardFirst, f.Title)
		}
	}
}

// An open-world exe's hit says why its new endpoint still counts: it never read that resource in
// the history, which is stated with its window.
func TestExplain_OpenWorldStatesWindow(t *testing.T) {
	var past []forensics.Record
	for i := range rules.DefaultOpenWorldEndpoints + 3 {
		past = append(past, forensics.Record{ID: int64(900 + i), Kind: forensics.KindNet, Op: "CONNECT", Wall: t0 - day,
			Proc: forensics.ProcKey{BootID: "b0", PID: 5}, Exe: nodeExe, Endpoint: "10.0.0." + strconv.Itoa(i) + ":443",
			Outcome: forensics.OutcomeAllowed})
	}
	w := doc.Window{From: t0 - 41*day, To: t0}
	f := explainOf(t, stealer(true), rules.NewHistory(past, w))
	var reason *doc.Reason
	for i := range f.Reasons {
		if f.Reasons[i].Detector == rules.DetectorSecretThenNewEndpoint {
			reason = &f.Reasons[i]
		}
	}
	want := "contacted " + strconv.Itoa(rules.DefaultOpenWorldEndpoints+3) + " distinct endpoints in the history window"
	if reason == nil || !strings.Contains(reason.Text, want) || !strings.Contains(reason.Text, "never read resource ssh there") ||
		reason.Window != w {
		t.Fatalf("reason %+v: want %q and the ssh resource named, with the window", reason, want)
	}
}

// A monitor record failing with the guard's EPERM is evidence of a bypass class only through its
// probe: its fact names that probe and the errno, as a denial's names its hook.
func TestExplain_FailedAttemptNamesItsPath(t *testing.T) {
	recs := stealer(true)
	denied := recs[3]
	denied.ID, denied.Outcome, denied.Hook, denied.Bytes, denied.Wall = 20, forensics.OutcomeDenied, "file_permission", 0,
		denied.Wall+int64(40*time.Millisecond)
	failed := denied
	failed.ID, failed.Kind, failed.Outcome, failed.Hook, failed.Reason = 21, forensics.KindFile, forensics.OutcomeFailed,
		"do_sendfile", "EPERM"
	f := explainOf(t, append(recs, denied, failed), history())
	fact := factCiting(f, 21)
	if fact == nil {
		t.Fatalf("the failed sendfile is not cited: %v", factTexts(f))
	}
	if !strings.Contains(fact.Text, ": failed (hook do_sendfile, reason EPERM)") {
		t.Fatalf("fact %q: a failed attempt must name its probe and errno", fact.Text)
	}
}
