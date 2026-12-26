package analyze

import (
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
)

func procAt(wall int64) forensics.ProcKey {
	return forensics.ProcKey{BootID: "b1", PID: uint32(wall/sec%100_000) + 100, StartTime: uint64(wall)}
}

// steal is exeA started, reading the key and sending it to endpoint, which ends the episode.
func steal(wall int64, endpoint string) []forensics.Record {
	p := procAt(wall)
	return []forensics.Record{rec(p, exeA, forensics.KindLineage, "EXEC", wall), secretRead(p, exeA, wall+2*sec),
		send(p, exeA, wall+3*sec, endpoint)}
}

// stage is exeA started and copying the key to /tmp, an episode that stays open.
func stage(wall int64) []forensics.Record {
	p := procAt(wall)
	w := rec(p, exeA, forensics.KindFile, "WRITE", wall+3*sec)
	w.File, w.Path, w.Bytes = forensics.InodeKey{Dev: 1, Ino: uint64(wall)}, "/tmp/stage", 411
	return []forensics.Record{rec(p, exeA, forensics.KindLineage, "EXEC", wall), secretRead(p, exeA, wall+2*sec), w}
}

func statGnupg(p forensics.ProcKey, wall int64) forensics.Record {
	r := rec(p, exeA, forensics.KindGuard, "STAT", wall)
	r.File, r.Resource = forensics.InodeKey{Dev: 259, Ino: 78}, "gnupg"
	return r
}

func (f *fixture) mark(t *testing.T, id int64, v doc.Verdict) {
	t.Helper()
	if err := f.st.SetVerdict(t.Context(), id, v); err != nil {
		t.Fatal(err)
	}
}

// raise adds recs and runs the rules over them.
func (f *fixture) raise(t *testing.T, recs []forensics.Record) []*doc.Finding {
	t.Helper()
	f.add(t, recs...)
	return f.run(t, recs[0].Wall, recs[len(recs)-1].Wall+sec)
}

// markedBenign is a fixture whose first finding, what recs did, is marked benign.
func markedBenign(t *testing.T, recs []forensics.Record) (*fixture, *doc.Finding) {
	t.Helper()
	f := newFixture(t)
	got := f.raise(t, recs)
	if len(got) != 1 {
		t.Fatalf("fixture: %d findings, want 1", len(got))
	}
	f.mark(t, got[0].ID, doc.VerdictBenign)
	return f, got[0]
}

func (f *fixture) repeats(t *testing.T, id int64) int {
	t.Helper()
	got, err := f.st.Finding(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return got.Repeats
}

func TestVerdict_BenignSuppressesRepeat(t *testing.T) {
	f, marked := markedBenign(t, steal(t0, "1.2.3.4:443"))
	for i, at := range []int64{t0 + 20*mn, t0 + 5*60*mn} { // within the hour, and long after it
		recs := steal(at, "1.2.3.9:443") // same /24
		if got := f.raise(t, recs); len(got) != 0 {
			t.Fatalf("the same behavior raised %d findings", len(got))
		}
		f.run(t, at, at+5*mn) // a later tick sees the episode again
		if n := f.repeats(t, marked.ID); n != i+1 {
			t.Fatalf("%d repeats on the benign finding, want %d", n, i+1)
		}
	}
	f.mark(t, marked.ID, doc.VerdictNone)
	if got := f.raise(t, steal(t0+9*60*mn, "1.2.3.4:443")); len(got) != 1 {
		t.Fatalf("the verdict was cleared, but %d findings were raised", len(got))
	}
}

func TestVerdict_BenignDoesNotHideMore(t *testing.T) {
	late := t0 + 5*60*mn
	// Before the secret read: after it, the first network event or exec ends the episode.
	add := func(mut func(r *forensics.Record)) func([]forensics.Record) []forensics.Record {
		return func(recs []forensics.Record) []forensics.Record {
			r := rec(recs[0].Proc, exeA, forensics.KindFile, "WRITE", late+sec)
			mut(&r)
			return append([]forensics.Record{recs[0], r}, recs[1:]...)
		}
	}
	cases := map[string]func([]forensics.Record) []forensics.Record{
		"endpoint": func(recs []forensics.Record) []forensics.Record { recs[2].Endpoint = "9.9.9.9:443"; return recs },
		"port":     func(recs []forensics.Record) []forensics.Record { recs[2].Endpoint = "1.2.3.4:22"; return recs },
		"domain": add(func(r *forensics.Record) {
			r.Kind, r.Op, r.Domain = forensics.KindNet, "DNS", "x.example"
		}),
		"folder": add(func(r *forensics.Record) {
			*r = statGnupg(r.Proc, r.Wall)
		}),
		"child": func(recs []forensics.Record) []forensics.Record {
			fork := rec(forensics.ProcKey{BootID: "b1", PID: 7, StartTime: 9}, exeA, forensics.KindLineage, "FORK", late+1)
			fork.Parent = recs[0].Proc
			exec := fork
			exec.Op, exec.Exe, exec.Wall = "EXEC", exeB, late+2
			return append([]forensics.Record{recs[0], fork, exec}, recs[1:]...)
		},
		"denial": add(func(r *forensics.Record) {
			*r = deniedVia(r.Proc, exeA, r.Wall, "file_open")
		}),
		"write outside": add(func(r *forensics.Record) {
			r.File, r.Path = forensics.InodeKey{Dev: 1, Ino: 5}, "/home/u/.config/autostart/x"
		}),
		"unknown program": func(recs []forensics.Record) []forensics.Record {
			fork := rec(forensics.ProcKey{BootID: "b1", PID: 7, StartTime: 9}, forensics.InodeKey{}, forensics.KindLineage, "FORK", late+1)
			fork.Parent = recs[0].Proc
			read := secretRead(fork.Proc, forensics.InodeKey{}, late+2) // the marked one did this too, by a known program
			read.Bytes = 1
			return append([]forensics.Record{recs[0], fork, read}, recs[1:]...)
		},
		"bytes read": func(recs []forensics.Record) []forensics.Record { recs[1].Bytes *= 3; return recs },
		"bytes sent": func(recs []forensics.Record) []forensics.Record { recs[2].Bytes *= 3; return recs },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			f, _ := markedBenign(t, steal(t0, "1.2.3.4:443"))
			if got := f.raise(t, change(steal(late, "1.2.3.4:443"))); len(got) != 1 {
				t.Errorf("%d findings, want 1: hidden by the benign one", len(got))
			}
		})
	}
	t.Run("another program", func(t *testing.T) {
		f, _ := markedBenign(t, steal(t0, "1.2.3.4:443"))
		recs := steal(late, "1.2.3.4:443")
		for i := range recs {
			recs[i].Exe = exeB
		}
		if got := f.raise(t, recs); len(got) != 1 {
			t.Errorf("%d findings, want 1", len(got))
		}
	})
	t.Run("another dataset", func(t *testing.T) {
		f, _ := markedBenign(t, steal(t0, "1.2.3.4:443"))
		b := newDatasetOf(t, f)
		if got := b.raise(t, steal(late, "1.2.3.4:443")); len(got) != 1 {
			t.Errorf("%d findings, want 1: a verdict counts in its own dataset", len(got))
		}
	})
}

// What is unremarkable outside the protected folders doesn't count as more.
func TestVerdict_BenignIgnoresReadsOutside(t *testing.T) {
	f, marked := markedBenign(t, steal(t0, "1.2.3.4:443"))
	recs := steal(t0+5*60*mn, "1.2.3.4:443")
	lib := rec(recs[0].Proc, exeA, forensics.KindFile, "OPEN", recs[0].Wall+sec)
	lib.File, lib.Path = forensics.InodeKey{Dev: 1, Ino: 9}, "/usr/lib/libz.so"
	if got := f.raise(t, []forensics.Record{recs[0], lib, recs[1], recs[2]}); len(got) != 0 || f.repeats(t, marked.ID) != 1 {
		t.Fatalf("%d findings, %d repeats", len(got), f.repeats(t, marked.ID))
	}
}

func TestVerdict_BenignStopsHourGrouping(t *testing.T) {
	f, marked := markedBenign(t, steal(t0, "1.2.3.4:443"))
	got := f.raise(t, steal(t0+20*mn, "9.9.9.9:443"))
	if len(got) != 1 || f.repeats(t, marked.ID) != 0 {
		t.Fatalf("%d findings, %d repeats: another endpoint was counted on the benign finding", len(got), f.repeats(t, marked.ID))
	}
	if more := f.raise(t, steal(t0+30*mn, "8.8.8.8:443")); len(more) != 0 || f.repeats(t, got[0].ID) != 1 {
		t.Errorf("the new finding doesn't group: %d more, %d repeats", len(more), f.repeats(t, got[0].ID))
	}
}

// The first minute of an episode looked like the marked one; what it did next must not stay hidden.
func TestVerdict_BenignEpisodeGrows(t *testing.T) {
	f, marked := markedBenign(t, stage(t0))
	at := t0 + 5*60*mn
	recs := stage(at)
	if got := f.raise(t, recs); len(got) != 0 || f.repeats(t, marked.ID) != 1 {
		t.Fatalf("%d findings, %d repeats", len(got), f.repeats(t, marked.ID))
	}
	f.add(t, statGnupg(recs[0].Proc, at+30*sec))
	if got := f.run(t, at+mn, at+2*mn); len(got) != 1 {
		t.Fatalf("%d findings after the episode reached another folder, want 1", len(got))
	}
	if got := f.run(t, at+2*mn, at+3*mn); len(got) != 0 {
		t.Errorf("raised %d times", len(got)+1)
	}
}

func TestVerdict_BenignModelFinding(t *testing.T) {
	f := newFixture(t)
	odd := func(at int64, endpoint string) []Judged {
		return f.judge(t, f.add(t, send(forensics.ProcKey{BootID: "b1", PID: 80, StartTime: uint64(at)}, exeA, at, endpoint)), "")
	}
	got := f.saveJudged(t, odd(t0, "9.9.9.9:443"))
	if len(got) != 1 {
		t.Fatalf("%d findings", len(got))
	}
	f.mark(t, got[0].ID, doc.VerdictBenign)
	if more := f.saveJudged(t, odd(t0+20*mn, "8.8.8.8:443")); len(more) != 1 {
		t.Fatalf("another endpoint within the hour raised %d", len(more))
	}
	if more := f.saveJudged(t, odd(t0+5*60*mn, "9.9.9.1:443")); len(more) != 0 || f.repeats(t, got[0].ID) != 1 {
		t.Fatalf("the same behavior: %d findings, %d repeats", len(more), f.repeats(t, got[0].ID))
	}
	secret := f.judge(t, f.add(t, secretRead(procB, exeA, t0+8*60*mn)), "")
	if more := f.saveJudged(t, secret); len(more) != 1 {
		t.Errorf("a secret read raised %d", len(more))
	}
}

// "The model can't judge this" says nothing about what happened, so no verdict covers the next one.
func TestVerdict_BenignNeverSilencesUnscored(t *testing.T) {
	f := newFixture(t)
	broken := func(at int64) []Judged {
		return f.judge(t, f.add(t, secretRead(forensics.ProcKey{BootID: "b1", PID: 81, StartTime: uint64(at)}, exeA, at)), "crashed")
	}
	got := f.saveJudged(t, broken(t0))
	if len(got) != 1 {
		t.Fatalf("%d findings", len(got))
	}
	f.mark(t, got[0].ID, doc.VerdictBenign)
	if more := f.saveJudged(t, broken(t0+5*60*mn)); len(more) != 1 {
		t.Errorf("an unscored episode raised %d, want 1", len(more))
	}

	b, _ := markedBenign(t, stage(t0)) // nor when a rule counted the episode on its own benign finding
	recs := b.add(t, stage(t0+5*60*mn)...)
	b.run(t, recs[0].Wall, recs[0].Wall+mn)
	if more := b.saveJudged(t, b.judge(t, recs, "crashed")); len(more) != 1 {
		t.Errorf("an unscored episode a rule counted raised %d, want 1", len(more))
	}
}

// The model's opinion of an episode the rules counted on a benign finding goes the same way, unless
// the episode did more since.
func TestVerdict_BenignRuleFindingAndModel(t *testing.T) {
	f, marked := markedBenign(t, stage(t0))
	at := t0 + 5*60*mn
	same := f.add(t, stage(at)...)
	f.run(t, at, at+mn)
	if got := f.saveJudged(t, f.judge(t, same, "")); len(got) != 0 {
		t.Fatalf("the model raised %d findings for what is benign", len(got))
	}
	at += 2 * 60 * mn
	more := f.add(t, stage(at)...)
	f.run(t, at, at+mn)
	more = append(more, f.add(t, statGnupg(more[0].Proc, at+30*sec))...)
	if got := f.saveJudged(t, f.judge(t, more, "")); len(got) != 1 {
		t.Fatalf("an episode that did more: %d model findings, want 1", len(got))
	}
	again, err := f.st.Finding(t.Context(), marked.ID)
	if err != nil || again.Model != nil || again.Repeats != 2 {
		t.Errorf("benign finding: model %v, %d repeats, %v; want none and 2", again.Model, again.Repeats, err)
	}
}

func TestBenign_NotForAMoreSevereHit(t *testing.T) {
	f, marked := markedBenign(t, steal(t0, "1.2.3.4:443"))
	s := &benignSet{st: f.st, ids: []int64{marked.ID}, done: map[int64]*benignFinding{}}
	did := func() *behavior { return behaviorOf(marked.TimelineRecords()) }
	for sev, want := range map[int]int64{0: marked.ID, 1: 0} {
		detector, exe := marked.Lead()
		if got, err := s.covering(t.Context(), detector, exe, marked.Severity.Rank()+sev, did); err != nil || got != want {
			t.Errorf("rank +%d: covered by %d, %v; want %d", sev, got, err, want)
		}
	}
}

// Marked and later episode alike: what the records don't say can't be vouched for.
func TestBehavior_UnknownsMatchNothing(t *testing.T) {
	recs := steal(t0, "1.2.3.4:443")
	if !behaviorOf(recs).within(behaviorOf(recs)) {
		t.Fatal("the same records are not the same behavior")
	}
	nameless := steal(t0, "1.2.3.4:443")
	for i := range nameless {
		nameless[i].Exe = forensics.InodeKey{}
	}
	if behaviorOf(nameless).within(behaviorOf(nameless)) {
		t.Error("two unknown programs count as the same one")
	}
	unsized := steal(t0, "1.2.3.4:443")
	unsized[1].Bytes = 0
	if behaviorOf(unsized).within(behaviorOf(recs)) {
		t.Error("a read of unknown size counts as one no larger")
	}
}

func TestVerdict_BenignFindingIsNotItsOwnRepeat(t *testing.T) {
	f, marked := markedBenign(t, steal(t0, "1.2.3.4:443"))
	if got := f.run(t, t0+mn, t0+2*mn); len(got) != 0 || f.repeats(t, marked.ID) != 0 {
		t.Errorf("%d findings, %d repeats after the next tick", len(got), f.repeats(t, marked.ID))
	}
}

func TestVerdict_BenignUnscoredCoversNoAlert(t *testing.T) {
	f := newFixture(t)
	at := func(wall int64) []forensics.Record { return f.add(t, secretRead(procAt(wall), exeA, wall)) }
	got := f.saveJudged(t, f.judge(t, at(t0), "crashed"))
	f.mark(t, got[0].ID, doc.VerdictBenign)
	js := f.judge(t, at(t0+5*60*mn), "")
	b := newBenign(got[0])
	if len(b.raised) != 0 {
		t.Errorf("an unscored finding vouches for %v", b.raised)
	}
	if more := f.saveJudged(t, js); len(more) != 1 {
		t.Errorf("the model's alert raised %d, want 1", len(more))
	}
}
