package analyze

import (
	"context"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
	"github.com/Virgula0/app-listener/internal/forensics/store"
)

func TestAnalyze_FindingSavedOnce(t *testing.T) {
	t.Run("overlapping windows", func(t *testing.T) {
		f := newFixture(t)
		f.add(t, secretRead(procA, exeA, t0+sec), send(procA, exeA, t0+2*sec, "1.2.3.4:443"))
		if got := f.run(t, t0, t0+mn); len(got) != 1 {
			t.Fatalf("first run: %d findings, want 1", len(got))
		}
		if got := f.run(t, t0+30*sec, t0+90*sec); len(got) != 0 {
			t.Fatalf("overlapping run saved %d more", len(got))
		}
		if all := f.findings(t); len(all) != 1 {
			t.Fatalf("store holds %d findings, want 1", len(all))
		}
	})

	// The second window starts after the episode's first record (a different episode ID) and sees
	// the episode close: the same denials must not be reported again.
	t.Run("episode cut and closed", func(t *testing.T) {
		f := newFixture(t)
		recs := f.add(t,
			rec(procA, exeA, forensics.KindFile, "OPEN", t0),
			deniedVia(procA, exeA, t0+5*mn, "open_by_handle_at"),
			deniedVia(procA, exeA, t0+5*mn+sec, "io_uring"),
			deniedVia(procA, exeA, t0+5*mn+2*sec, "process_vm_readv"))
		first := f.run(t, t0, t0+6*mn)
		if len(first) != 1 || first[0].Episode.Closed != "" {
			t.Fatalf("first run: %+v, want one finding on an open episode", first)
		}
		exit := rec(procA, exeA, forensics.KindLineage, "EXIT", t0+12*mn)
		f.add(t, exit)
		if got := f.run(t, t0+12*mn, t0+13*mn); len(got) != 0 {
			t.Fatalf("second run saved %+v (episode %s, records %v)", detectors(got[0]), got[0].Episode.ID,
				got[0].Episode.Records)
		}
		if all := f.findings(t); len(all) != 1 || !slices.Equal(detectors(all[0]),
			[]string{rules.DetectorBypassClasses}) || all[0].Episode.Records[0] != recs[0].ID {
			t.Fatalf("store holds %d findings, want the first run's one", len(all))
		}
	})
}

// "Known" means contacted in the baseline: an endpoint first seen in detection stays new, however
// often detection meets it (detection never quietly becomes normal).
func TestAnalyze_KnownMeansBaselineOnly(t *testing.T) {
	f := newFixture(t)
	f.phase(t, store.PhaseBaseline)
	f.add(t, send(procA, exeA, t0, "9.9.9.9:443"))
	f.phase(t, store.PhaseDetection)
	start := t0 + 20*mn
	recs := f.add(t,
		send(procB, exeA, start-10*mn, "5.5.5.5:443"),
		secretRead(procA, exeA, start),
		send(procA, exeA, start+sec, "9.9.9.9:443"),
		send(procA, exeA, start+2*sec, "5.5.5.5:443"))
	got := f.run(t, start, start+mn)
	if len(got) != 1 {
		t.Fatalf("%d findings, want 1 (9.9.9.9 is in the baseline, 5.5.5.5 only in detection)", len(got))
	}
	r := got[0].Reasons
	if len(r) != 1 || r[0].Detector != rules.DetectorSecretThenNewEndpoint ||
		!slices.Equal(r[0].Evidence, []int64{recs[1].ID, recs[3].ID}) {
		t.Fatalf("reasons %+v: want the new-endpoint hit on 5.5.5.5", r)
	}
	if w := r[0].Window; w.From > t0-day || w.To != t0 {
		t.Fatalf("window %+v: want the baseline's span, %d to %d", w, t0-day, t0)
	}
}

// During the baseline nothing that needs one is claimed, but the rules that need no history still
// fire: a stealer running while the baseline records is worth knowing about.
func TestAnalyze_BaselineRaisesOnlyHistoryFreeRules(t *testing.T) {
	f := newBaselineFixture(t)
	f.add(t, secretRead(procA, exeA, t0), send(procA, exeA, t0+sec, "1.2.3.4:443"))
	if got := f.run(t, t0, t0+mn); len(got) != 0 {
		t.Fatalf("baseline raised %+v", detectors(got[0]))
	}
	f.add(t, deniedVia(procB, exeB, t0+2*mn, "open_by_handle_at"), deniedVia(procB, exeB, t0+2*mn+sec, "io_uring"),
		deniedVia(procB, exeB, t0+2*mn+2*sec, "process_vm_readv"))
	got := f.run(t, t0, t0+3*mn)
	if len(got) != 1 || !slices.Equal(detectors(got[0]), []string{rules.DetectorBypassClasses}) {
		t.Fatalf("baseline findings %+v, want the bypass rule alone", got)
	}
}

// A detection phase with no baseline before it can't call anything new.
func TestAnalyze_NoBaselineNoNoveltyClaim(t *testing.T) {
	f := newBaselineFixture(t)
	f.phase(t, store.PhaseDetection)
	f.add(t, secretRead(procA, exeA, t0), send(procA, exeA, t0+sec, "1.2.3.4:443"))
	if got := f.run(t, t0, t0+mn); len(got) != 0 {
		t.Fatalf("no baseline, yet %+v", detectors(got[0]))
	}
}

// A browser reads its profile and meets a new site every few seconds: one finding per exe, rule
// and hour, the rest counted on it.
func TestAnalyze_RepeatsGroupedIntoOneFinding(t *testing.T) {
	f := newFixture(t)
	const sites = 8
	for i := range sites {
		w := t0 + int64(i)*7*sec // each in an episode of its own (episode.TriggerGrace)
		f.add(t, secretRead(procA, exeA, w), send(procA, exeA, w+sec, "10.0.0."+strconv.Itoa(i+1)+":443"))
	}
	got := f.run(t, t0, t0+mn)
	if len(got) != 1 {
		t.Fatalf("%d findings, want 1", len(got))
	}
	if again := f.run(t, t0, t0+2*mn); len(again) != 0 {
		t.Fatalf("a rerun saved %d more", len(again))
	}
	all := f.findings(t)
	if len(all) != 1 || all[0].Repeats != sites-1 {
		t.Fatalf("findings %d, repeats %d; want 1 finding with %d repeats", len(all), all[0].Repeats, sites-1)
	}
	// Another exe is its own finding; the same exe past the group window starts a new one.
	f.add(t, secretRead(procB, exeB, t0+2*mn), send(procB, exeB, t0+2*mn+sec, "10.0.1.1:443"))
	late := t0 + 2*time.Hour.Nanoseconds()
	f.add(t, secretRead(procA, exeA, late), send(procA, exeA, late+sec, "10.0.2.1:443"))
	if n := len(f.run(t, t0+2*mn, late+mn)); n != 2 {
		t.Fatalf("%d new findings, want exe B's and exe A's next window's", n)
	}
}

func TestAnalyze_IgnoreExeSuppressesLaterFindings(t *testing.T) {
	f := newFixture(t)
	at := func(p forensics.ProcKey, exe forensics.InodeKey, wall int64, endpoint string) []forensics.Record {
		recs := []forensics.Record{secretRead(p, exe, wall), send(p, exe, wall+sec, endpoint)}
		for i := range recs {
			recs[i].ExePath = "/usr/bin/node"
		}
		return f.add(t, recs...)
	}
	at(procA, exeA, t0, "1.2.3.4:443")
	first := f.run(t, t0, t0+mn)
	if len(first) != 1 {
		t.Fatalf("%d findings, want 1", len(first))
	}
	if err := f.st.SetVerdict(context.Background(), first[0].ID, doc.VerdictIgnoreExe); err != nil {
		t.Fatal(err)
	}

	later := forensics.ProcKey{BootID: "b1", PID: 40, StartTime: 900}
	at(later, exeA, t0+30*mn, "5.5.5.5:443") // a new endpoint: would raise a finding
	if got := f.run(t, t0+30*mn, t0+31*mn); len(got) != 0 {
		t.Fatalf("ignored exe %s raised %d findings", exeA, len(got))
	}

	// Same path, another inode (a replaced binary): not ignored.
	at(procB, exeB, t0+60*mn, "6.6.6.6:443")
	if got := f.run(t, t0+60*mn, t0+61*mn); len(got) != 1 {
		t.Fatalf("exe %s: %d findings, want 1", exeB, len(got))
	}

	// Ignoring sh as an acting exe does not mute what sh spawns: child exe C still raises one.
	exeSh, exeC := forensics.InodeKey{Dev: 259, Ino: 1201}, forensics.InodeKey{Dev: 259, Ino: 1500}
	procSh := forensics.ProcKey{BootID: "b1", PID: 50, StartTime: 1000}
	at(procSh, exeSh, t0+90*mn, "7.7.7.7:443")
	shFinding := f.run(t, t0+90*mn, t0+91*mn)
	if len(shFinding) != 1 {
		t.Fatalf("sh: %d findings, want 1", len(shFinding))
	}
	if err := f.st.SetVerdict(context.Background(), shFinding[0].ID, doc.VerdictIgnoreExe); err != nil {
		t.Fatal(err)
	}
	sh2 := forensics.ProcKey{BootID: "b1", PID: 60, StartTime: 2000}
	child := forensics.ProcKey{BootID: "b1", PID: 61, StartTime: 2100}
	w := t0 + 120*mn
	fork := rec(child, exeSh, forensics.KindLineage, "FORK", w+sec)
	fork.Parent = sh2
	f.add(t, rec(sh2, exeSh, forensics.KindLineage, "EXEC", w), fork,
		rec(child, exeC, forensics.KindLineage, "EXEC", w+2*sec))
	at(child, exeC, w+3*sec, "8.8.8.8:443")
	got := f.run(t, w, w+mn)
	if len(got) != 1 || got[0].Episode.Root != sh2 {
		t.Fatalf("child of an ignored sh: %d findings, want 1 rooted at sh", len(got))
	}
}

// A run can judge an episode after a later one's finding was saved: it repeats that finding all the same.
func TestAnalyze_EarlierHitsJoinALaterFinding(t *testing.T) {
	f := newFixture(t)
	hit := func(i, wall int64) []forensics.Record {
		p := forensics.ProcKey{BootID: "b1", PID: uint32(600 + i), StartTime: uint64(600 + i)}
		return []forensics.Record{secretRead(p, exeA, wall), send(p, exeA, wall+sec, "203.0.113.9:443")}
	}
	from, to := t0, t0+5*60*mn
	f.add(t, hit(0, t0+200*mn)...)
	f.run(t, from, to)
	for i := range int64(5) {
		f.add(t, hit(i+1, t0+(150+i)*mn)...) // within the hour before it
	}
	f.run(t, from, to)
	if n := len(f.findings(t)); n != 1 {
		t.Fatalf("%d findings, want 1 with 5 repeats", n)
	}
	for i := range int64(5) {
		f.add(t, hit(i+6, t0+(20+i)*mn)...) // hours before it: one more finding, not five
	}
	f.run(t, from, to)
	if n := len(f.findings(t)); n != 2 {
		t.Fatalf("%d findings, want 2", n)
	}
}
