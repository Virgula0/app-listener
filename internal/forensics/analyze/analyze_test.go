package analyze

import (
	"context"
	"slices"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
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

func TestAnalyze_HistoryReachesEpisodeStart(t *testing.T) {
	f := newFixture(t)
	start := t0 + 20*mn
	recs := f.add(t,
		send(procA, exeA, t0, "9.9.9.9:443"),
		secretRead(procA, exeA, start),
		send(procA, exeA, start+sec, "9.9.9.9:443"),
		send(procA, exeA, start+2*sec, "5.5.5.5:443"))
	got := f.run(t, start, start+mn)
	if len(got) != 1 {
		t.Fatalf("%d findings, want 1 (9.9.9.9 was contacted 20 min earlier)", len(got))
	}
	r := got[0].Reasons
	if len(r) != 1 || r[0].Detector != rules.DetectorSecretThenNewEndpoint ||
		!slices.Equal(r[0].Evidence, []int64{recs[1].ID, recs[3].ID}) {
		t.Fatalf("reasons %+v: want the new-endpoint hit on 5.5.5.5", r)
	}
	w := r[0].Window
	if w.From > t0 || w.To >= got[0].Episode.Start || w.To < start {
		t.Fatalf("window %+v: want it to start by %d and end just before the episode start %d", w, t0,
			got[0].Episode.Start)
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
