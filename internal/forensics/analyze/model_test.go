package analyze

import (
	"slices"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/explain"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
)

// judge cuts recs (stored) into episodes and has the model call every one of them unusual for what
// its last tuple did, or fail on it.
func (f *fixture) judge(t *testing.T, recs []forensics.Record, unscored string) []Judged {
	t.Helper()
	l := model.NewLive(f.st.Hasher(), rules.NewHistoryIndex(), recs[0].Wall)
	l.Add(recs)
	eps := l.Ready(nil, recs[len(recs)-1].Wall, true)
	var out []Judged
	for i := range eps {
		e := &eps[i]
		m := doc.ModelScore{Name: "m", Hash: "abcd", Threshold: 0.9, Unscored: unscored}
		j := Judged{Episode: e, Unscored: &m}
		if unscored == "" {
			o := &explain.ModelOpinion{Model: m, Score: 0.95, Episodes: 10}
			for _, tp := range e.Sample.Tuples {
				if tp.Op() == "SEND" {
					o.Causes = []explain.Cause{{Kind: "rarity", Reason: model.Reason{Kind: model.ReasonTuple, Tuple: tp}}}
				}
			}
			j = Judged{Episode: e, Opinion: o}
		}
		out = append(out, j)
	}
	if len(out) == 0 {
		t.Fatal("no episode")
	}
	return out
}

func (f *fixture) saveJudged(t *testing.T, js []Judged) []*doc.Finding {
	t.Helper()
	got, err := SaveJudged(t.Context(), f.st, f.ds, js)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func withPath(r forensics.Record, path string) forensics.Record {
	r.ExePath = path
	return r
}

// One finding per program and hour, however often a tick is repeated.
func TestSaveJudged_GroupsAndDedups(t *testing.T) {
	f := newFixture(t)
	first := f.judge(t, f.add(t, send(procA, exeA, t0, "9.9.9.9:443")), "")
	got := f.saveJudged(t, first)
	if len(got) != 1 || got[0].Severity != doc.SeverityLow || got[0].ID == 0 || !slices.Equal(got[0].Sources, []doc.Source{doc.SourceModel}) {
		t.Fatalf("got %+v", got)
	}
	if again := f.saveJudged(t, first); len(again) != 0 {
		t.Fatalf("scored again after a restart: %d more findings", len(again))
	}
	later := f.judge(t, f.add(t, send(procB, exeA, t0+20*mn, "8.8.8.8:443")), "")
	if more := f.saveJudged(t, slices.Concat(later, later)); len(more) != 0 {
		t.Fatalf("the same program raised %d more in the hour", len(more))
	}
	all := f.findings(t)
	if len(all) != 1 || all[0].Repeats != 1 {
		t.Fatalf("%d findings, %d repeats; want 1 and 1", len(all), all[0].Repeats)
	}
	other := f.judge(t, f.add(t, send(procB, exeB, t0+21*mn, "8.8.8.8:443")), "")
	if more := f.saveJudged(t, other); len(more) != 1 {
		t.Errorf("another program raised %d", len(more))
	}
}

// The rule and the model saw the same thing: one finding, with both views of it.
func TestSaveJudged_RuleFindingGetsScores(t *testing.T) {
	f := newFixture(t)
	recs := f.add(t, secretRead(procA, exeA, t0), send(procA, exeA, t0+sec, "1.2.3.4:443"))
	rule := f.run(t, t0, t0+mn)
	if len(rule) != 1 {
		t.Fatalf("%d rule findings", len(rule))
	}
	if got := f.saveJudged(t, f.judge(t, recs, "")); len(got) != 0 {
		t.Fatalf("a second finding for the episode: %+v", got)
	}
	all := f.findings(t)
	if len(all) != 1 || all[0].Severity != rule[0].Severity || all[0].Model == nil || all[0].Score != 0.95 ||
		len(all[0].Reasons) != len(rule[0].Reasons)+1 {
		t.Fatalf("finding = %+v", all[0])
	}
	if again := f.run(t, t0, t0+mn); len(again) != 0 {
		t.Errorf("the rules raised it again: %d", len(again))
	}
}

func TestSaveJudged_UnscoredIsLow(t *testing.T) {
	f := newFixture(t)
	js := f.judge(t, f.add(t, secretRead(procA, exeA, t0)), "it crashed the worker")
	got := f.saveJudged(t, js)
	if len(got) != 1 || got[0].Severity != doc.SeverityLow || detectors(got[0])[0] != doc.DetectorUnscored {
		t.Fatalf("got %+v", got)
	}
	// Broken and unusual are different claims about the program: neither hides the other.
	js = f.judge(t, f.add(t, send(procB, exeA, t0+15*mn, "8.8.8.8:443")), "")
	if more := f.saveJudged(t, js); len(more) != 1 {
		t.Errorf("an unusual episode was grouped into an unscored one")
	}
}

// ignore-exe on a model finding mutes the program behind its strongest reason, not every program
// its reasons name.
func TestSaveJudged_IgnoreExeMutesOne(t *testing.T) {
	f := newFixture(t)
	exec := rec(procB, exeB, forensics.KindLineage, "EXEC", t0+sec)
	exec.Parent = procA
	fork := exec
	fork.Op, fork.Wall, fork.Exe = "FORK", t0+sec/2, exeA
	recs := f.add(t, withPath(rec(procA, exeA, forensics.KindLineage, "EXEC", t0), "/bin/a"), fork, exec,
		send(procB, exeB, t0+2*sec, "9.9.9.9:443"))
	js := f.judge(t, recs, "")
	for _, tp := range js[0].Episode.Sample.Tuples {
		if tp.Op() == "EXEC" {
			js[0].Opinion.Causes = append(js[0].Opinion.Causes,
				explain.Cause{Kind: "rarity", Reason: model.Reason{Kind: model.ReasonTuple, Tuple: tp}})
		}
	}
	js[0].Opinion.Causes = append(js[0].Opinion.Causes, explain.Cause{Kind: "ae", Reason: model.Reason{Kind: model.ReasonFeature}})
	got := f.saveJudged(t, js)
	if len(got) != 1 {
		t.Fatalf("%d findings", len(got))
	}
	if err := f.st.SetVerdict(t.Context(), got[0].ID, doc.VerdictIgnoreExe); err != nil {
		t.Fatal(err)
	}
	late := t0 + 2*60*mn
	if more := f.saveJudged(t, f.judge(t, f.add(t, send(procB, exeB, late, "7.7.7.7:443")), "")); len(more) != 0 {
		t.Errorf("the ignored program raised %d", len(more))
	}
	if more := f.saveJudged(t, f.judge(t, f.add(t, send(procA, exeA, late+30*mn, "7.7.7.7:443")), "")); len(more) != 1 {
		t.Errorf("a program the finding only cites is muted too")
	}
}

// The program does it again: the rule groups it into its finding, which has the model's scores
// already. The model's alert still counts, or `model ls` would show fewer than it raises.
func TestSaveJudged_GroupedRuleHitStillCounts(t *testing.T) {
	f := newFixture(t)
	first := f.add(t, secretRead(procA, exeA, t0), send(procA, exeA, t0+sec, "1.2.3.4:443"))
	f.run(t, t0, t0+mn)
	f.saveJudged(t, f.judge(t, first, ""))
	second := f.add(t, secretRead(procB, exeA, t0+20*mn), send(procB, exeA, t0+20*mn+sec, "5.6.7.8:443"))
	f.run(t, t0+20*mn, t0+21*mn)
	for range 2 {
		if got := f.saveJudged(t, f.judge(t, second, "")); len(got) != 0 {
			t.Fatalf("%d more findings", len(got))
		}
	}
	if n, err := f.st.ModelAlerts(t.Context(), "abcd", time.Unix(0, t0)); err != nil || n != 2 {
		t.Errorf("%d alerts, %v; want 2", n, err)
	}
	if all := f.findings(t); len(all) != 1 || all[0].Repeats != 1 {
		t.Errorf("%d findings, %d repeats; want 1 and 1", len(all), all[0].Repeats)
	}
}

// Two rules fired on one episode, a tick apart: the scores go where they are read first.
func TestSaveJudged_ScoresGoToTheMostSevere(t *testing.T) {
	f := newFixture(t)
	staged := rec(procA, exeA, forensics.KindFile, "WRITE", t0+sec)
	staged.File, staged.Path, staged.Bytes = forensics.InodeKey{Dev: 1, Ino: 5}, "/tmp/stage/id_ed25519", 411
	recs := f.add(t, secretRead(procA, exeA, t0), staged)
	rule := f.run(t, t0, t0+mn)
	recs = append(recs, f.add(t, send(procA, exeA, t0+2*sec, "1.2.3.4:443"))...) // seen by the next tick
	rule = append(rule, f.run(t, t0, t0+2*mn)...)
	if len(rule) != 2 || rule[0].Severity == rule[1].Severity {
		t.Fatalf("fixture: %d rule findings, want two of different severity", len(rule))
	}
	f.saveJudged(t, f.judge(t, recs, ""))
	for _, got := range f.findings(t) {
		if want := got.Severity == doc.SeverityHigh; (got.Model != nil) != want {
			t.Errorf("%s finding: scores %v", got.Severity, got.Model)
		}
	}
}

// causedBy makes the ops' tuples the opinions' causes, in that order.
func causedBy(js []Judged, ops ...string) []Judged {
	for i := range js {
		js[i].Opinion.Causes = nil
		for _, op := range ops {
			for _, tp := range js[i].Episode.Sample.Tuples {
				if tp.Op() == op {
					js[i].Opinion.Causes = append(js[i].Opinion.Causes,
						explain.Cause{Kind: "rarity", Reason: model.Reason{Kind: model.ReasonTuple, Tuple: tp}})
				}
			}
		}
	}
	return js
}

// A launcher's odd exec leads to a denied read: the finding is about who was denied, or it would be
// counted on the launcher's harmless one and muted with it.
func TestSaveJudged_AboutWhoTouchedTheSecret(t *testing.T) {
	f := newFixture(t)
	launch := func(at int64, pid uint32, then ...forensics.Record) []forensics.Record {
		launcher := forensics.ProcKey{BootID: "b1", PID: pid, StartTime: uint64(at)}
		child := forensics.ProcKey{BootID: "b1", PID: pid + 1, StartTime: uint64(at)}
		fork := rec(child, exeA, forensics.KindLineage, "FORK", at+1)
		fork.Parent = launcher
		exec := rec(child, exeB, forensics.KindLineage, "EXEC", at+2)
		exec.Parent = launcher
		recs := []forensics.Record{rec(launcher, exeA, forensics.KindLineage, "EXEC", at), fork, exec}
		for i := range then {
			then[i].Proc, then[i].Wall = child, at+int64(i+1)*sec
		}
		return f.add(t, append(recs, then...)...)
	}
	if got := f.saveJudged(t, causedBy(f.judge(t, launch(t0, 50), ""), "EXEC")); len(got) != 1 || got[0].Severity != doc.SeverityLow {
		t.Fatalf("the launch alone: %+v", got)
	}
	denied := launch(t0+20*mn, 60, deniedVia(procB, exeB, 0, "file_open"))
	got := f.saveJudged(t, causedBy(f.judge(t, denied, ""), "EXEC"))
	if len(got) != 1 || got[0].Severity != doc.SeverityMedium {
		t.Fatalf("the denied read raised %+v: counted on the launcher's finding?", got)
	}
	if err := f.st.SetVerdict(t.Context(), got[0].ID, doc.VerdictIgnoreExe); err != nil {
		t.Fatal(err)
	}
	late := t0 + 3*60*mn
	if more := f.saveJudged(t, causedBy(f.judge(t, launch(late, 70, deniedVia(procB, exeB, 0, "file_open")), ""), "EXEC")); len(more) != 0 {
		t.Error("the ignored program raised another")
	}
	other := f.add(t, deniedVia(procA, exeA, late+20*mn, "file_open"))
	if more := f.saveJudged(t, f.judge(t, other, "")); len(more) != 1 {
		t.Error("the launcher is muted too")
	}
}

// The same program first does something merely odd, then reads a secret: that must not end up as a
// repeat of a low finding.
func TestSaveJudged_MoreSevereIsNotARepeat(t *testing.T) {
	f := newFixture(t)
	odd := func(at int64) []Judged {
		return f.judge(t, f.add(t, send(forensics.ProcKey{BootID: "b1", PID: 80, StartTime: uint64(at)}, exeA, at, "9.9.9.9:443")), "")
	}
	if got := f.saveJudged(t, odd(t0)); len(got) != 1 || got[0].Severity != doc.SeverityLow {
		t.Fatalf("got %+v", got)
	}
	got := f.saveJudged(t, f.judge(t, f.add(t, secretRead(procA, exeA, t0+15*mn)), ""))
	if len(got) != 1 || got[0].Severity != doc.SeverityMedium {
		t.Fatalf("the secret read raised %+v", got)
	}
	if more := f.saveJudged(t, odd(t0+30*mn)); len(more) != 0 {
		t.Error("a less severe one is a finding of its own")
	}
	for _, x := range f.findings(t) {
		if want := map[doc.Severity]int{doc.SeverityMedium: 1}[x.Severity]; x.Repeats != want {
			t.Errorf("%s finding: %d repeats, want %d", x.Severity, x.Repeats, want)
		}
	}
}

// An ignored program that reads the secret first must not cover for another one denied after it in
// the same episode; nor must one that already has a finding.
func TestSaveJudged_OneProgramDoesNotCoverForAnother(t *testing.T) {
	for _, name := range []string{"ignored", "already found"} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			first := f.saveJudged(t, f.judge(t, f.add(t, secretRead(procA, exeA, t0)), ""))
			if len(first) != 1 {
				t.Fatalf("got %+v", first)
			}
			if name == "ignored" {
				if err := f.st.SetVerdict(t.Context(), first[0].ID, doc.VerdictIgnoreExe); err != nil {
					t.Fatal(err)
				}
			}
			both := func(at int64) []forensics.Record {
				parent := forensics.ProcKey{BootID: "b1", PID: 90, StartTime: uint64(at)}
				child := forensics.ProcKey{BootID: "b1", PID: 91, StartTime: uint64(at)}
				fork := rec(child, exeA, forensics.KindLineage, "FORK", at+1)
				fork.Parent = parent
				exec := rec(child, exeB, forensics.KindLineage, "EXEC", at+2)
				exec.Parent = parent
				return f.add(t, rec(parent, exeA, forensics.KindLineage, "EXEC", at), fork, exec,
					secretRead(parent, exeA, at+sec), deniedVia(child, exeB, at+2*sec, "file_open"))
			}
			got := f.saveJudged(t, f.judge(t, both(t0+20*mn), ""))
			if len(got) != 1 {
				t.Fatal("the denied program raised nothing: covered by the first one")
			}
			if err := f.st.SetVerdict(t.Context(), got[0].ID, doc.VerdictIgnoreExe); err != nil {
				t.Fatal(err)
			}
			if more := f.saveJudged(t, f.judge(t, f.add(t, deniedVia(procB, exeB, t0+3*60*mn, "file_open")), "")); len(more) != 0 {
				t.Error("ignoring that finding did not mute the denied program")
			}
		})
	}
}
