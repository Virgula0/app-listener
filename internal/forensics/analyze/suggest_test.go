package analyze

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

const (
	sshDir  = "/home/a/.ssh"
	gnupg   = "/home/a/.gnupg"
	lineA   = "/usr/bin/git"
	aliasA  = "/usr/local/bin/git"
	lineB   = "/usr/bin/ssh"
	vault   = "/home/a/vault"
	inVault = vault + "/keys"
)

func policyOf(sections ...Section) *Policy {
	return &Policy{Sections: func() []Section { return sections }, MinHabit: -1,
		Exe: func(line string) (forensics.InodeKey, bool) {
			k, ok := map[string]forensics.InodeKey{lineA: exeA, aliasA: exeA, lineB: exeB}[line]
			return k, ok
		}}
}

func section(path string, lines ...SectionLine) Section {
	return Section{Path: path, Resources: []string{path}, Lines: lines}
}

func access(op, resource string, wall int64) forensics.Record {
	r := rec(procA, exeA, forensics.KindGuard, op, wall)
	r.Resource, r.Path = resource, resource+"/x"
	return r
}

// suggestFor opens a finding whose reason cites did, after a baseline of habit.
func suggestFor(t *testing.T, p *Policy, v doc.Verdict, habit, did []forensics.Record) *doc.Finding {
	t.Helper()
	b := newBaselineFixture(t)
	b.add(t, append([]forensics.Record{rec(procA, exeA, forensics.KindLineage, "EXEC", t0-day)}, habit...)...)
	b.phase(t, store.PhaseDetection)
	recs := b.add(t, did...)
	f := &doc.Finding{Dataset: b.ds, Severity: doc.SeverityHigh, Sources: []doc.Source{doc.SourceRule},
		Reasons: []doc.Reason{{Source: doc.SourceRule, Detector: "x", Text: "x", Evidence: ids(recs)}}}
	f.Episode.ID, f.Episode.Start = "e", recs[0].Wall
	for i := range recs {
		f.Timeline = append(f.Timeline, doc.TimelineEntry{Record: recs[i]})
	}
	id, err := b.st.SaveFinding(t.Context(), f)
	if err != nil {
		t.Fatal(err)
	}
	b.mark(t, id, v)
	s := NewService(b.st, WithPolicy(p))
	return handle(t, s, &wire.Request{Op: wire.OpFinding, Finding: id}).Finding
}

func TestSuggest_NeverUsedIsRemoved(t *testing.T) {
	p := policyOf(section(sshDir, SectionLine{Path: lineA}, SectionLine{Path: aliasA, Events: []string{"READ"}},
		SectionLine{Path: lineB}), section(gnupg, SectionLine{Path: lineA}, SectionLine{Path: lineB}))
	denied := access("READ", sshDir, t0-3600*sec)
	denied.Outcome = forensics.OutcomeDenied
	f := suggestFor(t, p, "", []forensics.Record{access("READ", gnupg, t0-7200*sec), denied},
		[]forensics.Record{access("READ", sshDir, t0)})
	// Every line reaching the program goes, or it would keep its access through the other.
	want := []doc.RuleEdit{{Section: sshDir, Line: lineA}, {Section: sshDir, Line: aliasA}}
	if !reflect.DeepEqual(f.RuleEdits, want) {
		t.Errorf("edits = %+v, want %+v", f.RuleEdits, want)
	}
	for _, w := range []string{lineA, aliasA, sshDir, "never used", "baseline"} {
		if !strings.Contains(f.SuggestedRule, w) {
			t.Errorf("%q doesn't say %q", f.SuggestedRule, w)
		}
	}
}

func TestSuggest_NewOperationIsLimited(t *testing.T) {
	habit := []forensics.Record{access("OPEN", sshDir, t0-7200*sec), access("READDIR", sshDir, t0-7200*sec),
		access("RENAME", sshDir, t0-7100*sec)}
	did := []forensics.Record{access("READ", sshDir, t0), access("DELETE", sshDir, t0+sec)}
	limited := []string{"OPEN", "READ", "RENAME", "STAT"}
	for name, tt := range map[string]struct {
		line []string
		want []doc.RuleEdit
	}{
		"all events":           {want: []doc.RuleEdit{{Section: sshDir, Line: lineA, Events: limited}}},
		"some events":          {line: []string{"READ", "DELETE"}, want: []doc.RuleEdit{{Section: sshDir, Line: lineA, Events: []string{"OPEN", "READ", "STAT"}}}},
		"already without them": {line: []string{"READ", "RENAME"}},
		// None of its habits is allowed today: limiting would leave no event, which means removing.
		"no habit allowed": {line: []string{"DELETE"}},
	} {
		f := suggestFor(t, policyOf(section(sshDir, SectionLine{Path: lineA, Events: tt.line}, SectionLine{Path: lineB})), "",
			habit, did)
		if !reflect.DeepEqual(f.RuleEdits, tt.want) || (f.SuggestedRule == "") != (tt.want == nil) {
			t.Errorf("%s: %+v (%s), want %+v", name, f.RuleEdits, f.SuggestedRule, tt.want)
		}
		if tt.want != nil && !strings.Contains(f.SuggestedRule, "DELETE") {
			t.Errorf("%s: %q doesn't name the new operation", name, f.SuggestedRule)
		}
	}
}

func TestSuggest_OpenNeedsRead(t *testing.T) {
	f := suggestFor(t, policyOf(section(sshDir, SectionLine{Path: lineA}, SectionLine{Path: lineB})), "",
		[]forensics.Record{access("OPEN", sshDir, t0-7200*sec)}, []forensics.Record{access("DELETE", sshDir, t0)})
	if len(f.RuleEdits) != 1 || !slices.Equal(f.RuleEdits[0].Events, []string{"OPEN", "READ", "STAT"}) {
		t.Errorf("edits = %+v", f.RuleEdits)
	}
}

func TestSuggest_GroupSharesItsLines(t *testing.T) {
	group := Section{Path: vault, Resources: []string{inVault, vault + "/tokens"},
		Lines: []SectionLine{{Path: lineA}, {Path: lineB}}}
	// It used the group's other folder: removing the line would take that away too.
	f := suggestFor(t, policyOf(group), "", []forensics.Record{access("READ", vault+"/tokens", t0-7200*sec)},
		[]forensics.Record{access("READ", inVault, t0)})
	if f.RuleEdits != nil || f.SuggestedRule != "" {
		t.Errorf("proposed %q %+v", f.SuggestedRule, f.RuleEdits)
	}
}

func TestSuggest_HabitualUseHasNone(t *testing.T) {
	read := []forensics.Record{access("READ", sshDir, t0)}
	lines := []SectionLine{{Path: lineA}, {Path: lineB}}
	ssh := policyOf(section(sshDir, lines...))
	short := policyOf(section(sshDir, lines...))
	short.MinHabit = 0
	denied, foreign := access("READ", sshDir, t0), access("READ", sshDir, t0)
	denied.Outcome, foreign.Exe = forensics.OutcomeDenied, exeIdle
	unseen := access("READ", sshDir, t0) // whitelisted, but maybe a file updated since
	unseen.Exe = exeB
	statHabit := []forensics.Record{access("READ", sshDir, t0-7200*sec)}
	for name, tt := range map[string]struct {
		p          *Policy
		v          doc.Verdict
		habit, did []forensics.Record
	}{
		"it did this already":              {p: ssh, habit: []forensics.Record{access("READ", sshDir, t0-7200*sec)}, did: read},
		"what it needs anyway":             {p: ssh, habit: statHabit, did: []forensics.Record{access("STAT", sshDir, t0)}},
		"marked benign":                    {p: ssh, v: doc.VerdictBenign, did: read},
		"ignored program":                  {p: ssh, v: doc.VerdictIgnoreExe, did: read},
		"a baseline under a day":           {p: short, did: read},
		"denied already":                   {p: ssh, did: []forensics.Record{denied}},
		"a program the baseline lacks":     {p: ssh, did: []forensics.Record{foreign}},
		"a program the baseline never saw": {p: ssh, did: []forensics.Record{unseen}},
		"the last program":                 {p: policyOf(section(sshDir, SectionLine{Path: lineA})), did: read},
		"not listed there":                 {p: policyOf(section(sshDir, SectionLine{Path: lineB})), did: read},
		"a line of unknown identity":       {p: policyOf(section(sshDir, SectionLine{Path: "/opt/x"}, SectionLine{Path: lineB})), did: read},
		"no policy":                        {did: read},
		"an operation no line can name":    {p: ssh, habit: []forensics.Record{access("FROB", sshDir, t0-7200*sec)}, did: read},
	} {
		if f := suggestFor(t, tt.p, tt.v, tt.habit, tt.did); f.SuggestedRule != "" || f.RuleEdits != nil {
			t.Errorf("%s: proposed %q %+v", name, f.SuggestedRule, f.RuleEdits)
		}
	}
}

func TestSuggest_ByHand(t *testing.T) {
	sec := section(sshDir, SectionLine{Path: lineA}, SectionLine{Path: lineB})
	sec.ByHand = true
	f := suggestFor(t, policyOf(sec), "", nil, []forensics.Record{access("READ", sshDir, t0)})
	if f.RuleEdits != nil || !strings.Contains(f.SuggestedRule, "by hand") {
		t.Errorf("got %q %+v", f.SuggestedRule, f.RuleEdits)
	}
}

// A proposal is what the running configuration says now, whatever the stored finding holds.
func TestSuggest_NotFromTheStore(t *testing.T) {
	b := newFixture(t)
	f := &doc.Finding{Dataset: b.ds, Severity: doc.SeverityLow, SuggestedRule: "stale",
		RuleEdits: []doc.RuleEdit{{Section: sshDir, Line: lineA}}}
	id, err := b.st.SaveFinding(t.Context(), f)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []*Service{NewService(b.st), NewService(b.st, WithPolicy(policyOf()))} {
		if got := handle(t, s, &wire.Request{Op: wire.OpFinding, Finding: id}).Finding; got.SuggestedRule != "" || got.RuleEdits != nil {
			t.Errorf("proposed %q %+v", got.SuggestedRule, got.RuleEdits)
		}
	}
}

func TestCovered(t *testing.T) {
	at := func(h int) time.Time { return time.Unix(0, t0).Add(time.Duration(h) * time.Hour) }
	segs := []store.Segment{{Start: at(0), End: at(10)}, {Start: at(20), End: at(30)},
		{Start: at(30), End: at(40), Pruned: true}, {Start: at(40), End: at(50), Phase: store.PhaseDetection},
		{Start: at(50)}}
	for _, tt := range []struct{ from, to, want int }{{0, 100, 70}, {5, 25, 10}, {30, 50, 0}, {12, 18, 0}, {55, 60, 5}} {
		if got := covered(segs, at(tt.from).UnixNano(), at(tt.to).UnixNano()); got != time.Duration(tt.want)*time.Hour {
			t.Errorf("covered(%d, %d) = %v, want %dh", tt.from, tt.to, got, tt.want)
		}
	}
}

func TestHabit(t *testing.T) {
	b := newBaselineFixture(t)
	other := access("WRITE", sshDir, t0-day)
	other.Exe = exeB
	failed := access("OPEN", sshDir, t0-day+3*sec)
	failed.Outcome = forensics.OutcomeFailed
	b.add(t, rec(procA, exeA, forensics.KindLineage, "EXEC", t0-day), access("READ", sshDir, t0-day+sec),
		access("DELETE", gnupg, t0-day+2*sec), failed, access("RENAME", sshDir, t0+sec), other)
	b.phase(t, store.PhaseDetection)
	b.add(t, access("MKDIR", sshDir, t0-5*sec))
	got, err := b.st.Habit(t.Context(), store.HabitQuery{Dataset: b.ds, Exe: exeA, Resources: []string{sshDir}, Before: t0})
	if err != nil || got.First != t0-day || !slices.Equal(got.Ops, []string{"OPEN", "READ"}) {
		t.Errorf("habit = %+v, %v", got, err)
	}
	got, err = b.st.Habit(t.Context(), store.HabitQuery{Dataset: b.ds, Exe: keyIno, Resources: []string{sshDir}, Before: t0})
	if err != nil || got.First != 0 || got.Ops != nil {
		t.Errorf("unknown program: %+v, %v", got, err)
	}
}
