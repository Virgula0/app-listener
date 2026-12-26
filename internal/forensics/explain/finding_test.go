package explain

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/integrity"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/assoc"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
)

func liveEpisodes(t *testing.T, recs []forensics.Record) []model.LiveEpisode {
	t.Helper()
	key, err := integrity.Load(bytes.NewReader(bytes.Repeat([]byte{7}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	l := model.NewLive(model.NewHasher(key), rules.NewHistoryIndex(), t0)
	l.Add(recs)
	eps := l.Ready(nil, recs[len(recs)-1].Wall, true)
	if len(eps) == 0 {
		t.Fatal("no episode")
	}
	return eps
}

// opinion has the episode's own causes: its tuples for rarity, one feature for the autoencoder.
func opinion(e *model.LiveEpisode) *ModelOpinion {
	o := &ModelOpinion{Model: doc.ModelScore{Name: "base", Hash: "abcd", Threshold: 0.99, Scores: []doc.KindScore{
		{Kind: "rarity", Raw: 12, Percentile: 0.997}, {Kind: "ae", Raw: 3, Percentile: 0.992}}},
		Score: 0.997, Window: doc.Window{From: t0 - 7*day, To: t0 - day}, Episodes: 1200}
	for _, tp := range e.Sample.Tuples {
		o.Causes = append(o.Causes, Cause{Kind: "rarity", Reason: model.Reason{Kind: model.ReasonTuple, Tuple: tp}})
	}
	o.Causes = append(o.Causes, Cause{Kind: "ae", Reason: model.Reason{Kind: model.ReasonFeature,
		Feature: features.Index("net_connects"), Seen: 3}})
	return o
}

func TestExplain_ModelFindingStatesWindow(t *testing.T) {
	eps := liveEpisodes(t, stealer(true))
	e := &eps[len(eps)-1]
	f := BuildModel(e, opinion(e), Options{Dataset: "ds1"})
	if f.Dataset != "ds1" || !slices.Equal(f.Sources, []doc.Source{doc.SourceModel}) || f.Score != 0.997 || f.Model == nil ||
		f.Model.Hash != "abcd" || f.Episode.ID != e.Episode.ID || len(f.Timeline) != len(e.Records) || len(f.Lineage) == 0 {
		t.Fatalf("finding = %+v", f)
	}
	for _, r := range f.Reasons {
		if r.Source != doc.SourceModel || r.Window != (doc.Window{From: t0 - 7*day, To: t0 - day}) || len(r.Evidence) == 0 {
			t.Errorf("reason %+v", r)
		}
		if !strings.Contains(r.Text, "1200 training episodes") || !strings.Contains(r.Text, "(6 days)") {
			t.Errorf("%q does not say what it compares with", r.Text)
		}
	}
	last := f.Reasons[len(f.Reasons)-1]
	if last.Detector != "ae" || !strings.HasPrefix(last.Text, "net_connects ") {
		t.Errorf("the feature reason is %+v, want its value in it", last)
	}
	for _, in := range f.Inferences {
		if !strings.HasPrefix(in.Text, InferencePrefix) || in.Unverifiable == "" {
			t.Errorf("inference %+v", in)
		}
	}
	if len(f.Inferences) == 0 {
		t.Error("nothing says that unusual is not malicious")
	}
}

func TestExplain_DeniedNeverDone(t *testing.T) {
	eps := liveEpisodes(t, stealer(true))
	for i := range eps {
		f := BuildModel(&eps[i], opinion(&eps[i]), Options{})
		byID := map[int64]forensics.Record{}
		for _, tl := range f.Timeline {
			byID[tl.Record.ID] = tl.Record
		}
		for _, fact := range f.Facts {
			r := byID[fact.Evidence[0]]
			if r.Outcome == forensics.OutcomeDenied && !strings.Contains(fact.Text, "denied") {
				t.Errorf("%q states a denied operation as done", fact.Text)
			}
		}
		if f.Title == "" {
			t.Error("no title")
		}
	}
}

func TestExplain_ModelSeverity(t *testing.T) {
	quiet := stealer(true)
	for i := range quiet { // the same activity, on nothing protected and nothing denied
		quiet[i].Resource, quiet[i].Outcome = "", forensics.OutcomeAllowed
		if quiet[i].Path != "" {
			quiet[i].Path = "/usr/share/doc/readme"
		}
	}
	worst := func(recs []forensics.Record) doc.Severity {
		out := doc.SeverityLow
		eps := liveEpisodes(t, recs)
		for i := range eps {
			f := BuildModel(&eps[i], opinion(&eps[i]), Options{})
			if f.Severity.Rank() > out.Rank() {
				out = f.Severity
			}
			if f.Severity == doc.SeverityMedium && !slices.ContainsFunc(f.Facts, func(fact doc.Fact) bool {
				return strings.Contains(fact.Text, keyPath)
			}) {
				t.Errorf("medium without the fact that makes it so: %v", factTexts(f))
			}
		}
		return out
	}
	if got := worst(stealer(true)); got != doc.SeverityMedium {
		t.Errorf("a secret read and denials: %s", got)
	}
	if got := worst(quiet); got != doc.SeverityLow {
		t.Errorf("nothing protected: %s", got)
	}
}

func TestExplain_UnscoredSaysWhy(t *testing.T) {
	eps := liveEpisodes(t, stealer(true))
	f := BuildUnscored(&eps[0], &doc.ModelScore{Name: "base", Hash: "abcd", Threshold: 0.99, Unscored: "it crashed the worker"},
		Options{Dataset: "ds1"})
	if f.Severity != doc.SeverityLow || f.Score != 0 || len(f.Reasons) != 1 || f.Reasons[0].Detector != doc.DetectorUnscored ||
		!strings.Contains(f.Reasons[0].Text, "it crashed the worker") || len(f.Facts) == 0 || len(f.Lineage) == 0 || f.Title == "" {
		t.Errorf("finding = %+v", f)
	}
}

func TestExplain_ModelReasonFitsRuleFinding(t *testing.T) {
	eps := liveEpisodes(t, stealer(true))
	e := &eps[len(eps)-1]
	keep := map[int64]bool{e.Records[0].ID: true}
	for _, r := range ModelReasons(e, opinion(e), func(id int64) bool { return keep[id] }) {
		for _, id := range r.Evidence {
			if !keep[id] {
				t.Errorf("%q cites record %d, which the finding does not hold", r.Text, id)
			}
		}
	}
}

func TestAction_ConnectWithoutEndpoint(t *testing.T) {
	r := forensics.Record{Kind: forensics.KindNet, Op: "CONNECT", Outcome: forensics.OutcomeAllowed, Count: 4}
	if got := action(&r); got != "connected to an unrecorded endpoint" {
		t.Errorf("%q", got)
	}
}

func TestExplain_BrokenRule(t *testing.T) {
	eps := liveEpisodes(t, stealer(true))
	e := &eps[len(eps)-1]
	has := e.Sample.Tuples[0]
	has.Count = 0
	missing := model.Tuple{Exe: 77, Edge: has.Edge, Object: 78}
	o := opinion(e)
	plain := BuildModel(e, o, Options{})
	o.Broken = []assoc.Rule{{If: []model.Tuple{has}, Then: missing, Of: 415, Held: 412}}
	o.Names = map[uint64]string{77: "/usr/bin/ssh", 78: "140.82.0.0/24:22"}
	f := BuildModel(e, o, Options{})
	if len(f.Reasons) != len(plain.Reasons)+1 {
		t.Fatalf("%d reasons, %d without the rule", len(f.Reasons), len(plain.Reasons))
	}
	r := f.Reasons[len(f.Reasons)-1]
	name := func(id uint64) string { return e.Sample.Names[id] }
	want := name(has.Exe) + " " + has.Op() + " " + name(has.Object) + ", but no /usr/bin/ssh " + missing.Op() +
		" 140.82.0.0/24:22: they came together in 412 of 415 cases in the model's 1200 training episodes"
	if r.Source != doc.SourceModel || r.Detector != "assoc" || !strings.HasPrefix(r.Text, want) || !strings.Contains(r.Text, "(6 days)") {
		t.Errorf("got  %+v\nwant %q...", r, want)
	}
	if len(r.Evidence) == 0 || !slices.Equal(r.Evidence, slices.Compact(slices.Clone(r.Evidence))) {
		t.Errorf("evidence %v", r.Evidence)
	}
	// It explains the alert, it doesn't change it.
	if f.Severity != plain.Severity || f.Title != plain.Title || f.Score != plain.Score || f.Model.About != plain.Model.About {
		t.Errorf("the rule changed the finding: %q %s, was %q %s", f.Title, f.Severity, plain.Title, plain.Severity)
	}
	// Two conditions; a consequence without a name says nothing.
	last := e.Sample.Tuples[len(e.Sample.Tuples)-1]
	last.Count = 0
	o.Broken[0].If = []model.Tuple{has, last}
	if r := BuildModel(e, o, Options{}).Reasons; !strings.Contains(r[len(r)-1].Text, " and "+name(last.Exe)) {
		t.Errorf("two conditions: %q", r[len(r)-1].Text)
	}
	// Those that can't be told don't take the others' place.
	told := o.Broken[0]
	unknown := told
	unknown.Then.Object = 79
	o.Names[79] = model.UnknownEndpoint
	o.Broken = append(slices.Repeat([]assoc.Rule{unknown}, 3), told, told, told, told)
	if r := BuildModel(e, o, Options{}).Reasons; len(r) != len(plain.Reasons)+3 || strings.Contains(r[len(plain.Reasons)].Text, "?") {
		t.Errorf("%d reasons with rules, first %q", len(r)-len(plain.Reasons), r[len(plain.Reasons)].Text)
	}
	o.Broken = o.Broken[3:4]
	delete(o.Names, 78)
	if r := BuildModel(e, o, Options{}).Reasons; len(r) != len(plain.Reasons) {
		t.Errorf("a nameless rule is stated: %q", r[len(r)-1].Text)
	}
}

// Alone the classifier raises medium at most, and says what the episode resembles and on what grounds.
func TestSupervised_AloneAtMostMedium(t *testing.T) {
	eps := liveEpisodes(t, stealer(true))
	for i := range eps {
		e := &eps[i]
		f := BuildModel(e, &ModelOpinion{Score: 0.999, Window: doc.Window{From: t0 - 7*day, To: t0 - day}, Episodes: 1200,
			Attacks: map[int]string{4: "a secret sent away"}, Causes: []Cause{
				{Kind: "classifier", Reason: model.Reason{Kind: model.ReasonExample, Example: 4}},
				{Kind: "classifier", Reason: model.Reason{Kind: model.ReasonFeature, Feature: features.Index("net_connects")}},
				{Kind: "classifier", Reason: model.Reason{Kind: model.ReasonExample, Example: 99}}}}, Options{})
		if f.Severity.Rank() > doc.SeverityMedium.Rank() {
			t.Errorf("severity %s", f.Severity)
		}
		if len(f.Reasons) != 3 || !strings.HasSuffix(f.Reasons[0].Text, "most like: a secret sent away") ||
			!strings.HasPrefix(f.Reasons[1].Text, "net_connects ") || !strings.HasSuffix(f.Reasons[2].Text, "one it has no name for") {
			t.Fatalf("reasons %+v", f.Reasons)
		}
		for _, r := range f.Reasons {
			if len(r.Evidence) == 0 || strings.Contains(r.Text, "never in") {
				t.Errorf("reason %+v", r)
			}
		}
		if len(f.Inferences) != 1 || !strings.Contains(f.Inferences[0].Text, "resembles") {
			t.Errorf("inferences %+v", f.Inferences)
		}
	}
}
