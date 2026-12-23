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
