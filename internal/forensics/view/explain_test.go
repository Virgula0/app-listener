package view

import (
	"slices"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
)

func TestExplain_BlocksKeepEvidenceAndLabels(t *testing.T) {
	f := stealerFinding()
	f.SuggestedRule = "deny resource ssh for node (259:1838)"
	blocks := Explain(f)
	titles := make([]string, len(blocks))
	for i, b := range blocks {
		titles[i] = b.Title
	}
	if !slices.Equal(titles, []string{BlockFacts, BlockReasons, BlockInferences, BlockRule}) {
		t.Fatalf("blocks %v", titles)
	}
	facts := blocks[0].Lines
	if len(facts) != 2 || !slices.Equal(facts[0].Evidence, []int64{6}) || facts[1].Outcome != forensics.OutcomeDenied {
		t.Fatalf("facts %+v", facts)
	}
	why := blocks[1].Lines[0]
	if !strings.Contains(why.Text, "never contacted") || !strings.Contains(why.Text, "history ") ||
		!slices.Equal(why.Evidence, []int64{6, 8}) {
		t.Fatalf("reason line %+v: want its text, its history window and evidence", why)
	}
	inf := blocks[2].Lines[0]
	if !strings.HasPrefix(inf.Text, "Inference: ") || !strings.Contains(inf.Text, "not verifiable: payload content (TLS)") {
		t.Fatalf("inference line %q", inf.Text)
	}
	if rule := blocks[3].Lines[0]; !strings.Contains(rule.Text, "review") || len(rule.Evidence) != 0 {
		t.Fatalf("rule line %+v: a proposal for review, citing nothing", rule)
	}

	f.SuggestedRule, f.Inferences = "", nil
	if got := Explain(f); len(got) != 2 {
		t.Fatalf("empty blocks kept: %d", len(got))
	}
}

func TestEvidence_LocalThenMissing(t *testing.T) {
	f := stealerFinding()
	found, missing := Evidence(f, []int64{8, 6, 999})
	if len(found) != 2 || found[0].ID != 6 || found[1].ID != 8 || !slices.Equal(missing, []int64{999}) {
		t.Fatalf("found %v missing %v", found, missing)
	}
}

// A model's reasons stand apart from the rules', under the model and its scores.
func TestExplain_ModelBlock(t *testing.T) {
	f := &doc.Finding{Score: 0.997, Sources: []doc.Source{doc.SourceRule, doc.SourceModel},
		Model: &doc.ModelScore{Name: "base", Hash: "abcdef0123456789", Threshold: 0.99, Scores: []doc.KindScore{
			{Kind: "rarity", Raw: 12, Percentile: 0.997}, {Kind: "ae", Raw: 3, Percentile: 0.5}}},
		Reasons: []doc.Reason{{Source: doc.SourceRule, Text: "a rule"}, {Source: doc.SourceModel, Text: "a model", Evidence: []int64{4}}}}
	blocks := Explain(f)
	if len(blocks) != 2 || blocks[0].Title != BlockReasons || len(blocks[0].Lines) != 1 || blocks[1].Title != BlockModel {
		t.Fatalf("blocks = %+v", blocks)
	}
	got := blocks[1].Lines
	if want := "model base (abcdef012345): rarity p99.7, ae p50, threshold p99"; len(got) != 2 || got[0].Text != want {
		t.Errorf("lines = %+v, want %q first", got, want)
	}
	if got[1].Text != "a model" || !slices.Equal(got[1].Evidence, []int64{4}) {
		t.Errorf("reason = %+v", got[1])
	}
	f.Model = &doc.ModelScore{Name: "base", Hash: "ab", Unscored: "it crashed"}
	if got := Explain(f)[1].Lines[0].Text; got != "model base (ab): not scored" {
		t.Errorf("unscored: %q", got)
	}
}
