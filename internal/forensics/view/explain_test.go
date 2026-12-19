package view

import (
	"slices"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics"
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
