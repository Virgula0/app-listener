package view

import (
	"cmp"
	"slices"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
)

// Explain panel block titles, in display order.
const (
	BlockFacts      = "Observed (facts)"
	BlockReasons    = "Why unusual"
	BlockModel      = "Why unusual (model)"
	BlockInferences = "Assessment (inference)"
	BlockRule       = "Suggested rule"
)

// Line is one explain line; Evidence are the record ids it rests on (follow to drill down).
type Line struct {
	Text     string
	Outcome  forensics.Outcome
	Wall     int64
	Evidence []int64
}

// Block is a titled group of lines.
type Block struct {
	Title string
	Lines []Line
}

// Explain is the finding's facts, reasons, inferences and rule proposal; empty blocks are left out.
func Explain(f *doc.Finding) []Block {
	facts := make([]Line, 0, len(f.Facts))
	why := make([]Line, 0, len(f.Reasons))
	var byModel []Line
	if f.Model != nil {
		byModel = []Line{{Text: f.Model.String()}}
	}
	inf := make([]Line, 0, len(f.Inferences))
	var rule []Line
	for _, x := range f.Facts {
		facts = append(facts, Line{Text: x.Text, Outcome: x.Outcome, Wall: x.Wall, Evidence: x.Evidence})
	}
	for _, r := range f.Reasons {
		text := r.Text
		if r.Window != (doc.Window{}) {
			text += " (history " + day(r.Window.From) + " to " + day(r.Window.To) + ")"
		}
		if line := (Line{Text: text, Evidence: r.Evidence}); r.Source == doc.SourceModel {
			byModel = append(byModel, line)
		} else {
			why = append(why, line)
		}
	}
	for _, x := range f.Inferences {
		text := x.Text
		if x.Unverifiable != "" {
			text += " (not verifiable: " + x.Unverifiable + ")"
		}
		inf = append(inf, Line{Text: text, Evidence: x.Evidence})
	}
	if f.SuggestedRule != "" {
		rule = []Line{{Text: f.SuggestedRule + " (a proposal: review it; it applies only through edit-protected config)"}}
	}
	var out []Block
	for _, b := range []Block{{BlockFacts, facts}, {BlockReasons, why}, {BlockModel, byModel},
		{BlockInferences, inf}, {BlockRule, rule}} {
		if len(b.Lines) > 0 {
			out = append(out, b)
		}
	}
	return out
}

// VerdictNote says what marking a finding v does to later ones; "" when nothing.
func VerdictNote(v doc.Verdict) string {
	switch v {
	case doc.VerdictBenign:
		return "the same behavior is counted on this finding from now on; anything more is raised"
	case doc.VerdictIgnoreExe:
		return "nothing this program does is raised from now on"
	}
	return ""
}

func day(wall int64) string { return time.Unix(0, wall).Local().Format(time.DateOnly) }

// Evidence is the records with ids found in f's timeline, in time order, and the ids it lacks
// (load those with Session.Records).
func Evidence(f *doc.Finding, ids []int64) (found []forensics.Record, missing []int64) {
	byID := make(map[int64]*forensics.Record, len(f.Timeline))
	for i := range f.Timeline {
		byID[f.Timeline[i].Record.ID] = &f.Timeline[i].Record
	}
	for _, id := range ids {
		if r := byID[id]; r != nil {
			found = append(found, *r)
		} else {
			missing = append(missing, id)
		}
	}
	slices.SortFunc(found, func(a, b forensics.Record) int {
		return cmp.Or(cmp.Compare(a.Wall, b.Wall), cmp.Compare(a.ID, b.ID))
	})
	return found, missing
}
