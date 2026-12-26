package explain

import (
	"cmp"
	"strconv"
	"strings"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/assoc"
)

// Lineage is the exe labels from ep's root down to the process of the record actor; ev holds at
// least ep's records.
func Lineage(ep *graph.Episode, ev []forensics.Record, actor int64) []string {
	for i := range ev {
		if ev[i].ID == actor {
			return lineage(ev, procLabels(ev), ep.Root, &ev[i])
		}
	}
	return nil
}

// RuleText words a rule that s breaks; names has what the rule expects, which s may not. It is ""
// when neither does, or it is an unknown endpoint: such a rule explains nothing.
func RuleText(r *assoc.Rule, s *model.Sample, names map[uint64]string) string {
	exe := cmp.Or(s.Names[r.Then.Exe], names[r.Then.Exe])
	object := cmp.Or(s.Names[r.Then.Object], names[r.Then.Object])
	if exe == "" || object == "" || object == model.UnknownEndpoint {
		return ""
	}
	conds := make([]string, len(r.If))
	for i := range r.If {
		conds[i] = tupleText(&r.If[i], s)
	}
	return strings.Join(conds, " and ") + ", but no " + exe + " " + r.Then.Op() + " " + object + ": they came together in " +
		strconv.FormatUint(r.Held, 10) + " of " + strconv.FormatUint(r.Of, 10) + " cases"
}

func nameOf(id uint64, s *model.Sample) string { return cmp.Or(s.Names[id], "?") }

func tupleText(t *model.Tuple, s *model.Sample) string {
	return nameOf(t.Exe, s) + " " + t.Op() + " " + nameOf(t.Object, s)
}

func featureText(i int, s *model.Sample) string {
	text := features.Schema[i].Name
	if i < len(s.Vector.Raw) {
		text += " " + strconv.FormatFloat(s.Vector.Raw[i], 'g', 4, 64)
	}
	return text
}

// attackReason words one cause of the classifier's score of s; attacks names what it was shown.
func attackReason(r *model.Reason, s *model.Sample, attacks map[int]string) string {
	switch {
	case r.Kind == model.ReasonExample:
		return "of the attacks the model was shown it looks most like: " + cmp.Or(attacks[r.Example], "one it has no name for")
	case r.Kind == model.ReasonFeature && r.Feature >= 0 && r.Feature < len(features.Schema):
		return featureText(r.Feature, s) + ": makes it look more like an attack than harmless episodes do"
	}
	return "an unknown cause"
}

// ModelReason words one cause of a model's score of s; where names the episodes r.Seen was counted
// in: the caller states its window in it or next to it. A feature's value is stated when s has one.
func ModelReason(r *model.Reason, s *model.Sample, where string) string {
	var what string
	switch {
	case r.Kind == model.ReasonTuple:
		what = tupleText(&r.Tuple, s)
	case r.Kind == model.ReasonTransition:
		what = nameOf(r.Exe, s) + " " + r.From.String() + " then " + r.To.String()
	case r.Kind == model.ReasonFeature && r.Feature >= 0 && r.Feature < len(features.Schema):
		what = featureText(r.Feature, s) + ", as unusual as here"
	default:
		what = "an unknown cause"
	}
	if r.Seen == 0 {
		return what + ": never in " + where
	}
	return what + ": in " + strconv.FormatUint(r.Seen, 10) + " of " + where
}
