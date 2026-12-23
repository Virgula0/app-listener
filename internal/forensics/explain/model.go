package explain

import (
	"cmp"
	"strconv"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/model"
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

// ModelReason words one cause of a model's score of s; where names the episodes r.Seen was counted
// in: the caller states its window in it or next to it. A feature's value is stated when s has one.
func ModelReason(r *model.Reason, s *model.Sample, where string) string {
	name := func(id uint64) string { return cmp.Or(s.Names[id], "?") }
	var what string
	switch {
	case r.Kind == model.ReasonTuple:
		what = name(r.Tuple.Exe) + " " + r.Tuple.Op() + " " + name(r.Tuple.Object)
	case r.Kind == model.ReasonTransition:
		what = name(r.Exe) + " " + r.From.String() + " then " + r.To.String()
	case r.Kind == model.ReasonFeature && r.Feature >= 0 && r.Feature < len(features.Schema):
		what = features.Schema[r.Feature].Name
		if r.Feature < len(s.Vector.Raw) {
			what += " " + strconv.FormatFloat(s.Vector.Raw[r.Feature], 'g', 4, 64)
		}
		what += ", as unusual as here"
	default:
		what = "an unknown cause"
	}
	if r.Seen == 0 {
		return what + ": never in " + where
	}
	return what + ": in " + strconv.FormatUint(r.Seen, 10) + " of " + where
}
