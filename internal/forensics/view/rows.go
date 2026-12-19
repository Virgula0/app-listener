package view

import (
	"cmp"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
)

// TimeLayout formats event times (local, millisecond).
const TimeLayout = "15:04:05.000"

// EventRow is one raw event as timeline and drill-down columns, all display text. Bytes is "-"
// when the size was not reported: never "0 B".
type EventRow struct {
	ID          int64
	Wall        int64
	Time        string
	Proc        string
	Kind        string
	Op          string
	Object      string
	Bytes       string
	Outcome     forensics.Outcome
	OutcomeText string
	Detail      string
}

// EventRowOf formats one record.
func EventRowOf(r *forensics.Record) EventRow {
	label := r.Comm
	if r.ExePath != "" {
		label = path.Base(r.ExePath)
	}
	bytes := "-"
	if r.Bytes > 0 {
		bytes = strconv.FormatInt(r.Bytes, 10) + " B"
	}
	var detail []string
	if r.Hook != "" {
		detail = append(detail, "hook "+r.Hook)
	}
	if r.Reason != "" {
		detail = append(detail, "reason "+r.Reason)
	}
	if r.Count > 1 {
		detail = append(detail, strconv.FormatUint(uint64(r.Count), 10)+" events")
	}
	return EventRow{ID: r.ID, Wall: r.Wall, Time: time.Unix(0, r.Wall).Local().Format(TimeLayout),
		Proc: strings.TrimSpace("pid " + strconv.FormatUint(uint64(r.Proc.PID), 10) + " " + label),
		Kind: r.Kind.String(), Op: r.Op, Object: object(r), Bytes: bytes, Outcome: r.Outcome,
		OutcomeText: r.Outcome.Label(), Detail: strings.Join(detail, ", ")}
}

func object(r *forensics.Record) string {
	switch {
	case r.Path != "" && r.Dest != "":
		return r.Path + " -> " + r.Dest
	case r.Path != "":
		return r.Path
	case r.Endpoint != "":
		return r.Endpoint + "/" + proto(r.Proto)
	case r.Domain != "":
		return r.Domain
	case !r.File.IsZero():
		return "inode " + r.File.String()
	}
	return ""
}

func proto(p uint32) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	}
	return strconv.FormatUint(uint64(p), 10)
}

// Timeline is the episode's events in time order.
func Timeline(f *doc.Finding) []EventRow {
	out := make([]EventRow, len(f.Timeline))
	for i := range f.Timeline {
		out[i] = EventRowOf(&f.Timeline[i].Record)
	}
	slices.SortFunc(out, func(a, b EventRow) int { return cmp.Or(cmp.Compare(a.Wall, b.Wall), cmp.Compare(a.ID, b.ID)) })
	return out
}
