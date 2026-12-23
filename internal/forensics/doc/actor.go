package doc

import (
	"slices"

	"github.com/Virgula0/app-listener/internal/forensics"
)

// Lead is what the findings list groups on: the detector of f's first rule reason (else the
// model's) and the exe that acted. The exe is zero when no record names it.
func (f *Finding) Lead() (detector string, exe forensics.InodeKey) {
	for i := range f.Reasons {
		if r := &f.Reasons[i]; r.Source == SourceRule {
			return r.Detector, ActingExe(r.Evidence, f.TimelineRecords())
		}
	}
	if f.Model == nil {
		return "", forensics.InodeKey{}
	}
	return f.Model.Detector(), f.ModelActor()
}

// Detector is what a finding only this model raised was raised by.
func (m *ModelScore) Detector() string {
	if m.Unscored != "" {
		return DetectorUnscored
	}
	return DetectorModel
}

// ModelActor is the exe a finding only a model raised is about; zero for a rule's.
func (f *Finding) ModelActor() forensics.InodeKey {
	if f.Model == nil || f.Model.About == 0 {
		return forensics.InodeKey{}
	}
	return ActingExe([]int64{f.Model.About}, f.TimelineRecords())
}

// TimelineRecords is the timeline's records.
func (f *Finding) TimelineRecords() []forensics.Record {
	recs := make([]forensics.Record, len(f.Timeline))
	for i := range f.Timeline {
		recs[i] = f.Timeline[i].Record
	}
	return recs
}

// ActingExe is the exe of the process behind evidence's last record (the actor explain's lineage
// ends at): the record's own exe, else one another record of that process names. Zero if none.
func ActingExe(evidence []int64, recs []forensics.Record) forensics.InodeKey {
	if len(evidence) == 0 {
		return forensics.InodeKey{}
	}
	last := evidence[len(evidence)-1]
	i := slices.IndexFunc(recs, func(r forensics.Record) bool { return r.ID == last })
	if i < 0 {
		return forensics.InodeKey{}
	}
	return ExeOf(&recs[i], recs)
}

// ExeOf is r's exe, else the one another record of its process names.
func ExeOf(r *forensics.Record, recs []forensics.Record) forensics.InodeKey {
	if !r.Exe.IsZero() {
		return r.Exe
	}
	p := r.Proc
	if j := slices.IndexFunc(recs, func(r forensics.Record) bool { return r.Proc == p && !r.Exe.IsZero() }); j >= 0 {
		return recs[j].Exe
	}
	return forensics.InodeKey{}
}
