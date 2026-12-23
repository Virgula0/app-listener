package analyze

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/episode"
	"github.com/Virgula0/app-listener/internal/forensics/explain"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/store"
)

// Judged is an episode the loaded model put above its threshold (Opinion) or could not score
// (Unscored).
type Judged struct {
	Episode  *model.LiveEpisode
	Opinion  *explain.ModelOpinion
	Unscored *doc.ModelScore
}

// ModelStore is what SaveJudged needs of the store.
type ModelStore interface {
	store.Store
	store.ScoringStore
}

// SaveJudged saves each episode's finding and returns the new ones. An episode a rule raised a
// finding for gets the model's scores there instead; one of a program that raised one within
// groupWindow is saved as its repeat; one judged before is skipped.
func SaveJudged(ctx context.Context, st ModelStore, dataset string, js []Judged) ([]*doc.Finding, error) {
	if len(js) == 0 {
		return nil, nil
	}
	shared.mu.Lock()
	defer shared.mu.Unlock()
	js = slices.SortedStableFunc(slices.Values(js), func(a, b Judged) int {
		return cmp.Compare(a.Episode.Episode.Start, b.Episode.Episode.Start)
	})
	past, err := loadModelPast(ctx, st, dataset, js[0].Episode.Episode.Start)
	if err != nil {
		return nil, err
	}
	var out []*doc.Finding
	for i := range js {
		f, err := past.save(ctx, st, dataset, &js[i])
		if err != nil {
			return out, err
		}
		if f != nil {
			out = append(out, f)
		}
	}
	return out, nil
}

// modelPast is what earlier runs, of the rules and of the model, left that this one must respect.
type modelPast struct {
	judged  map[string]bool // episode ids
	groups  groups
	ignored map[forensics.InodeKey]bool
	// byRule is the finding whose rule rests on a record: the hit's last evidence, what happened.
	byRule map[int64]*doc.Finding
}

func loadModelPast(ctx context.Context, st store.Store, dataset string, start int64) (*modelPast, error) {
	since := start - int64(groupWindow) - 2*int64(episode.DefaultMaxWindow)
	fs, err := st.Findings(ctx, store.FindingFilter{Dataset: dataset, Since: time.Unix(0, since)})
	if err != nil {
		return nil, err
	}
	reps, err := st.Repeats(ctx, dataset, since)
	if err != nil {
		return nil, err
	}
	p := &modelPast{judged: map[string]bool{}, groups: groups{}, byRule: map[int64]*doc.Finding{}}
	if p.ignored, err = ignoredExes(ctx, st, dataset); err != nil {
		return nil, err
	}
	byID := map[int64]*doc.Finding{}
	for _, f := range slices.Backward(fs) { // oldest first, see loadPast
		byID[f.ID] = f
		p.note(f)
	}
	for i := range reps {
		r := &reps[i]
		switch f := byID[r.Finding]; {
		case r.Detector == doc.DetectorModel || r.Detector == doc.DetectorUnscored:
			p.judged[r.Episode] = true
		case f != nil && len(r.Evidence) > 0:
			p.byRule[r.Evidence[len(r.Evidence)-1]] = f
		}
	}
	return p, nil
}

func (p *modelPast) note(f *doc.Finding) {
	for i := range f.Reasons {
		if r := &f.Reasons[i]; r.Source == doc.SourceRule && len(r.Evidence) > 0 {
			p.byRule[r.Evidence[len(r.Evidence)-1]] = f
		}
	}
	if f.Model == nil {
		return
	}
	p.judged[f.Episode.ID] = true
	k := groupKey{modelDetector(f.Model), modelActor(f)}
	cur, ok := p.groups[k]
	if !k.exe.IsZero() && (!ok || f.Episode.Start >= cur.start+int64(groupWindow) || f.Severity.Rank() > cur.rank) {
		p.groups[k] = group{finding: f.ID, start: f.Episode.Start, rank: f.Severity.Rank()}
	}
}

// covering is the finding exe's episode at start, of severity rank, is one more of.
func (p *modelPast) covering(detector string, exe forensics.InodeKey, start int64, rank int) (group, bool) {
	g, ok := p.groups[groupKey{detector, exe}]
	// Either side of the group's start: a long episode is judged after shorter ones that began later.
	// Never into a less severe finding: a secret read would read as one more of something harmless.
	return g, ok && !exe.IsZero() && rank <= g.rank && max(start-g.start, g.start-start) < int64(groupWindow)
}

func (p *modelPast) save(ctx context.Context, st ModelStore, dataset string, j *Judged) (*doc.Finding, error) {
	ep := &j.Episode.Episode
	if p.judged[ep.ID] {
		return nil, nil
	}
	p.judged[ep.ID] = true
	if f := p.ruleFinding(j.Episode); f != nil {
		return nil, p.attach(ctx, st, f, j)
	}
	detector, rank := doc.DetectorModel, doc.SeverityMedium.Rank() // a decisive record's
	if j.Opinion == nil {
		detector, rank = doc.DetectorUnscored, doc.SeverityLow.Rank()
	}
	opts := explain.Options{Dataset: dataset, Known: func(r *forensics.Record) bool {
		exe := exeOf(r, j.Episode.Records)
		_, found := p.covering(detector, exe, ep.Start, rank)
		return found || p.ignored[exe]
	}}
	var f doc.Finding
	if j.Opinion != nil {
		f = explain.BuildModel(j.Episode, j.Opinion, opts)
	} else {
		f = explain.BuildUnscored(j.Episode, j.Unscored, opts)
	}
	actor := modelActor(&f)
	if p.ignored[actor] {
		return nil, nil
	}
	if g, ok := p.covering(detector, actor, ep.Start, f.Severity.Rank()); ok {
		return nil, st.SaveRepeat(ctx, &store.Repeat{Finding: g.finding, Episode: ep.ID, Detector: detector,
			Wall: ep.Start, Evidence: f.Reasons[0].Evidence})
	}
	if _, err := st.SaveFinding(ctx, &f); err != nil {
		return nil, err
	}
	p.note(&f)
	return &f, nil
}

// ruleFinding is the most severe finding a rule raised for something that happened in e (nil: none).
func (p *modelPast) ruleFinding(e *model.LiveEpisode) *doc.Finding {
	var top *doc.Finding
	for i := range e.Records {
		r := &e.Records[i]
		f := p.byRule[r.ID]
		if f != nil && r.Wall >= e.Episode.Start && (top == nil || f.Severity.Rank() > top.Severity.Rank()) {
			top = f
		}
	}
	return top
}

func (p *modelPast) attach(ctx context.Context, st ModelStore, f *doc.Finding, j *Judged) error {
	if f.Model != nil { // the rule grouped this episode into it: count the model's alert too
		if j.Opinion == nil || f.Model.Hash != j.Opinion.Model.Hash {
			return nil
		}
		ep := &j.Episode.Episode
		return st.SaveRepeat(ctx, &store.Repeat{Finding: f.ID, Episode: ep.ID, Detector: doc.DetectorModel,
			Wall: ep.Start, Evidence: []int64{episode.Opening(ep)}})
	}
	held := map[int64]bool{}
	for i := range f.Timeline {
		held[f.Timeline[i].Record.ID] = true
	}
	holds := func(id int64) bool { return held[id] }
	if j.Opinion == nil {
		f.Model = j.Unscored
		return st.AttachModel(ctx, f.ID, f.Model, 0, []doc.Reason{explain.UnscoredReason(j.Episode, f.Model, holds)})
	}
	f.Model = &j.Opinion.Model
	return st.AttachModel(ctx, f.ID, f.Model, j.Opinion.Score, explain.ModelReasons(j.Episode, j.Opinion, holds))
}

func modelDetector(m *doc.ModelScore) string {
	if m.Unscored != "" {
		return doc.DetectorUnscored
	}
	return doc.DetectorModel
}

// modelActor is the exe a finding only a model raised is about; zero for a rule's.
func modelActor(f *doc.Finding) forensics.InodeKey {
	if f.Model == nil || f.Model.About == 0 {
		return forensics.InodeKey{}
	}
	return actingExe([]int64{f.Model.About}, timelineRecords(f))
}

func timelineRecords(f *doc.Finding) []forensics.Record {
	recs := make([]forensics.Record, len(f.Timeline))
	for i := range f.Timeline {
		recs[i] = f.Timeline[i].Record
	}
	return recs
}
