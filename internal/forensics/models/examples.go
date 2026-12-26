package models

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/attacks"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/classifier"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

const (
	// ownGroups is the first Label.Group of the user's malicious findings; the scripts are before it.
	ownGroups = 32
	// benignGroup is the Label.Group of the benign ones, which no reason names.
	benignGroup = 1 << 20
	// maxOwn findings of each verdict are learned, the newest.
	maxOwn = 500
	// maxLearnedBad episodes are named in the note on them.
	maxLearnedBad = 5
)

// uses: the classifier learns from source.
func (r *run) uses(source string) bool {
	switch r.req.Attacks {
	case "", wire.AttacksBoth:
		return r.params.Classify
	}
	return r.params.Classify && r.req.Attacks == source
}

// verdicts are the findings the user marked malicious or benign, whatever dataset they are in.
func (r *run) verdicts(ctx context.Context) ([]*doc.Finding, error) {
	sets, err := r.st.Datasets(ctx)
	if err != nil {
		return nil, err
	}
	var out []*doc.Finding
	for _, v := range []doc.Verdict{doc.VerdictMalicious, doc.VerdictBenign} {
		var ids []int64
		for i := range sets {
			of, err := r.st.MarkedFindings(ctx, sets[i].ID, v)
			if err != nil {
				return nil, err
			}
			ids = append(ids, of...)
		}
		slices.Sort(ids)
		slices.Reverse(ids)
		for _, id := range ids[:min(len(ids), maxOwn)] {
			f, err := r.st.Finding(ctx, id)
			if errors.Is(err, store.ErrNotFound) {
				continue // its dataset was just removed
			}
			if err != nil {
				return nil, err
			}
			if f.Verdict == v { // not changed since
				out = append(out, f)
			}
		}
	}
	return out, nil
}

// observer looks at each episode learned as normal: does one of own's malicious findings lie in it, and
// which attacks can be made from it.
func (r *run) observer(own []*doc.Finding, send func(*model.Sample) error) func(*features.Input) error {
	bad := map[int64]bool{}
	for _, f := range own {
		if f.Verdict == doc.VerdictMalicious && f.Dataset == r.snap.Dataset {
			for _, id := range f.Episode.Records {
				bad[id] = true
			}
		}
	}
	var maker *attacks.Maker
	if r.uses(wire.AttacksScripted) {
		r.attacks = map[int]string{}
		for g, name := range attacks.Names() {
			r.attacks[g] = name
		}
		maker = attacks.New(r.params.Warm, r.params.Split, r.params.Seed, func(s *model.Sample) error {
			if s.Label.Malicious {
				r.examples.Scripted++
			} else {
				r.examples.Harmless++
			}
			return send(s)
		})
	}
	return func(in *features.Input) error {
		if len(r.learnedBad) < maxLearnedBad && slices.ContainsFunc(in.Episode.Records, func(id int64) bool { return bad[id] }) {
			r.learnedBad = append(r.learnedBad, in.Episode.ID)
		}
		if maker == nil {
			return nil
		}
		return maker.Offer(in)
	}
}

// sendVerdicts sends own's episodes, judged against the baseline as the live scoring judges them.
func (r *run) sendVerdicts(own []*doc.Finding, hist *rules.HistoryIndex, exes features.ExeContext, send func(*model.Sample) error) error {
	window := r.window()
	for _, f := range own {
		recs := make([]forensics.Record, len(f.Timeline))
		for i := range f.Timeline {
			recs[i] = f.Timeline[i].Record
		}
		in := model.NewBuilder(graph.ResolveProcs(recs), hist, exes).Input(&f.Episode)
		if len(in.Records) == 0 {
			continue
		}
		if f.Dataset != r.snap.Dataset || f.Episode.Start < window.From || f.Episode.Start > window.To {
			in.Baseline = nil
			if b := hist.Before(math.MaxInt64); b != nil { // an older finding, too, is about what is unusual now
				in.Baseline = b
			}
		}
		if err := send(&model.Sample{Vector: features.Extract(&in), Label: r.verdictLabel(f)}); err != nil {
			return err
		}
	}
	return nil
}

func (r *run) verdictLabel(f *doc.Finding) *model.Label {
	if f.Verdict != doc.VerdictMalicious {
		r.examples.Benign++
		return &model.Label{Own: true, Group: benignGroup}
	}
	g := ownGroups + r.examples.Malicious%(classifier.MaxGroups-ownGroups)
	r.examples.Malicious++
	if r.attacks == nil {
		r.attacks = map[int]string{}
	}
	if r.attacks[g] == "" {
		r.attacks[g] = fmt.Sprintf("finding %d, which you marked malicious", f.ID)
	}
	return &model.Label{Malicious: true, Own: true, Group: g}
}
