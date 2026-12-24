package analyze

import (
	"context"
	"slices"
	"strings"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
	"github.com/Virgula0/app-listener/internal/forensics/store"
)

// maxGrowth is how many times the marked finding's bytes the same behavior may move.
const maxGrowth = 2

// act is one thing a program did, coarse enough to recur: a folder, not a file; a network, not a host.
type act struct {
	exe        forensics.InodeKey
	op, object string
}

// behavior is what an episode did, for comparing it with one the user marked benign.
type behavior struct {
	acts       map[act]bool
	read, sent int64
	// unsized: a secret read of unknown size. unnamed: an act whose program no record names, which
	// could be any, so it matches nothing.
	unsized, unnamed bool
}

func behaviorOf(recs []forensics.Record) *behavior {
	b := &behavior{acts: map[act]bool{}}
	classes := rules.DenialClasses(recs)
	exeOf := map[forensics.ProcKey]forensics.InodeKey{}
	secrets := false
	for i := range recs {
		r := &recs[i]
		typ := graph.EdgeTypeOf(r)
		starter := exeOf[r.Parent]
		if !r.Exe.IsZero() {
			exeOf[r.Proc] = r.Exe
		}
		secrets = secrets || graph.IsSecretRead(r, nil)
		if r.Kind == forensics.KindNet && r.Op == "SEND" && r.Outcome == forensics.OutcomeAllowed {
			b.sent += r.Bytes
		}
		switch {
		case typ == "", typ == graph.EdgeFork, looksOutside(r):
		case typ == graph.EdgeExec: // the starter may predate the episode: the program started is known
			b.acts[act{starter, string(typ), "exe:" + r.Exe.String()}] = true
		default:
			exe := doc.ExeOf(r, recs)
			b.unnamed = b.unnamed || exe.IsZero()
			b.acts[act{exe, opOf(r, typ), objectOf(r, classes[r.ID])}] = true
		}
	}
	read, sized := rules.SecretReadBytes(recs, nil)
	b.read, b.unsized = read, secrets && !sized
	return b
}

// looksOutside: r only looked at a file no protected folder holds (libraries, its own config).
func looksOutside(r *forensics.Record) bool {
	return r.Kind == forensics.KindFile && r.Resource == "" && r.Outcome != forensics.OutcomeDenied &&
		slices.Contains([]string{opOpen, opRead, opStat, opMmap}, r.Op)
}

func opOf(r *forensics.Record, typ graph.EdgeType) string {
	return string(typ) + " " + r.Op + " " + r.Outcome.String()
}

func objectOf(r *forensics.Record, class string) string {
	switch {
	case r.Outcome == forensics.OutcomeDenied:
		return strings.Join([]string{"denied", graph.GateOf(r), r.Resource, r.Hook, r.Reason, class}, "\x00")
	case r.Op == "DNS":
		return "dns:" + strings.ToLower(strings.TrimSuffix(r.Domain, "."))
	case r.Kind == forensics.KindNet:
		return "net:" + model.EndpointPrefix(r.Endpoint)
	case r.Resource != "":
		return "res:" + r.Resource
	case graph.EdgeTypeOf(r) == graph.EdgeUnixConnect:
		return "unix:" + r.Path
	}
	return "outside"
}

// within: b did nothing marked did not, and moved about as much.
func (b *behavior) within(marked *behavior) bool {
	if b.unnamed || b.unsized && !marked.unsized ||
		b.read > maxGrowth*marked.read || b.sent > maxGrowth*marked.sent {
		return false
	}
	for a := range b.acts {
		if !marked.acts[a] {
			return false
		}
	}
	return true
}

// benignFinding is what a finding marked benign vouches for.
type benignFinding struct {
	id   int64
	rank int
	did  *behavior
	// raised is each detector and acting exe behind the finding.
	raised map[groupKey]bool
}

func newBenign(f *doc.Finding) *benignFinding {
	recs := f.TimelineRecords()
	b := &benignFinding{id: f.ID, rank: f.Severity.Rank(), did: behaviorOf(recs), raised: map[groupKey]bool{}}
	for _, r := range f.Reasons {
		if r.Source == doc.SourceRule {
			b.raised[groupKey{r.Detector, doc.ActingExe(r.Evidence, recs)}] = true
		}
	}
	// An unscored episode says nothing about what is normal: no verdict covers the next one.
	if f.Model != nil && f.Model.Detector() == doc.DetectorModel {
		b.raised[groupKey{doc.DetectorModel, f.ModelActor()}] = true
	}
	return b
}

// benignSet is one dataset's findings marked benign. What a finding vouches for never changes, so
// it is computed once, and only when a hit needs it.
type benignSet struct {
	st   store.Store
	ids  []int64
	done map[int64]*benignFinding
}

// benigns is dataset's benign set now, keeping what an earlier run computed.
func (a *analyzer) benigns(ctx context.Context, st store.Store, dataset string) (*benignSet, error) {
	ids, err := st.MarkedFindings(ctx, dataset, doc.VerdictBenign)
	if err != nil {
		return nil, err
	}
	k, cache := keyOf(st, dataset)
	s := &benignSet{st: st, ids: ids, done: map[int64]*benignFinding{}}
	if old := a.benign[k]; cache && old != nil {
		for _, id := range ids {
			if b := old.done[id]; b != nil {
				s.done[id] = b
			}
		}
	}
	if cache {
		a.benign[k] = s
	}
	return s, nil
}

func (s *benignSet) has(id int64) bool { return slices.Contains(s.ids, id) }

func (s *benignSet) get(ctx context.Context, id int64) (*benignFinding, error) {
	if b := s.done[id]; b != nil {
		return b, nil
	}
	f, err := s.st.Finding(ctx, id)
	if err != nil {
		return nil, err
	}
	b := newBenign(f)
	s.done[id] = b
	return b, nil
}

// covering is the finding marked benign that detector's hit of exe, in an episode that did, is one
// more of; 0 when none.
func (s *benignSet) covering(ctx context.Context, detector string, exe forensics.InodeKey, rank int,
	did func() *behavior,
) (int64, error) {
	if exe.IsZero() {
		return 0, nil
	}
	for _, id := range s.ids {
		b, err := s.get(ctx, id)
		if err != nil {
			return 0, err
		}
		if b.raised[groupKey{detector, exe}] && rank <= b.rank && did().within(b.did) {
			return id, nil
		}
	}
	return 0, nil
}
