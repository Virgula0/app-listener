package analyze

import (
	"context"

	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/store"
)

// episodeFeatures computes f's episode features against the dataset's baseline before it, from
// the records Run would rebuild the episode from (one episode span earlier: carried reads).
func (s *Service) episodeFeatures(ctx context.Context, f *doc.Finding) (*doc.EpisodeFeatures, error) {
	ep := &f.Episode
	recs, err := s.st.Records(ctx, store.Query{Dataset: f.Dataset, From: ep.Start - int64(lookback), To: ep.End})
	if err != nil {
		return nil, err
	}
	var exeCtx features.ExeContext
	if s.exeCtx != nil {
		exeCtx = s.exeCtx()
	}
	// The index is shared with Run, and its counters sort on read: hold its lock throughout.
	a := &shared
	a.mu.Lock()
	defer a.mu.Unlock()
	h, err := a.history(ctx, s.st, f.Dataset)
	if err != nil {
		return nil, err
	}
	in := model.NewBuilder(graph.ResolveProcs(recs), h.idx, exeCtx).Input(ep)
	v := features.Extract(&in)
	out := &doc.EpisodeFeatures{Schema: v.Schema, Hash: features.SchemaHash(),
		Values: make([]doc.FeatureValue, len(v.Values))}
	for i, c := range &features.Schema {
		out.Values[i] = doc.FeatureValue{Name: c.Name, Group: string(c.Group), Raw: v.Raw[i], Value: v.Values[i]}
	}
	return out, nil
}
