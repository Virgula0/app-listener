package analyze

import (
	"context"
	"errors"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/report"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

// defaultDatasetFindings caps a dataset report's findings, newest first.
const defaultDatasetFindings = 1000

// datasetReport renders a dataset's metadata, segments, integrity check and findings, cut to
// fit one frame (the report then says so). Verify holds the store's one connection while it
// runs, so the collector's appends wait meanwhile.
func (s *Service) datasetReport(ctx context.Context, req *wire.Request, format report.Format) (*wire.Response, error) {
	integ := doc.Integrity{Verified: true}
	switch err := s.st.Verify(ctx, req.Dataset); {
	case errors.Is(err, store.ErrIntegrity):
		integ = doc.Integrity{Problem: err.Error()}
	case err != nil:
		return nil, err
	}
	d, err := s.st.Dataset(ctx, req.Dataset)
	if err != nil {
		return nil, err
	}
	segs, err := s.st.Segments(ctx, req.Dataset)
	if err != nil {
		return nil, err
	}
	resp := &wire.Response{}
	lim := limit(req, defaultDatasetFindings, resp)
	fs, err := s.st.Findings(ctx, store.FindingFilter{Dataset: req.Dataset, Limit: lim + 1})
	if err != nil {
		return nil, err
	}
	if len(fs) > lim {
		fs = fs[:lim]
		resp.Notes = append(resp.Notes, moreNote(lim, "findings"))
	}
	sums := make([]doc.FindingSummary, len(fs))
	for i, f := range fs {
		sums[i] = doc.Summarize(f)
	}
	r := &doc.DatasetReport{Dataset: datasetInfo(&d), Segments: segmentInfos(segs), Integrity: integ}
	notes := append([]string(nil), resp.Notes...)
	var rerr error
	set := func(k int) {
		r.Findings, r.Notes = sums[:k], notes
		if k < len(sums) {
			r.Notes = append(append([]string(nil), notes...), fitNote(k, "findings"))
		}
		resp.Report, rerr = report.RenderDataset(r, format)
	}
	set(len(sums))
	if rerr != nil {
		return nil, refuse("%v", rerr)
	}
	if err := s.fit(resp, len(sums), "findings", set); err != nil {
		return nil, err
	}
	if rerr != nil {
		return nil, refuse("%v", rerr)
	}
	return resp, nil
}

func datasetInfo(d *store.Dataset) doc.DatasetInfo {
	return doc.DatasetInfo{ID: d.ID, Name: d.Config.Name, Created: wallNS(d.Created),
		RetentionSec: d.Config.RetentionSec, MaxSize: d.Config.MaxSize, AlertBudget: d.Config.AlertBudget,
		BaselineMaxSec: d.Config.BaselineMaxSec, Rows: d.Rows, Size: d.Size, Hash: d.Hash,
		Phase: d.Phase.String(), BaselineSec: d.BaselineSec, BaselineSize: d.BaselineSize,
		Pruned: d.Pruned, Open: d.Open}
}

func segmentInfos(segs []store.Segment) []doc.SegmentInfo {
	out := make([]doc.SegmentInfo, len(segs))
	for i := range segs {
		g := &segs[i]
		out[i] = doc.SegmentInfo{ID: g.ID, Phase: g.Phase.String(), Start: wallNS(g.Start), End: wallNS(g.End),
			Rows: g.Rows, Drops: g.Drops, Degraded: g.Degraded, Hash: g.Hash, Sealed: g.Sealed,
			Pruned: g.Pruned, FirstID: g.FirstID, LastID: g.LastID}
	}
	return out
}

func wallNS(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixNano()
}
