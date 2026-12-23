// Package explain turns rule hits on an episode into a doc.Finding, under doc's wording rules:
// facts cite their records and copy numbers from them, a denied operation is worded as denied, an
// interval is exact only between two kernel (KTime) stamps, a "never seen" claim states its window,
// and inferences carry InferencePrefix and what can't be verified.
package explain

import (
	"cmp"
	"path"
	"slices"
	"strconv"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
)

// InferencePrefix starts every inference line.
const InferencePrefix = "Inference: "

// Options name the finding and how files are classed (nil = graph.DefaultClassify).
type Options struct {
	FindingID int64
	Dataset   string
	Classify  graph.ClassifyFunc
	// Known is whether the program of r is ignored or already has a finding: a model's finding is
	// about another one if it can be. Nil: none is.
	Known func(r *forensics.Record) bool
}

// Build is the finding for hits on ep; recs must hold ep's records (and may hold more, for
// process-key resolution).
func Build(ep *graph.Episode, recs []forensics.Record, hits []rules.Hit, opts Options) doc.Finding {
	return BuildEvidence(ep, graph.Select(ep, recs), hits, opts)
}

// BuildEvidence is Build over ep's records already selected (graph.Selector).
func BuildEvidence(ep *graph.Episode, ev []forensics.Record, hits []rules.Hit, opts Options) doc.Finding {
	if opts.Classify == nil {
		opts.Classify = graph.DefaultClassify
	}
	f, byID := newFinding(ep, ev, &opts)
	if len(hits) > 0 {
		f.Sources = []doc.Source{doc.SourceRule}
	}
	for i := range hits {
		h := &hits[i]
		if h.Severity.Rank() > f.Severity.Rank() {
			f.Severity = h.Severity
		}
		for _, tag := range h.Tags {
			if !slices.Contains(f.Tags, tag) {
				f.Tags = append(f.Tags, tag)
			}
		}
		f.Reasons = append(f.Reasons, reason(h, byID, &opts))
		f.Inferences = addInference(f.Inferences, h)
	}
	slices.Sort(f.Tags)
	f.Facts = facts(hits, byID)
	labels := procLabels(ev)
	if len(hits) > 0 {
		f.Lineage = lineage(ev, labels, ep.Root, byID[hits[0].Evidence[len(hits[0].Evidence)-1]])
	}
	f.Title = title(hits, byID, labels)
	return f
}

// newFinding is ep's finding without what raised it.
func newFinding(ep *graph.Episode, ev []forensics.Record, opts *Options,
) (f doc.Finding, byID map[int64]*forensics.Record) {
	byID = make(map[int64]*forensics.Record, len(ev))
	for i := range ev {
		byID[ev[i].ID] = &ev[i]
	}
	f = doc.Finding{Schema: doc.SchemaVersion, ID: opts.FindingID, Dataset: opts.Dataset, Episode: *ep,
		Graph: *graph.Build(ev, opts.Classify)}
	for i := range ev {
		f.Timeline = append(f.Timeline, doc.TimelineEntry{Record: ev[i]})
	}
	return f, byID
}

// title is the actor and the most severe hit's first and last evidence, each worded exactly as
// its fact is (so a denied operation still reads "attempted ...: denied"). A first one of another
// process names that process: the actor didn't do it.
func title(hits []rules.Hit, byID map[int64]*forensics.Record, labels map[forensics.ProcKey]string) string {
	var top *rules.Hit
	for i := range hits {
		if h := &hits[i]; len(h.Evidence) > 0 && (top == nil || h.Severity.Rank() > top.Severity.Rank()) {
			top = h
		}
	}
	if top == nil {
		return ""
	}
	var first, last *forensics.Record
	for _, id := range []int64{top.Evidence[0], top.Evidence[len(top.Evidence)-1]} {
		if r := byID[id]; r != nil {
			first, last = cmp.Or(first, r), r
		}
	}
	if last == nil {
		return ""
	}
	name := func(r *forensics.Record) string {
		return cmp.Or(labels[r.Proc], "pid "+strconv.FormatUint(uint64(r.Proc.PID), 10))
	}
	did, before := observed(last), observed(first)
	switch {
	case first.Proc != last.Proc:
		did += ", after " + name(first) + " " + before
	case before != did:
		did = before + ", then " + did
	}
	return name(last) + ": " + did
}

// facts: one line per evidence record, in time order; a new-endpoint hit's contact line also
// states the interval since the read and cites both.
func facts(hits []rules.Hit, byID map[int64]*forensics.Record) []doc.Fact {
	lines := map[int64]doc.Fact{}
	for i := range hits {
		h := &hits[i]
		for _, id := range h.Evidence {
			if r := byID[id]; r != nil {
				if _, ok := lines[id]; !ok {
					lines[id] = doc.Fact{Text: describe(r), Outcome: r.Outcome, Wall: r.Wall, Evidence: []int64{id}}
				}
			}
		}
	}
	for i := range hits {
		h := &hits[i]
		if h.Detector != rules.DetectorSecretThenNewEndpoint || len(h.Evidence) != 2 {
			continue
		}
		read, contact := byID[h.Evidence[0]], byID[h.Evidence[1]]
		if read == nil || contact == nil {
			continue
		}
		fact := lines[contact.ID]
		fact.Text += ", " + interval(read, contact) + " after the read of " + object(read)
		fact.Evidence = []int64{read.ID, contact.ID}
		lines[contact.ID] = fact
	}
	out := make([]doc.Fact, 0, len(lines))
	for _, fact := range lines {
		out = append(out, fact)
	}
	slices.SortFunc(out, func(a, b doc.Fact) int {
		return cmp.Or(cmp.Compare(a.Wall, b.Wall), cmp.Compare(a.Evidence[len(a.Evidence)-1], b.Evidence[len(b.Evidence)-1]))
	})
	return out
}

func interval(a, b *forensics.Record) string {
	d, exact := rules.Interval(a, b)
	if exact {
		return d.String()
	}
	return "about " + d.Round(time.Millisecond).String()
}

// lineage is the exe labels from the episode root down to actor's process (display only).
func lineage(ev []forensics.Record, label map[forensics.ProcKey]string, root forensics.ProcKey,
	actor *forensics.Record,
) []string {
	if actor == nil {
		return nil
	}
	parent := map[forensics.ProcKey]forensics.ProcKey{}
	for i := range ev {
		if r := &ev[i]; r.Op == "FORK" && r.Parent.PID != 0 {
			parent[r.Proc] = r.Parent
		}
	}
	var chain []string
	seen := map[forensics.ProcKey]bool{}
	for p, ok := actor.Proc, true; ok && !seen[p]; p, ok = parent[p] {
		seen[p] = true
		chain = append(chain, cmp.Or(label[p], "pid "+strconv.FormatUint(uint64(p.PID), 10)))
		if p == root {
			break
		}
	}
	slices.Reverse(chain)
	return chain
}

// procLabels names each process by its exe: an EXEC's path, else any record's, else a comm. Comm
// is per thread ("DNS Resolver #1"), so it is the last resort.
func procLabels(ev []forensics.Record) map[forensics.ProcKey]string {
	label, rank := map[forensics.ProcKey]string{}, map[forensics.ProcKey]int{}
	for i := range ev {
		r := &ev[i]
		l, k := r.Comm, 1
		if r.ExePath != "" {
			l, k = path.Base(r.ExePath), 2
			if r.Op == "EXEC" {
				k = 3
			}
		}
		if l != "" && (k > rank[r.Proc] || k == 3) {
			label[r.Proc], rank[r.Proc] = l, k
		}
	}
	return label
}
