package features

import (
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
)

type exeResource struct {
	exe      forensics.InodeKey
	resource string
}

// guardedOps maps an allowed op on a resource file to its counter.
var guardedOps = map[string]int{
	"WRITE": guardedWrites, "RENAME": guardedRenames, "DELETE": guardedUnlinks, "MMAP": guardedMmaps,
	"STAT": statCount, string(graph.EdgeReaddir): statCount,
}

func (e *episodeView) files(raw []float64) {
	resources := map[string]bool{}
	files := map[forensics.InodeKey]bool{}
	secret := map[forensics.InodeKey]bool{}
	perResource := map[string]map[forensics.InodeKey]bool{}
	pairs := map[exeResource]bool{}
	var first, last int64
	var anyRead bool
	for i := range e.recs {
		r := &e.recs[i]
		if r.Kind == forensics.KindLineage || r.Resource == "" || graph.GateOf(r) != "" {
			continue
		}
		resources[r.Resource] = true
		if !r.File.IsZero() {
			files[rules.RealKey(r.File)] = true
		}
		if col, ok := guardedOps[r.Op]; ok && r.Outcome == forensics.OutcomeAllowed {
			raw[col] += weight(r)
		}
		if !graph.IsSecretRead(r, e.in.Classify) {
			continue
		}
		f := rules.RealKey(r.File)
		secret[f] = true
		if perResource[r.Resource] == nil {
			perResource[r.Resource] = map[forensics.InodeKey]bool{}
		}
		perResource[r.Resource][f] = true
		pairs[exeResource{e.exe(r.Proc), r.Resource}] = true
		if !anyRead {
			first, anyRead = r.Wall, true
		}
		last = r.Wall
	}
	raw[resourcesTouched] = float64(len(resources))
	raw[guardedFiles] = float64(len(files))
	raw[secretFilesRead] = float64(len(secret))
	if bytes, known := rules.SecretReadBytes(e.recs, e.in.Classify); known {
		raw[hasSecretBytes], raw[secretBytesRead] = 1, float64(bytes)
		span := max(time.Duration(last-first), time.Second)
		raw[secretReadRate] = float64(bytes) / span.Seconds()
	}
	e.baselineFiles(raw, perResource, pairs)
}

// baselineFiles: the largest share of a resource's baseline files the episode read (bulk
// scraping), and the (exe, resource) reads the baseline never saw.
func (e *episodeView) baselineFiles(raw []float64, perResource map[string]map[forensics.InodeKey]bool,
	pairs map[exeResource]bool,
) {
	b := e.in.Baseline
	if b == nil {
		return
	}
	for res, read := range perResource {
		if n := b.ResourceFiles(res); n > 0 {
			raw[hasBulkFraction] = 1
			raw[bulkFraction] = max(raw[bulkFraction], float64(len(read))/float64(n))
		}
	}
	for p := range pairs {
		if !p.exe.IsZero() && !b.ReadResource(p.exe, p.resource) {
			raw[newExeResourcePairs]++
		}
	}
}
