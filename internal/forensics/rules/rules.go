// Package rules holds the deterministic detectors (doc.SourceRule): they need no training and run
// over one episode's records. A Hit carries the record IDs it rests on; explain words it.
package rules

import (
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
)

// Detector names (Hit.Detector, doc.Reason.Detector).
const (
	DetectorSecretThenNewEndpoint = "secret-read-new-endpoint"
	DetectorBypassClasses         = "bypass-classes-denied"
	DetectorSelfDelete            = "exe-self-delete"
	DetectorStagingWrite          = "staging-write"
)

// Defaults for Options' zero values.
const (
	DefaultNewEndpointWithin = 60 * time.Second
	DefaultMinBypassClasses  = 3
	// A staging write's total is within [min, max] x the secret bytes read: max admits base64.
	DefaultStagingMinRatio = 0.9
	DefaultStagingMaxRatio = 1.4
	// DefaultOpenWorldEndpoints: an exe that contacted this many distinct endpoints in the history
	// is an open-world talker (a browser), whose new endpoints alone say nothing.
	DefaultOpenWorldEndpoints = 32
)

// History answers what an exe did before, over Window: the span a "new" claim relies on.
type History interface {
	Window() doc.Window
	SeenEndpoint(exe forensics.InodeKey, endpoint string) bool
	// Endpoints is how many distinct endpoints exe contacted.
	Endpoints(exe forensics.InodeKey) int
	// ReadResource reports an allowed read of resource by exe.
	ReadResource(exe forensics.InodeKey, resource string) bool
}

// Baseline is History plus the facts the episode features rest on, over the same Window.
type Baseline interface {
	History
	// FirstSeen is exe's first record.
	FirstSeen(exe forensics.InodeKey) (wall int64, ok bool)
	// SeenEndpointAny: any exe contacted endpoint.
	SeenEndpointAny(endpoint string) bool
	SeenDomain(domain string) bool
	// ResourceFiles is how many distinct files of resource were read.
	ResourceFiles(resource string) int
	// Execs counts parent-exe processes exec'ing child, all execs under parent, and parent's
	// distinct children.
	Execs(parent, child forensics.InodeKey) (pair, fromParent, children int)
	// ExecTotals counts every exec with a known parent exe, and the distinct parent exes.
	ExecTotals() (execs, parents int)
	// ReadThenContact counts exe's contacts within DefaultNewEndpointWithin of its process reading
	// resource: those with endpoint, all of them, and the distinct endpoints.
	ReadThenContact(exe forensics.InodeKey, resource, endpoint string) (pair, all, endpoints int)
	// SentLike counts exe's sends to endpoint ("": to any) of about size bytes (sizeBin), and all.
	SentLike(exe forensics.InodeKey, endpoint string, size int64) (like, all int)
}

// Options tune Evaluate. nil History: only the episode's own earlier contacts count as seen, and
// hits carry no window (so no "never seen" claim can be made).
type Options struct {
	History           History
	Classify          graph.ClassifyFunc
	NewEndpointWithin time.Duration
	MinBypassClasses  int
	StagingMinRatio   float64
	StagingMaxRatio   float64
	// OpenWorldEndpoints is the History contact count that makes an exe open-world.
	OpenWorldEndpoints int
}

// Hit is one detector firing on an episode.
type Hit struct {
	Detector string
	Severity doc.Severity
	Tags     []string
	// Evidence is the records it rests on, cause first, in time order.
	Evidence []int64
	// Window is the history a "new endpoint" claim relies on; zero when there is none.
	Window doc.Window
	// Classes are the distinct bypass classes denied (DetectorBypassClasses), sorted.
	Classes []string
	// OpenWorld is the open-world contact exe's History endpoint count (new-endpoint hits; 0 when
	// the exe is not open-world).
	OpenWorld int
}

func (o *Options) defaults() {
	if o.Classify == nil {
		o.Classify = graph.DefaultClassify
	}
	if o.NewEndpointWithin <= 0 {
		o.NewEndpointWithin = DefaultNewEndpointWithin
	}
	if o.MinBypassClasses <= 0 {
		o.MinBypassClasses = DefaultMinBypassClasses
	}
	if o.StagingMinRatio <= 0 {
		o.StagingMinRatio = DefaultStagingMinRatio
	}
	if o.StagingMaxRatio <= 0 {
		o.StagingMaxRatio = DefaultStagingMaxRatio
	}
	if o.OpenWorldEndpoints <= 0 {
		o.OpenWorldEndpoints = DefaultOpenWorldEndpoints
	}
}

// Evaluate runs every detector over ep's records (looked up in recs by ID, process keys resolved
// against all of recs).
func Evaluate(ep *graph.Episode, recs []forensics.Record, opts Options) []Hit {
	return EvaluateEvidence(graph.Select(ep, recs), opts)
}

// EvaluateEvidence is Evaluate over an episode's records already selected (graph.Selector).
func EvaluateEvidence(ev []forensics.Record, opts Options) []Hit {
	opts.defaults()
	var hits []Hit
	hits = append(hits, newEndpoints(ev, &opts)...)
	hits = append(hits, bypassClasses(ev, &opts)...)
	hits = append(hits, selfDelete(ev, &opts)...)
	return append(hits, stagingWrites(ev, &opts)...)
}

// Interval is b's time after a: from KTime when both have it (exact), else wall clocks (not exact:
// readers of different ring buffers stamp them).
func Interval(a, b *forensics.Record) (d time.Duration, exact bool) {
	if a.KTime != 0 && b.KTime != 0 {
		return time.Duration(int64(b.KTime) - int64(a.KTime)), true //nolint:gosec // boottime ns fits int64
	}
	return time.Duration(b.Wall - a.Wall), false
}

// RealKey drops the multicall applet tag (dev bits 32-47): the file's own inode key.
func RealKey(k forensics.InodeKey) forensics.InodeKey {
	k.Dev &^= uint64(0xffff) << 32
	return k
}
