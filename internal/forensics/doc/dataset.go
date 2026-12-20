package doc

// DatasetReport is the document for one dataset: what was collected, whether it still verifies,
// and its findings. A finding is summarized; its own report carries the graph and the timeline.
type DatasetReport struct {
	Schema    int              `json:"schema"`
	Dataset   DatasetInfo      `json:"dataset"`
	Segments  []SegmentInfo    `json:"segments"`
	Integrity Integrity        `json:"integrity"`
	Findings  []FindingSummary `json:"findings"`
	// Notes say what the report leaves out (findings cut to a limit or to one response frame).
	Notes []string `json:"notes,omitempty"`
}

// DatasetInfo is a dataset's metadata. Times are wall ns; sizes are bytes on disk.
type DatasetInfo struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Created        int64  `json:"created"`
	RetentionSec   int64  `json:"retention_sec"`
	MaxSize        int64  `json:"max_size"`
	AlertBudget    int    `json:"alert_budget"`
	BaselineMaxSec int64  `json:"baseline_max_sec"`
	Rows           int64  `json:"rows"`
	Size           int64  `json:"size"`
	// Hash is the chain head over the sealed segments.
	Hash string `json:"hash"`
	// Phase is the newest segment's: "baseline" or "detection".
	Phase        string `json:"phase"`
	BaselineSec  int64  `json:"baseline_sec"`
	BaselineSize int64  `json:"baseline_size"`
	Pruned       int    `json:"pruned"`
	// Open is the segment being collected, 0 when none: Integrity does not cover it yet.
	Open int64 `json:"open"`
}

// SegmentInfo is one segment's metadata. Times are wall ns, End 0 while open.
type SegmentInfo struct {
	ID       int64    `json:"id"`
	Phase    string   `json:"phase"`
	Start    int64    `json:"start"`
	End      int64    `json:"end"`
	Rows     int64    `json:"rows"`
	Drops    int64    `json:"drops"`
	Degraded []string `json:"degraded,omitempty"`
	Hash     string   `json:"hash,omitempty"`
	Sealed   bool     `json:"sealed"`
	Pruned   bool     `json:"pruned"`
	FirstID  int64    `json:"first_id"`
	LastID   int64    `json:"last_id"`
}

// Integrity is the store's check at report time over every sealed segment. Problem names the
// first one that fails; it is "" when Verified.
type Integrity struct {
	Verified bool   `json:"verified"`
	Problem  string `json:"problem,omitempty"`
}

// FindingSummary is a finding without its graph, timeline and inferences.
type FindingSummary struct {
	ID       int64    `json:"id"`
	Severity Severity `json:"severity"`
	Score    float64  `json:"score"`
	Sources  []Source `json:"sources"`
	Title    string   `json:"title,omitempty"`
	Episode  string   `json:"episode"`
	Start    int64    `json:"start"`
	End      int64    `json:"end"`
	Lineage  []string `json:"lineage"`
	Facts    []Fact   `json:"facts"`
	Reasons  []Reason `json:"reasons"`
	Verdict  Verdict  `json:"verdict,omitempty"`
	Repeats  int      `json:"repeats,omitempty"`
	// LastRepeat is the newest grouped hit's episode start (wall ns).
	LastRepeat int64 `json:"last_repeat,omitempty"`
}

// Summarize is f's FindingSummary.
func Summarize(f *Finding) FindingSummary {
	return FindingSummary{ID: f.ID, Severity: f.Severity, Score: f.Score, Sources: f.Sources,
		Title: f.Title, Episode: f.Episode.ID, Start: f.Episode.Start, End: f.Episode.End,
		Lineage: f.Lineage, Facts: f.Facts, Reasons: f.Reasons, Verdict: f.Verdict,
		Repeats: f.Repeats, LastRepeat: f.LastRepeat}
}
