// Package doc is the single document model every forensics surface renders (TUI, GUI, served
// view, html/csv/json/yaml reports), so no two of them can state different things.
//
// Wording rules (issue #139): a Fact cites the records it states and nothing else; an Inference
// is labeled as one and says what could not be verified; numbers, times and outcomes are copied
// from records; a denied operation is never worded as having succeeded; a "never seen" claim
// states the history window it relies on.
package doc

import (
	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
)

// SchemaVersion is the document's version, written into every json/yaml report.
const SchemaVersion = 1

// Severity orders findings.
type Severity string

const (
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Source is what raised a finding: a deterministic rule now, models from phase 3.
type Source string

const (
	SourceRule  Source = "rule"
	SourceModel Source = "model"
)

// Verdict is the user's mark on a finding.
type Verdict string

const (
	VerdictNone      Verdict = ""
	VerdictBenign    Verdict = "benign"
	VerdictMalicious Verdict = "malicious"
	VerdictIgnoreExe Verdict = "ignore-exe"
)

// Fact is an observed statement. Evidence must be non-empty: the IDs of the records it states.
type Fact struct {
	Text     string            `json:"text"`
	Outcome  forensics.Outcome `json:"outcome"`
	Wall     int64             `json:"wall"`
	Evidence []int64           `json:"evidence"`
}

// Inference is an assessment. Unverifiable says what the data can't show ("payload content: TLS").
type Inference struct {
	Text         string  `json:"text"`
	Unverifiable string  `json:"unverifiable,omitempty"`
	Evidence     []int64 `json:"evidence,omitempty"`
}

// Reason is one "why unusual" line from a rule or model. Window is the history it relies on
// (wall ns span), required for any "never seen" claim.
type Reason struct {
	Source   Source  `json:"source"`
	Detector string  `json:"detector"`
	Text     string  `json:"text"`
	Window   Window  `json:"window,omitzero"`
	Evidence []int64 `json:"evidence,omitempty"`
}

// Window is a wall-clock span (ns).
type Window struct {
	From int64 `json:"from"`
	To   int64 `json:"to"`
}

// TimelineEntry is one record shown in time order on the episode timeline.
type TimelineEntry struct {
	Record forensics.Record `json:"record"`
}

// Finding is the whole document for one finding.
type Finding struct {
	Schema   int      `json:"schema"`
	ID       int64    `json:"id"`
	Dataset  string   `json:"dataset"`
	Severity Severity `json:"severity"`
	// Score is a model percentile in [0,1] (0 for rule-only findings); never shown as a verdict.
	Score   float64  `json:"score"`
	Sources []Source `json:"sources"`
	Tags    []string `json:"tags,omitempty"`
	// Title is a one-line summary built from Facts only.
	Title string `json:"title,omitempty"`

	Episode graph.Episode `json:"episode"`
	// Lineage is the root-to-actor exe chain, display labels in order ("npm", "sh", "node").
	Lineage []string `json:"lineage"`

	Facts      []Fact      `json:"facts"`
	Reasons    []Reason    `json:"reasons"`
	Inferences []Inference `json:"inferences"`
	// SuggestedRule is a daemon.conf proposal for review (applied only via CONFIG CAS), "" if none.
	SuggestedRule string `json:"suggested_rule,omitempty"`

	Graph    graph.Graph     `json:"graph"`
	Timeline []TimelineEntry `json:"timeline"`
	Verdict  Verdict         `json:"verdict,omitempty"`
	// Repeats counts later hits of the same detector and acting exe grouped into this finding
	// (instead of a finding each); LastRepeat is the newest one's episode start (wall ns).
	Repeats    int   `json:"repeats,omitempty"`
	LastRepeat int64 `json:"last_repeat,omitempty"`
	// Features is the episode's feature vector, computed for a report and never stored.
	Features *EpisodeFeatures `json:"features,omitempty"`
}

// EpisodeFeatures is one episode's features (features.Schema order), with the schema they follow.
type EpisodeFeatures struct {
	Schema int            `json:"schema"`
	Hash   string         `json:"hash"`
	Values []FeatureValue `json:"values"`
}

// FeatureValue is one column: its raw value (a count, bytes, ms, a share) and the model's encoding.
type FeatureValue struct {
	Name  string  `json:"name"`
	Group string  `json:"group"`
	Raw   float64 `json:"raw"`
	Value float32 `json:"value"`
}
