// Package doc is the single document model every forensics surface renders (TUI, GUI, served
// view, html/csv/json/yaml reports), so no two of them can state different things.
//
// Wording rules (issue #139): a Fact cites the records it states and nothing else; an Inference
// is labeled as one and says what could not be verified; numbers, times and outcomes are copied
// from records; a denied operation is never worded as having succeeded; a "never seen" claim
// states the history window it relies on.
package doc

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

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

// Rank orders severities from 1 (low); 0 when s is not one.
func (s Severity) Rank() int {
	return slices.Index([]Severity{SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical}, s) + 1
}

// Source is what raised a finding, or added its reasons to it.
type Source string

const (
	SourceRule  Source = "rule"
	SourceModel Source = "model"
)

// Detectors of model findings.
const (
	// DetectorModel: a model's score of the episode is above its threshold.
	DetectorModel = "model"
	// DetectorUnscored: the model could not score the episode.
	DetectorUnscored = "model-unscored"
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
	// SuggestedRule is a daemon.conf proposal for review, "" if none; RuleEdits is it as edits (none:
	// to make by hand), applied only via CONFIG CAS. Computed for a response, never stored.
	SuggestedRule string     `json:"suggested_rule,omitempty"`
	RuleEdits     []RuleEdit `json:"rule_edits,omitempty"`

	Graph    graph.Graph     `json:"graph"`
	Timeline []TimelineEntry `json:"timeline"`
	Verdict  Verdict         `json:"verdict,omitempty"`
	// Repeats counts later hits of the same detector and acting exe grouped into this finding
	// (instead of a finding each); LastRepeat is the newest one's episode start (wall ns).
	Repeats    int   `json:"repeats,omitempty"`
	LastRepeat int64 `json:"last_repeat,omitempty"`
	// Features is the episode's feature vector, computed for a report and never stored.
	Features *EpisodeFeatures `json:"features,omitempty"`
	// Model is the model that judged the episode; nil when none did.
	Model *ModelScore `json:"model,omitempty"`
}

// RuleEdit takes access away from one whitelist line of a [watch] section: the events left to it,
// none removes the line.
type RuleEdit struct {
	Section string   `json:"section"`
	Line    string   `json:"line"`
	Events  []string `json:"events,omitempty"`
}

// ModelScore is one stored model's judgment of an episode. The finding's Score is the highest of
// its percentiles, among the episodes the model was calibrated on.
type ModelScore struct {
	Name      string      `json:"name"`
	Hash      string      `json:"hash"`
	Threshold float64     `json:"threshold"`
	Scores    []KindScore `json:"scores,omitempty"`
	// Unscored is why there are no scores.
	Unscored string `json:"unscored,omitempty"`
	// About is the record whose program a finding of the model alone is about; 0 on a rule's.
	About int64 `json:"about,omitempty"`
}

// String is one line: the model, its scores and its threshold.
func (m *ModelScore) String() string {
	s := fmt.Sprintf("model %s (%.12s): ", m.Name, m.Hash)
	if m.Unscored != "" {
		return s + "not scored"
	}
	parts := make([]string, 0, len(m.Scores)+1)
	for i := range m.Scores {
		parts = append(parts, m.Scores[i].Kind+" "+PercentileText(m.Scores[i].Percentile))
	}
	return s + strings.Join(append(parts, "threshold "+PercentileText(m.Threshold)), ", ")
}

// PercentileText shows x (0..1) as "p99.7", cut rather than rounded: only 1 is p100.
func PercentileText(x float64) string {
	return "p" + strconv.FormatFloat(cut(x, 1e6)/1e4, 'f', -1, 64)
}

// PercentileShort is PercentileText with exactly one decimal.
func PercentileShort(x float64) string {
	return "p" + strconv.FormatFloat(cut(x, 1e3)/10, 'f', 1, 64)
}

// cut is x*scale without its fraction, below scale unless x is 1. The slack keeps
// 0.29*100 = 28.999999999999996 at 29.
func cut(x, scale float64) float64 {
	n := math.Floor(x*scale + 1e-6)
	if x < 1 {
		return min(n, scale-1)
	}
	return n
}

// KindScore is one kind of model's raw score, on its own scale, and percentile.
type KindScore struct {
	Kind       string  `json:"kind"`
	Raw        float64 `json:"raw"`
	Percentile float64 `json:"percentile"`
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
