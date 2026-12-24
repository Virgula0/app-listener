// Package store is forensics.db: datasets made of segments of Records, sealed by a hash chain and
// an HMAC whose key is HKDF-derived from fscrypt.key (never the raw key). A sealed segment is
// never rewritten; resume appends a new one.
package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
)

// SchemaVersion is the migration level Open brings the database to.
const SchemaVersion = 7

var (
	ErrNotFound = errors.New("forensics: not found")
	// ErrSealed: an append or rewrite aimed at a sealed segment.
	ErrSealed = errors.New("forensics: segment is sealed")
	// ErrIntegrity: a segment's hash chain or HMAC does not verify.
	ErrIntegrity = errors.New("forensics: integrity check failed")
	// ErrActive: an operation needing no open segment found one (or the reverse).
	ErrActive = errors.New("forensics: a segment is already open")
	// ErrLoaded: the model scoring needs what the operation would remove.
	ErrLoaded = errors.New("unload it first (forensics model unload)")
)

// Phase is what a segment's records are for: the baseline (what normal looks like, assumed clean)
// or detection (judged against the baseline).
type Phase uint8

const (
	PhaseBaseline Phase = iota
	PhaseDetection
)

func (p Phase) String() string {
	switch p {
	case PhaseBaseline:
		return "baseline"
	case PhaseDetection:
		return "detection"
	}
	return "unknown"
}

func (p Phase) MarshalText() ([]byte, error) { return []byte(p.String()), nil }

func (p *Phase) UnmarshalText(b []byte) error {
	switch string(b) {
	case "baseline":
		*p = PhaseBaseline
	case "detection":
		*p = PhaseDetection
	default:
		return fmt.Errorf("unknown phase %q", b)
	}
	return nil
}

// DatasetConfig is fixed at dataset creation.
type DatasetConfig struct {
	Name string `json:"name"`
	// RetentionSec is whole seconds (json/v2 has no Duration encoding).
	RetentionSec int64 `json:"retention_sec"`
	MaxSize      int64 `json:"max_size"`
	AlertBudget  int   `json:"alert_budget"`
	// BaselineMaxSec caps the baseline's total time (0 = forensics.DefaultBaselineMax).
	BaselineMaxSec int64 `json:"baseline_max_sec"`
}

// Dataset is ls's metadata row: no path or event content.
type Dataset struct {
	ID       string        `json:"id"`
	Config   DatasetConfig `json:"config"`
	Created  time.Time     `json:"created"`
	Segments int           `json:"segments"`
	Rows     int64         `json:"rows"`
	// Size and BaselineSize are bytes on disk: the dataset's share of the file (see diskScale).
	Size int64 `json:"size"`
	// Hash is the chain over sealed segments (git-style): the snapshot hash `model train` takes.
	Hash string `json:"hash"`
	// Open is the id of the segment being collected, 0 when none.
	Open int64 `json:"open,omitempty"`
	// Pruned counts segments removed by retention or the size cap.
	Pruned int `json:"pruned,omitempty"`
	// Phase is the newest segment's (what resume continues); baseline before any segment.
	Phase Phase `json:"phase"`
	// BaselineSec and BaselineSize total the baseline segments (the open one up to now).
	BaselineSec  int64 `json:"baseline_sec"`
	BaselineSize int64 `json:"baseline_size"`
}

// Segment is one collection run between start/resume and stop.
type Segment struct {
	ID      int64     `json:"id"`
	Dataset string    `json:"dataset"`
	Start   time.Time `json:"start"`
	End     time.Time `json:"end,omitzero"`
	Rows    int64     `json:"rows"`
	// Drops counts events lost before storage (ring-buffer or tap overflow): shown, never silent.
	Drops int64 `json:"drops"`
	// Degraded lists probes that would not attach; collection went on without them.
	Degraded []string `json:"degraded,omitempty"`
	// Hash (sha256 of the rows chained to the previous segment's) and MAC are set when sealed.
	Hash   string `json:"hash,omitempty"`
	MAC    string `json:"mac,omitempty"`
	Sealed bool   `json:"sealed"`
	Phase  Phase  `json:"phase"`
	// Pruned: retention or the size cap removed its rows; the sealed metadata stays in the chain.
	Pruned bool `json:"pruned,omitempty"`
	// FirstID and LastID bound its record ids (0 when it has none): one segment is open
	// store-wide, so no other segment's record falls between them.
	FirstID int64 `json:"first_id,omitempty"`
	LastID  int64 `json:"last_id,omitempty"`
}

// Repeat is one hit grouped into an earlier finding instead of raising its own.
type Repeat struct {
	Finding  int64
	Episode  string
	Detector string
	// Wall is the repeat's episode start (ns).
	Wall     int64
	Evidence []int64
}

// Query selects records. Zero fields don't filter.
type Query struct {
	Dataset  string
	Kind     forensics.Kind
	PID      uint32
	Resource string
	From     int64 // wall ns
	To       int64
	Exe      forensics.InodeKey
	File     forensics.InodeKey
	Proc     *forensics.ProcKey
	Endpoint string
	Domain   string
	Outcome  forensics.Outcome
	IDs      []int64
	// Phase keeps only records of segments in that phase; AfterID only ids above it.
	Phase   *Phase
	AfterID int64
	Limit   int
}

// HabitQuery asks what Exe did in Dataset's baseline before a wall time (ns).
type HabitQuery struct {
	Dataset   string
	Exe       forensics.InodeKey
	Resources []string
	Before    int64
}

// Habit is the answer: when any activity of the program was first recorded (wall ns, 0 never), and
// the distinct ops it was not denied on the resources, sorted.
type Habit struct {
	First int64
	Ops   []string
}

// FindingFilter selects findings for `findings ls`.
type FindingFilter struct {
	Dataset string
	// Episode is a graph.Episode ID.
	Episode  string
	Since    time.Time
	Severity doc.Severity
	Source   doc.Source
	Exe      forensics.InodeKey
	Resource string
	Verdict  *doc.Verdict
	Group    *GroupKey
	// ByScore lists the highest model score first, then the newest. Before continues a list after that
	// finding, in the same order; ErrNotFound when it is gone.
	ByScore bool
	Before  int64
	Limit   int
	// Summary leaves out the graph, the timeline and the episode's record and process ids, which make
	// up nearly all of a finding.
	Summary bool
}

// Tally counts the findings a filter selects, by severity, and names their datasets.
type Tally struct {
	Total      int                  `json:"total"`
	Severities map[doc.Severity]int `json:"severities,omitempty"`
	Datasets   []string             `json:"datasets,omitempty"`
}

// GroupKey is a findings group: what raised them and the exe that acted (doc.Finding.Lead).
type GroupKey struct {
	Detector string             `json:"detector"`
	Exe      forensics.InodeKey `json:"exe,omitzero"`
}

// FindingGroup is the findings of one GroupKey. One whose exe is unknown is a group of its own:
// nothing says it repeats another.
type FindingGroup struct {
	Key GroupKey `json:"key"`
	// IDs are the group's findings, oldest id first; Similar the later hits counted on them.
	IDs      []int64 `json:"ids"`
	Similar  int     `json:"similar,omitempty"`
	Unmarked int     `json:"unmarked,omitempty"`
	// Severity and Score are the highest, Last the newest finding's or repeat's start (wall ns).
	Severity doc.Severity `json:"severity"`
	Score    float64      `json:"score,omitempty"`
	Last     int64        `json:"last"`
	// Newest is a summary.
	Newest *doc.Finding `json:"newest"`
}

// Store is the forensics database. Implementations are safe for concurrent use.
type Store interface {
	Close() error

	// CreateDataset refuses an empty name and one in use (ErrExists).
	CreateDataset(ctx context.Context, cfg DatasetConfig) (Dataset, error)
	// ResolveDataset is the id of the dataset with ref as id or name. Every other method takes ids.
	ResolveDataset(ctx context.Context, ref string) (string, error)
	Datasets(ctx context.Context) ([]Dataset, error)
	Dataset(ctx context.Context, id string) (Dataset, error)
	// RemoveDataset deletes the dataset with everything recorded in it. An open segment refuses
	// (ErrActive) unless dropOpen: the collector's word that nothing writes to it (a killed
	// daemon's leftover, never sealed). ErrLoaded while the loaded model was fitted on it.
	RemoveDataset(ctx context.Context, id string, dropOpen bool) error
	// ActiveDataset returns the dataset collecting before exit ("" when none or explicitly stopped).
	ActiveDataset(ctx context.Context) (string, error)
	// SetActiveDataset marks dataset to resume automatically on restart, or clears it when "".
	SetActiveDataset(ctx context.Context, dataset string) error

	// OpenSegment starts a segment of phase on dataset; ErrActive if one is open.
	OpenSegment(ctx context.Context, dataset string, phase Phase) (Segment, error)
	// Append stores recs in the open segment, assigning each Record.ID.
	Append(ctx context.Context, segment int64, recs []forensics.Record) error
	// NoteDrops and NoteDegraded record collection loss on the open segment.
	NoteDrops(ctx context.Context, segment int64, n int64) error
	NoteDegraded(ctx context.Context, segment int64, probe string) error
	// Seal closes the segment: hash chain + HMAC; it can't be appended to afterwards.
	Seal(ctx context.Context, segment int64) (Segment, error)
	Segments(ctx context.Context, dataset string) ([]Segment, error)
	// Verify rechecks every sealed segment of dataset; ErrIntegrity names the first bad one.
	Verify(ctx context.Context, dataset string) error
	// Prune applies the dataset's retention and size cap to sealed segments.
	Prune(ctx context.Context, dataset string, now time.Time) (removed int, err error)

	Records(ctx context.Context, q Query) ([]forensics.Record, error)
	// Habit is what a program did in a dataset's baseline before a time.
	Habit(ctx context.Context, q HabitQuery) (Habit, error)
	// Volume groups dataset's rows (what fills it), at most top groups per list.
	Volume(ctx context.Context, dataset string, top int) (Volume, error)

	SaveFinding(ctx context.Context, f *doc.Finding) (int64, error)
	Finding(ctx context.Context, id int64) (*doc.Finding, error)
	Findings(ctx context.Context, filter FindingFilter) ([]*doc.Finding, error)
	// TallyFindings counts what filter selects; its order, Before and Limit don't apply.
	TallyFindings(ctx context.Context, filter FindingFilter) (Tally, error)
	// FindingGroups groups what filter selects, most severe then largest first, at most limit of the
	// total groups.
	FindingGroups(ctx context.Context, filter FindingFilter, limit int) (groups []FindingGroup, total int, err error)
	SetVerdict(ctx context.Context, finding int64, v doc.Verdict) error
	// MarkedFindings is the ids of dataset's findings marked v, newest first.
	MarkedFindings(ctx context.Context, dataset string, v doc.Verdict) ([]int64, error)
	// SaveRepeat groups a hit into its finding (once per episode and detector).
	SaveRepeat(ctx context.Context, r *Repeat) error
	// Repeats lists dataset's repeats from wall ns since on, oldest first.
	Repeats(ctx context.Context, dataset string, since int64) ([]Repeat, error)
}
