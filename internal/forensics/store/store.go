// Package store is forensics.db: datasets made of segments of Records, sealed by a hash chain and
// an HMAC whose key is HKDF-derived from fscrypt.key (never the raw key). A sealed segment is
// never rewritten; resume appends a new one.
package store

import (
	"context"
	"errors"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
)

// SchemaVersion is the migration level Open brings the database to.
const SchemaVersion = 1

var (
	ErrNotFound = errors.New("forensics: not found")
	// ErrSealed: an append or rewrite aimed at a sealed segment.
	ErrSealed = errors.New("forensics: segment is sealed")
	// ErrIntegrity: a segment's hash chain or HMAC does not verify.
	ErrIntegrity = errors.New("forensics: integrity check failed")
	// ErrActive: an operation needing no open segment found one (or the reverse).
	ErrActive = errors.New("forensics: a segment is already open")
)

// DatasetConfig is fixed at dataset creation.
type DatasetConfig struct {
	Name string `json:"name"`
	// RetentionSec is whole seconds (json/v2 has no Duration encoding).
	RetentionSec int64 `json:"retention_sec"`
	MaxSize      int64 `json:"max_size"`
	AlertBudget  int   `json:"alert_budget"`
}

// Dataset is ls's metadata row: no path or event content.
type Dataset struct {
	ID       string        `json:"id"`
	Config   DatasetConfig `json:"config"`
	Created  time.Time     `json:"created"`
	Segments int           `json:"segments"`
	Rows     int64         `json:"rows"`
	Size     int64         `json:"size"`
	// Hash is the chain over sealed segments (git-style): the snapshot hash `model train` takes.
	Hash string `json:"hash"`
	// Open is the id of the segment being collected, 0 when none.
	Open int64 `json:"open,omitempty"`
	// Pruned counts segments removed by retention or the size cap.
	Pruned int `json:"pruned,omitempty"`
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
	Limit    int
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
	Limit    int
}

// Store is the forensics database. Implementations are safe for concurrent use.
type Store interface {
	Close() error

	CreateDataset(ctx context.Context, cfg DatasetConfig) (Dataset, error)
	Datasets(ctx context.Context) ([]Dataset, error)
	Dataset(ctx context.Context, id string) (Dataset, error)
	RemoveDataset(ctx context.Context, id string) error

	// OpenSegment starts a segment on dataset (start and resume); ErrActive if one is open.
	OpenSegment(ctx context.Context, dataset string) (Segment, error)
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

	SaveFinding(ctx context.Context, f *doc.Finding) (int64, error)
	Finding(ctx context.Context, id int64) (*doc.Finding, error)
	Findings(ctx context.Context, filter FindingFilter) ([]*doc.Finding, error)
	SetVerdict(ctx context.Context, finding int64, v doc.Verdict) error
}
