// Package wire is the forensics leg of the daemon control socket. It runs only after AUTH
// succeeded (forensics data discloses protected paths), as phase 2 of a connection:
//
//	client -> FORENSICS <n>\n<n bytes: JSON Request>
//	server -> [PROGRESS <k>\n<k bytes: JSON forensics.Progress>]... (only if Request.Progress)
//	server -> OK <m>\n<m bytes: JSON Response> | ERR <reason>\n
//	... more FORENSICS frames on the same connection ...
//	client -> END\n
//
// Frames above MaxFrame are refused before reading the body.
package wire

import (
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/store"
)

// Verb opens a forensics frame on the control socket.
const Verb = "FORENSICS"

// MaxFrame bounds one request or response body.
const MaxFrame = 32 << 20

// Ops.
const (
	OpDatasetStart  = "dataset_start"
	OpDatasetStop   = "dataset_stop"
	OpDatasetResume = "dataset_resume"
	OpDatasetLs     = "dataset_ls"
	OpDatasetRm     = "dataset_rm"
	// OpDatasetStats groups a dataset's rows by op, exe and resource (what fills it).
	OpDatasetStats = "dataset_stats"
	// OpDatasetBaselineStop ends the collecting dataset's baseline (detection follows, still
	// collecting); OpDatasetBaselineRestart goes back to the baseline.
	OpDatasetBaselineStop    = "dataset_baseline_stop"
	OpDatasetBaselineRestart = "dataset_baseline_restart"
	OpFindingsLs             = "findings_ls"
	OpFinding                = "finding"
	// OpPivot returns every record and the graph around one node across the dataset.
	OpPivot   = "pivot"
	OpRecords = "records"
	OpVerdict = "verdict"
	OpReport  = "report"
	// OpPing keeps a long-lived session (analyze, the GUI page) inside the per-frame deadline.
	OpPing = "ping"
)

// Request is one client frame; only the fields its Op uses are read.
type Request struct {
	Op      string `json:"op"`
	Dataset string `json:"dataset,omitempty"`
	Name    string `json:"name,omitempty"`
	// RetentionSec: 0 = forensics.DefaultRetention.
	RetentionSec int64 `json:"retention_sec,omitempty"`
	MaxSize      int64 `json:"max_size,omitempty"`
	// BaselineMaxSec: 0 = forensics.DefaultBaselineMax.
	BaselineMaxSec int64 `json:"baseline_max_sec,omitempty"`

	Finding int64       `json:"finding,omitempty"`
	Episode string      `json:"episode,omitempty"`
	Verdict doc.Verdict `json:"verdict,omitempty"`
	// Node is a graph.NodeID for OpPivot.
	Node graph.NodeID `json:"node,omitempty"`
	// IDs are record ids for OpRecords (edge drill-down).
	IDs []int64 `json:"ids,omitempty"`

	// Since, Severity (a minimum), Source, Exe, Resource and VerdictFilter narrow OpFindingsLs.
	Since         time.Time          `json:"since,omitzero"`
	Severity      doc.Severity       `json:"severity,omitempty"`
	Source        doc.Source         `json:"source,omitempty"`
	Exe           forensics.InodeKey `json:"exe,omitzero"`
	Resource      string             `json:"resource,omitempty"`
	VerdictFilter *doc.Verdict       `json:"verdict_filter,omitempty"`
	Limit         int                `json:"limit,omitempty"`
	// Format is OpReport's html | csv | json | yaml; the client writes the bytes (safeio).
	Format string `json:"format,omitempty"`
	// Progress asks for PROGRESS frames while a long op runs (each one also restarts the deadline).
	Progress bool `json:"progress,omitempty"`
}

// Activity is what the collector is doing with one dataset (dataset ls's STATUS column).
type Activity struct {
	Dataset string `json:"dataset"`
	// State is StateCollecting, StateStarting, StateSwitching, StateStopping or StateRemoving.
	State    string              `json:"state"`
	Progress *forensics.Progress `json:"progress,omitempty"`
}

// Activity states.
const (
	StateCollecting = "collecting"
	StateStarting   = "starting"
	StateSwitching  = "switching phase"
	StateStopping   = "stopping"
	StateRemoving   = "removing"
)

// Response is one server frame.
type Response struct {
	Dataset  *store.Dataset     `json:"dataset,omitempty"`
	Datasets []store.Dataset    `json:"datasets,omitempty"`
	Segment  *store.Segment     `json:"segment,omitempty"`
	Findings []*doc.Finding     `json:"findings,omitempty"`
	Finding  *doc.Finding       `json:"finding,omitempty"`
	Graph    *graph.Graph       `json:"graph,omitempty"`
	Records  []forensics.Record `json:"records,omitempty"`
	// Report is OpReport's rendered document.
	Report []byte   `json:"report,omitempty"`
	Notes  []string `json:"notes,omitempty"`
	// Active is dataset ls's collector activity; nil when no dataset collects.
	Active *Activity `json:"active,omitempty"`
	// Volume is OpDatasetStats's answer.
	Volume *store.Volume `json:"volume,omitempty"`
}
