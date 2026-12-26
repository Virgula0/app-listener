// Package view is the investigation model every interactive forensics surface renders (the
// analyze TUI, its served mirror, the GUI page), so they offer the same interactions over the
// same data. Session does the requests and may run off the UI thread; List, Tree and the row
// helpers are plain state the UI owns and updates on its own thread.
package view

import (
	"errors"
	"strings"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

// ErrReadOnly refuses a verdict or an export on a read-only session (the served view).
var ErrReadOnly = errors.New("read-only view: verdicts and exports are disabled")

// Client sends one forensics frame: an editprotected.ForensicsSession, or the GUI's backend.
type Client interface {
	Do(req *wire.Request) (*wire.Response, error)
}

// Filter narrows the findings list; the daemon applies it, so a limit counts matches only.
type Filter struct {
	Dataset  string
	Since    time.Time
	Severity doc.Severity
	Source   doc.Source
	Exe      forensics.InodeKey
	Resource string
	Verdict  *doc.Verdict
}

// Session is the typed request side. Safe for concurrent use when its Client is.
type Session struct {
	c        Client
	readOnly bool
	jobs     jobs
}

// NewSession wraps c; readOnly refuses every op that writes, renders a report or runs a
// job, before anything is sent.
func NewSession(c Client, readOnly bool) *Session { return &Session{c: c, readOnly: readOnly} }

// ReadOnly reports whether verdicts and exports are refused.
func (s *Session) ReadOnly() bool { return s.readOnly }

// PageSize is how many findings one page of the list holds, GroupLimit how many groups are listed.
const (
	PageSize   = 200
	GroupLimit = 1000
)

// Page is one answer to a List's request. The findings are summaries: no graph, timeline or record
// ids (load those with Finding).
type Page struct {
	Findings   []*doc.Finding
	More       bool
	Groups     []store.FindingGroup
	GroupTotal int
	Tally      *store.Tally
	Notes      []string
}

// List loads what at asks for of the findings f selects.
func (s *Session) List(f Filter, at Fetch) (*Page, error) { //nolint:gocritic // values, built per call
	req := &wire.Request{Op: wire.OpFindingsLs, Dataset: f.Dataset, Since: f.Since, Severity: f.Severity, Source: f.Source,
		Exe: f.Exe, Resource: f.Resource, VerdictFilter: f.Verdict, Group: at.Group, Before: at.Before, Limit: PageSize}
	switch {
	case at.Grouped:
		req.Grouped, req.Limit = true, GroupLimit
	case at.Sort == SortScore:
		req.Sort = wire.SortScore
	}
	resp, err := s.c.Do(req)
	if err != nil {
		return nil, err
	}
	return &Page{Findings: resp.Findings, More: resp.More, Groups: resp.Groups, GroupTotal: resp.GroupTotal,
		Tally: resp.Tally, Notes: resp.Notes}, nil
}

// Finding loads one finding with its current verdict.
func (s *Session) Finding(id int64) (*doc.Finding, error) {
	resp, err := s.c.Do(&wire.Request{Op: wire.OpFinding, Finding: id})
	if err != nil {
		return nil, err
	}
	if resp.Finding == nil {
		return nil, errors.New("the daemon returned no finding")
	}
	return resp.Finding, nil
}

// PivotResult is every record of one node across a dataset and the graph they make.
type PivotResult struct {
	Node    graph.NodeID
	Records []forensics.Record
	Graph   *graph.Graph
	Notes   []string
}

// Pivotable reports whether the daemon can pivot on id (unix peers and malformed ids can't).
func Pivotable(id graph.NodeID) bool {
	kind, key, ok := strings.Cut(string(id), "/")
	if !ok || key == "" {
		return false
	}
	switch kind {
	case graph.NodeExe.String(), graph.NodeProc.String(), graph.NodeFile.String(), graph.NodeResource.String(),
		graph.NodeEndpoint.String(), graph.NodeDomain.String():
		return true
	}
	return false
}

// Pivot loads all activity of node in dataset.
func (s *Session) Pivot(dataset string, node graph.NodeID) (*PivotResult, error) {
	if !Pivotable(node) {
		return nil, errors.New("this node can't be pivoted on")
	}
	resp, err := s.c.Do(&wire.Request{Op: wire.OpPivot, Dataset: dataset, Node: node})
	if err != nil {
		return nil, err
	}
	return &PivotResult{Node: node, Records: resp.Records, Graph: resp.Graph, Notes: resp.Notes}, nil
}

// Records loads records by id (evidence not in the finding's timeline).
func (s *Session) Records(dataset string, ids []int64) ([]forensics.Record, []string, error) {
	resp, err := s.c.Do(&wire.Request{Op: wire.OpRecords, Dataset: dataset, IDs: ids})
	if err != nil {
		return nil, nil, err
	}
	return resp.Records, resp.Notes, nil
}

// Drill loads the raw events behind one edge.
func (s *Session) Drill(dataset string, e *graph.Edge) ([]forensics.Record, []string, error) {
	return s.Records(dataset, e.Events)
}

// SetVerdict marks a finding and returns it as stored.
func (s *Session) SetVerdict(id int64, v doc.Verdict) (*doc.Finding, error) {
	if s.readOnly {
		return nil, ErrReadOnly
	}
	resp, err := s.c.Do(&wire.Request{Op: wire.OpVerdict, Finding: id, Verdict: v})
	if err != nil {
		return nil, err
	}
	if resp.Finding == nil {
		return nil, errors.New("the daemon returned no finding")
	}
	return resp.Finding, nil
}

// Export renders a finding (html | csv | json | yaml); the caller writes it through safeio.
func (s *Session) Export(id int64, format string) ([]byte, error) {
	if s.readOnly {
		return nil, ErrReadOnly
	}
	resp, err := s.c.Do(&wire.Request{Op: wire.OpReport, Finding: id, Format: format})
	if err != nil {
		return nil, err
	}
	return resp.Report, nil
}

// ExportDataset renders a whole dataset's report and returns the daemon's notes (what it cut).
func (s *Session) ExportDataset(dataset, format string) (report []byte, notes []string, err error) {
	if s.readOnly {
		return nil, nil, ErrReadOnly
	}
	if dataset == "" {
		return nil, nil, errors.New("no dataset to export")
	}
	resp, err := s.c.Do(&wire.Request{Op: wire.OpReport, Dataset: dataset, Format: format})
	if err != nil {
		return nil, nil, err
	}
	return resp.Report, resp.Notes, nil
}

// Ping keeps an idle session inside the daemon's per-frame deadline.
func (s *Session) Ping() error {
	_, err := s.c.Do(&wire.Request{Op: wire.OpPing})
	return err
}
