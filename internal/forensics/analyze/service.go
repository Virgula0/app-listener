package analyze

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/report"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

// Response caps. Every list is cut to a limit, then to what encodes within frameBudget.
const (
	defaultLimit        = 1000
	defaultFindingLimit = 100
	maxLimit            = 100_000
	// frameBudget leaves room under wire.MaxFrame for the header and the encoder's own margin.
	frameBudget = wire.MaxFrame - 64<<10
)

// Service serves the control socket's analysis ops (everything but dataset_*) from the store. It
// is read-only except verdict.
type Service struct {
	st     store.Store
	budget int
	exeCtx func() features.ExeContext
	policy *Policy
}

var _ wire.Handler = (*Service)(nil)

// ServiceOption configures NewService.
type ServiceOption func(*Service)

// WithExeContext gives reports' features a per-report exe lookup (trust, placement, category);
// without one those columns are unknown.
func WithExeContext(fn func() features.ExeContext) ServiceOption {
	return func(s *Service) { s.exeCtx = fn }
}

func NewService(st store.Store, opts ...ServiceOption) *Service {
	s := &Service{st: st, budget: frameBudget}
	for _, o := range opts {
		o(s)
	}
	return s
}

// requestError is a refusal worded for the client; any other failure is reported as storeError.
type requestError struct{ msg string }

func (e *requestError) Error() string { return e.msg }

func refuse(format string, args ...any) error { return &requestError{fmt.Sprintf(format, args...)} }

// storeError hides a store failure's text (SQL, file paths) from the client; Unwrap keeps it for
// the daemon's log.
type storeError struct{ err error }

func (e *storeError) Error() string { return "forensics store error" }
func (e *storeError) Unwrap() error { return e.err }

// Handle serves req; an unknown op (dataset ops included: those are the collector's) is refused.
func (s *Service) Handle(ctx context.Context, req *wire.Request) (*wire.Response, error) {
	var (
		resp *wire.Response
		err  error
	)
	switch req.Op {
	case wire.OpFindingsLs:
		resp, err = s.findings(ctx, req)
	case wire.OpFinding:
		resp, err = s.finding(ctx, req.Finding)
	case wire.OpPivot:
		resp, err = s.pivot(ctx, req)
	case wire.OpRecords:
		resp, err = s.records(ctx, req)
	case wire.OpVerdict:
		resp, err = s.verdict(ctx, req)
	case wire.OpReport:
		resp, err = s.report(ctx, req)
	default:
		return nil, refuse("unknown forensics op %q", req.Op)
	}
	if err != nil {
		return nil, clean(err)
	}
	return resp, nil
}

func clean(err error) error {
	var re *requestError
	switch {
	case errors.As(err, &re), errors.Is(err, store.ErrNotFound), errors.Is(err, context.Canceled),
		errors.Is(err, context.DeadlineExceeded):
		return err
	}
	return &storeError{err}
}

// limit is the request's limit, defaulted and capped (with a note when capped).
func limit(req *wire.Request, def int, resp *wire.Response) int {
	switch {
	case req.Limit <= 0:
		return def
	case req.Limit > maxLimit:
		resp.Notes = append(resp.Notes, "limit capped at "+strconv.Itoa(maxLimit))
		return maxLimit
	}
	return req.Limit
}

func moreNote(n int, what string) string {
	return "truncated to the first " + strconv.Itoa(n) + " " + what + ", more match"
}

func encodedSize(resp *wire.Response) (int, error) {
	b, err := json.Marshal(resp, jsontext.AllowInvalidUTF8(true))
	return len(b), err
}

// fit cuts resp's list (n items, cut(k) keeps the first k) until it encodes within the budget,
// noting the cut unless what is "". A single item that does not fit is an error.
func (s *Service) fit(resp *wire.Response, n int, what string, cut func(k int)) error {
	for k := n; ; {
		size, err := encodedSize(resp)
		if err != nil {
			return err
		}
		if size <= s.budget {
			if k < n && what != "" {
				resp.Notes = append(resp.Notes, fitNote(k, what))
			}
			return nil
		}
		if k <= 1 {
			return refuse("response exceeds the %d-byte frame limit", wire.MaxFrame)
		}
		k = max(1, min(k-1, int(float64(k)*float64(s.budget)/float64(size)*0.9)))
		cut(k)
	}
}

func fitNote(k int, what string) string {
	return "truncated to " + strconv.Itoa(k) + " " + what + " to fit one response frame"
}

func checkSeverity(sev doc.Severity) error {
	switch sev {
	case "", doc.SeverityLow, doc.SeverityMedium, doc.SeverityHigh, doc.SeverityCritical:
		return nil
	}
	return refuse("unknown severity %q", sev)
}

// findings answers one page of the findings the request's filters select, and how many they select
// in all. They are summaries, without their activity: a few large findings would fill the frame.
// OpFinding returns a whole one.
func (s *Service) findings(ctx context.Context, req *wire.Request) (*wire.Response, error) {
	if err := checkFindingsQuery(req); err != nil {
		return nil, err
	}
	filter := store.FindingFilter{Dataset: req.Dataset, Since: req.Since, Severity: req.Severity, Source: req.Source,
		Exe: req.Exe, Resource: req.Resource, Verdict: req.VerdictFilter, Group: req.Group}
	tally, err := s.st.TallyFindings(ctx, filter)
	if err != nil {
		return nil, err
	}
	resp := &wire.Response{Tally: &tally}
	lim := limit(req, defaultFindingLimit, resp)
	if req.Grouped {
		return s.findingGroups(ctx, filter, lim, resp)
	}
	filter.Limit, filter.Before, filter.ByScore, filter.Summary = lim+1, req.Before, req.Sort == wire.SortScore, true
	fs, err := s.st.Findings(ctx, filter)
	if err != nil {
		return nil, err
	}
	cut := func(k int) { resp.Findings, resp.More = fs[:k], k < len(fs) }
	n := min(len(fs), lim)
	cut(n)
	return resp, s.fit(resp, n, "", cut)
}

func (s *Service) findingGroups(ctx context.Context, filter store.FindingFilter, lim int, //nolint:gocritic // store's filter
	resp *wire.Response,
) (*wire.Response, error) {
	gs, total, err := s.st.FindingGroups(ctx, filter, lim)
	if err != nil {
		return nil, err
	}
	resp.GroupTotal = total
	cut := func(k int) { resp.Groups, resp.More = gs[:k], k < total }
	cut(len(gs))
	return resp, s.fit(resp, len(gs), "", cut)
}

func checkFindingsQuery(req *wire.Request) error {
	if err := checkSeverity(req.Severity); err != nil {
		return err
	}
	switch req.Source {
	case "", doc.SourceRule, doc.SourceModel:
	default:
		return refuse("unknown source %q", req.Source)
	}
	switch req.Sort {
	case "", wire.SortScore:
	default:
		return refuse("unknown sort %q", req.Sort)
	}
	switch {
	case req.Before < 0:
		return refuse("bad finding id %d", req.Before)
	case req.Before > 0 && req.Grouped:
		return refuse("groups have no page to go on from")
	case req.VerdictFilter != nil:
		return checkVerdict(*req.VerdictFilter)
	}
	return nil
}

func (s *Service) finding(ctx context.Context, id int64) (*wire.Response, error) {
	if id <= 0 {
		return nil, refuse("no finding id")
	}
	f, err := s.st.Finding(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := s.suggest(ctx, f); err != nil {
		return nil, err
	}
	resp := &wire.Response{Finding: f}
	return resp, s.fit(resp, 1, "findings", func(int) {})
}

func checkVerdict(v doc.Verdict) error {
	switch v {
	case doc.VerdictNone, doc.VerdictBenign, doc.VerdictMalicious, doc.VerdictIgnoreExe:
		return nil
	}
	return refuse("unknown verdict %q", v)
}

func (s *Service) verdict(ctx context.Context, req *wire.Request) (*wire.Response, error) {
	if err := checkVerdict(req.Verdict); err != nil {
		return nil, err
	}
	if req.Finding <= 0 {
		return nil, refuse("no finding id")
	}
	if err := s.st.SetVerdict(ctx, req.Finding, req.Verdict); err != nil {
		return nil, err
	}
	return s.finding(ctx, req.Finding)
}

// records serves an edge drill-down: the records with req.IDs, oldest first.
func (s *Service) records(ctx context.Context, req *wire.Request) (*wire.Response, error) {
	if len(req.IDs) == 0 {
		return nil, refuse("no record ids")
	}
	resp := &wire.Response{}
	lim := limit(req, maxLimit, resp)
	recs, err := s.st.Records(ctx, store.Query{Dataset: req.Dataset, IDs: req.IDs, Limit: lim + 1})
	if err != nil {
		return nil, err
	}
	if len(recs) > lim {
		recs = recs[:lim]
		resp.Notes = append(resp.Notes, moreNote(lim, "records"))
	}
	resp.Records = recs
	return resp, s.fit(resp, len(recs), "records", func(k int) { resp.Records = recs[:k] })
}

// pivot is every record of one node across the dataset, oldest first, and their graph.
func (s *Service) pivot(ctx context.Context, req *wire.Request) (*wire.Response, error) {
	if req.Dataset == "" {
		return nil, refuse("pivot needs a dataset")
	}
	p, err := parseNode(req.Node)
	if err != nil {
		return nil, err
	}
	resp := &wire.Response{}
	lim := limit(req, defaultLimit, resp)
	p.q.Dataset, p.q.Limit = req.Dataset, lim+1
	recs, err := s.st.Records(ctx, p.q)
	if err != nil {
		return nil, err
	}
	more := len(recs) > lim
	recs = recs[:min(len(recs), lim)]
	if p.proc != nil {
		if recs, err = s.procRecords(ctx, req.Dataset, *p.proc, recs); err != nil {
			return nil, err
		}
	}
	if p.keep != nil {
		recs = slices.DeleteFunc(recs, func(r forensics.Record) bool { return !p.keep(&r) })
	}
	if len(recs) > lim {
		recs, more = recs[:lim], true
	}
	if more {
		resp.Notes = append(resp.Notes, moreNote(len(recs), "records"))
	}
	set := func(k int) {
		resp.Records = recs[:k]
		resp.Graph = graph.Build(resp.Records, nil)
	}
	set(len(recs))
	return resp, s.fit(resp, len(recs), "records", set)
}

// procRecords adds the records that name the process without a start time (guard events) and fall
// within its first and last stored record, kept only if they resolve to it (graph.ResolveProcs).
func (s *Service) procRecords(ctx context.Context, dataset string, k forensics.ProcKey, exact []forensics.Record) ([]forensics.Record, error) {
	if len(exact) == 0 {
		return exact, nil
	}
	first, last := exact[0].Wall, exact[0].Wall
	for i := range exact {
		first, last = min(first, exact[i].Wall), max(last, exact[i].Wall)
	}
	bare := forensics.ProcKey{BootID: k.BootID, PID: k.PID}
	loose, err := s.st.Records(ctx, store.Query{Dataset: dataset, Proc: &bare, From: first, To: last, Limit: maxLimit})
	if err != nil || len(loose) == 0 {
		return exact, err
	}
	all := append(slices.Clone(exact), loose...)
	resolved := graph.ResolveProcs(all)
	out := exact
	for i := len(exact); i < len(all); i++ {
		if resolved[i].Proc == k {
			out = append(out, all[i])
		}
	}
	slices.SortFunc(out, func(a, b forensics.Record) int { return cmp.Compare(a.ID, b.ID) })
	return out, nil
}

// pivotQuery is the store query for a node, plus what SQL can't filter.
type pivotQuery struct {
	q    store.Query
	proc *forensics.ProcKey
	keep func(*forensics.Record) bool
}

// parseNode reads a graph.NodeID ("<kind>/<key>", see graph/ids.go). Every key must be non-zero:
// a zero Query field filters nothing and would return the whole dataset.
func parseNode(id graph.NodeID) (pivotQuery, error) {
	kind, key, _ := strings.Cut(string(id), "/")
	var p pivotQuery
	var err error
	switch kind {
	case graph.NodeExe.String():
		p.q.Exe, err = parseInode(key)
	case graph.NodeFile.String():
		p.q.File, err = parseInode(key)
	case graph.NodeEndpoint.String():
		i := strings.LastIndexByte(key, '/')
		var proto uint64
		if i > 0 {
			proto, err = strconv.ParseUint(key[i+1:], 10, 32)
		}
		if i <= 0 || err != nil {
			return p, refuse("bad endpoint node %q", id)
		}
		p.q.Endpoint = key[:i]
		p.keep = func(r *forensics.Record) bool { return uint64(r.Proto) == proto }
	case graph.NodeDomain.String():
		if key == "" {
			return p, refuse("bad domain node %q", id)
		}
		p.q.Domain = key
	case graph.NodeProc.String():
		k, perr := parseProc(key)
		if perr != nil {
			return p, refuse("bad proc node %q", id)
		}
		p.q.Proc, p.proc = &k, &k
	case graph.NodeResource.String():
		if key == "" {
			return p, refuse("bad resource node %q", id)
		}
		p.q.Resource = key
	case graph.NodeUnixPeer.String():
		return p, refuse("pivot on %s nodes is not supported", kind)
	default:
		return p, refuse("bad node %q", id)
	}
	if err != nil {
		return p, refuse("bad %s node %q", kind, id)
	}
	return p, nil
}

func parseInode(s string) (forensics.InodeKey, error) {
	d, i, ok := strings.Cut(s, ":")
	dev, err1 := strconv.ParseUint(d, 10, 64)
	ino, err2 := strconv.ParseUint(i, 10, 64)
	k := forensics.InodeKey{Dev: dev, Ino: ino}
	if !ok || err1 != nil || err2 != nil || k.IsZero() {
		return forensics.InodeKey{}, errors.New("bad inode key")
	}
	return k, nil
}

// parseProc reads "<boot>/<pid>/<start>"; the boot id is everything before the last two parts.
func parseProc(s string) (forensics.ProcKey, error) {
	rest, start, ok1 := strings.CutLast(s, "/")
	boot, pid, ok2 := strings.CutLast(rest, "/")
	p, err1 := strconv.ParseUint(pid, 10, 32)
	st, err2 := strconv.ParseUint(start, 10, 64)
	if !ok1 || !ok2 || err1 != nil || err2 != nil || p == 0 {
		return forensics.ProcKey{}, errors.New("bad proc key")
	}
	return forensics.ProcKey{BootID: boot, PID: uint32(p), StartTime: st}, nil
}

// report renders one finding, named by id or by its episode, or a whole dataset.
func (s *Service) report(ctx context.Context, req *wire.Request) (*wire.Response, error) {
	format, err := report.ParseFormat(req.Format)
	if err != nil {
		return nil, refuse("%v", err)
	}
	var f *doc.Finding
	switch {
	case req.Finding > 0:
		f, err = s.st.Finding(ctx, req.Finding)
	case req.Episode != "":
		f, err = s.episodeFinding(ctx, req.Dataset, req.Episode)
	case req.Dataset != "":
		return s.datasetReport(ctx, req, format)
	default:
		return nil, refuse("report needs a finding, an episode or a dataset")
	}
	if err != nil {
		return nil, err
	}
	err = s.suggest(ctx, f)
	if err != nil {
		return nil, err
	}
	if f.Features, err = s.episodeFeatures(ctx, f); err != nil {
		return nil, err
	}
	body, err := report.Render(f, format)
	if err != nil {
		return nil, refuse("%v", err)
	}
	resp := &wire.Response{Report: body}
	return resp, s.fit(resp, 1, "reports", func(int) {})
}

// episodeFinding is the one finding about episode; several (rules that fired on later ticks) are
// refused with their ids, since a report renders one finding.
func (s *Service) episodeFinding(ctx context.Context, dataset, episode string) (*doc.Finding, error) {
	match, err := s.st.Findings(ctx, store.FindingFilter{Dataset: dataset, Episode: episode})
	if err != nil {
		return nil, err
	}
	switch len(match) {
	case 0:
		return nil, fmt.Errorf("episode %q: %w", episode, store.ErrNotFound)
	case 1:
		return match[0], nil
	}
	ids := make([]string, len(match))
	for i, f := range match {
		ids[i] = strconv.FormatInt(f.ID, 10)
	}
	return nil, refuse("episode %q has findings %s: report one of them", episode, strings.Join(ids, ", "))
}
