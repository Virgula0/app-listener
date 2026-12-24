package daemon

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/analyze"
	"github.com/Virgula0/app-listener/internal/forensics/collector"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/models"
	"github.com/Virgula0/app-listener/internal/forensics/scorer"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
	"github.com/Virgula0/app-listener/internal/fscrypt"
	"github.com/Virgula0/app-listener/internal/logging"
	"github.com/Virgula0/app-listener/internal/pulse"
	"github.com/Virgula0/app-listener/internal/usecase"
)

// daemonTaps multiplexes every guard's event tap: the config guards (usecase.WithEventTaps), the
// self guards and their subscribers (FORWARD sessions, the forensics collector). One daemon per
// process.
var daemonTaps = usecase.NewEventTaps()

// analyzePulse is the analysis cadence while a dataset collects (plus once at stop).
var analyzePulse = pulse.New(time.Minute)

// analyzeRun and newAnalysis are the analysis pipeline and the handler of every non-dataset op;
// vars so tests can swap them.
var (
	analyzeRun  collector.AnalyzeFunc = analyze.Run
	newAnalysis                       = func(st store.Store, uc usecase.DaemonUseCase) wire.Handler {
		return analyze.NewService(st, analyze.WithExeContext(newExeContext), analyze.WithPolicy(newRulePolicy(uc.Resources)))
	}
)

// forensicsService is the daemon side of `app-listener forensics`. It opens forensics.db on first
// use (or at startup when a database already exists so an active collection resumes), and only once
// the self guard over its directory is attached: the database discloses protected paths, so it is
// never written unguarded. A failure disables forensics, never the daemon or its guards.
type forensicsService struct {
	uc       usecase.DaemonUseCase
	sg       *selfGuards
	dbPath   string
	guardDir func() error
	openDB   func() (*store.DB, error)
	engines  collector.Engines
	// scorer runs in jailed workers; scoring (canceled by stopScoring at close) kills them.
	scorer      *scorer.Client
	scoring     context.Context
	stopScoring context.CancelFunc

	mu     sync.Mutex
	h      wire.Handler
	st     *store.DB
	coll   *collector.Collector
	closed bool
}

func newForensicsService(uc usecase.DaemonUseCase, sg *selfGuards) *forensicsService {
	f := &forensicsService{
		uc:       uc,
		sg:       sg,
		dbPath:   forensics.DBPath,
		guardDir: func() error { return sg.ensureGuarded(forensics.Dir) },
		openDB:   openForensicsStore,
		engines:  daemonEngines{},
		scorer:   scorer.New(logScoring),
	}
	f.scoring, f.stopScoring = context.WithCancel(context.Background())
	return f
}

// logScoring reports that model scoring degraded (enforcement, collection and the rules go on) or
// recovered (degraded is "").
func logScoring(degraded string) {
	if degraded == "" {
		log.Info("forensics: model scoring recovered")
		return
	}
	log.Warnf("forensics: model scoring degraded: %s", degraded)
}

// handlerFunc is nil for a nil service: the control server then refuses FORENSICS.
func (f *forensicsService) handlerFunc() func() (wire.Handler, error) {
	if f == nil {
		return nil
	}
	return f.handler
}

func (f *forensicsService) handler() (wire.Handler, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.closed:
		return nil, errors.New("daemon shutting down")
	case f.h != nil:
		return f.h, nil
	}
	if err := f.guardDir(); err != nil {
		return nil, fmt.Errorf("forensics is disabled: %s can't be self-guarded: %w", forensics.Dir, err)
	}
	st, err := f.openDB()
	if err != nil {
		return nil, fmt.Errorf("forensics is disabled: %w", err)
	}
	f.st = st
	scoring := models.New(&models.Config{Store: st, ExeContext: newExeContext, Scorer: f.scorer, Stop: f.scoring})
	f.coll = collector.New(&collector.Config{
		Store: st, Taps: daemonTaps, Engines: f.engines, BootID: bootID(), Resources: f.resourcePaths,
		Analyze: analyzeRun, Score: scoring.Score, Tick: func() collector.Ticker { return analyzePulse.Subscribe() },
		OnFinding: logFinding,
	})
	var analysis wire.Handler
	if newAnalysis != nil {
		analysis = newAnalysis(st, f.uc)
	}
	scoring.Restore()
	f.h = newForensicsRouter(st.ResolveDataset, f.coll, analysis, scoring)
	return f.h, nil
}

// resumeActive reopens the dataset that was collecting before the daemon last exited (unless
// explicitly stopped). Never fails daemon startup: errors disable forensics and are logged.
func (f *forensicsService) resumeActive() {
	if _, err := os.Stat(f.dbPath); errors.Is(err, os.ErrNotExist) {
		return
	}
	if _, err := f.handler(); err != nil {
		log.Errorf("forensics: resuming active dataset: %v", err)
		return
	}
	ds, seg, ok, err := f.coll.ResumeActive(context.Background())
	if err != nil {
		log.Errorf("forensics: resuming active dataset: %v", err)
		return
	}
	if ok {
		log.Infof("forensics: resumed dataset %s (%s segment %d)", ds.ID, seg.Phase, seg.ID)
	}
}

func (f *forensicsService) resourcePaths() []string {
	res := f.uc.Resources()
	out := make([]string, len(res))
	for i := range res {
		out[i] = res[i].Path
	}
	return out
}

// close seals an open segment and closes the store. Runs before the use case stops, while every
// guard still enforces.
func (f *forensicsService) close() {
	if f == nil {
		return
	}
	f.stopScoring() // before the lock and the collector's final run: neither may wait for a worker
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	if f.coll != nil {
		f.coll.Close()
	}
	if f.st != nil {
		if err := f.st.Close(); err != nil {
			log.Warnf("forensics: closing %s: %v", forensics.DBPath, err)
		}
	}
}

func openForensicsStore() (*store.DB, error) {
	key, err := os.Open(fscrypt.MasterKeyFile)
	if err != nil {
		return nil, fmt.Errorf("reading the integrity key source: %w", err)
	}
	defer key.Close()
	return store.Open(forensics.DBPath, key)
}

// bootID names this boot in every ProcKey; "" when unreadable (keys then still split by start time).
func bootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		log.Warnf("forensics: reading the boot id: %v", err)
		return ""
	}
	return strings.TrimSpace(string(b))
}

// forensicsRouter sends dataset_* ops to the collector, model_* ones to the models' handler and
// every other op to the analysis service, the dataset a request names by its name turned into its id.
type forensicsRouter struct {
	resolve                    resolveFunc
	dataset, analysis, scoring wire.Handler
}

type resolveFunc func(ctx context.Context, ref string) (id string, err error)

func newForensicsRouter(resolve resolveFunc, dataset, analysis, scoring wire.Handler) wire.Handler {
	return &forensicsRouter{resolve: resolve, dataset: dataset, analysis: analysis, scoring: scoring}
}

// isFit: op takes minutes and changes nothing until it is done.
func isFit(op string) bool { return op == wire.OpModelReview || op == wire.OpModelTrain }

func (r *forensicsRouter) Handle(ctx context.Context, req *wire.Request) (*wire.Response, error) {
	if req.Dataset != "" {
		id, err := r.resolve(ctx, req.Dataset)
		if err != nil {
			return nil, err
		}
		req.Dataset = id
	}
	switch req.Op {
	case wire.OpPing:
		return &wire.Response{}, nil
	case wire.OpDatasetStart, wire.OpDatasetStop, wire.OpDatasetResume, wire.OpDatasetLs, wire.OpDatasetRm,
		wire.OpDatasetBaselineStop, wire.OpDatasetBaselineRestart, wire.OpDatasetStats:
		return r.dataset.Handle(ctx, req)
	case wire.OpModelReview, wire.OpModelTrain, wire.OpModelLs, wire.OpModelLoad, wire.OpModelUnload, wire.OpModelRm:
		return r.scoring.Handle(ctx, req)
	}
	if r.analysis == nil {
		return nil, fmt.Errorf("%s: analysis is not available in this build", req.Op)
	}
	return r.analysis.Handle(ctx, req)
}

// serveForensics answers forensics frames, the first one's header already read, until END. ERR
// answers one frame; a malformed frame ends the connection (no resync).
func (cs *controlServer) serveForensics(conn net.Conn, reader *bufio.Reader, header string) {
	if cs.forensicsFn == nil {
		_ = wire.WriteError(conn, "forensics is not available")
		return
	}
	h, err := cs.forensicsFn()
	if err != nil {
		_ = wire.WriteError(conn, err.Error())
		log.Warnf("daemon: control: forensics refused: %v", err)
		return
	}
	for {
		_ = conn.SetDeadline(time.Now().Add(controlSelectTimeout))
		req, err := wire.RequestAfterHeader(reader, header)
		if errors.Is(err, wire.ErrEnd) {
			return
		}
		if err != nil {
			_ = wire.WriteError(conn, "malformed request")
			log.Warnf("daemon: control: malformed forensics frame: %v", err)
			return
		}
		if req.Op != wire.OpPing {
			log.Infof("daemon: control: forensics %s", logging.SanitizeText(req.Op))
		}
		resp, herr := handleForensics(conn, h, req)
		_ = conn.SetDeadline(time.Now().Add(controlSelectTimeout))
		if herr != nil {
			err = wire.WriteError(conn, herr.Error())
		} else {
			err = wire.WriteResponse(conn, resp)
		}
		if err != nil {
			return
		}
		if header, err = wire.ReadHeader(reader); err != nil {
			return
		}
	}
}

// handleForensics runs req. A review or training ends once its client is gone (Ctrl-C); a dataset op finishes
// what it started.
func handleForensics(conn net.Conn, h wire.Handler, req *wire.Request) (*wire.Response, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if req.Progress {
		gone := func() {}
		if isFit(req.Op) {
			gone = cancel
		}
		ctx = forensics.WithProgress(ctx, progressWriter(conn, gone))
	}
	return h.Handle(ctx, req)
}

// progressInterval spaces PROGRESS frames; a new stage is always sent.
const progressInterval = 250 * time.Millisecond

// progressWriter sends PROGRESS frames on conn, each restarting the deadline: a long stop keeps
// its connection for as long as it reports. Called only from the request's handler (rotations
// run on the writer goroutine while the handler waits), but locked all the same.
// gone is called when the client no longer takes them.
func progressWriter(conn net.Conn, gone func()) func(forensics.Progress) {
	var mu sync.Mutex
	var last time.Time
	var stage string
	failed := false
	return func(p forensics.Progress) {
		mu.Lock()
		defer mu.Unlock()
		if failed || (p.Stage == stage && time.Since(last) < progressInterval) {
			return
		}
		last, stage = time.Now(), p.Stage
		_ = conn.SetDeadline(last.Add(controlSelectTimeout))
		if err := wire.WriteProgress(conn, p); err != nil {
			failed = true
			gone()
		}
	}
}

// logFinding prints one DAEMON FINDING line (stable headless format); attacker-named text is
// sanitized.
func logFinding(f *doc.Finding) {
	line := findingLine(f)
	if headless {
		fmt.Fprintln(os.Stderr, "<4>"+line)
		return
	}
	log.Warn(line)
}

func findingLine(f *doc.Finding) string {
	detectors := make([]string, 0, len(f.Reasons))
	for _, r := range f.Reasons {
		detectors = append(detectors, r.Detector)
	}
	summary := ""
	if len(f.Facts) > 0 {
		summary = f.Facts[0].Text
	}
	return fmt.Sprintf("DAEMON FINDING  id=%d  severity=%s  dataset=%s  detectors=%s  lineage=%s  tags=%s  fact=%s",
		f.ID, logging.SanitizeText(string(f.Severity)), logging.SanitizeText(f.Dataset),
		logging.SanitizeText(strings.Join(detectors, ",")), logging.SanitizeText(strings.Join(f.Lineage, ">")),
		logging.SanitizeText(strings.Join(f.Tags, ",")), logging.SanitizeText(summary))
}
