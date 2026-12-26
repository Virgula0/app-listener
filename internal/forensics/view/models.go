package view

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

// ReviewTop is how many rare episodes Review asks for.
const ReviewTop = 25

var (
	// ErrStopped is a canceled job's result.
	ErrStopped    = errors.New("stopped")
	ErrJobRunning = errors.New("a review or a training is running: wait for it or stop it first")
)

// JobRunner runs one review or training on an authenticated connection of its own: it takes minutes,
// and a session answers one frame at a time. Canceling ctx drops that connection, which has the daemon
// stop the work.
type JobRunner func(ctx context.Context, req *wire.Request, onProgress func(forensics.Progress)) (*wire.Response, error)

// WithJobs lets s review and train through run.
func (s *Session) WithJobs(run JobRunner) *Session {
	s.jobs.run = run
	return s
}

type jobs struct {
	run JobRunner
	mu  sync.Mutex
	cur *Job
}

// Job is one review or training under way; a UI polls Progress and waits on Done.
type Job struct {
	Op string
	// Label names it in a status line; not sanitized.
	Label string
	Start time.Time

	cancel context.CancelFunc
	done   chan struct{}
	mu     sync.Mutex
	last   forensics.Progress
	resp   *wire.Response
	err    error
}

func (j *Job) Progress() forensics.Progress {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.last
}

func (j *Job) setProgress(p forensics.Progress) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.last = p
}

// Cancel asks the job to stop; Done closes once it did.
func (j *Job) Cancel() { j.cancel() }

func (j *Job) Done() <-chan struct{} { return j.done }

// Result is valid once Done closed; ErrStopped after a Cancel that came in time.
func (j *Job) Result() (*wire.Response, error) { return j.resp, j.err }

// Job is the one running, nil when none.
func (s *Session) Job() *Job {
	s.jobs.mu.Lock()
	defer s.jobs.mu.Unlock()
	return s.jobs.cur
}

// Review lists the episodes that stand out in dataset's newest sealed snapshot; name is for Label.
func (s *Session) Review(dataset, name string) (*Job, error) {
	return s.start("reviewing "+name, &wire.Request{Op: wire.OpModelReview, Snapshot: dataset, Top: ReviewTop})
}

// Train fits a model on the snapshot a review answered with (its hash: the dataset may have sealed
// another since), without the excluded episodes. An empty name lets the daemon pick one; attacks is
// wire.Request's.
func (s *Session) Train(snapshot, name, attacks string, exclude []string) (*Job, error) {
	name = strings.TrimSpace(name)
	return s.start("training "+cmp.Or(name, "a model"),
		&wire.Request{Op: wire.OpModelTrain, Snapshot: snapshot, Name: name, Attacks: attacks, Exclude: exclude})
}

// AttackChoice is one wire.Request.Attacks value and what it means.
type AttackChoice struct{ Value, Label string }

// AttackChoices is what a model can learn attacks from, the default first.
var AttackChoices = []AttackChoice{
	{wire.AttacksBoth, "scripted attacks and your verdicts"},
	{wire.AttacksScripted, "scripted attacks only"},
	{wire.AttacksVerdicts, "your verdicts only"},
	{wire.AttacksNone, "nothing: only learn what is normal"},
}

func (s *Session) start(label string, req *wire.Request) (*Job, error) {
	js := &s.jobs
	js.mu.Lock()
	defer js.mu.Unlock()
	switch {
	case s.readOnly:
		return nil, ErrReadOnly
	case js.run == nil:
		return nil, errors.New("this session can't review or train")
	case js.cur != nil:
		return nil, ErrJobRunning
	}
	ctx, cancel := context.WithCancel(context.Background())
	j := &Job{Op: req.Op, Label: label, Start: time.Now(), cancel: cancel, done: make(chan struct{}),
		last: forensics.Progress{Stage: "waiting for the daemon"}}
	js.cur = j
	go func() {
		defer cancel()
		resp, err := js.run(ctx, req, j.setProgress)
		if err != nil && ctx.Err() != nil {
			err = ErrStopped // whatever the dropped connection said
		}
		j.resp, j.err = resp, err
		js.mu.Lock()
		js.cur = nil
		js.mu.Unlock()
		close(j.done)
	}()
	return j, nil
}

// Models lists the stored models; a read-only session may too.
func (s *Session) Models() ([]wire.ModelRow, error) {
	resp, err := s.c.Do(&wire.Request{Op: wire.OpModelLs})
	if err != nil {
		return nil, err
	}
	return resp.Models, nil
}

// Datasets lists the datasets a model can learn from.
func (s *Session) Datasets() ([]DatasetChoice, error) {
	if s.readOnly {
		return nil, ErrReadOnly
	}
	resp, err := s.c.Do(&wire.Request{Op: wire.OpDatasetLs})
	if err != nil {
		return nil, err
	}
	return DatasetChoices(resp.Datasets), nil
}

// LoadModel has the daemon score new activity with the model of this hash, and returns its notes.
func (s *Session) LoadModel(hash string) (*store.ModelInfo, []string, error) {
	return s.oneModel(wire.OpModelLoad, hash)
}

func (s *Session) UnloadModel(hash string) error {
	_, _, err := s.oneModel(wire.OpModelUnload, hash)
	return err
}

// RemoveModel deletes a stored model; the daemon refuses a loaded one.
func (s *Session) RemoveModel(hash string) error {
	_, _, err := s.oneModel(wire.OpModelRm, hash)
	return err
}

func (s *Session) oneModel(op, hash string) (*store.ModelInfo, []string, error) {
	if s.readOnly {
		return nil, nil, ErrReadOnly
	}
	resp, err := s.c.Do(&wire.Request{Op: op, Model: hash})
	if err != nil {
		return nil, nil, err
	}
	if resp.Model == nil {
		return nil, nil, errors.New("the daemon answered without the model")
	}
	return resp.Model, resp.Notes, nil
}

// DatasetChoice is a dataset offered for a review. Hash is the snapshot a review would read, Problem
// why there is none to learn from now.
type DatasetChoice struct{ ID, Name, Label, Hash, Baseline, Problem string }

func DatasetChoices(ds []store.Dataset) []DatasetChoice {
	out := make([]DatasetChoice, len(ds))
	for i := range ds {
		d := &ds[i]
		c := DatasetChoice{ID: d.ID, Name: cmp.Or(d.Config.Name, d.ID), Label: d.ID, Hash: d.Hash,
			Baseline: Span(time.Duration(d.BaselineSec) * time.Second)}
		if d.Config.Name != "" {
			c.Label = d.Config.Name + " (" + d.ID + ")"
		}
		switch {
		case d.Hash == "":
			c.Problem = "no sealed segment yet: end its baseline or stop it first"
		case d.BaselineSec == 0:
			c.Problem = "no baseline to learn from"
		}
		out[i] = c
	}
	return out
}

// ModelRow is one `model ls` line, every column display text; Detail is why a loaded model is in its
// state.
type ModelRow struct{ Name, Hash, Dataset, Trained, Threshold, Status, Findings, Expected, Detail string }

func ModelRowOf(m *wire.ModelRow) ModelRow {
	r := ModelRow{Name: m.Name, Hash: fmt.Sprintf("%.12s", m.Hash), Dataset: m.Card.Dataset,
		Trained: m.Created.Local().Format(time.DateTime), Threshold: doc.PercentileText(m.Card.Threshold),
		Status: "not loaded", Findings: strconv.Itoa(m.Alerts), Expected: "-"}
	if m.Loaded {
		r.Status, r.Detail = m.State, m.Detail
		r.Expected = strconv.FormatFloat(m.Card.ExpectedPerDay*wire.AlertDays, 'f', 0, 64)
	}
	return r
}

// ModelDetails is what a stored model learned from, a line per entry.
func ModelDetails(m *store.ModelInfo) []string {
	c := &m.Card
	out := make([]string, 0, 6+len(c.Excluded))
	out = append(out, "hash "+m.Hash, "trained "+m.Created.Local().Format(time.DateTime)+" by app-listener "+c.Binary,
		"dataset "+c.Dataset+", snapshot "+c.Snapshot,
		"baseline from "+formatWall(c.Window.From)+" to "+formatWall(c.Window.To))
	out = append(out, TrainingLines(c)...)
	for _, id := range c.Excluded {
		out = append(out, "left out: "+id)
	}
	return out
}

// TrainingLines say what a training used and what to expect of its model.
func TrainingLines(c *model.Card) []string {
	out := []string{
		fmt.Sprintf("fitted on %d episodes, calibrated on the newest %d, %d excluded", c.Fitted, c.HeldOut, len(c.Excluded)),
		fmt.Sprintf("threshold %.5f: about %.1f findings a day expected", c.Threshold, c.ExpectedPerDay)}
	out = append(out, classifierLines(c)...)
	if c.Rules > 0 {
		out = append(out, fmt.Sprintf("%d association rules", c.Rules))
	}
	return out
}

func classifierLines(c *model.Card) []string {
	e := c.Examples
	switch {
	case e == nil:
		return nil
	case c.NoClassifier != "":
		return []string{"no classifier of attacks: " + c.NoClassifier}
	}
	return []string{
		fmt.Sprintf("attacks learned from %d scripted episodes (and %d harmless ones like them), %d findings you marked malicious and %d benign",
			e.Scripted, e.Harmless, e.Malicious, e.Benign),
		fmt.Sprintf("checked on attacks left out of the training: %.0f%% recognized, and an attack ranked above a harmless episode %.0f times in 100",
			100*c.Metrics["classifier_caught"], 100*c.Metrics["classifier_auc"]),
	}
}

// SnapshotLine says what a review or training read.
func SnapshotLine(s *wire.Snapshot) string {
	collected := time.Duration(s.CollectedSec) * time.Second
	span := Span(collected)
	if collected < time.Minute {
		span = collected.String()
	}
	return fmt.Sprintf("snapshot %s of dataset %s: %d episodes in %s of collection, %s to %s", s.Hash, s.Dataset, s.Episodes,
		span, formatWall(s.Window.From), formatWall(s.Window.To))
}

// RareRow is one rare episode, display text.
type RareRow struct {
	Episode, Time, Score, Lineage string
	Reasons                       []string
}

func RareRowOf(r *wire.Rare) RareRow {
	return RareRow{Episode: r.Episode, Time: formatWall(r.Start), Score: strconv.FormatFloat(r.Score, 'f', 4, 64),
		Lineage: strings.Join(r.Lineage, " > "), Reasons: r.Reasons}
}

func formatWall(ns int64) string { return time.Unix(0, ns).Local().Format(time.DateTime) }

// Span is d in days and hours, or hours and minutes under a day ("14d", "1d12h", "2h5m").
func Span(d time.Duration) string {
	const day = 24 * time.Hour
	if d >= day {
		days, rest := d/day, (d%day)/time.Hour
		if rest == 0 {
			return strconv.FormatInt(int64(days), 10) + "d"
		}
		return strconv.FormatInt(int64(days), 10) + "d" + strconv.FormatInt(int64(rest), 10) + "h"
	}
	if d < time.Minute {
		return "0m"
	}
	return strings.TrimSuffix(d.Truncate(time.Minute).String(), "0s")
}
