// Package episode groups forensics Records into episodes: a process subtree rooted at an exec,
// closed on tree exit, a max window, or early on a trigger (a secret read followed by any network
// event or exec in the tree) so a finding never waits for the tree to exit. What follows a trigger
// within TriggerGrace stays in its episode, until another process starts: a connect, what is sent and
// the answer are one act, and apart none of them says how much of the secret left. An episode opened
// after a trigger or window close starts with the tree's secret reads of the last MaxWindow
// (before its Start), so rules still see a read together with what follows it.
package episode

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
)

// DefaultMaxWindow is the longest an episode stays open.
const DefaultMaxWindow = 10 * time.Minute

// TriggerGrace is how long an episode takes records after its trigger.
const TriggerGrace = 5 * time.Second

// maxCarried bounds the reads an episode inherits, so one burst of reads cannot make every later
// episode of the tree quadratic in size.
const maxCarried = 64

const (
	opFork = "FORK"
	opExec = "EXEC"
)

// Closed reasons (graph.Episode.Closed).
const (
	ClosedExit    = "exit"
	ClosedWindow  = "window"
	ClosedTrigger = "trigger"
)

// Options tune Build; zero values take the defaults.
type Options struct {
	MaxWindow time.Duration
	Classify  graph.ClassifyFunc
}

// tree is one process subtree. exec: rooted at an exec seen in the records; otherwise an implicit
// root (a process whose exec predates them), which a member's exec leaves to root its own tree.
type tree struct {
	root forensics.ProcKey
	exec bool
	live map[forensics.ProcKey]bool
	open *graph.Episode
	// exited is the episode the tree's exit closed, at wall exitWall: see joinExited.
	exited   *graph.Episode
	exitWall int64
	// reads are the tree's last maxCarried secret reads, oldest first, kept across trigger and
	// window closes (dropped past MaxWindow, cleared on exit).
	reads []*forensics.Record
	// trigger is the process that triggered open.
	trigger forensics.ProcKey
}

type builder struct {
	opts  Options
	trees map[forensics.ProcKey]*tree
	out   []*graph.Episode
}

// Build resolves recs' process keys (graph.ResolveProcs) and returns their episodes in opening
// order; the last of a tree may still be open (Closed "").
func Build(recs []forensics.Record, opts Options) []graph.Episode {
	if opts.MaxWindow <= 0 {
		opts.MaxWindow = DefaultMaxWindow
	}
	rs := graph.ResolveProcs(recs)
	graph.SortRecords(rs)
	b := &builder{opts: opts, trees: map[forensics.ProcKey]*tree{}}
	for i := range rs {
		b.add(&rs[i])
	}
	out := make([]graph.Episode, len(b.out))
	for i, ep := range b.out {
		out[i] = *ep
	}
	return out
}

func (b *builder) treeOf(p forensics.ProcKey) *tree {
	t := b.trees[p]
	if t == nil {
		t = &tree{root: p, live: map[forensics.ProcKey]bool{p: true}}
		b.trees[p] = t
	}
	return t
}

func (b *builder) join(t *tree, p forensics.ProcKey) {
	if old := b.trees[p]; old != nil && old != t {
		delete(old.live, p)
	}
	b.trees[p] = t
	t.live[p] = true
}

// place puts r's process in its tree: a FORK child joins its parent's, an exec outside any
// exec-rooted tree roots a new one.
func (b *builder) place(r *forensics.Record) *tree {
	if r.Kind == forensics.KindLineage {
		switch r.Op {
		case opFork:
			if r.Parent.PID != 0 {
				b.join(b.treeOf(r.Parent), r.Proc)
			}
		case opExec:
			t := b.treeOf(r.Proc)
			switch {
			case t.exec:
			case t.root == r.Proc && len(t.live) <= 1:
				t.exec = true
			default:
				// A member's exec stays in the reader's lineage: it inherits the reads.
				b.join(&tree{root: r.Proc, exec: true, live: map[forensics.ProcKey]bool{},
					reads: slices.Clone(t.reads)}, r.Proc)
			}
		}
	}
	return b.treeOf(r.Proc)
}

func (b *builder) add(r *forensics.Record) {
	t := b.place(r)
	if t.joinExited(r) {
		return
	}
	t.closeBefore(r, b.opts.MaxWindow)
	if t.open == nil {
		b.open(t, r)
	}
	ep := t.open
	ep.Records = append(ep.Records, r.ID)
	ep.End = r.Wall
	addProc(ep, r.Proc)
	if r.Kind == forensics.KindLineage && r.Op == opFork && r.Parent.PID != 0 {
		addProc(ep, r.Parent)
	}

	switch {
	case len(t.reads) > 0 && (r.Kind == forensics.KindNet || r.Kind == forensics.KindLineage && r.Op == opExec):
		if ep.Trigger == 0 {
			ep.Trigger, t.trigger = r.Wall, r.Proc
		}
	case graph.IsSecretRead(r, b.opts.Classify):
		t.addRead(r)
	}
	if r.Kind == forensics.KindLineage && r.Op == "EXIT" {
		t.exit(r.Proc)
	}
}

// closeBefore closes the open episode if r is no part of it.
func (t *tree) closeBefore(r *forensics.Record, maxWindow time.Duration) {
	ep := t.open
	switch {
	case ep == nil:
	case time.Duration(r.Wall-ep.Start) > maxWindow:
		t.close(ClosedWindow)
	case ep.Trigger != 0 && (time.Duration(r.Wall-ep.Trigger) > TriggerGrace || r.Proc != t.trigger && starts(r)):
		t.close(ClosedTrigger)
	}
}

func starts(r *forensics.Record) bool {
	return r.Kind == forensics.KindLineage && (r.Op == opFork || r.Op == opExec)
}

func (t *tree) exit(p forensics.ProcKey) {
	delete(t.live, p)
	if len(t.live) == 0 {
		t.close(ClosedExit)
	}
}

// open starts t's episode at r, led by the reads within MaxWindow of r. ID and Start are r's own,
// so they stay unique per episode and history up to Start covers the closed episodes.
func (b *builder) open(t *tree, r *forensics.Record) {
	t.reads = slices.DeleteFunc(t.reads, func(read *forensics.Record) bool {
		return time.Duration(r.Wall-read.Wall) > b.opts.MaxWindow
	})
	ep := &graph.Episode{ID: episodeID(t.root, r.ID), Root: t.root, Start: r.Wall}
	for _, read := range t.reads {
		ep.Records = append(ep.Records, read.ID)
		addProc(ep, read.Proc)
	}
	t.open = ep
	b.out = append(b.out, ep)
}

func (t *tree) addRead(r *forensics.Record) {
	t.reads = append(t.reads, r)
	if len(t.reads) > maxCarried {
		t.reads = slices.Delete(t.reads, 0, len(t.reads)-maxCarried)
	}
}

// joinExited adds r to the episode t's exit closed when r is a guard record without KTime (an older
// dataset) of one of its processes, received within graph.ReceiveLag of the exit.
func (t *tree) joinExited(r *forensics.Record) bool {
	if t.open != nil || t.exited == nil || r.Kind != forensics.KindGuard || r.KTime != 0 ||
		time.Duration(r.Wall-t.exitWall) > graph.ReceiveLag || !slices.Contains(t.exited.Procs, r.Proc) {
		return false
	}
	t.exited.Records = append(t.exited.Records, r.ID)
	t.exited.End = max(t.exited.End, r.Wall)
	return true
}

func (t *tree) close(why string) {
	if t.open != nil {
		t.open.Closed = why
		if why == ClosedExit {
			t.exited, t.exitWall = t.open, t.open.End
		}
		t.open = nil
	}
	if why == ClosedExit {
		t.reads = nil
	}
}

func addProc(ep *graph.Episode, p forensics.ProcKey) {
	if !slices.Contains(ep.Procs, p) {
		ep.Procs = append(ep.Procs, p)
	}
}

// Opening is the id of the record that opened ep (its Records may start with carried reads).
func Opening(ep *graph.Episode) int64 {
	_, id, _ := strings.Cut(ep.ID, "#")
	n, _ := strconv.ParseInt(id, 10, 64)
	return n
}

// episodeID is stable across rebuilds: the root and the episode's first record.
func episodeID(root forensics.ProcKey, first int64) string {
	return root.BootID + ":" + strconv.FormatUint(uint64(root.PID), 10) + ":" +
		strconv.FormatUint(root.StartTime, 10) + "#" + strconv.FormatInt(first, 10)
}
