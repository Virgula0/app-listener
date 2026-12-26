package features

import (
	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
)

// Record ops the groups match.
const (
	opExec    = "EXEC"
	opConnect = "CONNECT"
	opSend    = "SEND"
)

// maxDepth bounds the parent walk of tree_depth: lineage is recorded data, so a cycle is possible.
const maxDepth = 64

// episodeView is what every group reads: each process's exe, each exe's display path, and the
// tree's parent links, all from the episode's own records.
type episodeView struct {
	in      *Input
	ep      *graph.Episode
	recs    []forensics.Record
	exeOf   map[forensics.ProcKey]forensics.InodeKey
	pathOf  map[forensics.InodeKey]string
	parent  map[forensics.ProcKey]forensics.ProcKey
	exes    []forensics.InodeKey
	rootRec *forensics.Record
	infos   map[forensics.InodeKey]ExeInfo
}

func newEpisodeView(in *Input) *episodeView {
	e := &episodeView{in: in, ep: in.Episode, recs: in.Records, exeOf: map[forensics.ProcKey]forensics.InodeKey{},
		pathOf: map[forensics.InodeKey]string{}, parent: map[forensics.ProcKey]forensics.ProcKey{},
		infos: map[forensics.InodeKey]ExeInfo{}}
	seen := map[forensics.InodeKey]bool{}
	for i := range e.recs {
		r := &e.recs[i]
		if r.Proc == e.ep.Root && (e.rootRec == nil || r.Kind == forensics.KindLineage && r.Op == opExec) {
			e.rootRec = r
		}
		if r.Kind == forensics.KindLineage && r.Parent.PID != 0 && r.Op != "EXIT" {
			e.parent[r.Proc] = r.Parent
		}
		if r.Exe.IsZero() {
			continue
		}
		e.exeOf[r.Proc] = r.Exe
		if r.ExePath != "" && e.pathOf[r.Exe] == "" {
			e.pathOf[r.Exe] = r.ExePath
		}
		if !seen[r.Exe] {
			seen[r.Exe] = true
			e.exes = append(e.exes, r.Exe)
		}
	}
	return e
}

// exe is p's exe: from the episode, else from ProcExe.
func (e *episodeView) exe(p forensics.ProcKey) forensics.InodeKey {
	if k, ok := e.exeOf[p]; ok {
		return k
	}
	if e.in.ProcExe != nil {
		return e.in.ProcExe(p)
	}
	return forensics.InodeKey{}
}

// rootExe is the root's exe after its exec, when the episode shows one.
func (e *episodeView) rootExe() forensics.InodeKey {
	if e.rootRec != nil && !e.rootRec.Exe.IsZero() {
		return e.rootRec.Exe
	}
	return e.exe(e.ep.Root)
}

// info is the context's answer for exe, cached; the zero ExeInfo without a context.
func (e *episodeView) info(exe forensics.InodeKey) ExeInfo {
	if e.in.Context == nil || exe.IsZero() {
		return ExeInfo{}
	}
	if v, ok := e.infos[exe]; ok {
		return v
	}
	v := e.in.Context.Exe(exe, e.pathOf[exe])
	e.infos[exe] = v
	return v
}

func (e *episodeView) depth(p forensics.ProcKey) int {
	d := 0
	for p != e.ep.Root && d < maxDepth {
		up, ok := e.parent[p]
		if !ok {
			break
		}
		p = up
		d++
	}
	return d
}

func (e *episodeView) history() rules.History {
	if e.in.Baseline == nil {
		return nil
	}
	return e.in.Baseline
}

// isContact is a connect or send with an endpoint, not denied (as the rules count contacts).
func isContact(r *forensics.Record) bool {
	return r.Kind == forensics.KindNet && (r.Op == opConnect || r.Op == opSend) && r.Endpoint != "" &&
		r.Outcome != forensics.OutcomeDenied
}
