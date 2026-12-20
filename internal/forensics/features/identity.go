package features

import (
	"math"
	"strings"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
)

const dayNanos = float64(24 * time.Hour)

// Display-path shapes. A path is never an identity; these only describe where the inode was
// executed from, as the kernel named it.
var (
	homePrefixes = []string{"/home/", "/root/"}
	tmpPrefixes  = []string{"/tmp/", "/var/tmp/", "/dev/shm/"}
)

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// unnamedPath: a memfd, or a file deleted after it was executed.
func unnamedPath(p string) bool {
	return strings.HasPrefix(p, "/memfd:") || strings.HasSuffix(p, " (deleted)")
}

func (e *episodeView) identity(raw []float64) {
	e.exeAge(raw)
	e.trust(raw)
	for _, exe := range e.exes {
		p := e.pathOf[exe]
		raw[exeInHome] = max(raw[exeInHome], boolf(hasAnyPrefix(p, homePrefixes)))
		raw[exeTmpOrigin] = max(raw[exeTmpOrigin], boolf(hasAnyPrefix(p, tmpPrefixes)))
		raw[exeUnnamed] = max(raw[exeUnnamed], boolf(unnamedPath(p)))
	}
	e.lineage(raw)
	for _, p := range e.ep.Procs {
		raw[treeDepth] = max(raw[treeDepth], float64(e.depth(p)))
	}
	raw[treeProcs] = float64(len(e.ep.Procs))
	if e.rootRec != nil {
		uid := e.rootRec.UID
		raw[uidRoot] = boolf(uid == 0)
		raw[uidSystem] = boolf(uid > 0 && uid < 1000)
	}
}

func (e *episodeView) exeAge(raw []float64) {
	b := e.in.Baseline
	raw[hasBaseline] = boolf(b != nil)
	root := e.rootExe()
	if b == nil || root.IsZero() {
		return
	}
	first, ok := b.FirstSeen(root)
	if !ok {
		raw[exeUnseen] = 1
		return
	}
	raw[hasExeAge] = 1
	raw[exeAgeDays] = max(0, float64(e.ep.Start-first)/dayNanos)
}

// trust: the actors are the exes with an event on a resource (any outcome); placement and the
// supersede mark look at every exe of the tree.
func (e *episodeView) trust(raw []float64) {
	if e.in.Context == nil {
		return
	}
	raw[hasTrust] = 1
	actors := map[forensics.InodeKey]bool{}
	for i := range e.recs {
		r := &e.recs[i]
		if r.Kind == forensics.KindLineage || r.Resource == "" || graph.GateOf(r) != "" {
			continue
		}
		if exe := e.exe(r.Proc); !exe.IsZero() {
			actors[exe] = true
		}
	}
	for exe := range actors {
		in := e.info(exe)
		switch in.Trust {
		case TrustAllowed:
			raw[actorsAllowed]++
		case TrustBlocked:
			raw[actorsBlocked]++
		default:
			raw[actorsUnlisted]++
		}
		raw[actorConfined] = max(raw[actorConfined], boolf(in.Confined))
	}
	raw[hasRootPlaced] = boolf(e.info(e.rootExe()).PlacedKnown)
	for _, exe := range e.exes {
		in := e.info(exe)
		raw[exeSuperseded] = max(raw[exeSuperseded], boolf(in.Superseded))
		raw[exeNotRootPlaced] = max(raw[exeNotRootPlaced], boolf(in.PlacedKnown && !in.RootPlaced))
	}
}

// lineage: how rarely, in the baseline, the root's parent exe exec'd the root's exe, and how
// rarely that parent exec'd anything. Laplace-smoothed, so an unseen pair is rare, not infinite.
func (e *episodeView) lineage(raw []float64) {
	b := e.in.Baseline
	if b == nil || e.rootRec == nil || e.rootRec.Kind != forensics.KindLineage || e.rootRec.Op != opExec {
		return
	}
	parent, root := e.exe(e.rootRec.Parent), e.rootExe()
	if parent.IsZero() || root.IsZero() {
		return
	}
	raw[hasLineage] = 1
	pair, from, kids := b.Execs(parent, root)
	execs, parents := b.ExecTotals()
	raw[lineageRarity] = -math.Log(float64(pair+1) / float64(from+kids+1))
	raw[parentRarity] = -math.Log(float64(from+1) / float64(execs+parents+1))
}
