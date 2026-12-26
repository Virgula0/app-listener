package features

import (
	"math"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
)

// Trust is an exe's whitelist state, read from the guards' own rows.
type Trust uint8

const (
	// TrustUnlisted: no resource has a row for the exe.
	TrustUnlisted Trust = iota
	TrustAllowed
	// TrustBlocked: a blacklist row, or a whitelisted binary the tamper detector demoted.
	TrustBlocked
)

// Category is an exe's role among known system binaries, matched by inode.
type Category uint8

const (
	CategoryNone Category = iota
	CategoryShell
	CategoryInterpreter
	CategoryDownloader
	CategoryArchiver
	CategoryEncoder
)

// ExeInfo is what the daemon knows of an exe at analysis time (not at the event's time).
type ExeInfo struct {
	Trust      Trust
	Confined   bool
	Superseded bool
	// PlacedKnown: the exe's path was opened and named the same inode; RootPlaced then says
	// whether root owns every directory and link on the way.
	PlacedKnown, RootPlaced bool
	Category                Category
}

// ExeContext looks up an exe by its key; path is a display hint the lookup must verify.
type ExeContext interface {
	Exe(key forensics.InodeKey, path string) ExeInfo
}

// Input is one episode with what its features are judged against.
type Input struct {
	Episode *graph.Episode
	// Records are the episode's, in time order (graph.Selector).
	Records []forensics.Record
	// ProcExe names processes outside the episode (the root's parent); nil: the episode only.
	ProcExe func(forensics.ProcKey) forensics.InodeKey
	// Baseline nil: the dataset has no baseline before the episode, so nothing is "new".
	Baseline rules.Baseline
	// Context nil: the trust, placement and category columns stay at 0 with their has_* at 0.
	Context  ExeContext
	Classify graph.ClassifyFunc
}

// Vector is one episode's features: Raw values and their encoding (Values), in Schema order.
type Vector struct {
	Schema int       `json:"schema"`
	Values []float32 `json:"values"`
	Raw    []float64 `json:"raw"`
}

// Extract computes in's feature vector.
func Extract(in *Input) Vector {
	cp := *in
	if cp.Classify == nil {
		cp.Classify = graph.DefaultClassify
	}
	e := newEpisodeView(&cp)
	raw := make([]float64, numFeatures)
	e.identity(raw)
	e.files(raw)
	e.denials(raw)
	e.network(raw)
	e.causal(raw)
	return Vector{Schema: SchemaVersion, Values: encode(raw), Raw: raw}
}

func encode(raw []float64) []float32 {
	out := make([]float32, len(raw))
	for i, v := range raw {
		if math.IsNaN(v) || v < 0 {
			v = 0
		}
		switch Schema[i].Kind {
		case KindBool:
			if v != 0 {
				v = 1
			}
		case KindCount, KindMillis:
			v = math.Log1p(v)
		case KindFraction:
			v = min(v, 1)
		case KindRarity:
		}
		out[i] = float32(v)
	}
	return out
}

func boolf(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// weight is how many events a (possibly coalesced) record stands for.
func weight(r *forensics.Record) float64 { return float64(max(r.Count, 1)) }
