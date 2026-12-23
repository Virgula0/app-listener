// Package assoc learns association rules from the baseline ("an episode where git runs ssh is one
// where ssh connects to port 22") and names those an unusual episode breaks. They explain an alert
// other models raised: they have no score, so they never raise one.
package assoc

import (
	"slices"

	"github.com/Virgula0/app-listener/internal/forensics/model"
)

const (
	// MaxRules bounds a model's rules, MaxBroken those listed for one episode.
	MaxRules  = 100
	MaxBroken = 8
	maxIf     = 2
	// A rule held in at least minHeld episodes and minPercent of those with its conditions.
	minHeld    = 20
	minPercent = 99
)

// Rule: an episode with every tuple of If also has Then. Their Count is 0.
type Rule struct {
	If   []model.Tuple
	Then model.Tuple
	// Of the training episodes with If, Held also had Then.
	Of, Held uint64
}

// Rules are strongest first.
type Rules []Rule

func strong(held, of uint64) bool { return held >= minHeld && held*100 >= of*minPercent }

// Broken lists the rules s breaks, strongest first: at most MaxBroken, one per missing thing.
func (rs Rules) Broken(s *model.Sample) []int {
	var out []int
	missing, e := map[subject]bool{}, episodeOf(s)
	for i := range rs {
		then := subjectOf(rs[i].Then)
		if missing[then] || !e.breaks(&rs[i]) {
			continue
		}
		missing[then] = true
		if out = append(out, i); len(out) == MaxBroken {
			break
		}
	}
	return out
}

// Valid reports whether every one of broken is a rule of rs that s breaks, each once in order: what a
// jailed worker says it found.
func (rs Rules) Valid(broken []int, s *model.Sample) bool {
	if len(broken) > MaxBroken {
		return false
	}
	e, last := episodeOf(s), -1
	for _, i := range broken {
		if i <= last || i >= len(rs) || !e.breaks(&rs[i]) {
			return false
		}
		last = i
	}
	return true
}

// episode is what happened in one.
type episode struct {
	tuples   map[model.Tuple]bool
	subjects map[subject]bool
}

func episodeOf(s *model.Sample) episode {
	e := episode{tuples: make(map[model.Tuple]bool, len(s.Tuples)), subjects: make(map[subject]bool, len(s.Tuples))}
	for _, t := range s.Tuples {
		t.Count = 0
		e.tuples[t], e.subjects[subjectOf(t)] = true, true
	}
	return e
}

// meets: e has all of r's conditions.
func (e *episode) meets(r *Rule) bool {
	return !slices.ContainsFunc(r.If, func(t model.Tuple) bool { return !e.tuples[t] })
}

// breaks: e meets r, and its program did nothing at all to what r expects. Another operation, a denied
// one above all, would make "but no ..." misleading.
func (e *episode) breaks(r *Rule) bool { return !e.subjects[subjectOf(r.Then)] && e.meets(r) }
