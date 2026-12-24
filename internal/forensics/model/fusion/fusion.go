// Package fusion maps each model's raw score to its percentile on that model's own training
// scores and fuses them by max. It holds the alert threshold; it scores no sample itself.
package fusion

import (
	"errors"
	"fmt"
	"math"
	"slices"

	"github.com/Virgula0/app-listener/internal/forensics/model"
)

// GridPoints is the size of each kind's quantile table (probabilities i/(GridPoints-1)).
const GridPoints = 1001

// Fusion is the fitted percentile tables (kinds ascending) and the threshold a fused score must
// exceed to be a finding.
type Fusion struct {
	kinds     []model.Kind
	table     []float64 // len(kinds) rows of GridPoints, each non-decreasing
	count     []uint64
	threshold float64
}

// scorers are the kinds fusion may hold a table for.
var scorers = []model.Kind{model.KindRarity, model.KindMarkov, model.KindIForest, model.KindAE,
	model.KindClassifier}

// Fit builds one quantile table per kind from its training raw scores.
func Fit(raw map[model.Kind][]float64) (*Fusion, error) {
	if len(raw) == 0 {
		return nil, errors.New("fusion: no model scores")
	}
	f := &Fusion{threshold: 1}
	for _, k := range scorers { // fixed order: never the map's
		xs, ok := raw[k]
		if !ok {
			continue
		}
		if len(xs) == 0 {
			return nil, fmt.Errorf("fusion: no training scores for %v", k)
		}
		s := slices.Clone(xs)
		for _, x := range s {
			if math.IsNaN(x) || math.IsInf(x, 0) {
				return nil, fmt.Errorf("fusion: non-finite training score for %v", k)
			}
		}
		slices.Sort(s)
		f.kinds = append(f.kinds, k)
		f.count = append(f.count, uint64(len(s)))
		f.table = append(f.table, quantiles(s)...)
	}
	if len(f.kinds) != len(raw) {
		return nil, errors.New("fusion: scores for a kind that is not a scorer")
	}
	return f, nil
}

// quantiles is sorted's linearly interpolated quantile at each grid probability.
func quantiles(sorted []float64) []float64 {
	q := make([]float64, GridPoints)
	n := len(sorted)
	for i := range q {
		h := float64(n-1) * float64(i) / (GridPoints - 1)
		lo := int(h)
		q[i] = sorted[lo]
		if lo+1 < n {
			q[i] += (h - float64(lo)) * (sorted[lo+1] - sorted[lo])
		}
	}
	q[GridPoints-1] = sorted[n-1] // exact max: the tail starts there
	return q
}

// Percentile is raw's percentile for kind k, false when k has no table. Training scores map into
// [0, n/(n+1)] (right-continuous: a tied value gets the top of its run); a raw past the training
// max maps into (n/(n+1), 1) strictly increasing, so it ranks above every training score; below
// the min is 0. A non-finite raw is 1: a broken model must not hide an episode.
// A classifier's raw below model.Likely is 0: those tie by the thousand, and a tie ranks at its top.
func (f *Fusion) Percentile(k model.Kind, raw float64) (float64, bool) {
	i, ok := slices.BinarySearch(f.kinds, k)
	if !ok {
		return 0, false
	}
	if math.IsNaN(raw) || math.IsInf(raw, 0) {
		return 1, true
	}
	if k == model.KindClassifier && raw < model.Likely {
		return 0, true
	}
	q := f.table[i*GridPoints : (i+1)*GridPoints]
	n := float64(f.count[i])
	top := n / (n + 1)
	lo, hi := q[0], q[GridPoints-1]
	switch {
	case raw < lo:
		return 0, true
	case raw > hi:
		scale := hi - lo
		if scale <= 0 {
			scale = max(math.Abs(hi), 1)
		}
		x := (raw - hi) / scale
		p := top + (1-top)*x/(1+x)
		return min(max(p, math.Nextafter(top, 1)), math.Nextafter(1, 0)), true
	}
	// j: first grid point > raw, so q[j-1] <= raw < q[j]; raw == hi has j == GridPoints.
	j, _ := slices.BinarySearchFunc(q, raw, func(e, t float64) int {
		if e <= t {
			return -1
		}
		return 1
	})
	if j == GridPoints {
		return top, true
	}
	pos := float64(j-1) + (raw-q[j-1])/(q[j]-q[j-1])
	return pos / (GridPoints - 1) * top, true
}

// Fuse is the max percentile over raws' kinds that have a table, and the kind that gave it (the
// lowest kind on a tie); (0, 0) when none has one.
func (f *Fusion) Fuse(raws map[model.Kind]float64) (score float64, by model.Kind) {
	for _, k := range f.kinds {
		raw, ok := raws[k]
		if !ok {
			continue
		}
		if p, _ := f.Percentile(k, raw); by == 0 || p > score {
			score, by = p, k
		}
	}
	return score, by
}

// Threshold is the fused score a finding must exceed (1 until calibrated: nothing fires).
func (f *Fusion) Threshold() float64 { return f.threshold }

// SetThreshold sets the calibrated threshold, in [0, 1].
func (f *Fusion) SetThreshold(t float64) error {
	if !(t >= 0 && t <= 1) {
		return fmt.Errorf("fusion: threshold %v outside [0, 1]", t)
	}
	f.threshold = t
	return nil
}

// DefaultPerDay is the default findings budget.
const DefaultPerDay = 3

// ThresholdForBudget is the smallest threshold at which the held-out fused scores above it
// average at most perDay a day over spanDays, and that rate. Findings are scores strictly above
// the threshold, so the minimum exists: the (k+1)-th largest score for a budget of k findings, 0
// when the held-out set has no more than k.
func ThresholdForBudget(heldOut []float64, spanDays, perDay float64) (threshold, expectedPerDay float64, err error) {
	switch {
	case len(heldOut) == 0:
		return 0, 0, errors.New("fusion: no held-out scores")
	case !(spanDays > 0) || math.IsInf(spanDays, 0):
		return 0, 0, fmt.Errorf("fusion: held-out span %v days", spanDays)
	case !(perDay >= 0) || math.IsInf(perDay, 0):
		return 0, 0, fmt.Errorf("fusion: budget %v a day", perDay)
	}
	s := slices.Clone(heldOut)
	for _, x := range s {
		if !(x >= 0 && x <= 1) {
			return 0, 0, fmt.Errorf("fusion: fused score %v outside [0, 1]", x)
		}
	}
	slices.Sort(s)
	slices.Reverse(s)
	// Relative slack so a product like 0.29*100 = 28.999999999999996 still allows 29.
	k := math.Floor(perDay * spanDays * (1 + 1e-12))
	if k < float64(len(s)) {
		threshold = s[int(k)]
	}
	return threshold, ExpectedPerDay(heldOut, spanDays, threshold), nil
}

// ExpectedPerDay is how many held-out scores a day exceed threshold.
func ExpectedPerDay(heldOut []float64, spanDays, threshold float64) float64 {
	n := 0
	for _, x := range heldOut {
		if x > threshold {
			n++
		}
	}
	return float64(n) / spanDays
}
