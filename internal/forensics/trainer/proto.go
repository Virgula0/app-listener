// Package trainer fits the anomaly models in a jailed worker (package sandbox, role train). The
// daemon sends samples (numbers and keyed ids: no path, no key) and gets a model container and the
// rarest episodes back. Like the scorer's, every answer is treated as hostile.
package trainer

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"

	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/scorer"
)

// The session, in sandbox frames: Params, one sample per frame and an empty frame; then answers,
// the last one with a Result, followed (unless reviewing) by the container.
const (
	maxSample = 4 << 20
	maxAnswer = 1 << 20
	// maxStages bounds the progress answers a worker may send.
	maxStages  = 256
	maxMetrics = 32
	// MaxTop bounds the rarest episodes one run lists.
	MaxTop = 100
)

// Params are one run's settings.
type Params struct {
	// Review only ranks the episodes by rarity; otherwise a model is fitted too.
	Review  bool   `json:"review,omitempty"`
	Seed    uint64 `json:"seed"`
	Workers int    `json:"workers"`
	// Episodes from Split (wall ns) on are held out of fitting: they calibrate the percentiles and
	// the threshold. Those before Warm, when every program was new, don't train the vector models.
	Warm  int64 `json:"warm"`
	Split int64 `json:"split"`
	// HeldOutDays is the time collected since Split; PerDay the findings budget.
	HeldOutDays float64 `json:"held_out_days"`
	PerDay      float64 `json:"per_day"`
	// Top is how many of the rarest episodes to list.
	Top int `json:"top"`
	// Classify also fits the classifier, on the samples sent with a Label.
	Classify bool `json:"classify,omitempty"`
}

// caps bound what is fitted: above them a seeded random subset is.
type caps struct{ fit, held int }

// defaultCaps fit in about 2 GiB of the train role's 3 (jail.c).
var defaultCaps = caps{fit: 200_000, held: 50_000}

// reviewKinds are the models that rank the rarest episodes: they need no calibration.
var reviewKinds = []model.Kind{model.KindRarity, model.KindIForest}

var trainKinds = []model.Kind{model.KindRarity, model.KindMarkov, model.KindIForest, model.KindAE}

// kindsFor are the kinds a run's container must hold.
func kindsFor(p *Params, r *result) []model.Kind {
	if p.Classify && r.NoClassifier == "" {
		return append(slices.Clone(trainKinds), model.KindClassifier)
	}
	return trainKinds
}

// Rare is one of the rarest episodes: the Ordinal-th sample sent.
type Rare struct {
	Ordinal        int `json:"ordinal"`
	scorer.Verdict `json:",inline"`
}

// Check refuses reasons that don't describe s, the sample r names. Run can't: it keeps no samples.
func (r *Rare) Check(s *model.Sample) error { return r.Verdict.Check(s, reviewKinds) }

type result struct {
	Rare           []Rare             `json:"rare,omitempty"`
	ExpectedPerDay float64            `json:"expected_per_day"`
	Metrics        map[string]float64 `json:"metrics,omitempty"`
	// NoClassifier is why there is none though Params.Classify asked for one.
	NoClassifier string `json:"no_classifier,omitempty"`
}

// answer is one worker frame: exactly one field is set.
type answer struct {
	Stage   string  `json:"stage,omitempty"`
	Refused string  `json:"refused,omitempty"`
	Result  *result `json:"result,omitempty"`
}

var (
	errAnswer  = errors.New("malformed answer")
	metricName = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
)

// check validates r against a run that sent n samples.
func (r *result) check(p *Params, n int) error {
	if len(r.Rare) > p.Top || len(r.Metrics) > maxMetrics {
		return fmt.Errorf("%w: %d rare episodes, %d metrics", errAnswer, len(r.Rare), len(r.Metrics))
	}
	seen := map[int]bool{}
	for i := range r.Rare {
		o := r.Rare[i].Ordinal
		if o < 0 || o >= n || seen[o] {
			return fmt.Errorf("%w: rare episode %d of %d", errAnswer, o, n)
		}
		seen[o] = true
	}
	if !(r.ExpectedPerDay >= 0) || math.IsInf(r.ExpectedPerDay, 0) {
		return fmt.Errorf("%w: %v findings a day", errAnswer, r.ExpectedPerDay)
	}
	for k, v := range r.Metrics {
		if !metricName.MatchString(k) || math.IsNaN(v) || math.IsInf(v, 0) {
			return fmt.Errorf("%w: metric %.40q", errAnswer, k)
		}
	}
	return nil
}
