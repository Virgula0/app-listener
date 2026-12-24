// Package scorer scores episodes in a jailed worker (package sandbox): the daemon sends a model
// and samples, the worker decodes and scores them. Models parse attacker-influenced data, so the
// daemon side treats every reply as hostile, and a sample that can't be scored is reported
// (Result.Unscored), never dropped: crashing the worker must not hide an episode.
package scorer

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"math"
	"slices"

	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/assoc"
	"github.com/Virgula0/app-listener/internal/forensics/model/classifier"
)

// The session, in sandbox frames: the model container, answered by helloOK or a refusal, then one
// JSON sample per reply.
const (
	maxSample  = 4 << 20
	maxReply   = 256 << 10
	maxReasons = 8
	helloOK    = "ok"
)

var errReply = errors.New("malformed reply")

// Score is one model's opinion of a sample.
type Score struct {
	Kind       model.Kind     `json:"kind"`
	Raw        float64        `json:"raw"`
	Percentile float64        `json:"percentile"`
	Why        []model.Reason `json:"why,omitempty"`
}

// Verdict is every model's score of a sample, ascending kinds. Fused is the highest percentile and
// By the model that gave it.
type Verdict struct {
	Scores []Score    `json:"scores,omitempty"`
	Fused  float64    `json:"fused"`
	By     model.Kind `json:"by,omitzero"`
}

type reply struct {
	// Refused is why the worker won't score this sample; the rest is then empty.
	Refused string `json:"refused,omitempty"`
	Verdict `json:",inline"`
	// Broken indexes the model's association rules.
	Broken []int `json:"broken,omitempty"`
}

// parseReply decodes and checks the answer to s from a model holding kinds (ascending) and rules.
func parseReply(body []byte, s *model.Sample, kinds []model.Kind, rules assoc.Rules) (*reply, error) {
	var r reply
	if err := json.Unmarshal(body, &r, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("%w: %w", errReply, err)
	}
	if r.Refused != "" {
		return &reply{Refused: r.Refused}, nil
	}
	if err := r.Check(s, kinds); err != nil {
		return nil, err
	}
	if !rules.Valid(r.Broken, s) {
		return nil, fmt.Errorf("%w: the episode does not break the rules it names", errReply)
	}
	return &r, nil
}

// Check refuses a jailed worker's verdict on s from models of kinds (ascending) unless it is well
// formed and every reason names something in s.
func (v *Verdict) Check(s *model.Sample, kinds []model.Kind) error {
	if len(v.Scores) != len(kinds) {
		return fmt.Errorf("%w: %d scores for %d models", errReply, len(v.Scores), len(kinds))
	}
	best, byBest := 0.0, false
	for i := range v.Scores {
		sc := &v.Scores[i]
		if sc.Kind != kinds[i] {
			return fmt.Errorf("%w: score %d is for %v, want %v", errReply, i, sc.Kind, kinds[i])
		}
		if err := checkScore(sc, s); err != nil {
			return fmt.Errorf("%w: %v: %w", errReply, sc.Kind, err)
		}
		best = max(best, sc.Percentile)
		byBest = byBest || sc.Kind == v.By && sc.Percentile == v.Fused
	}
	if v.Fused != best || !byBest {
		return fmt.Errorf("%w: fused %v by %v, the highest percentile is %v", errReply, v.Fused, v.By, best)
	}
	return nil
}

func checkScore(sc *Score, s *model.Sample) error {
	switch {
	case math.IsNaN(sc.Raw) || math.IsInf(sc.Raw, 0):
		return errors.New("raw score is not finite")
	case !(sc.Percentile >= 0 && sc.Percentile <= 1):
		return fmt.Errorf("percentile %v", sc.Percentile)
	case len(sc.Why) > maxReasons:
		return fmt.Errorf("%d reasons", len(sc.Why))
	}
	for i := range sc.Why {
		if !validReason(sc.Kind, &sc.Why[i], s) {
			return fmt.Errorf("reason %d does not describe the sample", i)
		}
	}
	return nil
}

// hasTransition: one of the exe's sequences holds both of r's tokens.
func hasTransition(s *model.Sample, r *model.Reason) bool {
	return slices.ContainsFunc(s.Seqs, func(q model.Seq) bool {
		return q.Exe == r.Exe && (r.From == model.SeqStart || slices.Contains(q.Tokens, r.From)) &&
			(r.To == model.SeqEnd || slices.Contains(q.Tokens, r.To))
	})
}

// featureKinds give features as reasons.
var featureKinds = []model.Kind{model.KindIForest, model.KindAE, model.KindClassifier}

func within(i, n int) bool { return i >= 0 && i < n }

// validReason: r holds only its kind's fields, and they name something in s. Ids are looked up in
// s.Names later, so a foreign one would word a cause that isn't there.
func validReason(k model.Kind, r *model.Reason, s *model.Sample) bool {
	if !(r.Weight >= 0) || math.IsInf(r.Weight, 0) {
		return false
	}
	only := model.Reason{Kind: r.Kind, Weight: r.Weight, Seen: r.Seen}
	switch r.Kind {
	case model.ReasonTuple:
		only.Tuple, only.Exe = r.Tuple, r.Tuple.Exe
		return k == model.KindRarity && *r == only && slices.Contains(s.Tuples, r.Tuple)
	case model.ReasonTransition:
		only.Exe, only.From, only.To = r.Exe, r.From, r.To
		return k == model.KindMarkov && *r == only && hasTransition(s, r)
	case model.ReasonExample:
		only.Example = r.Example
		return k == model.KindClassifier && *r == only && within(r.Example, classifier.MaxGroups)
	case model.ReasonFeature:
		only.Feature = r.Feature
		return slices.Contains(featureKinds, k) && *r == only && within(r.Feature, len(features.Schema))
	}
	return false
}
