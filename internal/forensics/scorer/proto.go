// Package scorer scores episodes in a jailed worker (package sandbox): the daemon sends a model
// and samples, the worker decodes and scores them. Models parse attacker-influenced data, so the
// daemon side treats every reply as hostile, and a sample that can't be scored is reported
// (Result.Unscored), never dropped: crashing the worker must not hide an episode.
package scorer

import (
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"

	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
)

// A frame is a big-endian uint32 length and that many bytes. The session is: the model container,
// answered by helloOK or a refusal, then one JSON sample per reply.
const (
	maxSample  = 4 << 20
	maxReply   = 256 << 10
	maxReasons = 8
	helloOK    = "ok"
)

var (
	errFrame = errors.New("malformed frame")
	errReply = errors.New("malformed reply")
)

func writeFrame(w io.Writer, body []byte, limit int) error {
	if len(body) > limit {
		return fmt.Errorf("%w: %d bytes exceed %d", errFrame, len(body), limit)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(body))) //nolint:gosec // <= limit, far below 2^32
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(body)
	return err
}

func readFrame(r io.Reader, limit int) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if uint64(n) > uint64(limit) { //nolint:gosec // limits are positive constants
		return nil, fmt.Errorf("%w: %d bytes exceed %d", errFrame, n, limit)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, fmt.Errorf("%w: truncated: %w", errFrame, err)
	}
	return body, nil
}

// Score is one model's opinion of a sample.
type Score struct {
	Kind       model.Kind     `json:"kind"`
	Raw        float64        `json:"raw"`
	Percentile float64        `json:"percentile"`
	Why        []model.Reason `json:"why,omitempty"`
}

type reply struct {
	// Refused is why the worker won't score this sample; the rest is then empty.
	Refused string     `json:"refused,omitempty"`
	Scores  []Score    `json:"scores,omitempty"`
	Fused   float64    `json:"fused"`
	By      model.Kind `json:"by,omitzero"`
}

// parseReply decodes and checks the answer to s from a model holding kinds (ascending).
func parseReply(body []byte, s *model.Sample, kinds []model.Kind) (*reply, error) {
	var r reply
	if err := json.Unmarshal(body, &r, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("%w: %w", errReply, err)
	}
	if r.Refused != "" {
		return &reply{Refused: r.Refused}, nil
	}
	if len(r.Scores) != len(kinds) {
		return nil, fmt.Errorf("%w: %d scores for %d models", errReply, len(r.Scores), len(kinds))
	}
	best, byBest := 0.0, false
	for i := range r.Scores {
		sc := &r.Scores[i]
		if sc.Kind != kinds[i] {
			return nil, fmt.Errorf("%w: score %d is for %v, want %v", errReply, i, sc.Kind, kinds[i])
		}
		if err := checkScore(sc, s); err != nil {
			return nil, fmt.Errorf("%w: %v: %w", errReply, sc.Kind, err)
		}
		best = max(best, sc.Percentile)
		byBest = byBest || sc.Kind == r.By && sc.Percentile == r.Fused
	}
	if r.Fused != best || !byBest {
		return nil, fmt.Errorf("%w: fused %v by %v, the highest percentile is %v", errReply, r.Fused, r.By, best)
	}
	return &r, nil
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

// validReason: r holds only its kind's fields, and they name something in s. Ids are looked up in
// s.Names later, so a foreign one would word a cause that isn't there.
func validReason(k model.Kind, r *model.Reason, s *model.Sample) bool {
	if !(r.Weight >= 0) || math.IsInf(r.Weight, 0) {
		return false
	}
	only := model.Reason{Kind: r.Kind, Weight: r.Weight, Seen: r.Seen}
	switch {
	case k == model.KindRarity && r.Kind == model.ReasonTuple:
		only.Tuple, only.Exe = r.Tuple, r.Tuple.Exe
		return *r == only && slices.Contains(s.Tuples, r.Tuple)
	case k == model.KindMarkov && r.Kind == model.ReasonTransition:
		only.Exe, only.From, only.To = r.Exe, r.From, r.To
		return *r == only && hasTransition(s, r)
	case (k == model.KindIForest || k == model.KindAE) && r.Kind == model.ReasonFeature:
		only.Feature = r.Feature
		return *r == only && r.Feature >= 0 && r.Feature < len(features.Schema)
	}
	return false
}
