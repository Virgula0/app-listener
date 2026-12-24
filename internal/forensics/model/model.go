// Package model is the contract every forensics anomaly model implements: the Sample it scores,
// the Reasons it gives, and the data-only container (with its MAC) it is stored and loaded in.
// Models only produce findings; nothing here can change a guard decision.
package model

import (
	"context"
	"fmt"
)

// Kind names a model family; it tags the container sections each model owns.
type Kind uint8

const (
	KindRarity Kind = 1 + iota
	KindMarkov
	KindIForest
	KindAE
	// KindFusion holds the percentile tables and threshold, not a scorer.
	KindFusion
	// KindAssoc holds association rules (package assoc): they explain an alert and score nothing. A
	// model without them is complete.
	KindAssoc
	// KindClassifier recognizes attacks it was shown (package classifier). Optional too.
	KindClassifier
)

var kindNames = map[Kind]string{
	KindRarity: "rarity", KindMarkov: "markov", KindIForest: "iforest", KindAE: "ae", KindFusion: "fusion",
	KindAssoc: "assoc", KindClassifier: "classifier",
}

func (k Kind) String() string {
	if s, ok := kindNames[k]; ok {
		return s
	}
	return fmt.Sprintf("kind(%d)", uint8(k))
}

func (k Kind) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

func (k *Kind) UnmarshalText(b []byte) error {
	for kk, s := range kindNames {
		if s == string(b) {
			*k = kk
			return nil
		}
	}
	return fmt.Errorf("unknown model kind %q", b)
}

// Model is a fitted model on the scorer side. Score must be pure: no I/O, bounded time.
type Model interface {
	Kind() Kind
	// Score is the raw anomaly score (higher = more unusual) and why, largest Weight first.
	Score(s *Sample) (raw float64, why []Reason)
	// Sections encode the model for the container; Decoder reverses them.
	Sections() []Section
}

// Likely is the probability from which the classifier takes an episode for an attack, Plausible the one
// from which its score counts at all: between them the alert budget decides, measured on this host's
// ordinary episodes. Most are near 0, and their order there says nothing.
const (
	Likely    = 0.5
	Plausible = 0.1
)

// Decoder rebuilds a model from its own sections (already bounds-checked by Decode).
type Decoder func(secs []Section) (Model, error)

// FitOptions are shared by every Fitter.
type FitOptions struct {
	// Seed makes fitting reproducible.
	Seed    uint64
	Workers int
}

// Fitter trains one model kind on the corpus (trainer process only; ctx cancels).
type Fitter func(ctx context.Context, corpus []Sample, opts FitOptions) (Model, error)

// ReasonKind says which field of a Reason names the cause.
type ReasonKind uint8

const (
	// ReasonTuple: Tuple was rare or unseen for its exe (rarity).
	ReasonTuple ReasonKind = 1 + iota
	// ReasonTransition: From -> To was rare or unseen for Exe (Markov).
	ReasonTransition
	// ReasonFeature: Feature (a features.Schema index) contributed (iforest, AE, classifier).
	ReasonFeature
	// ReasonExample: Example is the group of attacks the classifier learned (Card.Attacks) that looks
	// most like it.
	ReasonExample
)

// Reason is one structured cause of a score, never free text: explain words it. Seen is the
// cause's count in the training data (0: never), over the model card's window.
type Reason struct {
	Kind    ReasonKind `json:"kind"`
	Weight  float64    `json:"weight"`
	Tuple   Tuple      `json:"tuple,omitzero"`
	Exe     uint64     `json:"exe,omitempty"`
	From    Token      `json:"from,omitempty"`
	To      Token      `json:"to,omitempty"`
	Feature int        `json:"feature,omitempty"`
	Example int        `json:"example,omitempty"`
	Seen    uint64     `json:"seen"`
}
