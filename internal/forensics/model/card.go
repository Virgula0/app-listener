package model

import (
	"encoding/json"
	"fmt"

	"github.com/Virgula0/app-listener/internal/forensics/doc"
)

// Card is the model card: what a model was fitted on and how. Window bounds every "never seen"
// claim the model's reasons make.
type Card struct {
	Name string `json:"name"`
	// Dataset and Snapshot (the sealed segment chain head train took) name the training data.
	Dataset  string     `json:"dataset"`
	Snapshot string     `json:"snapshot"`
	Window   doc.Window `json:"window"`
	Created  int64      `json:"created"`
	// Binary is the app-listener version that fitted it; Libraries the ML library versions.
	Binary    string            `json:"binary"`
	Libraries map[string]string `json:"libraries,omitempty"`
	Kinds     []Kind            `json:"kinds"`
	// Episodes were in the snapshot (Excluded left out). Fitted of them trained the models and
	// HeldOut calibrated them; fewer than Episodes when only a random subset was used.
	Episodes int `json:"episodes"`
	Fitted   int `json:"fitted"`
	HeldOut  int `json:"held_out"`
	// Excluded are the episode ids train was told to leave out (poisoning review).
	Excluded []string `json:"excluded,omitempty"`
	// Seed and Workers make a training repeatable: the same ones on the same host give the same model.
	Seed    uint64 `json:"seed"`
	Workers int    `json:"workers"`
	// Threshold is the fused score a finding needs; ExpectedPerDay the held-out rate above it.
	Threshold      float64            `json:"threshold"`
	ExpectedPerDay float64            `json:"expected_per_day"`
	Metrics        map[string]float64 `json:"metrics,omitempty"`
	// Examples is what the classifier learned from, NoClassifier why there is none though one was asked
	// for. Attacks names what it was shown, by Label.Group.
	Examples     *Examples      `json:"examples,omitempty"`
	NoClassifier string         `json:"no_classifier,omitempty"`
	Attacks      map[int]string `json:"attacks,omitempty"`
	// Rules is how many association rules it holds. RuleNames names what they expect: the thing
	// missing from an episode has no name there.
	Rules     int               `json:"rules,omitempty"`
	RuleNames map[uint64]string `json:"rule_names,omitempty"`
}

// Examples counts the classifier's: episodes made from scripts, and findings by the user's verdict.
type Examples struct {
	Scripted  int `json:"scripted,omitempty"`
	Harmless  int `json:"harmless,omitempty"`
	Malicious int `json:"malicious,omitempty"`
	Benign    int `json:"benign,omitempty"`
}

// CardOf decodes c's card.
func CardOf(c *Container) (Card, error) {
	var card Card
	if err := json.Unmarshal(c.Header.Card, &card); err != nil {
		return Card{}, fmt.Errorf("%w: card: %w", ErrBounds, err)
	}
	return card, nil
}
