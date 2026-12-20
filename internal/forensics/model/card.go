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
	Episodes  int               `json:"episodes"`
	// Excluded are the episode ids train was told to leave out (poisoning review).
	Excluded []string `json:"excluded,omitempty"`
	HeldOut  int      `json:"held_out"`
	// Threshold is the fused score a finding needs; ExpectedPerDay the held-out rate above it.
	Threshold      float64            `json:"threshold"`
	ExpectedPerDay float64            `json:"expected_per_day"`
	Metrics        map[string]float64 `json:"metrics,omitempty"`
}

// CardOf decodes c's card.
func CardOf(c *Container) (Card, error) {
	var card Card
	if err := json.Unmarshal(c.Header.Card, &card); err != nil {
		return Card{}, fmt.Errorf("%w: card: %w", ErrBounds, err)
	}
	return card, nil
}
