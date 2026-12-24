// Package aetrain fits the ae autoencoder (trainer process only).
package aetrain

import (
	"context"
	"fmt"

	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/ae"
	"github.com/Virgula0/app-listener/internal/forensics/model/dense/densetrain"
)

var _ model.Fitter = Fit

// Fit trains the autoencoder on corpus; the same Seed and Workers give the same bytes on one host.
func Fit(ctx context.Context, corpus []model.Sample, opts model.FitOptions) (model.Model, error) {
	net, err := densetrain.Fit(ctx, &densetrain.Config{Kind: model.KindAE, Hidden: []int{32, 8, 32}, Salt: 0x6165},
		corpus, opts)
	if err != nil {
		return nil, fmt.Errorf("ae: %w", err)
	}
	m, err := ae.Decode(net.Sections())
	if err != nil {
		return nil, fmt.Errorf("ae: %w", err)
	}
	return m, nil
}
