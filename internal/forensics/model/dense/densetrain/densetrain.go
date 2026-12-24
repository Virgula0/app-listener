// Package densetrain fits a dense network with GoMLX (trainer process only) and exports its tensors
// into a *dense.Net; it never writes a GoMLX checkpoint.
package densetrain

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"strconv"

	"github.com/gomlx/compute"
	"github.com/gomlx/compute/shapes"
	"github.com/gomlx/gomlx/core/graph"
	"github.com/gomlx/gomlx/core/tensors"
	gmodel "github.com/gomlx/gomlx/ml/model"
	"github.com/gomlx/gomlx/ml/train"
	"github.com/gomlx/gomlx/ml/train/loss"
	"github.com/gomlx/gomlx/ml/train/optimizer"

	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/dense"
)

// MinCorpus is the fewest episodes Fit trains on.
const MinCorpus = 32

const (
	batchMax     = 256
	maxEpochs    = 60
	maxSteps     = 4000
	patience     = 6
	learningRate = 3e-3
	// valShare is the 1/valShare of the corpus held out for early stopping.
	valShare = 10
	// minGain is the relative validation improvement that resets patience.
	minGain = 1e-4
)

// Config is what to fit.
type Config struct {
	Kind   model.Kind
	Hidden []int
	// Salt separates the random choices of networks fitted with one seed.
	Salt uint64
	// Classes, one per episode (0 or 1), makes the only output the logit of class 1. nil: the network
	// learns to reproduce its input.
	Classes []float32
	// Weights, with Classes, is how much each episode counts.
	Weights []float32
}

func (c *Config) outputs() int {
	if c.Classes != nil {
		return 1
	}
	return len(features.Schema)
}

// Fit trains the network on corpus. Every random choice (init, split, shuffles) comes from opts.Seed
// and c.Salt; the bytes repeat for the same Seed and Workers on one host (one worker and several sum
// in another order, and SIMD kernels differ between CPUs).
func Fit(ctx context.Context, c *Config, corpus []model.Sample, opts model.FitOptions) (*dense.Net, error) {
	res, err := fit(ctx, c, corpus, opts)
	if err != nil {
		return nil, err
	}
	res.backend.Finalize()
	return res.net, nil
}

// result keeps the GoMLX side for the export test.
type result struct {
	net     *dense.Net
	backend compute.Backend
	store   *gmodel.Store
	graphFn func(*gmodel.Scope, *graph.Node) *graph.Node
}

type trainer struct {
	c         *Config
	widths    []int
	raw       [][]float32
	rows      [][]float32 // raw, standardized
	train     []int
	val       []int
	rng       *rand.Rand
	mean, std []float32
	seen      []uint64
}

func fit(ctx context.Context, c *Config, corpus []model.Sample, opts model.FitOptions) (*result, error) {
	t, err := prepare(c, corpus, opts.Seed)
	if err != nil {
		return nil, err
	}
	backend, err := newBackend(max(opts.Workers, 1))
	if err != nil {
		return nil, fmt.Errorf("backend: %w", err)
	}
	res, err := t.run(ctx, backend)
	if err != nil {
		backend.Finalize()
		return nil, err
	}
	return res, nil
}

func prepare(c *Config, corpus []model.Sample, seed uint64) (*trainer, error) {
	dim := len(features.Schema)
	if len(corpus) < MinCorpus {
		return nil, fmt.Errorf("%d episodes, need at least %d", len(corpus), MinCorpus)
	}
	if c.Classes != nil && (len(c.Classes) != len(corpus) || len(c.Weights) != len(corpus)) {
		return nil, fmt.Errorf("%d classes, %d weights for %d episodes", len(c.Classes), len(c.Weights), len(corpus))
	}
	t := &trainer{c: c, widths: append(append([]int{dim}, c.Hidden...), c.outputs()),
		rng:  rand.New(rand.NewPCG(seed, c.Salt)), //nolint:gosec // reproducible from the seed, not a secret
		mean: make([]float32, dim), std: make([]float32, dim),
		seen: make([]uint64, dim)}
	sum, sq := make([]float64, dim), make([]float64, dim)
	for i := range corpus {
		v := corpus[i].Vector.Values
		if len(v) != dim {
			return nil, fmt.Errorf("episode %d has %d features, want %d", i, len(v), dim)
		}
		for k, x := range v {
			if math.IsNaN(float64(x)) || math.IsInf(float64(x), 0) {
				return nil, fmt.Errorf("episode %d feature %d is %v", i, k, x)
			}
			sum[k] += float64(x)
			sq[k] += float64(x) * float64(x)
			if x != 0 {
				t.seen[k]++
			}
		}
	}
	n := float64(len(corpus))
	for k := range dim {
		mu := sum[k] / n
		t.mean[k] = float32(mu)
		t.std[k] = float32(max(math.Sqrt(max(sq[k]/n-mu*mu, 0)), dense.StdFloor))
	}
	t.raw, t.rows = make([][]float32, len(corpus)), make([][]float32, len(corpus))
	for i := range corpus {
		t.raw[i] = corpus[i].Vector.Values
		t.rows[i] = make([]float32, dim)
		dense.Standardize(t.rows[i], corpus[i].Vector.Values, t.mean, t.std)
	}
	perm := t.rng.Perm(len(corpus))
	nVal := max(len(corpus)/valShare, 1)
	t.val, t.train = perm[:nVal], perm[nVal:]
	return t, nil
}

func layerScope(l int) string { return "l" + strconv.Itoa(l) }

func (t *trainer) graphFn(scope *gmodel.Scope, x *graph.Node) *graph.Node {
	g := x.Graph()
	for l := 0; l+1 < len(t.widths); l++ {
		sub := scope.In("%s", layerScope(l))
		w := sub.VariableWithShape("w", shapes.Make(x.DType(), t.widths[l], t.widths[l+1])).NodeValue(g)
		b := sub.VariableWithShape("b", shapes.Make(x.DType(), t.widths[l+1])).NodeValue(g)
		x = graph.Add(graph.MatMul(x, w), graph.ExpandLeftToRank(b, 2))
		if l+2 < len(t.widths) {
			x = graph.Tanh(x)
		}
	}
	return x
}

// initVariables creates every weight before the graph is built, Glorot-uniform from the seed, so
// initialization never depends on the backend's RNG.
func (t *trainer) initVariables(store *gmodel.Store) error {
	for l := 0; l+1 < len(t.widths); l++ {
		in, out := t.widths[l], t.widths[l+1]
		limit := math.Sqrt(6 / float64(in+out))
		w := make([]float32, in*out)
		for i := range w {
			w[i] = float32((t.rng.Float64()*2 - 1) * limit)
		}
		scope := store.RootScope().In("%s", layerScope(l))
		if _, err := scope.CreateVariable("w", tensors.FromFlatDataAndDimensions(w, in, out)); err != nil {
			return err
		}
		if _, err := scope.CreateVariable("b", tensors.FromFlatDataAndDimensions(make([]float32, out), out)); err != nil {
			return err
		}
	}
	return nil
}

func (t *trainer) run(ctx context.Context, backend compute.Backend) (*result, error) {
	store := gmodel.NewStore()
	if err := t.initVariables(store); err != nil {
		return nil, fmt.Errorf("init: %w", err)
	}
	tr := train.NewTrainer(backend, store, t.graphFn, t.lossFn(),
		optimizer.Adam().LearningRate(learningRate).Done(), nil, nil)
	batch := min(batchMax, len(t.train))
	var best *dense.Net
	var bestParams dense.Params
	bestLoss, stale, steps := math.Inf(1), 0, 0
	for epoch := 0; epoch < maxEpochs && stale < patience && steps < maxSteps; epoch++ {
		t.rng.Shuffle(len(t.train), func(i, j int) { t.train[i], t.train[j] = t.train[j], t.train[i] })
		// Only full batches: one compiled shape; the shuffle rotates the remainder in.
		for off := 0; off+batch <= len(t.train) && steps < maxSteps; off += batch {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if err := t.step(tr, t.train[off:off+batch]); err != nil {
				return nil, fmt.Errorf("train step: %w", err)
			}
			steps++
		}
		p, m, err := t.export(store)
		if err != nil {
			return nil, err
		}
		if l := t.valLoss(m); l < bestLoss*(1-minGain) {
			best, bestParams, bestLoss, stale = m, p, l, 0
		} else {
			stale++
		}
	}
	if best == nil {
		return nil, errors.New("no epoch ran")
	}
	if err := t.restore(store, &bestParams); err != nil {
		return nil, err
	}
	return &result{net: best, backend: backend, store: store, graphFn: t.graphFn}, nil
}

func (t *trainer) lossFn() train.LossFn {
	if t.c.Classes != nil {
		return loss.BinaryCrossentropyLogits
	}
	return loss.MeanSquaredError
}

func (t *trainer) step(tr *train.Trainer, idx []int) error {
	dim := t.widths[0]
	flat := make([]float32, 0, len(idx)*dim)
	for _, i := range idx {
		flat = append(flat, t.rows[i]...)
	}
	x := tensors.FromFlatDataAndDimensions(flat, len(idx), dim)
	labels := []*tensors.Tensor{x}
	if t.c.Classes != nil {
		classes, weights := make([]float32, len(idx)), make([]float32, len(idx))
		for k, i := range idx {
			classes[k], weights[k] = t.c.Classes[i], t.c.Weights[i]
		}
		labels = []*tensors.Tensor{tensors.FromFlatDataAndDimensions(classes, len(idx), 1),
			tensors.FromFlatDataAndDimensions(weights, len(idx), 1)}
	}
	defer func() {
		_ = x.FinalizeAll()
		if t.c.Classes != nil {
			for _, l := range labels {
				_ = l.FinalizeAll()
			}
		}
	}()
	metrics, err := tr.TrainStep(train.Batch{Inputs: []*tensors.Tensor{x}, Labels: labels})
	for _, m := range metrics {
		_ = m.FinalizeAll()
	}
	return err
}

// export reads the trained variables into an dense.Net, which re-validates them.
func (t *trainer) export(store *gmodel.Store) (dense.Params, *dense.Net, error) {
	p := dense.Params{Widths: t.widths, Mean: t.mean, Std: t.std, Seen: t.seen}
	for l := 0; l+1 < len(t.widths); l++ {
		w, err := read(store, "/"+layerScope(l)+"/w")
		if err != nil {
			return p, nil, err
		}
		b, err := read(store, "/"+layerScope(l)+"/b")
		if err != nil {
			return p, nil, err
		}
		p.W, p.B = append(p.W, w), append(p.B, b)
	}
	m, err := dense.New(t.c.Kind, t.c.outputs(), &p)
	if err != nil {
		return p, nil, fmt.Errorf("export: %w", err)
	}
	return p, m, nil
}

func read(store *gmodel.Store, path string) ([]float32, error) {
	v := store.GetVariable(path)
	if v == nil {
		return nil, fmt.Errorf("variable %s missing", path)
	}
	val, err := v.Value()
	if err != nil {
		return nil, fmt.Errorf("variable %s: %w", path, err)
	}
	return tensors.CopyFlatData[float32](val)
}

// restore puts best's weights back into the store, so the GoMLX graph is the exported model.
func (t *trainer) restore(store *gmodel.Store, best *dense.Params) error {
	for l := range best.W {
		in, out := t.widths[l], t.widths[l+1]
		for name, val := range map[string]*tensors.Tensor{
			"w": tensors.FromFlatDataAndDimensions(best.W[l], in, out),
			"b": tensors.FromFlatDataAndDimensions(best.B[l], out),
		} {
			path := "/" + layerScope(l) + "/" + name
			v := store.GetVariable(path)
			if v == nil {
				return fmt.Errorf("restore %s: variable missing", path)
			}
			if err := v.SetValue(val); err != nil {
				return fmt.Errorf("restore %s: %w", path, err)
			}
		}
	}
	return nil
}

func (t *trainer) valLoss(n *dense.Net) float64 {
	total := 0.0
	for _, i := range t.val {
		z, y := n.Run(t.raw[i])
		if t.c.Classes != nil {
			x := float64(y[0])
			total += float64(t.c.Weights[i]) * (max(x, 0) - x*float64(t.c.Classes[i]) + math.Log1p(math.Exp(-math.Abs(x))))
			continue
		}
		for k := range z {
			d := float64(z[k] - y[k])
			total += d * d
		}
	}
	if t.c.Classes != nil {
		return total / float64(len(t.val))
	}
	return total / float64(len(t.val)*t.widths[0])
}
