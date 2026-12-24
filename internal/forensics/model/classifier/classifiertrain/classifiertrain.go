// Package classifiertrain fits the classifier (trainer process only).
package classifiertrain

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"

	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/classifier"
	"github.com/Virgula0/app-listener/internal/forensics/model/dense"
	"github.com/Virgula0/app-listener/internal/forensics/model/dense/densetrain"
)

const (
	// MinEach is the fewest examples of either class worth learning from.
	MinEach = 10
	// minAUC is the worst ranking of attacks above harmless episodes, on groups left out of the
	// fitting, that is still worth using (0.5 is a coin toss).
	minAUC = 0.7
	folds  = 5
	// ownWeight is how much a verdict of the user counts next to a scripted example.
	ownWeight = 5
	// maxNormal baseline episodes, and at least normalShare per example, stand for normal use.
	maxNormal   = 20_000
	normalShare = 4
	minNormal   = 2000
)

// Report is how well the attacks of a group were told from harmless episodes by a network that never
// saw the group.
type Report struct {
	// AUC is the chance that an attack scores above a harmless episode.
	AUC float64
	// Caught is the share of attacks scored model.Likely or higher, False that of harmless episodes.
	Caught, False float64
}

type set struct {
	smp     []model.Sample
	classes []float32
	weights []float32
	group   []int // -1: a baseline episode
}

func (s *set) add(smp *model.Sample, class, weight float32, group int) {
	s.smp, s.classes = append(s.smp, *smp), append(s.classes, class)
	s.weights, s.group = append(s.weights, weight), append(s.group, group)
}

// Fit trains on examples (each with a Label) and normal, the baseline's episodes. An error that is not
// ctx's says why these examples make no usable classifier.
func Fit(ctx context.Context, normal, examples []model.Sample, opts model.FitOptions) (*classifier.Model, Report, error) {
	all, err := collect(normal, examples, opts.Seed)
	if err != nil {
		return nil, Report{}, err
	}
	rep, err := crossValidate(ctx, all, opts)
	if err != nil {
		return nil, Report{}, err
	}
	if rep.AUC < minAUC {
		return nil, rep, fmt.Errorf("the attacks can't be told from harmless episodes (%.2f of 1, want %.2f)", rep.AUC, minAUC)
	}
	net, err := fit(ctx, all, opts)
	if err != nil {
		return nil, Report{}, err
	}
	m, err := describe(net, all)
	return m, rep, err
}

func collect(normal, examples []model.Sample, seed uint64) (*set, error) {
	s := &set{}
	bad, good := 0, 0
	for i := range examples {
		l := examples[i].Label
		if l == nil || l.Group < 0 || l.Malicious && l.Group >= classifier.MaxGroups {
			return nil, errors.New("an example without a valid label")
		}
		class, weight := float32(0), float32(1)
		if l.Own {
			weight = ownWeight
		}
		if l.Malicious {
			class = 1
			bad++
		} else {
			good++
		}
		s.add(&examples[i], class, weight, l.Group)
	}
	if bad < MinEach || good < MinEach {
		return nil, fmt.Errorf("%d malicious and %d benign examples, want at least %d of each", bad, good, MinEach)
	}
	n := min(max(normalShare*len(examples), minNormal), maxNormal, len(normal))
	rng := rand.New(rand.NewPCG(seed, 0x636c)) //nolint:gosec // reproducible subset
	for _, i := range rng.Perm(len(normal))[:n] {
		s.add(&normal[i], 0, 1, -1)
	}
	return s, nil
}

// fit weighs both classes the same, however many episodes each has.
func fit(ctx context.Context, s *set, opts model.FitOptions) (*dense.Net, error) {
	var sum [2]float32
	for i, w := range s.weights {
		sum[int(s.classes[i])] += w
	}
	weights := make([]float32, len(s.weights))
	for i, w := range s.weights {
		weights[i] = w * float32(len(s.weights)) / (2 * sum[int(s.classes[i])])
	}
	net, err := densetrain.Fit(ctx, &densetrain.Config{Kind: model.KindClassifier, Hidden: []int{24}, Salt: 0x636c,
		Classes: s.classes, Weights: weights}, s.smp, opts)
	if err != nil {
		return nil, fmt.Errorf("classifier: %w", err)
	}
	return net, nil
}

// folds is each episode's fold: a whole attack group shares one.
func (s *set) folds() func(i int) int {
	groups := map[int]bool{}
	for i, g := range s.group {
		if s.classes[i] == 1 {
			groups[g] = true
		}
	}
	fold := map[int]int{}
	for i, g := range slices.Sorted(maps.Keys(groups)) {
		fold[g] = i % folds
	}
	return func(i int) int {
		if f, ok := fold[s.group[i]]; ok {
			return f
		}
		return i % folds
	}
}

// crossValidate judges every episode by a network that saw nothing of its group: variants of one
// attack are near copies, so splitting them would only measure memory.
func crossValidate(ctx context.Context, s *set, opts model.FitOptions) (Report, error) {
	foldOf := s.folds()
	var logits [2][]float64
	for f := range folds {
		in, out := &set{}, []int{}
		attacks := 0
		for i := range s.smp {
			if foldOf(i) == f {
				out = append(out, i)
				continue
			}
			in.add(&s.smp[i], s.classes[i], s.weights[i], s.group[i])
			attacks += int(s.classes[i])
		}
		if attacks == 0 || len(out) == 0 {
			continue
		}
		net, err := fit(ctx, in, opts)
		if err != nil {
			return Report{}, err
		}
		for _, i := range out {
			_, y := net.Run(s.smp[i].Vector.Values)
			c := int(s.classes[i])
			logits[c] = append(logits[c], float64(y[0]))
		}
	}
	if len(logits[0]) == 0 || len(logits[1]) == 0 {
		return Report{}, errors.New("the examples are all of one attack: nothing to check the classifier on")
	}
	return Report{AUC: auc(logits[0], logits[1]), Caught: likely(logits[1]), False: likely(logits[0])}, nil
}

func likely(logits []float64) float64 {
	n := 0
	for _, x := range logits {
		if x >= 0 {
			n++
		}
	}
	return float64(n) / float64(len(logits))
}

// auc is the chance that one of bad is above one of good, a tie counting half.
func auc(good, bad []float64) float64 {
	good = slices.Sorted(slices.Values(good))
	sum := 0.0
	for _, x := range bad {
		below, _ := slices.BinarySearch(good, x)
		above, _ := slices.BinarySearchFunc(good, x, func(g, x float64) int {
			return cmp.Or(cmp.Compare(g, x), -1)
		})
		sum += float64(below+above) / 2
	}
	return sum / float64(len(good)*len(bad))
}

// describe adds what the reasons rest on: the mean harmless episode and each attack group's.
func describe(net *dense.Net, s *set) (*classifier.Model, error) {
	dim := len(features.Schema)
	sums, n := map[int][]float64{}, map[int]int{}
	for i := range s.smp {
		g := -1 // every harmless one
		if s.classes[i] == 1 {
			g = s.group[i]
		}
		if sums[g] == nil {
			sums[g] = make([]float64, dim)
		}
		z, _ := net.Run(s.smp[i].Vector.Values)
		for k, x := range z {
			sums[g][k] += float64(x)
		}
		n[g]++
	}
	p := classifier.Params{Net: net}
	mean := func(g int) []float32 {
		out := make([]float32, dim)
		for k, x := range sums[g] {
			out[k] = float32(x / float64(n[g]))
		}
		return out
	}
	p.Base = mean(-1)
	for g := range classifier.MaxGroups {
		if n[g] > 0 {
			p.Groups, p.Likely = append(p.Groups, int32(g)), append(p.Likely, mean(g)...)
		}
	}
	return classifier.New(&p)
}
