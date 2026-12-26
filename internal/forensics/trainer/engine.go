package trainer

import (
	"cmp"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"runtime"
	"runtime/debug"
	"slices"

	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/ae/aetrain"
	"github.com/Virgula0/app-listener/internal/forensics/model/assoc"
	"github.com/Virgula0/app-listener/internal/forensics/model/classifier/classifiertrain"
	"github.com/Virgula0/app-listener/internal/forensics/model/dense/densetrain"
	"github.com/Virgula0/app-listener/internal/forensics/model/fusion"
	"github.com/Virgula0/app-listener/internal/forensics/model/iforest"
	"github.com/Virgula0/app-listener/internal/forensics/model/markov"
	"github.com/Virgula0/app-listener/internal/forensics/model/rarity"
	"github.com/Virgula0/app-listener/internal/forensics/sandbox"
	"github.com/Virgula0/app-listener/internal/forensics/scorer"
)

const (
	// workerMemory makes the GC work harder well before RLIMIT_DATA (3 GiB) kills the worker.
	workerMemory = 2 << 30
	// maxWorkers caps the fitting threads.
	maxWorkers = 64
	// minHeldOut episodes are the fewest a percentile table is worth building on.
	minHeldOut = 20
)

// RunWorker is the jailed trainer's main; the result is its exit status.
func RunWorker() int {
	debug.SetMemoryLimit(workerMemory)
	debug.SetTraceback("none") // a crash's message is the daemon's error
	in, out := sandbox.Pipes()
	if err := serve(in, out); err != nil {
		fmt.Fprintln(os.Stderr, "trainer:", err)
		return 1
	}
	return 0
}

func serve(in io.Reader, out io.Writer) error { return serveWith(in, out, defaultCaps) }

func serveWith(in io.Reader, out io.Writer, limits caps) error {
	send := func(a *answer) error {
		b, err := json.Marshal(a)
		if err != nil {
			return err
		}
		return sandbox.WriteFrame(out, b, maxAnswer)
	}
	e := &engine{caps: limits, say: func(stage string) error { return send(&answer{Stage: stage}) }}
	if err := e.receive(in); err != nil {
		return err
	}
	if sandbox.Role() != "" {
		runtime.GOMAXPROCS(e.p.Workers)
	}
	res, c, err := e.run(context.Background())
	if err != nil {
		return send(&answer{Refused: err.Error()})
	}
	if err = send(&answer{Result: res}); err != nil || c == nil {
		return err
	}
	blob, err := model.Encode(c)
	if err != nil {
		return err
	}
	return sandbox.WriteFrame(out, blob, model.MaxContainer)
}

// pool keeps at most limit samples: a uniform subset of all it saw.
type pool struct {
	limit, seen int
	rng         *rand.Rand
	ord         []int
	smp         []model.Sample
}

func (p *pool) add(ord int, s *model.Sample) {
	p.seen++
	if len(p.smp) < p.limit {
		p.ord, p.smp = append(p.ord, ord), append(p.smp, *s)
		return
	}
	if i := p.rng.IntN(p.seen); i < p.limit {
		p.ord[i], p.smp[i] = ord, *s
	}
}

type engine struct {
	p         Params
	caps      caps
	say       func(stage string) error
	fit, held pool
	examples  []model.Sample // for the classifier alone
}

func (e *engine) begin() {
	e.fit = pool{limit: e.caps.fit, rng: rand.New(rand.NewPCG(e.p.Seed, 1))}   //nolint:gosec // reproducible subset
	e.held = pool{limit: e.caps.held, rng: rand.New(rand.NewPCG(e.p.Seed, 2))} //nolint:gosec // idem
}

func (e *engine) add(ord int, s *model.Sample) {
	if s.Label != nil {
		e.examples = append(e.examples, *s)
		return
	}
	if e.p.Review || s.Start < e.p.Split {
		e.fit.add(ord, s)
	} else {
		e.held.add(ord, s)
	}
}

func (e *engine) receive(in io.Reader) error {
	body, err := sandbox.ReadFrame(in, maxSample)
	if err != nil {
		return err
	}
	err = json.Unmarshal(body, &e.p)
	if err != nil {
		return err
	}
	e.p.Workers = min(max(e.p.Workers, 1), maxWorkers)
	e.begin()
	for ord := 0; ; {
		if body, err = sandbox.ReadFrame(in, maxSample); err != nil {
			return err
		}
		if len(body) == 0 {
			return nil
		}
		var s model.Sample
		if err := json.Unmarshal(body, &s); err != nil {
			return err
		}
		if len(s.Vector.Values) != len(features.Schema) {
			return fmt.Errorf("sample %d has %d features", ord, len(s.Vector.Values))
		}
		e.add(ord, &s)
		if s.Label == nil {
			ord++ // an example is no episode of the snapshot
		}
	}
}

func (e *engine) options() model.FitOptions {
	return model.FitOptions{Seed: e.p.Seed, Workers: e.p.Workers}
}

// run answers the request; no container when reviewing.
func (e *engine) run(ctx context.Context) (*result, *model.Container, error) {
	if e.p.Review {
		if len(e.fit.smp) < 2 {
			return nil, nil, fmt.Errorf("the snapshot has %d episodes: nothing to compare", len(e.fit.smp))
		}
		rare, err := e.rarest(ctx)
		return &result{Rare: rare}, nil, err
	}
	res, c, err := e.train(ctx)
	if err != nil {
		return nil, nil, err
	}
	res.Rare, err = e.rarest(ctx)
	return res, c, err
}

func (e *engine) train(ctx context.Context) (*result, *model.Container, error) {
	if len(e.fit.smp) < densetrain.MinCorpus || len(e.held.smp) < minHeldOut {
		return nil, nil, fmt.Errorf("the snapshot has %d episodes to fit and, in the newest part of the baseline, %d to "+
			"calibrate on, want at least %d and %d: record a longer baseline", len(e.fit.smp), len(e.held.smp),
			densetrain.MinCorpus, minHeldOut)
	}
	// While the baseline was young every program and endpoint was new: fitted on that, the vector
	// models would take novelty for normal. The count models need those first sightings.
	warm := slices.DeleteFunc(slices.Clone(e.fit.smp), func(s model.Sample) bool { return s.Start < e.p.Warm })
	if len(warm) < densetrain.MinCorpus {
		warm = e.fit.smp
	}
	c := &model.Container{Header: model.Header{Schema: features.SchemaVersion, SchemaHash: features.SchemaHash(),
		SampleVersion: model.SampleVersion}}
	var models []model.Model
	for _, f := range []struct {
		kind   model.Kind
		fit    model.Fitter
		corpus []model.Sample
	}{{model.KindRarity, rarity.Fit, e.fit.smp}, {model.KindMarkov, markov.Fit, e.fit.smp},
		{model.KindIForest, iforest.Fit, warm}, {model.KindAE, aetrain.Fit, warm}} {
		if err := e.say("fitting " + f.kind.String()); err != nil {
			return nil, nil, err
		}
		m, err := f.fit(ctx, f.corpus, e.options())
		if err != nil {
			return nil, nil, err
		}
		models, c.Sections = append(models, m), append(c.Sections, m.Sections()...)
	}
	res := &result{Metrics: map[string]float64{}}
	if e.p.Classify {
		m, err := e.classifier(ctx, warm, res)
		if err != nil {
			return nil, nil, err
		}
		if m != nil {
			models, c.Sections = append(models, m), append(c.Sections, m.Sections()...)
		}
	}
	if err := e.say("looking for association rules"); err != nil {
		return nil, nil, err
	}
	// Also from the held-out episodes: rules have no score to calibrate.
	rs, err := assoc.Fit(ctx, slices.Concat(e.fit.smp, e.held.smp))
	if err != nil {
		return nil, nil, err
	}
	err = e.say("calibrating")
	if err != nil {
		return nil, nil, err
	}
	fu, err := e.calibrate(models, res)
	if err != nil {
		return nil, nil, err
	}
	c.Sections = slices.Concat(c.Sections, fu.Sections(), rs.Sections())
	return res, c, nil
}

// classifier fits the classifier, or says in res why there is none: the other models do without it.
func (e *engine) classifier(ctx context.Context, normal []model.Sample, res *result) (model.Model, error) {
	if err := e.say("learning the attacks"); err != nil {
		return nil, err
	}
	m, rep, err := classifiertrain.Fit(ctx, normal, e.examples, e.options())
	switch {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case err != nil:
		res.NoClassifier = fmt.Sprintf("%.200s", err.Error())
		return nil, nil
	}
	res.Metrics["classifier_auc"], res.Metrics["classifier_caught"], res.Metrics["classifier_false"] = rep.AUC, rep.Caught, rep.False
	return m, nil
}

// table fits the percentile tables on smp's raw scores and returns those scores too.
func table(models []model.Model, smp []model.Sample) (*fusion.Fusion, map[model.Kind][]float64, error) {
	raw := map[model.Kind][]float64{}
	for _, m := range models {
		xs := make([]float64, len(smp))
		for i := range smp {
			xs[i], _ = m.Score(&smp[i])
		}
		raw[m.Kind()] = xs
	}
	f, err := fusion.Fit(raw) // refuses a non-finite score: such an episode would calibrate itself silent
	return f, raw, err
}

// asNew is every sample's fused percentile as if it were a new episode. Judged by a table it is
// part of, each kind's highest score lands exactly on the table's top: those ties would swallow a
// small budget and promise fewer findings than new episodes raise. So it is judged without it.
func asNew(f *fusion.Fusion, raw map[model.Kind][]float64, n int) ([]float64, error) {
	fused := fuseAll(f, raw, n)
	rest, top := map[model.Kind][]float64{}, map[model.Kind]int{}
	for k, xs := range raw {
		i := slices.Index(xs, slices.Max(xs))
		rest[k], top[k] = slices.Delete(slices.Clone(xs), i, i+1), i
	}
	without, err := fusion.Fit(rest)
	if err != nil {
		return nil, err
	}
	for k, i := range top {
		p, _ := without.Percentile(k, raw[k][i])
		fused[i] = max(fused[i], p)
	}
	return fused, nil
}

func fuseAll(f *fusion.Fusion, raw map[model.Kind][]float64, n int) []float64 {
	out := make([]float64, n)
	for i := range out {
		one := make(map[model.Kind]float64, len(raw))
		for k, xs := range raw {
			one[k] = xs[i]
		}
		out[i], _ = f.Fuse(one)
	}
	return out
}

// calibrate builds the percentile tables and the threshold on the held-out episodes. The fitted
// ones won't do: rarity finds what it counted normal, so any new pair would exceed its whole
// table and drown the other models.
func (e *engine) calibrate(models []model.Model, res *result) (*fusion.Fusion, error) {
	held := e.held.smp
	f, raw, err := table(models, held)
	if err != nil {
		return nil, err
	}
	days := e.p.HeldOutDays * float64(len(held)) / float64(e.held.seen) // a subset stands for less time
	fused, err := asNew(f, raw, len(held))
	if err != nil {
		return nil, err
	}
	thr, perDay, err := fusion.ThresholdForBudget(fused, days, e.p.PerDay)
	if err != nil {
		return nil, err
	}
	if err := f.SetThreshold(thr); err != nil {
		return nil, err
	}
	res.ExpectedPerDay = perDay
	for k, xs := range raw {
		s := slices.Sorted(slices.Values(xs))
		res.Metrics[k.String()+"_median"], res.Metrics[k.String()+"_max"] = s[len(s)/2], s[len(s)-1]
	}
	return f, nil
}

// rarest lists the episodes that stand out most among all those kept, fitted on themselves.
func (e *engine) rarest(ctx context.Context) ([]Rare, error) {
	if e.p.Top <= 0 {
		return nil, nil
	}
	if err := e.say("looking for the rarest episodes"); err != nil {
		return nil, err
	}
	smp, ord := slices.Concat(e.fit.smp, e.held.smp), slices.Concat(e.fit.ord, e.held.ord)
	pairs, err := rarity.Fit(ctx, smp, e.options())
	if err != nil {
		return nil, err
	}
	trees, err := iforest.Fit(ctx, smp, e.options())
	if err != nil {
		return nil, err
	}
	models := []model.Model{pairs.(*rarity.Model).LeaveOneOut(), trees}
	f, raw, err := table(models, smp)
	if err != nil {
		return nil, err
	}
	fused := fuseAll(f, raw, len(smp))
	sum := func(i int) (t float64) {
		for _, m := range models {
			p, _ := f.Percentile(m.Kind(), raw[m.Kind()][i])
			t += p
		}
		return t
	}
	idx := make([]int, len(smp))
	for i := range idx {
		idx[i] = i
	}
	slices.SortFunc(idx, func(a, b int) int {
		// Each model's own maximum ties at the top: the other model decides.
		return cmp.Or(cmp.Compare(fused[b], fused[a]), cmp.Compare(sum(b), sum(a)), cmp.Compare(ord[a], ord[b]))
	})
	out := make([]Rare, 0, min(e.p.Top, len(idx)))
	for _, i := range idx[:cap(out)] {
		r := Rare{Ordinal: ord[i], Verdict: scorer.Judge(models, f, &smp[i])}
		for j := range r.Scores {
			for k := range r.Scores[j].Why {
				if w := &r.Scores[j].Why[k]; w.Kind == model.ReasonFeature && w.Seen > 0 {
					w.Seen-- // itself: like the pairs, count the other episodes
				}
			}
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, errors.New("no episodes")
	}
	return out, nil
}
