package scorer

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"runtime"
	"runtime/debug"

	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/ae"
	"github.com/Virgula0/app-listener/internal/forensics/model/assoc"
	"github.com/Virgula0/app-listener/internal/forensics/model/classifier"
	"github.com/Virgula0/app-listener/internal/forensics/model/fusion"
	"github.com/Virgula0/app-listener/internal/forensics/model/iforest"
	"github.com/Virgula0/app-listener/internal/forensics/model/markov"
	"github.com/Virgula0/app-listener/internal/forensics/model/rarity"
	"github.com/Virgula0/app-listener/internal/forensics/sandbox"
)

// decoders lists the scoring models in the order their scores travel: ascending kinds.
var decoders = []struct {
	kind   model.Kind
	decode model.Decoder
}{
	{model.KindRarity, rarity.Decode},
	{model.KindMarkov, markov.Decode},
	{model.KindIForest, iforest.Decode},
	{model.KindAE, ae.Decode},
	{model.KindClassifier, classifier.Decode},
}

// KindsOf are the scoring models c holds, ascending.
func KindsOf(c *model.Container) []model.Kind {
	var out []model.Kind
	for _, d := range decoders {
		if len(c.Of(d.kind)) > 0 {
			out = append(out, d.kind)
		}
	}
	return out
}

// Worker process limits: one sample is scored at a time, and the GC works harder well before
// the jail's RLIMIT_DATA (1 GiB) kills the worker.
const (
	workerProcs  = 2
	workerMemory = 512 << 20
)

// RunWorker is the jailed scorer's main; the result is its exit status.
func RunWorker() int {
	runtime.GOMAXPROCS(workerProcs)
	debug.SetMemoryLimit(workerMemory)
	debug.SetTraceback("none") // a crash's message is the daemon's log line
	in, out := sandbox.Pipes()
	if err := serve(in, out); err != nil {
		fmt.Fprintln(os.Stderr, "scorer:", err)
		return 1
	}
	return 0
}

func serve(in io.Reader, out io.Writer) error { return serveWith(in, out, injectedFault) }

// serveWith answers samples until in ends; before sees each one first (test faults).
func serveWith(in io.Reader, out io.Writer, before func(*model.Sample) error) error {
	blob, err := sandbox.ReadFrame(in, model.MaxContainer)
	if err != nil {
		return err
	}
	e, err := newEngine(blob)
	if err != nil {
		return errors.Join(err, sandbox.WriteFrame(out, []byte(err.Error()), maxReply))
	}
	if err := sandbox.WriteFrame(out, []byte(helloOK), maxReply); err != nil {
		return err
	}
	for {
		body, err := sandbox.ReadFrame(in, maxSample)
		if errors.Is(err, io.EOF) && !errors.Is(err, sandbox.ErrFrame) {
			return nil
		}
		if err != nil {
			return err
		}
		if body, err = e.answer(body, before); err != nil {
			return err
		}
		if err := sandbox.WriteFrame(out, body, maxReply); err != nil {
			return err
		}
	}
}

type engine struct {
	models []model.Model
	fusion *fusion.Fusion
	rules  assoc.Rules
}

// newEngine decodes blob's models. Every one needs a percentile table and every table a model:
// a score that can't be fused would silently not count.
func newEngine(blob []byte) (*engine, error) {
	c, err := model.Decode(blob)
	if err == nil {
		err = model.CheckSchema(&c.Header)
	}
	if err != nil {
		return nil, err
	}
	e := &engine{}
	if e.rules, err = assoc.Decode(c.Of(model.KindAssoc)); err != nil {
		return nil, err
	}
	if e.fusion, err = fusion.Decode(c.Of(model.KindFusion)); err != nil {
		return nil, err
	}
	for _, d := range decoders {
		secs := c.Of(d.kind)
		if _, fused := e.fusion.Percentile(d.kind, 0); fused != (len(secs) > 0) {
			return nil, fmt.Errorf("%w: %v has a model or a percentile table, not both", model.ErrBounds, d.kind)
		}
		if len(secs) == 0 {
			continue
		}
		m, err := d.decode(secs)
		if err != nil {
			return nil, err
		}
		e.models = append(e.models, m)
	}
	return e, nil
}

func (e *engine) answer(body []byte, before func(*model.Sample) error) ([]byte, error) {
	var s model.Sample
	if err := json.Unmarshal(body, &s); err != nil {
		return nil, err
	}
	if err := before(&s); err != nil {
		return nil, err
	}
	return json.Marshal(e.score(&s))
}

func (e *engine) score(s *model.Sample) *reply {
	if n := len(s.Vector.Values); n != len(features.Schema) {
		return &reply{Refused: fmt.Sprintf("%d features, want %d", n, len(features.Schema))}
	}
	return &reply{Verdict: Judge(e.models, e.fusion, s), Broken: e.rules.Broken(s)}
}

// Judge scores s with models (ascending kinds, each with a table in f).
func Judge(models []model.Model, f *fusion.Fusion, s *model.Sample) Verdict {
	var v Verdict
	raws := map[model.Kind]float64{}
	for _, m := range models {
		raw, why := m.Score(s)
		raws[m.Kind()] = raw
		p, _ := f.Percentile(m.Kind(), raw)
		for i := range why {
			why[i].Weight = finite(why[i].Weight)
		}
		v.Scores = append(v.Scores, Score{Kind: m.Kind(), Raw: finite(raw), Percentile: p, Why: why})
	}
	v.Fused, v.By = f.Fuse(raws)
	return v
}

// finite makes x encodable. Percentile already ranked a non-finite score 1 (it hides nothing).
func finite(x float64) float64 {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return math.MaxFloat64
	}
	return x
}
