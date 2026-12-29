package trainer

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"io"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
	"github.com/Virgula0/app-listener/internal/forensics/scorer"
)

const day = int64(24 * time.Hour)

// corpusOf is n episodes spread over 10 days, from a few exes doing a few things.
func corpusOf(n int, seed uint64) []model.Sample {
	r := rand.New(rand.NewPCG(seed, 1))
	out := make([]model.Sample, n)
	for i := range out {
		v := make([]float32, len(features.Schema))
		for k := range v {
			v[k] = float32(r.NormFloat64())
		}
		exe := r.Uint64N(5) + 1<<63
		out[i] = model.Sample{Start: int64(i) * 10 * day / int64(n),
			Vector: features.Vector{Schema: features.SchemaVersion, Values: v},
			Seqs:   []model.Seq{{Exe: exe}}}
		for range 2 + r.IntN(8) { // enough variety that few scores tie
			out[i].Seqs[0].Tokens = append(out[i].Seqs[0].Tokens, model.Token(8*(1+r.UintN(9))))
		}
		for range 1 + r.IntN(5) {
			o := r.Uint64N(20)
			out[i].Tuples = append(out[i].Tuples, model.Tuple{Exe: exe, Edge: 3, Object: o*o + 1<<62, Count: 2})
		}
	}
	return out
}

func params() Params {
	return Params{Seed: 7, Workers: 4, Warm: 1 * day, Split: 8 * day, HeldOutDays: 2, PerDay: 3, Top: 5}
}

func feedOf(corpus []model.Sample) Feed {
	return func(send func(*model.Sample) error) error {
		for i := range corpus {
			if err := send(&corpus[i]); err != nil {
				return err
			}
		}
		return nil
	}
}

// inProcess is a client whose worker is a goroutine running serve over real pipes.
func inProcess(t *testing.T, serve func(in io.Reader, out io.Writer) error) (c *Client, stops *atomic.Int32) {
	t.Helper()
	stops = new(atomic.Int32)
	return &Client{start: func() (*worker, error) {
		inR, inW, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		outR, outW, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		go func() {
			_ = serve(inR, outW)
			_ = inR.Close()
			_ = outW.Close()
		}()
		return &worker{in: inW, out: outR, stop: func() error {
			stops.Add(1)
			return errors.Join(inW.Close(), outR.Close())
		}}, nil
	}}, stops
}

func trained(t *testing.T, p Params, corpus []model.Sample) *Outcome {
	t.Helper()
	c, _ := inProcess(t, serve)
	out, err := c.Run(t.Context(), &p, feedOf(corpus))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// judge scores smp as the scoring worker would.
func judge(t *testing.T, c *model.Container, smp []model.Sample) []scorer.Verdict {
	t.Helper()
	var ms []model.Model
	for i, dec := range []model.Decoder{rarity.Decode, markov.Decode, iforest.Decode, ae.Decode} {
		m, err := dec(c.Of(trainKinds[i]))
		if err != nil {
			t.Fatal(err)
		}
		ms = append(ms, m)
	}
	out := make([]scorer.Verdict, len(smp))
	for i := range smp {
		out[i] = scorer.Judge(ms, decoded(t, c), &smp[i])
	}
	return out
}

func decoded(t *testing.T, c *model.Container) *fusion.Fusion {
	t.Helper()
	f, err := fusion.Decode(c.Of(model.KindFusion))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// The promise `train` prints: over the held-out part, no more findings a day than the budget, and
// not needlessly fewer.
func TestTrain_ThresholdMeetsBudget(t *testing.T) {
	corpus := corpusOf(1000, 1)
	out := trained(t, params(), corpus)
	if out.ExpectedPerDay != 3 {
		t.Errorf("expected %v findings a day, want the budget of 3", out.ExpectedPerDay)
	}
	if out.Threshold <= 0 || out.Threshold >= 1 || out.Threshold != decoded(t, out.Container).Threshold() {
		t.Errorf("threshold = %v, container has %v", out.Threshold, decoded(t, out.Container).Threshold())
	}
	if out.Fitted != 800 || out.HeldOut != 200 || out.Sent != 1000 {
		t.Errorf("fitted %d, held out %d of %d", out.Fitted, out.HeldOut, out.Sent)
	}
	// Recount with the stored model, as the scoring worker will judge.
	over := 0
	for _, v := range judge(t, out.Container, corpus[800:]) {
		if v.Fused > out.Threshold {
			over++
		}
	}
	if over != 6 {
		t.Errorf("%d held-out episodes exceed the threshold in 2 days, want 6", over)
	}
}

// A pair only the held-out part has must score as unseen: had it been fitted, the threshold would
// be set on episodes the model knows.
func TestTrain_HeldOutNotFitted(t *testing.T) {
	corpus := corpusOf(1000, 1)
	only := model.Tuple{Exe: 1 << 63, Edge: 5, Object: 99, Count: 1}
	for i := 800; i < 1000; i++ {
		corpus[i].Tuples = append(corpus[i].Tuples, only)
	}
	m, err := rarity.Decode(trained(t, params(), corpus).Container.Of(model.KindRarity))
	if err != nil {
		t.Fatal(err)
	}
	_, why := m.Score(&model.Sample{Tuples: []model.Tuple{only, corpus[0].Tuples[0]}})
	seen := map[uint64]uint64{}
	for _, r := range why {
		seen[r.Tuple.Object] = r.Seen
	}
	if seen[99] != 0 || seen[corpus[0].Tuples[0].Object] == 0 {
		t.Errorf("seen = %v: want the held-out pair unseen and the fitted one seen", seen)
	}
}

func TestTrain_SameSeedSameBytes(t *testing.T) {
	corpus := corpusOf(400, 1)
	blob := func(p Params) []byte {
		b, err := model.Encode(trained(t, p, corpus).Container)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	a := blob(params())
	if !bytes.Equal(a, blob(params())) {
		t.Error("the same seed gave another model")
	}
	other := params()
	other.Seed++
	if bytes.Equal(a, blob(other)) {
		t.Error("control: the seed changes nothing")
	}
}

func TestTrain_TooFewEpisodesRefused(t *testing.T) {
	for name, n := range map[string]int{"none": 0, "one": 1, "few": 39, "few held out": 60} {
		c, _ := inProcess(t, serve)
		p := params()
		if _, err := c.Run(t.Context(), &p, feedOf(corpusOf(n, 1))); err == nil || !strings.Contains(err.Error(), "episodes") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The rate `train` prints must hold for episodes it never saw, also with a budget so small that it
// falls among the models' own maxima, and when only a subset was fitted.
func TestTrain_RateHoldsOnNewEpisodes(t *testing.T) {
	corpus, fresh := corpusOf(1000, 1), corpusOf(4000, 2) // 100 a day
	for name, tc := range map[string]struct {
		limits caps
		perDay float64
	}{
		"whole":        {defaultCaps, 3},
		"small budget": {defaultCaps, 1},
		"subset":       {caps{fit: 300, held: 100}, 3},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c, _ := inProcess(t, func(in io.Reader, out io.Writer) error { return serveWith(in, out, tc.limits) })
			p := params()
			p.PerDay = tc.perDay
			out, err := c.Run(t.Context(), &p, feedOf(corpus))
			if err != nil {
				t.Fatal(err)
			}
			over := 0
			for _, v := range judge(t, out.Container, fresh) {
				if v.Fused > out.Threshold {
					over++
				}
			}
			if rate := float64(over) / 40; out.ExpectedPerDay != tc.perDay || rate < tc.perDay/4 || rate > tc.perDay*3 {
				t.Errorf("budget %v a day: promised %v, new episodes give %v", tc.perDay, out.ExpectedPerDay, rate)
			}
		})
	}
}

func TestReview_RarestFirst(t *testing.T) {
	corpus := corpusOf(500, 1)
	odd := &corpus[123]
	odd.Tuples = []model.Tuple{{Exe: 77, Edge: 9, Object: 88, Count: 1}}
	for k := range odd.Vector.Values {
		odd.Vector.Values[k] = 40
	}
	p := params()
	p.Review = true
	out := trained(t, p, corpus)
	if out.Container != nil {
		t.Error("a review returned a model")
	}
	if len(out.Rare) != p.Top || out.Rare[0].Ordinal != 123 {
		t.Fatalf("rarest = %+v", out.Rare)
	}
	for i := range out.Rare {
		r := &out.Rare[i]
		if err := r.Check(&corpus[r.Ordinal]); err != nil {
			t.Errorf("rare %d: %v", i, err)
		}
		if i > 0 && r.Fused > out.Rare[i-1].Fused {
			t.Error("not sorted")
		}
	}
	if err := out.Rare[0].Check(&corpus[0]); err == nil {
		t.Error("reasons for one episode were accepted for another")
	}
	if got := trained(t, params(), corpus).Rare; len(got) != p.Top || got[0].Ordinal != 123 {
		t.Errorf("train lists %+v as the rarest it kept", got)
	}
}

// hostile reads everything like a real worker, then writes frames.
func hostile(frames ...[]byte) func(io.Reader, io.Writer) error {
	return func(in io.Reader, out io.Writer) error {
		for {
			b, err := sandbox.ReadFrame(in, maxSample)
			if err != nil {
				return err
			}
			if len(b) == 0 {
				break
			}
		}
		for _, f := range frames {
			if _, err := out.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(f))), f...)); err != nil {
				return err
			}
		}
		return nil
	}
}

// goodFrames are what the real worker answers a training on corpus.
func goodFrames(t *testing.T, corpus []model.Sample, p *Params) (res result, blob []byte) {
	t.Helper()
	e := &engine{p: *p, caps: defaultCaps, say: func(string) error { return nil }}
	e.begin()
	ord := 0
	for i := range corpus {
		e.add(ord, &corpus[i])
		if corpus[i].Label == nil {
			ord++
		}
	}
	r, c, err := e.run(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if blob, err = model.Encode(c); err != nil {
		t.Fatal(err)
	}
	return *r, blob
}

// A compromised trainer may answer anything: only a well formed model and list get through.
func TestTrainer_RejectsMalformedReply(t *testing.T) {
	corpus, p := corpusOf(300, 1), params()
	res, blob := goodFrames(t, corpus, &p)
	frame := func(edit func(*result)) []byte {
		r := res
		r.Rare = slices.Clone(res.Rare)
		r.Metrics = map[string]float64{}
		edit(&r)
		b, err := json.Marshal(&answer{Result: &r})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	good := frame(func(*result) {})
	run := func(frames ...[]byte) error {
		c, stops := inProcess(t, hostile(frames...))
		out, err := c.Run(t.Context(), &p, feedOf(corpus))
		if err != nil && out != nil {
			t.Error("an outcome came with an error")
		}
		if stops.Load() == 0 {
			t.Error("the worker was left running")
		}
		return err
	}
	if err := run(good, blob); err != nil {
		t.Fatalf("control: %v", err)
	}
	dc, err := model.Decode(blob)
	if err != nil {
		t.Fatal(err)
	}
	without := func(k model.Kind) []byte {
		c := *dc
		c.Sections = slices.DeleteFunc(slices.Clone(dc.Sections), func(s model.Section) bool { return s.Kind == k })
		b, err := model.Encode(&c)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	schema := *dc
	schema.Header.Schema++
	badSchema, err := model.Encode(&schema)
	if err != nil {
		t.Fatal(err)
	}
	for name, frames := range map[string][][]byte{
		"nothing":              nil,
		"not json":             {[]byte("\x00")},
		"unknown member":       {[]byte(`{"extra":1}`)},
		"neither":              {[]byte(`{}`)},
		"no container":         {good},
		"garbage container":    {good, []byte("ALFMODEL junk")},
		"truncated container":  {good, blob[:len(blob)-1]},
		"other schema":         {good, badSchema},
		"missing model":        {good, without(model.KindAE)},
		"missing fusion":       {good, without(model.KindFusion)},
		"too many rare":        {frame(func(r *result) { r.Rare = append(r.Rare, r.Rare[0]) }), blob},
		"repeated rare":        {frame(func(r *result) { r.Rare[1] = r.Rare[0] }), blob},
		"negative ordinal":     {frame(func(r *result) { r.Rare[0].Ordinal = -1 }), blob},
		"ordinal past the end": {frame(func(r *result) { r.Rare[0].Ordinal = len(corpus) }), blob},
		"negative rate":        {frame(func(r *result) { r.ExpectedPerDay = -1 }), blob},
		"metric name":          {frame(func(r *result) { r.Metrics["\x1b[2J"] = 1 }), blob},
		"infinite rate":        {bytes.Replace(good, []byte(`"expected_per_day":`), []byte(`"expected_per_day":1e999,"x":`), 1), blob},
	} {
		if err := run(frames...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	t.Run("oversized answer", func(t *testing.T) {
		if err := run(bytes.Repeat([]byte(" "), maxAnswer+1)); !errors.Is(err, sandbox.ErrFrame) {
			t.Errorf("%v", err)
		}
	})
	t.Run("a refusal is bounded text", func(t *testing.T) {
		b, _ := json.Marshal(&answer{Refused: "\x1b[31m" + strings.Repeat("x", 5000)})
		if err := run(b); err == nil || len(err.Error()) > 600 || strings.Contains(err.Error(), "\x1b") {
			t.Errorf("%.700q", err)
		}
	})
}

func TestTrainer_DeadWorkerIsAnError(t *testing.T) {
	c, stops := inProcess(t, func(in io.Reader, _ io.Writer) error {
		_, err := sandbox.ReadFrame(in, maxSample)
		return err
	})
	p := params()
	out, err := c.Run(t.Context(), &p, feedOf(corpusOf(5000, 1)))
	if err == nil || out != nil || stops.Load() == 0 {
		t.Fatalf("%+v, %v, %d stops", out, err, stops.Load())
	}
}

// The feed's own failure (a tampered snapshot) wins over whatever the worker says.
func TestTrainer_FeedErrorStopsWorker(t *testing.T) {
	c, stops := inProcess(t, serve)
	p, boom := params(), errors.New("tampered")
	_, err := c.Run(t.Context(), &p, func(send func(*model.Sample) error) error {
		s := corpusOf(1, 1)[0]
		return errors.Join(send(&s), boom)
	})
	if !errors.Is(err, boom) || stops.Load() == 0 {
		t.Fatalf("%v, %d stops", err, stops.Load())
	}
}

func TestTrainer_CancelKillsWorker(t *testing.T) {
	c, stops := inProcess(t, func(in io.Reader, _ io.Writer) error {
		for { // takes everything, never answers
			if _, err := sandbox.ReadFrame(in, maxSample); err != nil {
				return err
			}
		}
	})
	ctx, cancel := context.WithCancel(t.Context())
	p := params()
	done := make(chan error, 1)
	go func() {
		_, err := c.Run(ctx, &p, feedOf(corpusOf(50, 1)))
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || stops.Load() == 0 {
			t.Errorf("%v, %d stops", err, stops.Load())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a canceled training kept waiting for its worker")
	}
}

// The jail gets no path, domain, process or key: only numbers.
func TestTrainer_SendsOnlyNumbers(t *testing.T) {
	sent := make(chan []byte, 1)
	c, _ := inProcess(t, func(in io.Reader, _ io.Writer) error {
		b, err := io.ReadAll(in)
		sent <- b
		return err
	})
	s := corpusOf(1, 1)[0]
	s.Episode, s.Names = "boot-id:1:2#3", map[uint64]string{1: "/home/u/secret-name"}
	s.Vector.Raw = make([]float64, len(s.Vector.Values))
	p := params()
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	_, _ = c.Run(ctx, &p, feedOf([]model.Sample{s}))
	b := string(<-sent)
	if !strings.Contains(b, `"tuples"`) {
		t.Fatalf("control: no sample in %.300s", b)
	}
	if strings.Contains(b, "boot-id") || strings.Contains(b, "secret-name") || strings.Contains(b, `"raw":[0`) {
		t.Errorf("sent %.300s", b)
	}
}

func rulesOf(t *testing.T, c *model.Container) assoc.Rules {
	t.Helper()
	rs, err := assoc.Decode(c.Of(model.KindAssoc))
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// Rules are learned from the whole baseline, and change neither the threshold nor any score.
func TestTrain_LearnsRules(t *testing.T) {
	corpus := corpusOf(400, 1)
	plain := trained(t, params(), corpus)
	if rs := rulesOf(t, plain.Container); len(rs) != 0 {
		t.Fatalf("control: %+v", rs)
	}
	a, b := model.Tuple{Exe: 5, Edge: 3, Object: 6, Count: 1}, model.Tuple{Exe: 7, Edge: 17, Object: 8, Count: 4}
	for i := range corpus {
		if i%4 == 0 {
			corpus[i].Tuples = append(corpus[i].Tuples, a, b)
		}
	}
	rs := rulesOf(t, trained(t, params(), corpus).Container)
	if len(rs) != 2 || rs[0].Of != 100 || rs[0].Held != 100 || rs[0].If[0].Object != 6 || rs[0].Then.Object != 8 {
		t.Errorf("rules = %+v", rs)
	}
}

func TestTrainer_RejectsMalformedRules(t *testing.T) {
	corpus, p := corpusOf(300, 1), params()
	res, blob := goodFrames(t, corpus, &p)
	c, err := model.Decode(blob)
	if err != nil {
		t.Fatal(err)
	}
	rule := assoc.Rules{{If: []model.Tuple{{Exe: 1, Object: 2}}, Then: model.Tuple{Exe: 3, Object: 4}, Of: 20, Held: 20}}
	run := func(rs assoc.Rules) error {
		m := *c
		m.Sections = append(slices.Clone(c.Sections), rs.Sections()...)
		b, err := model.Encode(&m)
		if err != nil {
			t.Fatal(err)
		}
		head, err := json.Marshal(&answer{Result: &res})
		if err != nil {
			t.Fatal(err)
		}
		cl, _ := inProcess(t, hostile(head, b))
		_, err = cl.Run(t.Context(), &p, feedOf(corpus))
		return err
	}
	if err := run(rule); err != nil {
		t.Fatalf("control: %v", err)
	}
	rule[0].Held = 3
	if err := run(rule); !errors.Is(err, model.ErrBounds) {
		t.Errorf("a rule that doesn't hold: %v", err)
	}
}

// withExamples puts labelled samples among corpus's episodes: attacks stand out in one feature.
func withExamples(corpus []model.Sample, attacks int) []model.Sample {
	out := slices.Clone(corpus)
	ex := corpusOf(attacks+60, 99)
	for i := range ex {
		ex[i].Seqs, ex[i].Tuples = nil, nil
		ex[i].Label = &model.Label{Group: 1 << 16}
		if i < attacks {
			ex[i].Label = &model.Label{Malicious: true, Group: i % 6}
			ex[i].Vector.Values[4] += 8
		}
		out = slices.Insert(out, (i*7)%len(out), ex[i])
	}
	return out
}

func classifying() Params {
	p := params()
	p.Classify = true
	return p
}

func TestTrain_ClassifierFromExamples(t *testing.T) {
	corpus := corpusOf(600, 1)
	out := trained(t, classifying(), withExamples(corpus, 120))
	if !slices.Contains(scorer.KindsOf(out.Container), model.KindClassifier) || out.NoClassifier != "" {
		t.Fatalf("kinds %v, %q", scorer.KindsOf(out.Container), out.NoClassifier)
	}
	if out.Metrics["classifier_auc"] < 0.8 || out.ExpectedPerDay > params().PerDay {
		t.Errorf("%v findings a day expected, metrics %v", out.ExpectedPerDay, out.Metrics)
	}
	m, err := classifier.Decode(out.Container.Of(model.KindClassifier))
	if err != nil {
		t.Fatal(err)
	}
	s := corpusOf(1, 5)[0]
	s.Vector.Values[4] += 8
	if p, _ := m.Score(&s); p < model.Likely {
		t.Errorf("an attack scores %v", p)
	}
}

// An example is no episode: it must not move a count, an ordinal, or another model's bytes.
func TestTrain_ExamplesTeachOnlyTheClassifier(t *testing.T) {
	corpus := corpusOf(600, 1)
	plain, with := trained(t, params(), corpus), trained(t, classifying(), withExamples(corpus, 120))
	if with.Sent != plain.Sent || with.Fitted != plain.Fitted || with.HeldOut != plain.HeldOut {
		t.Errorf("counted %d, %d, %d, want %d, %d, %d", with.Sent, with.Fitted, with.HeldOut, plain.Sent, plain.Fitted, plain.HeldOut)
	}
	for i := range plain.Rare {
		if with.Rare[i].Ordinal != plain.Rare[i].Ordinal {
			t.Errorf("rare %d is episode %d, want %d", i, with.Rare[i].Ordinal, plain.Rare[i].Ordinal)
		}
	}
	for _, k := range append(slices.Clone(trainKinds), model.KindAssoc) {
		a, b := plain.Container.Of(k), with.Container.Of(k)
		for i := range a {
			if !slices.Equal(a[i].F32, b[i].F32) || !slices.Equal(a[i].F64, b[i].F64) || !slices.Equal(a[i].U64, b[i].U64) {
				t.Errorf("%v section %s changed", k, a[i].Name)
			}
		}
	}
}

func TestTrain_NoClassifierSaysWhy(t *testing.T) {
	out := trained(t, classifying(), withExamples(corpusOf(300, 1), 9))
	if slices.Contains(scorer.KindsOf(out.Container), model.KindClassifier) || !strings.Contains(out.NoClassifier, "9 malicious and 60 benign") {
		t.Errorf("kinds %v, %q", scorer.KindsOf(out.Container), out.NoClassifier)
	}
}

// The worker may not add a classifier nobody asked for, nor leave one out in silence.
func TestTrainer_RejectsClassifierMismatch(t *testing.T) {
	asked, corpus := classifying(), withExamples(corpusOf(300, 1), 240)
	res, blob := goodFrames(t, corpus, &asked)
	if res.NoClassifier != "" {
		t.Fatal(res.NoClassifier)
	}
	run := func(p Params, r result) error {
		b, err := json.Marshal(&answer{Result: &r})
		if err != nil {
			t.Fatal(err)
		}
		c, _ := inProcess(t, hostile(b, blob))
		_, err = c.Run(t.Context(), &p, feedOf(corpus))
		return err
	}
	if err := run(asked, res); err != nil {
		t.Fatalf("control: %v", err)
	}
	if run(params(), res) == nil {
		t.Error("a classifier nobody asked for was accepted")
	}
	res.NoClassifier = "no"
	if run(asked, res) == nil {
		t.Error("a classifier the worker says it has not was accepted")
	}
}
