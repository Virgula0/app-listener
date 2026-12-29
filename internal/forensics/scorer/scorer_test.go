package scorer

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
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
	"github.com/Virgula0/app-listener/internal/forensics/model/dense"
	"github.com/Virgula0/app-listener/internal/forensics/model/fusion"
	"github.com/Virgula0/app-listener/internal/forensics/model/iforest"
	"github.com/Virgula0/app-listener/internal/forensics/model/markov"
	"github.com/Virgula0/app-listener/internal/forensics/model/rarity"
	"github.com/Virgula0/app-listener/internal/forensics/sandbox"
)

var allKinds = []model.Kind{model.KindRarity, model.KindMarkov, model.KindIForest, model.KindAE, model.KindClassifier}

func sampleN(r *rand.Rand, i int) model.Sample {
	v := make([]float32, len(features.Schema))
	for k := range v {
		v[k] = float32(r.NormFloat64())
	}
	exe := r.Uint64N(5) + 1<<63 // ids use all 64 bits
	return model.Sample{Episode: fmt.Sprint("ep", i), Vector: features.Vector{Schema: features.SchemaVersion, Values: v},
		Seqs:   []model.Seq{{Exe: exe, Tokens: []model.Token{8, model.Token(8 * (1 + r.UintN(9)))}}},
		Tuples: []model.Tuple{{Exe: exe, Edge: 3, Object: r.Uint64() | 1<<63, Count: 2}},
		Names:  map[uint64]string{exe: "/usr/bin/secret-name"}}
}

func corpusOf(n int, seed uint64) []model.Sample {
	r := rand.New(rand.NewPCG(seed, 1))
	out := make([]model.Sample, n)
	for i := range out {
		out[i] = sampleN(r, i)
	}
	return out
}

func fitAll(t *testing.T) ([]model.Model, *fusion.Fusion, *model.Container) {
	t.Helper()
	corpus := corpusOf(300, 1)
	var ms []model.Model
	for _, fit := range []model.Fitter{rarity.Fit, markov.Fit, iforest.Fit} {
		m, err := fit(t.Context(), corpus, model.FitOptions{Seed: 1, Workers: 2})
		if err != nil {
			t.Fatal(err)
		}
		ms = append(ms, m)
	}
	dim := len(features.Schema)
	p := dense.Params{Widths: []int{dim, 4, dim}, Mean: make([]float32, dim), Std: slices.Repeat([]float32{1}, dim),
		Seen: make([]uint64, dim), W: [][]float32{make([]float32, 4*dim), make([]float32, 4*dim)},
		B: [][]float32{make([]float32, 4), make([]float32, dim)}}
	m, err := ae.New(&p)
	if err != nil {
		t.Fatal(err)
	}
	ms = append(ms, m, handMade(t))
	raw := map[model.Kind][]float64{}
	c := &model.Container{Header: model.Header{Schema: features.SchemaVersion, SchemaHash: features.SchemaHash(),
		SampleVersion: model.SampleVersion, Card: []byte("{}")}}
	for _, m := range ms {
		for i := range corpus {
			x, _ := m.Score(&corpus[i])
			raw[m.Kind()] = append(raw[m.Kind()], x)
		}
		c.Sections = append(c.Sections, m.Sections()...)
	}
	f, err := fusion.Fit(raw)
	if err != nil {
		t.Fatal(err)
	}
	c.Sections = append(c.Sections, f.Sections()...)
	return ms, f, c
}

// handMade is a classifier that takes a high first feature for an attack.
func handMade(t *testing.T) model.Model {
	t.Helper()
	dim := len(features.Schema)
	w := make([]float32, dim)
	w[0] = 5
	net, err := dense.New(model.KindClassifier, 1, &dense.Params{Widths: []int{dim, 1}, Mean: make([]float32, dim),
		Std: slices.Repeat([]float32{1}, dim), Seen: make([]uint64, dim), W: [][]float32{w}, B: [][]float32{{0}}})
	if err != nil {
		t.Fatal(err)
	}
	m, err := classifier.New(&classifier.Params{Net: net, Base: make([]float32, dim), Groups: []int32{0, 3},
		Likely: slices.Repeat([]float32{0, 1}, dim)})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// fakeClient is a Client whose workers are goroutines running serve over real pipes (deadlines
// included); starts counts them.
func fakeClient(serve func(in io.Reader, out io.Writer) error) (c *Client, starts, stops *atomic.Int32) {
	starts, stops = new(atomic.Int32), new(atomic.Int32)
	c = New(nil)
	c.start = func() (*worker, error) {
		inR, inW, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		outR, outW, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		starts.Add(1)
		go func() {
			_ = serve(inR, outW)
			_ = inR.Close()
			_ = outW.Close()
		}()
		return &worker{in: inW, out: outR, stop: func() error {
			stops.Add(1)
			_ = inW.Close()
			_ = outR.Close()
			return nil
		}}, nil
	}
	return c, starts, stops
}

func TestEngine_ScoresMatchDirect(t *testing.T) {
	ms, f, c := fitAll(t)
	cl, starts, stops := fakeClient(serve)
	samples := corpusOf(20, 99)
	res := cl.Score(t.Context(), c, samples)
	if len(res) != len(samples) {
		t.Fatalf("%d results for %d samples", len(res), len(samples))
	}
	for i := range samples {
		if res[i].Unscored != "" {
			t.Fatalf("sample %d unscored: %s", i, res[i].Unscored)
		}
		raws := map[model.Kind]float64{}
		for k, m := range ms {
			raw, why := m.Score(&samples[i])
			raws[m.Kind()] = raw
			got := res[i].Scores[k]
			if got.Kind != m.Kind() || got.Raw != raw || !slices.Equal(got.Why, why) {
				t.Fatalf("sample %d %v:\n got %+v\nwant %v %+v", i, m.Kind(), got, raw, why)
			}
		}
		if fused, by := f.Fuse(raws); res[i].Fused != fused || res[i].By != by {
			t.Fatalf("sample %d fused %v by %v, want %v by %v", i, res[i].Fused, res[i].By, fused, by)
		}
	}
	if starts.Load() != 1 || stops.Load() != 1 {
		t.Fatalf("%d workers started, %d stopped, want one per batch", starts.Load(), stops.Load())
	}
	if s := cl.Status(); s != (Status{}) {
		t.Fatalf("status after a clean batch: %+v", s)
	}
}

func TestEngine_RefusesKindMismatch(t *testing.T) {
	_, _, c := fitAll(t)
	for name, drop := range map[string]model.Kind{"model without a table": model.KindFusion, "table without a model": model.KindAE} {
		d := *c
		d.Sections = slices.DeleteFunc(slices.Clone(c.Sections), func(s model.Section) bool { return s.Kind == drop })
		blob, err := model.Encode(&d)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := newEngine(blob); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
	d := *c
	d.Header.SampleVersion++
	blob, err := model.Encode(&d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newEngine(blob); err == nil {
		t.Error("another sample encoding: loaded")
	}
}

// A vector the models would misread (iforest takes a missing feature as 0) is refused, and the
// worker goes on.
func TestEngine_RefusesMalformedVector(t *testing.T) {
	_, _, c := fitAll(t)
	cl, starts, _ := fakeClient(serve)
	s := corpusOf(4, 5)
	s[0].Vector.Values = s[0].Vector.Values[1:]
	s[1].Vector.Values[3] = float32(math.NaN())
	s[2].Vector.Values[3] = float32(math.Inf(1))
	res := cl.Score(t.Context(), c, s)
	for i, unscored := range []bool{true, true, true, false} {
		if (res[i].Unscored != "") != unscored {
			t.Errorf("sample %d: %+v", i, res[i])
		}
	}
	if starts.Load() != 1 {
		t.Errorf("%d workers, want 1: a refused sample is not a crash", starts.Load())
	}
	if st := cl.Status(); st.Unscored != 3 || st.Degraded == "" {
		t.Errorf("status %+v, want 3 unscored", st)
	}
}

// crashOn serves like the real worker until it meets a sample whose episode is id.
func crashOn(id string, do func()) func(io.Reader, io.Writer) error {
	return func(in io.Reader, out io.Writer) error {
		return serveWith(in, out, func(s *model.Sample) error {
			if s.Episode == id {
				do()
				return io.ErrUnexpectedEOF
			}
			return nil
		})
	}
}

func TestScorer_CrashMarksOnlyThatSample(t *testing.T) {
	_, _, c := fitAll(t)
	cl, starts, stops := fakeClient(crashOn("ep2", func() {}))
	var notes []string
	cl.notify = func(reason string) { notes = append(notes, reason) }
	res := cl.Score(t.Context(), c, corpusOf(5, 7))
	for i := range res {
		if (res[i].Unscored != "") != (i == 2) {
			t.Errorf("sample %d: %+v", i, res[i])
		}
	}
	if starts.Load() != 2 || stops.Load() != 2 {
		t.Errorf("%d started, %d stopped, want 2", starts.Load(), stops.Load())
	}
	if st := cl.Status(); st.Unscored != 1 || st.Degraded == "" {
		t.Errorf("status %+v", st)
	}
	cl.Score(t.Context(), c, corpusOf(5, 7))
	cl.Score(t.Context(), c, corpusOf(2, 7))
	if st := cl.Status(); st != (Status{}) {
		t.Errorf("a clean batch left %+v", st)
	}
	if len(notes) != 2 || notes[0] == "" || notes[1] != "" {
		t.Errorf("notified %q, want one degraded and one recovery", notes)
	}
}

func TestScorer_GivesUpAfterMaxFailures(t *testing.T) {
	_, _, c := fitAll(t)
	cl, starts, _ := fakeClient(func(io.Reader, io.Writer) error { return nil })
	res := cl.Score(t.Context(), c, corpusOf(10, 7))
	for i := range res {
		if res[i].Unscored == "" {
			t.Errorf("sample %d scored by a dead worker", i)
		}
	}
	if starts.Load() != maxFailures || cl.Status().Unscored != 10 {
		t.Errorf("%d workers started, status %+v", starts.Load(), cl.Status())
	}
}

func TestScorer_TimeoutKillsWorker(t *testing.T) {
	_, _, c := fitAll(t)
	block := make(chan struct{})
	defer close(block)
	cl, starts, stops := fakeClient(crashOn("ep0", func() { <-block }))
	cl.sampleTimeout = 500 * time.Millisecond // the second worker must answer within it on a busy CI runner
	begin := time.Now()
	res := cl.Score(t.Context(), c, corpusOf(2, 7))
	if res[0].Unscored == "" || res[1].Unscored != "" {
		t.Errorf("results %+v", res)
	}
	if d := time.Since(begin); d > 5*time.Second || starts.Load() != 2 || stops.Load() != 2 {
		t.Errorf("took %v, %d started, %d stopped", d, starts.Load(), stops.Load())
	}
}

func TestScorer_CancelStopsBatch(t *testing.T) {
	_, _, c := fitAll(t)
	block := make(chan struct{})
	defer close(block)
	ctx, cancel := context.WithCancel(t.Context())
	cl, _, _ := fakeClient(crashOn("ep0", func() { cancel(); <-block }))
	done := make(chan []Result, 1)
	go func() { done <- cl.Score(ctx, c, corpusOf(3, 7)) }()
	select {
	case res := <-done:
		for i := range res {
			if res[i].Unscored == "" {
				t.Errorf("sample %d scored after the cancel", i)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Score outlived its context")
	}
	if st := cl.Status(); st.Degraded != "" {
		t.Errorf("a shutdown reads as degraded: %+v", st)
	}
}

func TestScorer_OversizedSampleIsUnscored(t *testing.T) {
	_, _, c := fitAll(t)
	cl, starts, _ := fakeClient(serve)
	s := corpusOf(2, 7)
	s[0].Seqs[0].Tokens = slices.Repeat([]model.Token{8, 16}, maxSample/2)
	res := cl.Score(t.Context(), c, s)
	if !strings.Contains(res[0].Unscored, "too large") || res[1].Unscored != "" || starts.Load() != 1 {
		t.Errorf("%d workers, results %+v", starts.Load(), res)
	}
}

// No display name (a path, a domain) leaves the daemon.
func TestScorer_NamesStayInDaemon(t *testing.T) {
	_, _, c := fitAll(t)
	c.Header.Card = []byte(`{"name":"secret-name"}`)
	var sent bytes.Buffer
	cl, _, _ := fakeClient(func(in io.Reader, out io.Writer) error { return serve(io.TeeReader(in, &sent), out) })
	res := cl.Score(t.Context(), c, corpusOf(1, 7))
	if res[0].Unscored != "" || bytes.Contains(sent.Bytes(), []byte("secret-name")) {
		t.Errorf("unscored %q, or a name was sent", res[0].Unscored)
	}
}

// The worker's own words are cut and sanitized: they reach the daemon's log.
func TestScorer_WorkerTextBounded(t *testing.T) {
	_, _, c := fitAll(t)
	body, err := json.Marshal(&reply{Refused: strings.Repeat("\x1b[2J", 10_000)})
	if err != nil {
		t.Fatal(err)
	}
	cl, _, _ := fakeClient(func(in io.Reader, out io.Writer) error { return hostile(in, out, body) })
	got := cl.Score(t.Context(), c, corpusOf(1, 7))[0].Unscored
	if got == "" || len(got) > 400 || strings.Contains(got, "\x1b") {
		t.Errorf("%d bytes: %.80q", len(got), got)
	}
}

// goodReply is a valid reply to s from the five models.
func goodReply(s *model.Sample) reply {
	exe := s.Seqs[0].Exe
	return reply{Verdict: Verdict{Fused: 0.9, By: model.KindMarkov, Scores: []Score{
		{Kind: model.KindRarity, Raw: 1, Percentile: 0.5, Why: []model.Reason{
			{Kind: model.ReasonTuple, Weight: 2, Tuple: s.Tuples[0], Exe: exe}}},
		{Kind: model.KindMarkov, Raw: 1, Percentile: 0.9, Why: []model.Reason{
			{Kind: model.ReasonTransition, Weight: 1, Exe: exe, From: model.SeqStart, To: 8, Seen: 3},
			{Kind: model.ReasonTransition, Weight: 1, Exe: exe, From: 8, To: model.SeqEnd}}},
		{Kind: model.KindIForest, Raw: 1, Percentile: 0.1, Why: []model.Reason{{Kind: model.ReasonFeature, Weight: 1, Feature: 3}}},
		{Kind: model.KindAE, Raw: 1, Percentile: 0},
		{Kind: model.KindClassifier, Raw: 1, Percentile: 0.2, Why: []model.Reason{
			{Kind: model.ReasonExample, Weight: 1, Example: 3}, {Kind: model.ReasonFeature, Weight: 1, Feature: 3}}},
	}}}
}

// The worker may be compromised: a reply is only accepted when it says something about the
// sample that was sent. Each bad one kills that worker and scores nothing.
func TestScorer_RejectsMalformedReply(t *testing.T) {
	s := corpusOf(1, 7)[0]
	marshal := func(edit func(*reply)) []byte {
		r := goodReply(&s)
		edit(&r)
		b, err := json.Marshal(&r)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	good := marshal(func(*reply) {})
	if _, err := parseReply(good, &s, allKinds, nil); err != nil {
		t.Fatalf("control: %v", err)
	}
	why := func(k int) func(*reply) *model.Reason {
		return func(r *reply) *model.Reason { return &r.Scores[k].Why[0] }
	}
	rar, mar, tree, cls := why(0), why(1), why(2), why(4)
	cases := map[string][]byte{
		"empty":                 nil,
		"not json":              []byte("\x00\x01"),
		"trailing data":         append(slices.Clone(good), '{', '}'),
		"unknown member":        []byte(`{"extra":1}`),
		"NaN":                   bytes.Replace(good, []byte(`"raw":1`), []byte(`"raw":NaN`), 1),
		"infinite":              bytes.Replace(good, []byte(`"raw":1`), []byte(`"raw":1e999`), 1),
		"missing model":         marshal(func(r *reply) { r.Scores = r.Scores[:4] }),
		"extra model":           marshal(func(r *reply) { r.Scores = append(r.Scores, r.Scores[3]) }),
		"duplicate model":       marshal(func(r *reply) { r.Scores[3] = r.Scores[2] }),
		"percentile above 1":    marshal(func(r *reply) { r.Scores[1].Percentile, r.Fused = 1.5, 1.5 }),
		"negative percentile":   marshal(func(r *reply) { r.Scores[3].Percentile = -0.1 }),
		"fused hides the max":   marshal(func(r *reply) { r.Fused = 0.2 }),
		"fused by another":      marshal(func(r *reply) { r.By = model.KindAE }),
		"too many reasons":      marshal(func(r *reply) { r.Scores[2].Why = slices.Repeat(r.Scores[2].Why, maxReasons+1) }),
		"another model's cause": marshal(func(r *reply) { r.Scores[0].Why = r.Scores[2].Why }),
		"negative weight":       marshal(func(r *reply) { rar(r).Weight = -1 }),
		"feature out of range":  marshal(func(r *reply) { tree(r).Feature = len(features.Schema) }),
		"negative feature":      marshal(func(r *reply) { tree(r).Feature = -1 }),
		"foreign tuple":         marshal(func(r *reply) { rar(r).Tuple.Object++ }),
		"foreign count":         marshal(func(r *reply) { rar(r).Tuple.Count++ }),
		"foreign exe":           marshal(func(r *reply) { mar(r).Exe++ }),
		"foreign token":         marshal(func(r *reply) { mar(r).To = 0x700 }),
		"attack out of range":   marshal(func(r *reply) { cls(r).Example = classifier.MaxGroups }),
		"negative attack":       marshal(func(r *reply) { cls(r).Example = -1 }),
		"attack by a tree":      marshal(func(r *reply) { *tree(r) = *cls(r) }),
		"attack with a feature": marshal(func(r *reply) { cls(r).Feature = 3 }),
		"stray field":           marshal(func(r *reply) { tree(r).Exe = 7 }),
	}
	_, _, c := fitAll(t)
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := parseReply(body, &s, allKinds, nil); err == nil {
				t.Error("accepted")
			}
			cl, _, stops := fakeClient(func(in io.Reader, out io.Writer) error { return hostile(in, out, body) })
			res := cl.Score(t.Context(), c, []model.Sample{s})
			if res[0].Unscored == "" || res[0].Scores != nil || stops.Load() != 1 {
				t.Errorf("result %+v, %d workers stopped", res[0], stops.Load())
			}
		})
	}
	t.Run("oversized frame", func(t *testing.T) {
		cl, _, _ := fakeClient(func(in io.Reader, out io.Writer) error {
			return hostile(in, out, bytes.Repeat([]byte(" "), maxReply+1))
		})
		if res := cl.Score(t.Context(), c, []model.Sample{s}); res[0].Unscored == "" {
			t.Error("accepted")
		}
	})
}

// hostile loads like a real worker, then answers every sample with body.
func hostile(in io.Reader, out io.Writer, body []byte) error {
	if _, err := sandbox.ReadFrame(in, model.MaxContainer); err != nil {
		return err
	}
	if err := sandbox.WriteFrame(out, []byte(helloOK), maxReply); err != nil {
		return err
	}
	for {
		if _, err := sandbox.ReadFrame(in, maxSample); err != nil {
			return err
		}
		hdr := binary.BigEndian.AppendUint32(nil, uint32(len(body)))
		if _, err := out.Write(append(hdr, body...)); err != nil {
			return err
		}
	}
}

func FuzzParseReply(f *testing.F) {
	s := corpusOf(1, 7)[0]
	r := goodReply(&s)
	b, err := json.Marshal(&r)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Fuzz(func(t *testing.T, body []byte) {
		r, err := parseReply(body, &s, allKinds, nil)
		if err != nil {
			return
		}
		if !(r.Fused >= 0 && r.Fused <= 1) || len(r.Scores) != len(allKinds) {
			t.Fatalf("accepted %+v", r)
		}
	})
}

// Only an episode the worker had a fair try at is blamed: any other must be scored later, or a dead
// worker would turn every episode into a finding.
func TestScorer_RetryUnlessTheEpisodeFailed(t *testing.T) {
	_, _, c := fitAll(t)
	retries := func(res []Result) (n int) {
		for i := range res {
			if res[i].Retry {
				n++
				if res[i].Unscored == "" {
					t.Error("a scored episode is to be retried")
				}
			}
		}
		return n
	}
	samples := corpusOf(10, 9)
	t.Run("one crash", func(t *testing.T) {
		cl, _, _ := fakeClient(crashOn(samples[2].Episode, func() {}))
		res := cl.Score(t.Context(), c, samples)
		if n := retries(res); n != 0 || res[2].Unscored == "" {
			t.Errorf("%d retries, episode 2: %+v", n, res[2])
		}
	})
	t.Run("no worker", func(t *testing.T) {
		cl, _, _ := fakeClient(nil)
		cl.start = func() (*worker, error) { return nil, errors.New("no Landlock") }
		if n := retries(cl.Score(t.Context(), c, samples)); n != 10 {
			t.Errorf("%d retries of 10", n)
		}
	})
	t.Run("the model does not load", func(t *testing.T) {
		cl, _, _ := fakeClient(func(io.Reader, io.Writer) error { return errors.New("out of memory") })
		if n := retries(cl.Score(t.Context(), c, samples)); n != 10 {
			t.Errorf("%d retries of 10", n)
		}
	})
	t.Run("canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		block := make(chan struct{})
		defer close(block)
		cl, _, _ := fakeClient(crashOn(samples[1].Episode, func() { cancel(); <-block }))
		if n := retries(cl.Score(ctx, c, samples)); n != 9 {
			t.Errorf("%d retries, want all but the first", n)
		}
	})
}

func TestScorer_CheckLoadsTheModel(t *testing.T) {
	_, _, c := fitAll(t)
	cl, starts, stops := fakeClient(serve)
	if err := cl.Check(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if starts.Load() != 1 || stops.Load() != 1 {
		t.Errorf("%d started, %d stopped", starts.Load(), stops.Load())
	}
	cl.start = func() (*worker, error) { return nil, errors.New("no Landlock") }
	if err := cl.Check(t.Context(), c); err == nil || !strings.Contains(err.Error(), "no Landlock") {
		t.Errorf("no worker: %v", err)
	}
	bad := *c
	bad.Sections = bad.Sections[:1]
	cl, _, _ = fakeClient(serve)
	if err := cl.Check(t.Context(), &bad); err == nil {
		t.Error("a model the worker refuses passed")
	}
}

// withRules is c plus rules on s: 0 and 1 are broken by it, 2 holds, 3 is about something else.
func withRules(c *model.Container, s *model.Sample) (*model.Container, assoc.Rules) {
	has := s.Tuples[0]
	has.Count = 0
	thing := func(o uint64) model.Tuple { return model.Tuple{Exe: has.Exe, Edge: 9, Object: o} }
	rs := assoc.Rules{{If: []model.Tuple{has}, Then: thing(1), Of: 50, Held: 50}, {If: []model.Tuple{has}, Then: thing(2), Of: 40, Held: 40},
		{If: []model.Tuple{thing(3)}, Then: has, Of: 30, Held: 30}, {If: []model.Tuple{thing(3)}, Then: thing(4), Of: 20, Held: 20}}
	with := *c
	with.Sections = append(slices.Clone(c.Sections), rs.Sections()...)
	return &with, rs
}

func TestScorer_NamesBrokenRules(t *testing.T) {
	_, _, c := fitAll(t)
	s := corpusOf(1, 7)
	with, rs := withRules(c, &s[0])
	cl, _, _ := fakeClient(serve)
	got := cl.Score(t.Context(), with, s)[0]
	if got.Unscored != "" || len(got.Broken) != 2 || got.Broken[0].Then != rs[0].Then || got.Broken[1].Then != rs[1].Then {
		t.Fatalf("broken = %+v, unscored %q", got.Broken, got.Unscored)
	}
	// They explain, they don't judge.
	plain := cl.Score(t.Context(), c, s)[0]
	if plain.Unscored != "" || plain.Broken != nil || plain.Fused != got.Fused || plain.By != got.By || len(plain.Scores) != len(got.Scores) {
		t.Errorf("without rules: %+v\nwith them: %+v", plain, got)
	}
}

// A compromised worker can't name a rule the model doesn't have, or one the episode doesn't break.
func TestScorer_RejectsForeignRule(t *testing.T) {
	_, _, c := fitAll(t)
	s := corpusOf(1, 7)[0]
	with, _ := withRules(c, &s)
	answer := func(m *model.Container, broken ...int) Result {
		r := goodReply(&s)
		r.Broken = broken
		body, err := json.Marshal(&r)
		if err != nil {
			t.Fatal(err)
		}
		cl, _, _ := fakeClient(func(in io.Reader, out io.Writer) error { return hostile(in, out, body) })
		return cl.Score(t.Context(), m, []model.Sample{s})[0]
	}
	if r := answer(with, 0, 1); r.Unscored != "" || len(r.Broken) != 2 {
		t.Fatalf("control: %+v", r)
	}
	for name, broken := range map[string][]int{"not in the model": {4}, "negative": {-1}, "it holds": {2}, "its condition is missing": {3},
		"twice": {0, 0}} {
		if r := answer(with, broken...); r.Unscored == "" || r.Broken != nil {
			t.Errorf("%s: accepted %+v", name, r.Broken)
		}
	}
	if r := answer(c, 0); r.Unscored == "" {
		t.Error("a model without rules: accepted one")
	}
}

// Rules the daemon can't read must not be scored with, nor silently left out.
func TestScorer_MalformedRulesRefused(t *testing.T) {
	_, _, c := fitAll(t)
	s := corpusOf(1, 7)
	bad, _ := withRules(c, &s[0])
	bad.Sections = bad.Sections[:len(bad.Sections)-1]
	cl, starts, _ := fakeClient(serve)
	if err := cl.Check(t.Context(), bad); err == nil {
		t.Error("Check passed")
	}
	if r := cl.Score(t.Context(), bad, s)[0]; r.Unscored == "" || !r.Retry || starts.Load() != 0 {
		t.Errorf("%+v, %d workers", r, starts.Load())
	}
	blob, err := model.Encode(bad)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newEngine(blob); !errors.Is(err, model.ErrBounds) {
		t.Errorf("the worker: %v", err)
	}
}
