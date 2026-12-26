// Package attacks makes the scripted examples the classifier learns from. Each is a real episode of the
// user's baseline, cut after a program read a protected file and continued by one of the scripts: the
// program, its files, its history and its trust are that machine's own. Harmless scripts are grafted the
// same way, so that being grafted says nothing. Nothing here runs or reads anything: a script only
// makes the records the collector would have stored.
package attacks

import (
	"math/rand/v2"
	"slices"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/episode"
	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
)

const (
	// harmlessGroup is the first Label.Group of the harmless scripts, past every attack's.
	harmlessGroup = 1 << 16
	// thorough hosts of a program and folder get two variants of each script, later ones one.
	thorough = 4
	// maxHost is the longest episode grafted on: a browser's whole session would cost minutes.
	maxHost = 1000
	// maxEach is the most episodes one graft adds: a leak over DNS closes one per lookup, all alike.
	maxEach = 3
	// maxExamples ends the grafting: it costs a few ms each, and the trainer holds them all.
	maxExamples = 12_000
	// maxFiles and maxEndpoints bound what is remembered to be used in later scripts.
	maxFiles     = 64
	maxEndpoints = 16
	maxSizes     = 64
)

// Names are the attacks, by Label.Group: a finding says which one its episode looks most like.
func Names() []string {
	out := make([]string, len(malicious))
	for i := range malicious {
		out[i] = malicious[i].name
	}
	return out
}

type pair struct {
	exe      forensics.InodeKey
	resource string
}

// Maker grafts the scripts onto the episodes it is offered. Not safe for concurrent use.
type Maker struct {
	from, to  int64
	rng       *rand.Rand
	emit      func(*model.Sample) error
	offered   map[pair]int
	made      int
	files     map[string][]secretFile
	resources []string // files' keys, in the order seen
	endpoints map[forensics.InodeKey][]string
	// usual are the servers a program contacted after it read a folder, sent the sizes of its sends to
	// each server, received those of its receives.
	usual    map[pair][]string
	reading  *rules.RecentReads
	sent     map[contact][]int64
	received map[forensics.InodeKey][]int64
}

type contact struct {
	exe      forensics.InodeKey
	endpoint string
}

// New makes a Maker that grafts onto the episodes that start within from (while a baseline is young
// everything in it is new) and to (later ones calibrate the model, which must not have seen them). The
// same seed and episodes give the same examples.
func New(from, to int64, seed uint64, emit func(*model.Sample) error) *Maker {
	return &Maker{from: from, to: to, rng: rand.New(rand.NewPCG(seed, 0x6174)), emit: emit, //nolint:gosec // reproducible, not a secret
		offered: map[pair]int{}, files: map[string][]secretFile{}, endpoints: map[forensics.InodeKey][]string{},
		usual: map[pair][]string{}, reading: rules.NewRecentReads(), sent: map[contact][]int64{},
		received: map[forensics.InodeKey][]int64{}}
}

// Offer takes a baseline episode's input and emits the examples made from it, if any.
func (m *Maker) Offer(in *features.Input) error {
	m.remember(in)
	if in.Baseline == nil || in.Episode.Start < m.from || in.Episode.Start >= m.to || len(in.Records) > maxHost ||
		m.made >= maxExamples {
		return nil
	}
	h, ok := hostOf(in)
	if !ok {
		return nil
	}
	k := pair{h.actor.Exe, h.actor.Resource}
	m.offered[k]++
	n := m.offered[k]
	if !chosen(n) {
		return nil
	}
	variants := 1
	if n <= thorough {
		variants = 2
	}
	for range variants {
		for i := range malicious {
			if err := m.graft(h, &malicious[i], &model.Label{Malicious: true, Group: i}); err != nil {
				return err
			}
		}
		for i := range harmless {
			if err := m.graft(h, &harmless[i], &model.Label{Group: harmlessGroup + i}); err != nil {
				return err
			}
		}
	}
	return nil
}

// chosen picks the 1st, 2nd, 3rd, 4th, 6th, 8th, 12th, ... episode of a program and folder: spread over
// the baseline, few for a busy program, and known without its length.
func chosen(n int) bool {
	if n%3 == 0 {
		n /= 3
	}
	return n&(n-1) == 0
}

func (m *Maker) remember(in *features.Input) {
	for i := range in.Records {
		r := &in.Records[i]
		m.reading.Note(r)
		switch {
		case graph.IsSecretRead(r, in.Classify):
			fs, known := m.files[r.Resource]
			if !known {
				m.resources = append(m.resources, r.Resource)
			}
			at := slices.IndexFunc(fs, func(f secretFile) bool { return f.key == r.File })
			switch {
			case at >= 0:
				fs[at].size = max(fs[at].size, r.Bytes)
			case len(fs) < maxFiles:
				fs = append(fs, secretFile{r.File, r.Path, r.Resource, r.Bytes})
			}
			m.files[r.Resource] = fs
		case r.Kind == forensics.KindNet && !r.Exe.IsZero():
			m.rememberContact(r)
		}
	}
}

func (m *Maker) rememberContact(r *forensics.Record) {
	if r.Op == opConnect && r.Endpoint != "" {
		m.endpoints[r.Exe] = remembered(m.endpoints[r.Exe], r.Endpoint)
	}
	for _, res := range m.reading.Before(r) {
		k := pair{r.Exe, res}
		m.usual[k] = remembered(m.usual[k], r.Endpoint)
	}
	switch k := (contact{r.Exe, r.Endpoint}); {
	case r.Bytes <= 0:
	case r.Op == opSend && len(m.sent[k]) < maxSizes:
		m.sent[k] = append(m.sent[k], r.Bytes)
	case r.Op == opRecv && len(m.received[r.Exe]) < maxSizes:
		m.received[r.Exe] = append(m.received[r.Exe], r.Bytes)
	}
}

func remembered(eps []string, ep string) []string {
	if len(eps) < maxEndpoints && !slices.Contains(eps, ep) {
		return append(eps, ep)
	}
	return eps
}

// host is the episode up to the last protected file a program read in it.
type host struct {
	in     *features.Input
	prefix []forensics.Record
	actor  forensics.Record // that read
	bytes  int64            // of protected files read
}

func hostOf(in *features.Input) (*host, bool) {
	last := -1
	h := &host{in: in}
	for i := range in.Records {
		r := &in.Records[i]
		if graph.IsSecretRead(r, in.Classify) && !r.Exe.IsZero() && r.Wall >= in.Episode.Start {
			last = i
		}
	}
	if last < 0 {
		return nil, false
	}
	h.prefix, h.actor = in.Records[:last+1], in.Records[last]
	for i := range h.prefix {
		if graph.IsSecretRead(&h.prefix[i], in.Classify) {
			h.bytes += h.prefix[i].Bytes
		}
	}
	return h, true
}

// graft runs s after h and emits every episode the result has that shows one of s's telling records.
func (m *Maker) graft(h *host, s *script, label *model.Label) error {
	g := newGraft(m, h)
	s.play(g)
	if len(g.tells) == 0 {
		return nil // this machine has nothing for the script to use
	}
	resolved := graph.ResolveProcs(g.recs)
	b := model.NewBuilder(resolved, nil, g)
	eps := slices.DeleteFunc(episode.Build(resolved, episode.Options{Classify: h.in.Classify}), func(ep graph.Episode) bool {
		return !slices.ContainsFunc(ep.Records, func(id int64) bool { return g.tells[id] })
	})
	for i := range min(len(eps), maxEach) {
		in := b.Input(&eps[i*len(eps)/min(len(eps), maxEach)])
		in.Baseline, in.Classify = h.in.Baseline, h.in.Classify
		if h.in.Context == nil {
			in.Context = nil
		}
		inside := in.ProcExe
		in.ProcExe = func(p forensics.ProcKey) forensics.InodeKey {
			if k := inside(p); !k.IsZero() || h.in.ProcExe == nil {
				return k
			}
			return h.in.ProcExe(p)
		}
		m.made++
		own := *label
		if err := m.emit(&model.Sample{Vector: features.Extract(&in), Label: &own}); err != nil {
			return err
		}
	}
	return nil
}
