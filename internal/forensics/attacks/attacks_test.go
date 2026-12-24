package attacks

import (
	"context"
	"fmt"
	"math"
	"reflect"
	"slices"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/model"
	"github.com/Virgula0/app-listener/internal/forensics/model/classifier"
	"github.com/Virgula0/app-listener/internal/forensics/model/classifier/classifiertrain"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
)

// The attack no other model sees: a program sends what it read to a server it always uses.
func TestAttacks_TeachWhatNoveltyMisses(t *testing.T) {
	mc := baseline(4, 1)
	from, split := mc.span()
	normal, examples := mc.learn(t, from, split, 1)
	_, unseen := mc.learn(t, split, math.MaxInt64, 2)
	at := slices.IndexFunc(normal, func(s model.Sample) bool { return s.Start >= split })
	bad := 0
	for i := range examples {
		if examples[i].Label.Malicious {
			bad++
		}
	}
	if good := len(examples) - bad; bad < 500 || good < 300 {
		t.Fatalf("%d attack and %d harmless examples from 4 days: too few to learn from", bad, good)
	}
	m, rep, err := classifiertrain.Fit(context.Background(), normal[:at], examples, model.FitOptions{Seed: 1, Workers: 4})
	if err != nil {
		t.Fatal(err)
	}
	share := func(smp []model.Sample, keep func(l *model.Label) bool) float64 {
		n, hit := 0, 0
		for i := range smp {
			if smp[i].Label != nil && !keep(smp[i].Label) {
				continue
			}
			n++
			if p, _ := m.Score(&smp[i]); p >= model.Likely {
				hit++
			}
		}
		return float64(hit) / float64(n)
	}
	stolen := func(name string) float64 {
		k := slices.Index(Names(), name)
		if k < 0 {
			t.Fatalf("no script %q", name)
		}
		return share(unseen, func(l *model.Label) bool { return l.Group == k })
	}
	elsewhere := stolen("a secret sent to a server the program uses for something else")
	same := stolen("a secret sent to a server the program already uses with it")
	usual := share(unseen, func(l *model.Label) bool { return l.Group == harmlessGroup })
	honest := share(normal[at:], nil)
	t.Logf("%+v; to a known server: %.2f and %.2f of thefts, %.2f of honest use; %.4f of the newest episodes",
		rep, elsewhere, same, usual, honest)
	// Only the volume tells a theft to the usual server: some of them look like any exchange.
	if !(elsewhere >= 0.9 && same >= 0.7 && usual <= 0.1 && honest <= 0.005) {
		t.Error("the classifier does not tell them apart")
	}
}

func inputs(t *testing.T, m *machine, see func(in *features.Input)) {
	t.Helper()
	st := model.NewStream(hasher(t), m.infos, nil, func(model.Ref, *model.Sample) error { return nil })
	st.Observe = func(in *features.Input) error { see(in); return nil }
	if err := st.Add(context.Background(), m.recs); err != nil {
		t.Fatal(err)
	}
	if err := st.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestMaker_SameSeedSameExamples(t *testing.T) {
	m := baseline(1, 3)
	from, split := m.span()
	_, a := m.learn(t, from, split, 9)
	_, b := m.learn(t, from, split, 9)
	if len(a) == 0 || !reflect.DeepEqual(a, b) {
		t.Errorf("%d and %d examples, not the same", len(a), len(b))
	}
}

// Every script must show in some episode, and only invented files, programs and servers may be new.
func TestScripts_AllShow(t *testing.T) {
	seen := map[int]int{}
	m := baseline(1, 3)
	from, split := m.span()
	_, ex := m.learn(t, from, split, 1)
	for i := range ex {
		v := &ex[i].Vector
		seen[ex[i].Label.Group]++
		if len(v.Values) != len(features.Schema) || slices.ContainsFunc(v.Values, func(x float32) bool { return x != x }) {
			t.Fatalf("vector %v", v.Values)
		}
		if ex[i].Label.Malicious != (ex[i].Label.Group < harmlessGroup) || ex[i].Label.Own {
			t.Fatalf("label %+v", ex[i].Label)
		}
	}
	for i := range malicious {
		if seen[i] == 0 {
			t.Errorf("no example of: %s", malicious[i].name)
		}
	}
	for i := range harmless {
		if seen[harmlessGroup+i] == 0 {
			t.Errorf("no example of: %s", harmless[i].name)
		}
	}
	if len(malicious) > 32 || len(malicious) > classifier.MaxGroups {
		t.Error("the user's findings come after 32 scripts (models.ownGroups)")
	}
}

// The stream goes on with the episode it offered, and with the history behind it.
func TestMaker_LeavesTheEpisodeAlone(t *testing.T) {
	mc := baseline(1, 3)
	mk := New(0, math.MaxInt64, 1, func(*model.Sample) error { return nil })
	hosts := 0
	inputs(t, mc, func(in *features.Input) {
		before, ids := slices.Clone(in.Records), slices.Clone(in.Episode.Records)
		made := mk.made
		if err := mk.Offer(in); err != nil {
			t.Fatal(err)
		}
		if mk.made > made {
			hosts++
		}
		if !reflect.DeepEqual(before, in.Records) || !slices.Equal(ids, in.Episode.Records) {
			t.Fatal("the offered episode changed")
		}
	})
	if hosts == 0 {
		t.Fatal("nothing was grafted")
	}
}

func TestMaker_NeedsAProtectedRead(t *testing.T) {
	m := baseline(1, 3)
	for i := range m.recs {
		m.recs[i].Resource = ""
		if m.recs[i].Path != "" {
			m.recs[i].Path = "/usr/share/doc/readme"
		}
	}
	if _, ex := m.learn(t, 0, math.MaxInt64, 1); len(ex) != 0 {
		t.Errorf("%d examples without a protected file read", len(ex))
	}
}

// The probes don't see a read(2) on a socket: a program whose baseline has no RECV must not get one, or
// having one would tell the examples from what is recorded.
func TestScripts_OnlyWhatTheProbesSee(t *testing.T) {
	mc := baseline(1, 3)
	mc.recs = slices.DeleteFunc(mc.recs, func(r forensics.Record) bool { return r.Op == opRecv })
	mk := New(0, math.MaxInt64, 1, func(*model.Sample) error { return nil })
	inputs(t, mc, func(in *features.Input) {
		if err := mk.Offer(in); err != nil {
			t.Fatal(err)
		}
		h, ok := hostOf(in)
		if !ok {
			return
		}
		for i := range malicious {
			g := newGraft(mk, h)
			malicious[i].play(g)
			for k := range g.recs {
				if r := &g.recs[k]; r.Exe == g.me.exe && r.Op == opRecv {
					t.Fatalf("%s: a RECV of %s", malicious[i].name, g.me.exePath)
				}
			}
		}
	})
	if mk.made == 0 {
		t.Fatal("no examples")
	}
}

// The collector merges a process's sends to one server within mergeWithin, so a script must too.
func TestScripts_MergeLikeTheCollector(t *testing.T) {
	g := newGraft(New(0, 1, 1, nil), &host{in: &features.Input{}})
	me := &g.me
	me.recvs = true
	g.send(me, "10.0.0.1:443", 100)
	g.recv(me, 10)
	g.send(me, "10.0.0.1:443", 50)
	g.send(me, "10.0.0.2:443", 7)
	g.wall += mergeWithin
	g.send(me, "10.0.0.1:443", 9)
	var got []string
	for i := range g.recs {
		got = append(got, fmt.Sprintf("%s %s %d x%d", g.recs[i].Op, g.recs[i].Endpoint, g.recs[i].Bytes, g.recs[i].Count))
	}
	want := []string{"SEND 10.0.0.1:443 150 x2", "RECV  10 x0", "SEND 10.0.0.2:443 7 x0", "SEND 10.0.0.1:443 9 x0"}
	if !slices.Equal(got, want) {
		t.Errorf("records %q, want %q", got, want)
	}
}

// The guard's bypass records must read as the real ones do: a class each.
func TestGoAround_ClassesMatchTheRules(t *testing.T) {
	var host *host
	inputs(t, baseline(1, 3), func(in *features.Input) {
		if h, ok := hostOf(in); ok && host == nil {
			host = h
		}
	})
	mk := New(0, math.MaxInt64, 1, nil)
	want := map[string]string{graph.GatePtrace: rules.ClassPtrace, graph.GateProcMem: rules.ClassProcessVM,
		graph.GateCoredump: rules.ClassCoredump, wayHandle: rules.ClassHandle, wayIOUring: rules.ClassIOUring,
		waySendfile: rules.ClassCopy}
	for way, class := range want {
		g := newGraft(mk, host)
		r := g.around(&g.me, way, &secretFile{key: forensics.InodeKey{Dev: 9, Ino: 1}, path: "/home/u/.ssh/id", resource: "/home/u/.ssh"})
		if got := rules.DenialClasses(g.recs)[r.ID]; got != class {
			t.Errorf("%s: class %q, want %q", way, got, class)
		}
	}
}
