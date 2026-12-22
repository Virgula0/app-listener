package model

import (
	"context"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/episode"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
)

var (
	shExe   = forensics.InodeKey{Dev: 259, Ino: 10}
	nodeExe = forensics.InodeKey{Dev: 259, Ino: 11}
	keyFile = forensics.InodeKey{Dev: 259, Ino: 77}
)

const sec = int64(time.Second)

type fixture struct {
	recs []forensics.Record
	id   int64
}

func proc(pid uint32) forensics.ProcKey {
	return forensics.ProcKey{BootID: "b", PID: pid, StartTime: uint64(pid) * 1000}
}

func (f *fixture) add(r forensics.Record) {
	f.id++
	r.ID = f.id
	if r.Outcome == 0 {
		r.Outcome = forensics.OutcomeAllowed
	}
	f.recs = append(f.recs, r)
}

// tree is sh (pid) forking pid+1, which execs node, reads the ssh key twice, contacts ep and exits.
func (f *fixture) tree(at int64, pid uint32, ep string) {
	sh, child := proc(pid), proc(pid+1)
	f.add(forensics.Record{Kind: forensics.KindLineage, Op: "EXEC", Wall: at, Proc: sh, Exe: shExe, ExePath: "/bin/sh"})
	f.add(forensics.Record{Kind: forensics.KindLineage, Op: "FORK", Wall: at + sec, Proc: child, Parent: sh, Exe: shExe})
	f.add(forensics.Record{Kind: forensics.KindLineage, Op: "EXEC", Wall: at + sec + 1, Proc: child, Parent: sh,
		Exe: nodeExe, ExePath: "/usr/bin/node"})
	for i := range int64(2) {
		f.add(forensics.Record{Kind: forensics.KindGuard, Op: "READ", Wall: at + 2*sec + i, Proc: child, Exe: nodeExe,
			File: keyFile, Path: "/home/u/.ssh/id_ed25519", Resource: "ssh", Bytes: 411, Hook: "file_permission", Count: 3})
	}
	f.add(forensics.Record{Kind: forensics.KindNet, Op: "CONNECT", Wall: at + 3*sec, Proc: child, Exe: nodeExe,
		Endpoint: ep, Proto: 6})
	f.add(forensics.Record{Kind: forensics.KindNet, Op: "SEND", Wall: at + 3*sec + 1, Proc: child, Exe: nodeExe,
		Endpoint: ep, Proto: 6, Bytes: 4096})
	f.add(forensics.Record{Kind: forensics.KindLineage, Op: "EXIT", Wall: at + 4*sec, Proc: child, Exe: nodeExe})
	f.add(forensics.Record{Kind: forensics.KindLineage, Op: "EXIT", Wall: at + 5*sec, Proc: sh, Exe: shExe})
}

func corpusOf(t *testing.T, recs []forensics.Record) []Sample {
	t.Helper()
	out, err := Corpus(context.Background(), recs, nil, NewHasher(testKey(t, 1)))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func nodeSeq(t *testing.T, s *Sample) Seq {
	t.Helper()
	for _, q := range s.Seqs {
		if s.Names[q.Exe] == "/usr/bin/node" {
			return q
		}
	}
	t.Fatalf("no node sequence in %+v", s.Seqs)
	return Seq{}
}

func TestSample_TokensCollapseRepeats(t *testing.T) {
	var f fixture
	f.tree(10*sec, 100, "1.2.3.4:443")
	samples := corpusOf(t, f.recs)
	if len(samples) == 0 {
		t.Fatal("no episode")
	}
	var sh []string
	for _, q := range samples[0].Seqs {
		if samples[0].Names[q.Exe] == "/bin/sh" {
			for _, tok := range q.Tokens {
				sh = append(sh, tok.String())
			}
		}
	}
	if want := []string{"FORK", "EXEC"}; !slices.Equal(sh, want) {
		t.Errorf("sh tokens = %v, want %v (the parent forks and execs)", sh, want)
	}
	var got []string
	for _, tok := range nodeSeq(t, &samples[0]).Tokens {
		got = append(got, tok.String())
	}
	// The second READ collapses into the first; the CONNECT after a secret read closes the
	// episode early (trigger), so the SEND opens the next one.
	want := []string{"READ:secret", "CONNECT"}
	if !slices.Equal(got, want) {
		t.Fatalf("node tokens = %v, want %v", got, want)
	}
}

func TestSample_TuplesAreCoarseAndWeighted(t *testing.T) {
	var f fixture
	f.tree(10*sec, 100, "1.2.3.4:443")
	s := corpusOf(t, f.recs)[0]
	got := map[string]uint32{}
	for _, tp := range s.Tuples {
		got[s.Names[tp.Exe]+" "+string(edgeOrder[tp.Edge])+" "+s.Names[tp.Object]] = tp.Count
	}
	want := map[string]uint32{
		"/bin/sh EXEC /usr/bin/node":           1,
		"/usr/bin/node READ ssh":               6, // two coalesced rows of 3
		"/usr/bin/node CONNECT 1.2.3.0/24:443": 1,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("tuples = %v, want %v", got, want)
	}
}

func TestEndpointPrefix(t *testing.T) {
	for in, want := range map[string]string{
		"1.2.3.4:443":            "1.2.3.0/24:443",
		"[2001:db8:1:2::5]:22":   "2001:db8:1::/48:22",
		"[::ffff:10.0.0.9]:8080": "10.0.0.0/24:8080",
		"garbage":                "?",
	} {
		if got := endpointPrefix(in); got != want {
			t.Errorf("endpointPrefix(%q) = %q, want %q", in, got, want)
		}
	}
}

// The scorer builds each episode from a window of records with the dataset's baseline index; the
// trainer from the whole snapshot. Both must yield the same sample.
func TestSample_SameForTrainerAndScorer(t *testing.T) {
	var f fixture
	f.tree(10*sec, 100, "1.2.3.4:443")
	f.tree(400*sec, 200, "5.6.7.8:443")
	f.tree(900*sec, 300, "1.2.3.4:443")
	trainer := corpusOf(t, f.recs)

	hist := rules.NewHistoryIndex()
	hist.Add(f.recs)
	eps := episode.Build(graph.ResolveProcs(f.recs), episode.Options{})
	if len(eps) != len(trainer) || len(eps) < 3 {
		t.Fatalf("%d episodes, %d samples", len(eps), len(trainer))
	}
	for i := range eps {
		ep := &eps[i]
		var window []forensics.Record
		for _, r := range f.recs {
			if r.Wall >= ep.Start-int64(episode.DefaultMaxWindow) && r.Wall <= ep.End {
				window = append(window, r)
			}
		}
		scorer := NewBuilder(graph.ResolveProcs(window), hist, nil).Sample(ep, NewHasher(testKey(t, 1)))
		if !reflect.DeepEqual(scorer, trainer[i]) {
			t.Errorf("episode %s:\nscorer  %+v\ntrainer %+v", ep.ID, scorer, trainer[i])
		}
	}
	// The third tree repeats the first's endpoint: its novelty features see the baseline.
	if reflect.DeepEqual(trainer[0].Vector.Values, trainer[2].Vector.Values) {
		t.Error("first and third episodes have equal vectors: the baseline was not consulted")
	}
}
