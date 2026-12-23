package model

import (
	"slices"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
)

// Every reason a model can give names records that did what it says.
func TestCite_NamesTheRecords(t *testing.T) {
	var f fixture
	f.tree(10*sec, 100, "6.6.6.6:443")
	l := NewLive(NewHasher(testKey(t, 1)), rules.NewHistoryIndex(), 0)
	l.Add(f.recs)
	byID := map[int64]*forensics.Record{}
	for i := range f.recs {
		byID[f.recs[i].ID] = &f.recs[i]
	}
	eps := l.Ready(nil, f.recs[len(f.recs)-1].Wall, true)
	tuples, edges := 0, 0
	for i := range eps {
		e := &eps[i]
		s := &e.Sample
		for _, tp := range s.Tuples {
			ids := e.Cite(&Reason{Kind: ReasonTuple, Tuple: tp})
			if len(ids) == 0 {
				t.Errorf("%s cites nothing", tp.Op())
			}
			for _, id := range ids {
				tuples++
				if r := byID[id]; r == nil || r.Op != tp.Op() {
					t.Errorf("a %s cites record %d (%+v)", tp.Op(), id, r)
				}
			}
		}
		for _, q := range s.Seqs {
			toks := slices.Concat([]Token{SeqStart}, q.Tokens, []Token{SeqEnd})
			for j := range len(toks) - 1 {
				ids := e.Cite(&Reason{Kind: ReasonTransition, Exe: q.Exe, From: toks[j], To: toks[j+1]})
				want := 2
				if toks[j] == SeqStart || toks[j+1] == SeqEnd {
					want = 1
				}
				if len(ids) != want {
					t.Errorf("%v then %v cites %v", toks[j], toks[j+1], ids)
					continue
				}
				edges++
				if !slices.IsSorted(ids) {
					t.Errorf("%v then %v cites %v, not in time order", toks[j], toks[j+1], ids)
				}
			}
		}
		opening := e.Cite(&Reason{Kind: ReasonFeature, Feature: features.Index("net_connects")})
		if len(opening) != 1 || byID[opening[0]].Wall != e.Episode.Start {
			t.Errorf("a feature cites %v", opening)
		}
	}
	if tuples == 0 || edges == 0 {
		t.Fatalf("%d tuples, %d transitions checked", tuples, edges)
	}
}

// A browser's reason must not drag thousands of records into the finding.
func TestCite_IsShort(t *testing.T) {
	f := browser()
	eps, _ := liveOf(t, f.recs, 0)
	checked := false
	for i := range eps {
		for _, tp := range eps[i].Sample.Tuples {
			if tp.Op() == "SEND" && tp.Count > maxCited { // one record each
				checked = true
				if n := len(eps[i].Cite(&Reason{Kind: ReasonTuple, Tuple: tp})); n != maxCited {
					t.Fatalf("%d records cited for %d events", n, tp.Count)
				}
			}
		}
	}
	if !checked {
		t.Fatal("no long tuple in the fixture")
	}
}
