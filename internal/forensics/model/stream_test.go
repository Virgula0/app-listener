package model

import (
	"context"
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics"
)

// streamOf streams recs in batches of n and returns the samples by episode id, in order.
func streamOf(t *testing.T, recs []forensics.Record, n int, exclude ...string) (*Stream, []Sample, []Ref) {
	t.Helper()
	var out []Sample
	var refs []Ref
	st := NewStream(NewHasher(testKey(t, 1)), nil, exclude, func(ref Ref, s *Sample) error {
		out, refs = append(out, *s), append(refs, ref)
		return nil
	})
	for b := range slices.Chunk(recs, n) {
		if err := st.Add(context.Background(), b); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	return st, out, refs
}

// long is trees every 100 s for hours, with an idle gap, so the stream takes many steps.
func long() *fixture {
	var f fixture
	at, pid := 10*sec, uint32(100)
	for i := range 120 {
		if i == 60 {
			at += 5 * 3600 * sec
		}
		f.tree(at, pid, "1.2.3.4:443")
		at, pid = at+100*sec, pid+2
	}
	return &f
}

// How the store batches the rows must not matter, and every tree must come out once.
func TestStream_BatchesDontMatter(t *testing.T) {
	f := long()
	_, whole, refs := streamOf(t, f.recs, len(f.recs))
	_, small, _ := streamOf(t, f.recs, 7)
	if !reflect.DeepEqual(whole, small) {
		t.Fatalf("batching changed the samples: %d vs %d", len(whole), len(small))
	}
	if len(whole) != 360 { // each tree: up to the CONNECT, the SEND, the exits
		t.Fatalf("%d samples of 120 trees, want 360", len(whole))
	}
	ids := map[string]bool{}
	for i := range whole {
		ids[whole[i].Episode] = true
	}
	if len(ids) != len(whole) {
		t.Errorf("%d distinct episodes in %d samples", len(ids), len(whole))
	}
	if refs[0].Step == refs[len(refs)-1].Step {
		t.Error("hours of records took one step")
	}
}

// A process that lives for hours is cut into windows; almost none of its records may be lost or
// counted twice where steps meet.
func TestStream_EpisodeAcrossStepsEmittedOnce(t *testing.T) {
	var f fixture
	p := proc(7)
	f.add(forensics.Record{Kind: forensics.KindLineage, Op: "EXEC", Wall: sec, Proc: p, Exe: nodeExe, ExePath: "/usr/bin/node"})
	const n = 720 // every 37 s: out of step with the 10 minute steps and windows
	for i := range int64(n) {
		f.add(forensics.Record{Kind: forensics.KindNet, Op: "SEND", Wall: (i + 1) * 37 * sec, Proc: p, Exe: nodeExe,
			Endpoint: "1.2.3.4:443"})
	}
	_, samples, _ := streamOf(t, f.recs, 100)
	sends := uint32(0)
	for i := range samples {
		for _, tp := range samples[i].Tuples {
			sends += tp.Count
		}
	}
	if sends < n*9/10 || sends > n*11/10 {
		t.Errorf("%d records in the samples of %d", sends, n)
	}
	if len(samples) < 40 || len(samples) > 55 { // 7.4 h of 10 minute windows
		t.Errorf("%d episodes", len(samples))
	}
}

func TestStream_ExcludedLeavesHistoryToo(t *testing.T) {
	var f fixture
	f.tree(10*sec, 100, "6.6.6.6:443")
	f.tree(4000*sec, 200, "6.6.6.6:443")
	_, all, _ := streamOf(t, f.recs, 100)
	if len(all) != 6 {
		t.Fatalf("%d samples", len(all))
	}
	st, kept, _ := streamOf(t, f.recs, 100, all[0].Episode, all[1].Episode, all[2].Episode)
	if len(kept) != 3 || kept[0].Episode != all[3].Episode {
		t.Fatalf("kept %d samples after excluding the first tree", len(kept))
	}
	if left := st.Unmatched(); len(left) != 0 {
		t.Errorf("unmatched %v", left)
	}
	_, alone, _ := streamOf(t, f.recs[9:], 100)
	if !reflect.DeepEqual(kept[0].Vector, alone[0].Vector) {
		t.Error("the excluded tree still counts as seen before")
	}
	if reflect.DeepEqual(kept[0].Vector, all[3].Vector) {
		t.Error("control: the first tree does not show in the second's history")
	}
	if st, _, _ = streamOf(t, f.recs, 100, "nope#1"); !slices.Equal(st.Unmatched(), []string{"nope#1"}) {
		t.Errorf("Unmatched = %v", st.Unmatched())
	}
}

// Rebuild finds a streamed episode again from its step's records, names included.
func TestStream_RebuildMatches(t *testing.T) {
	f := long()
	_, samples, refs := streamOf(t, f.recs, 100)
	for _, i := range []int{0, 1, 77, 359} {
		from, to := refs[i].Window()
		var recs []forensics.Record
		for _, r := range f.recs {
			if r.Wall >= from && r.Wall <= to {
				recs = append(recs, r)
			}
		}
		b, ok := Rebuild(recs, refs[i], nil, NewHasher(testKey(t, 1)))
		if !ok || b.Episode.ID != samples[i].Episode || !reflect.DeepEqual(b.Sample.Tuples, samples[i].Tuples) ||
			!reflect.DeepEqual(b.Sample.Seqs, samples[i].Seqs) || !maps.Equal(b.Sample.Names, samples[i].Names) {
			t.Errorf("sample %d (%s) rebuilt as %s, %v", i, samples[i].Episode, b.Episode.ID, ok)
		}
		if len(b.Records) == 0 {
			t.Error("no records")
		}
	}
	if _, ok := Rebuild(nil, refs[0], nil, NewHasher(testKey(t, 1))); ok {
		t.Error("rebuilt from nothing")
	}
}

// A clock set back stamps records before the steps already done: they can't be sampled, and say so.
func TestStream_CountsLateRecords(t *testing.T) {
	f := long()
	n := len(f.recs)
	f.tree(10*sec, 9000, "1.2.3.4:443")
	st, samples, _ := streamOf(t, f.recs, 100)
	if st.Late != len(f.recs)-n || len(samples) != 360 {
		t.Errorf("Late = %d, %d samples; want %d, 360", st.Late, len(samples), len(f.recs)-n)
	}
}

// A record stamped into a step already built is not in its samples: a rebuild that saw it would
// reject the trainer's honest answer.
func TestStream_RebuildLeavesOutLateRecords(t *testing.T) {
	f := long()
	late := f.recs[3]
	late.Kind, late.Op, late.Endpoint = forensics.KindNet, "SEND", "9.9.9.9:443"
	f.add(late)
	_, samples, refs := streamOf(t, f.recs, 100)
	hit := 0
	for i := range samples {
		from, to := refs[i].Window()
		if late.Wall < from || late.Wall > to {
			continue
		}
		hit++
		recs := slices.Clone(f.recs)
		recs = slices.DeleteFunc(recs, func(r forensics.Record) bool { return r.Wall < from || r.Wall > to })
		b, ok := Rebuild(recs, refs[i], nil, NewHasher(testKey(t, 1)))
		if !ok || b.Episode.ID != samples[i].Episode || !reflect.DeepEqual(b.Sample.Tuples, samples[i].Tuples) ||
			!reflect.DeepEqual(b.Sample.Seqs, samples[i].Seqs) {
			t.Errorf("sample %d (%s) rebuilt as %s, %v", i, samples[i].Episode, b.Episode.ID, ok)
		}
	}
	if hit == 0 {
		t.Fatal("the late record is in no window")
	}
}
