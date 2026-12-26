package model

import (
	"reflect"
	"slices"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
)

const minute = 60 * sec

// liveOf stores recs as they happen and asks for the ready episodes every minute, then at the end.
// restart, when set, replaces the cutter once at that time, as a daemon restart does; next is where
// it resumed.
func liveOf(t *testing.T, recs []forensics.Record, restart int64) (out []LiveEpisode, next int64) {
	t.Helper()
	h := NewHasher(testKey(t, 1))
	l := NewLive(h, rules.NewHistoryIndex(), recs[0].Wall)
	given := 0
	last := recs[len(recs)-1].Wall
	for now := recs[0].Wall; now < last+30*minute; now += minute {
		n := given
		for n < len(recs) && recs[n].Wall <= now {
			n++
		}
		l.Add(recs[given:n])
		given = n
		out = append(out, l.Ready(nil, now, false)...)
		if restart != 0 && now >= restart {
			restart = 0
			next = l.Next()
			l = NewLive(h, rules.NewHistoryIndex(), recs[0].Wall)
			l.Resume(next)
			i := slices.IndexFunc(recs, func(r forensics.Record) bool { return r.Wall >= l.Oldest() })
			l.Add(recs[i:given])
		}
	}
	return append(out, l.Ready(nil, last+30*minute, true)...), next
}

// browser is a program that lives for hours next to short commands.
func browser() *fixture {
	f := long()
	p := proc(7)
	f.add(forensics.Record{Kind: forensics.KindLineage, Op: "EXEC", Wall: 11 * sec, Proc: p, Exe: nodeExe, ExePath: "/usr/bin/node"})
	for i := range int64(400) {
		f.add(forensics.Record{Kind: forensics.KindNet, Op: "SEND", Wall: (i + 1) * 37 * sec, Proc: p, Exe: nodeExe,
			Endpoint: "1.2.3.4:443"})
	}
	slices.SortStableFunc(f.recs, func(a, b forensics.Record) int { return int((a.Wall - b.Wall) / int64(1e6)) })
	for i := range f.recs {
		f.recs[i].ID = int64(i + 1)
	}
	return f
}

// The model's threshold was calibrated on Stream's episodes: live scoring must cut the same ones.
func TestLive_SameEpisodesAsStream(t *testing.T) {
	for name, f := range map[string]*fixture{"commands": long(), "browser": browser()} {
		t.Run(name, func(t *testing.T) {
			_, want, _ := streamOf(t, f.recs, 100)
			got := map[string]Sample{}
			eps, _ := liveOf(t, f.recs, 0)
			for _, e := range eps {
				got[e.Sample.Episode] = e.Sample
				if len(e.Records) == 0 || e.Episode.ID != e.Sample.Episode {
					t.Errorf("episode %s has %d records", e.Sample.Episode, len(e.Records))
				}
			}
			if len(got) != len(want) {
				t.Errorf("%d live episodes, the trainer cuts %d", len(got), len(want))
			}
			for i := range want {
				g, ok := got[want[i].Episode]
				if !ok || g.End != want[i].End || !reflect.DeepEqual(g.Tuples, want[i].Tuples) ||
					!reflect.DeepEqual(g.Seqs, want[i].Seqs) {
					t.Errorf("episode %s differs live (found: %v)", want[i].Episode, ok)
				}
			}
		})
	}
}

func TestLive_EachEpisodeOnce(t *testing.T) {
	seen := map[string]bool{}
	eps, _ := liveOf(t, browser().recs, 0)
	for _, e := range eps {
		if seen[e.Episode.ID] {
			t.Errorf("%s twice", e.Episode.ID)
		}
		seen[e.Episode.ID] = true
	}
	if len(seen) == 0 {
		t.Fatal("no episodes")
	}
}

// A finished command must not wait for its step to end.
func TestLive_ExitedTreeIsReadySoon(t *testing.T) {
	var f fixture
	f.tree(10*sec, 100, "1.2.3.4:443")
	l := NewLive(NewHasher(testKey(t, 1)), rules.NewHistoryIndex(), 0)
	l.Add(f.recs)
	end := f.recs[len(f.recs)-1].Wall
	if got := l.Ready(nil, end+sec, false); len(got) != 0 {
		t.Errorf("%d episodes before late rows could arrive", len(got))
	}
	if got := l.Ready(nil, end+minute, false); len(got) != 1 {
		t.Errorf("%d episodes a minute after the exit, want 1", len(got))
	}
}

// Nor must an attack wait for its program to exit.
func TestLive_TriggeredEpisodeIsReadySoon(t *testing.T) {
	var f fixture
	f.tree(10*sec, 100, "1.2.3.4:443")
	exits := slices.IndexFunc(f.recs, func(r forensics.Record) bool { return r.Op == "EXIT" })
	l := NewLive(NewHasher(testKey(t, 1)), rules.NewHistoryIndex(), 0)
	l.Add(f.recs[:exits])
	end := f.recs[exits-1].Wall
	if got := l.Ready(nil, end+sec, false); len(got) != 0 {
		t.Errorf("%d episodes while more of the exchange may come", len(got))
	}
	if got := l.Ready(nil, end+minute, false); len(got) != 1 {
		t.Errorf("%d episodes a minute after the send, want 1", len(got))
	}
}

// The steps not finished before a restart are cut again: nothing is skipped.
func TestLive_RestartResumesStep(t *testing.T) {
	f := browser()
	_, want, _ := streamOf(t, f.recs, 100)
	got := map[string]bool{}
	eps, next := liveOf(t, f.recs, 95*minute)
	for _, e := range eps {
		if got[e.Episode.ID] && e.Episode.Start < next-minute {
			t.Errorf("episode %s of a finished step is cut again", e.Episode.ID)
		}
		got[e.Episode.ID] = true
	}
	for i := range want {
		if !got[want[i].Episode] {
			t.Errorf("episode %s was skipped", want[i].Episode)
		}
	}
	if len(got) > len(want)+1 {
		t.Errorf("%d episodes, %d without a restart", len(got), len(want))
	}
}

// Only what starts after the load is judged; what runs already is context.
func TestLive_NothingBeforeItsStart(t *testing.T) {
	f := long()
	from := f.recs[len(f.recs)/3].Wall
	l := NewLive(NewHasher(testKey(t, 1)), rules.NewHistoryIndex(), from)
	l.Add(f.recs)
	got := l.Ready(nil, f.recs[len(f.recs)-1].Wall+minute, true)
	if len(got) == 0 {
		t.Fatal("no episodes")
	}
	for _, e := range got {
		if e.Episode.Start < from {
			t.Errorf("episode %s starts before the load", e.Episode.ID)
		}
	}
}

func TestLive_HoldsFewSteps(t *testing.T) {
	f := browser()
	l := NewLive(NewHasher(testKey(t, 1)), rules.NewHistoryIndex(), f.recs[0].Wall)
	for i, r := range f.recs {
		l.Add(f.recs[i : i+1])
		l.Ready(nil, r.Wall, false)
		if oldest := l.buf[0].Wall; r.Wall-oldest > 6*step {
			t.Fatalf("holds records %d minutes old", (r.Wall-oldest)/minute)
		}
	}
	if len(l.seen) > len(l.buf) {
		t.Errorf("%d seen for %d records", len(l.seen), len(l.buf))
	}
}

func TestHistory_LeavesExcludedOut(t *testing.T) {
	var f fixture
	f.tree(10*sec, 100, "6.6.6.6:443")
	f.tree(4000*sec, 200, "1.2.3.4:443")
	_, all, _ := streamOf(t, f.recs, 100)
	seen := func(exclude ...string) bool {
		h := NewHistory(exclude)
		for _, r := range f.recs {
			if err := h.Add(t.Context(), []forensics.Record{r}); err != nil {
				t.Fatal(err)
			}
		}
		if err := h.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		return h.Index().Before(1<<62).SeenEndpoint(nodeExe, "6.6.6.6:443")
	}
	if !seen() {
		t.Error("the endpoint is not in the history")
	}
	if seen(all[0].Episode) {
		t.Error("the excluded episode's endpoint is still in the history")
	}
}
