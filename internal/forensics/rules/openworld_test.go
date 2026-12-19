package rules

import (
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
)

var otherProc = forensics.ProcKey{BootID: "b1", PID: 12, StartTime: 300}

func profileRead(id, wall int64) forensics.Record {
	r := secretRead(id, wall)
	r.File, r.Path, r.Resource = forensics.InodeKey{Dev: 259, Ino: 88}, "/home/u/.mozilla/firefox/p/cookies.sqlite", "firefox"
	return r
}

// baseline: exe reached n distinct endpoints and read its profile.
func baseline(n int) []forensics.Record {
	recs := []forensics.Record{profileRead(900, -50*sec)}
	for i := range n {
		recs = append(recs, send(int64(1000+i), -40*sec+int64(i), "10.0.0."+strconv.Itoa(i)+":443"))
	}
	return recs
}

func openWorldOpts(n int) Options {
	window := doc.Window{From: -60 * sec, To: 0}
	return Options{History: NewHistory(baseline(n), window), NewEndpointWithin: 10 * time.Second}
}

func TestRule_OpenWorldOwnResourceExempt(t *testing.T) {
	recs := []forensics.Record{profileRead(1, sec), send(2, 2*sec, "1.2.3.4:443")}
	if h := hitsOf(recs, openWorldOpts(DefaultOpenWorldEndpoints), DetectorSecretThenNewEndpoint); len(h) != 0 {
		t.Fatalf("an open-world exe reading its own baseline resource hit %+v", h)
	}
}

func TestRule_OpenWorldForeignResourceFires(t *testing.T) {
	recs := []forensics.Record{secretRead(1, sec), send(2, 2*sec, "1.2.3.4:443")}
	h := hitsOf(recs, openWorldOpts(DefaultOpenWorldEndpoints), DetectorSecretThenNewEndpoint)
	if len(h) != 1 || !slices.Equal(h[0].Evidence, []int64{1, 2}) || h[0].OpenWorld != DefaultOpenWorldEndpoints {
		t.Fatalf("hits %+v: want one hit citing the ~/.ssh read, marked open-world", h)
	}
}

// A later read of its own profile must not hide an earlier foreign read in the window.
func TestRule_OpenWorldForeignReadNotMaskedByOwnRead(t *testing.T) {
	recs := []forensics.Record{secretRead(1, sec), profileRead(2, 2*sec), send(3, 3*sec, "1.2.3.4:443")}
	h := hitsOf(recs, openWorldOpts(DefaultOpenWorldEndpoints), DetectorSecretThenNewEndpoint)
	if len(h) != 1 || !slices.Equal(h[0].Evidence, []int64{1, 3}) {
		t.Fatalf("hits %+v: want one hit citing the ~/.ssh read [1 3]", h)
	}
}

// Another program reading the open-world exe's resource is not the exe's own habit.
func TestRule_OpenWorldOtherReaderNotExempt(t *testing.T) {
	read := profileRead(1, sec)
	read.Proc, read.Exe = otherProc, forensics.InodeKey{Dev: 259, Ino: 4242}
	recs := []forensics.Record{read, send(2, 2*sec, "1.2.3.4:443")}
	ep := episodeOf(recs)
	ep.Procs = append(ep.Procs, otherProc)
	var hits []Hit
	for _, h := range Evaluate(&ep, recs, openWorldOpts(DefaultOpenWorldEndpoints)) {
		if h.Detector == DetectorSecretThenNewEndpoint {
			hits = append(hits, h)
		}
	}
	if len(hits) != 1 || !slices.Equal(hits[0].Evidence, []int64{1, 2}) {
		t.Fatalf("hits %+v: want the other program's read to count", hits)
	}
}

func TestRule_BelowThresholdNotExempt(t *testing.T) {
	recs := []forensics.Record{profileRead(1, sec), send(2, 2*sec, "1.2.3.4:443")}
	h := hitsOf(recs, openWorldOpts(DefaultOpenWorldEndpoints-1), DetectorSecretThenNewEndpoint)
	if len(h) != 1 || h[0].OpenWorld != 0 {
		t.Fatalf("hits %+v: below the threshold the exe is not open-world", h)
	}
}

func TestRule_OpenWorldNeedsBaseline(t *testing.T) {
	recs := baseline(DefaultOpenWorldEndpoints)
	for i := range recs {
		recs[i].Wall += 100 * sec
	}
	recs = append(recs, profileRead(1, 200*sec), send(2, 201*sec, "1.2.3.4:443"))
	h := hitsOf(recs, Options{NewEndpointWithin: 10 * time.Second}, DetectorSecretThenNewEndpoint)
	if !slices.ContainsFunc(h, func(h Hit) bool { return slices.Equal(h.Evidence, []int64{1, 2}) }) {
		t.Fatalf("hits %+v: without a baseline nothing is open-world, want [1 2]", h)
	}
}

// The rolling index answers for what precedes t only.
func TestHistoryIndex_OpenWorldBefore(t *testing.T) {
	x := NewHistoryIndex()
	x.Add(baseline(DefaultOpenWorldEndpoints))
	h := x.Before(-40*sec + 5)
	if n := h.Endpoints(exe); n != 5 {
		t.Fatalf("endpoints before the 6th contact = %d, want 5", n)
	}
	if !h.ReadResource(exe, "firefox") || h.ReadResource(exe, "ssh") {
		t.Fatal("resource reads: want firefox read, ssh never")
	}
	if n := x.Before(sec).Endpoints(exe); n != DefaultOpenWorldEndpoints {
		t.Fatalf("endpoints = %d, want %d", n, DefaultOpenWorldEndpoints)
	}
}
