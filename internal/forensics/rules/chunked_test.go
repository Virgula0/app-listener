package rules_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/explain"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
)

// A read(fd, buf, 4096) loop: equal sizes microseconds apart, no hook. Every read counts.
func TestRule_ChunkedReadsAllCounted(t *testing.T) {
	p := forensics.ProcKey{BootID: "b1", PID: 11, StartTime: 200}
	exe := forensics.InodeKey{Dev: 259, Ino: 1838}
	var recs []forensics.Record
	for i := range 16 {
		recs = append(recs, forensics.Record{ID: int64(i + 1), Kind: forensics.KindFile, Op: "READ",
			Wall: int64(time.Second) + int64(i), KTime: 1_000_000 + uint64(i)*2_000, Proc: p, Exe: exe,
			File: forensics.InodeKey{Dev: 259, Ino: 77}, Path: "/home/u/.ssh/id_ed25519", Resource: "ssh",
			Bytes: 4096, Outcome: forensics.OutcomeAllowed})
	}
	recs = append(recs, forensics.Record{ID: 17, Kind: forensics.KindFile, Op: "WRITE", Wall: 2 * int64(time.Second),
		KTime: 9_000_000, Proc: p, Exe: exe, File: forensics.InodeKey{Dev: 259, Ino: 500}, Path: "/tmp/x",
		Bytes: 65536, Outcome: forensics.OutcomeAllowed})
	ep := graph.Episode{ID: "ep", Root: p, Procs: []forensics.ProcKey{p}}
	for i := range recs {
		ep.Records = append(ep.Records, recs[i].ID)
	}

	var hits []rules.Hit
	for _, h := range rules.Evaluate(&ep, recs, rules.Options{}) {
		if h.Detector == rules.DetectorStagingWrite {
			hits = append(hits, h)
		}
	}
	want := make([]int64, 17)
	for i := range want {
		want[i] = int64(i + 1)
	}
	if len(hits) != 1 || !slices.Equal(hits[0].Evidence, want) {
		t.Fatalf("hits %+v: want one citing all 16 reads and the write", hits)
	}
	f := explain.Build(&ep, recs, hits, explain.Options{})
	if len(f.Reasons) != 1 || !strings.Contains(f.Reasons[0].Text, "reading 65536 B of secrets") {
		t.Fatalf("reasons %+v: want the 65536 B read stated", f.Reasons)
	}
}
