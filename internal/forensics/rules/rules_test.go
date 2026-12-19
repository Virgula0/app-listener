package rules

import (
	"slices"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
)

var (
	node   = forensics.ProcKey{BootID: "b1", PID: 11, StartTime: 200}
	exe    = forensics.InodeKey{Dev: 259, Ino: 1838}
	keyIno = forensics.InodeKey{Dev: 259, Ino: 77}
	sec    = int64(time.Second)
)

func base(id int64, kind forensics.Kind, op string, wall int64) forensics.Record {
	return forensics.Record{ID: id, Kind: kind, Op: op, Wall: wall, Proc: node, Exe: exe,
		Outcome: forensics.OutcomeAllowed}
}

func secretRead(id, wall int64) forensics.Record {
	r := base(id, forensics.KindGuard, "READ", wall)
	r.File, r.Path, r.Resource, r.Bytes = keyIno, "/home/u/.ssh/id_ed25519", "ssh", 411
	return r
}

func send(id, wall int64, endpoint string) forensics.Record {
	r := base(id, forensics.KindNet, "SEND", wall)
	r.Endpoint, r.Proto, r.Bytes = endpoint, 6, 4100
	return r
}

func denied(id int64, hook, reason string) forensics.Record {
	r := base(id, forensics.KindGuard, "OPEN", id*sec)
	r.File, r.Resource, r.Outcome, r.Hook, r.Reason = keyIno, "ssh", forensics.OutcomeDenied, hook, reason
	return r
}

func episodeOf(recs []forensics.Record) graph.Episode {
	ep := graph.Episode{ID: "ep", Root: node, Procs: []forensics.ProcKey{node}}
	for i := range recs {
		ep.Records = append(ep.Records, recs[i].ID)
	}
	return ep
}

func hitsOf(recs []forensics.Record, opts Options, detector string) []Hit {
	var out []Hit
	for _, h := range Evaluate(new(episodeOf(recs)), recs, opts) {
		if h.Detector == detector {
			out = append(out, h)
		}
	}
	return out
}

func TestRule_SecretReadThenNewEndpoint(t *testing.T) {
	window := doc.Window{From: -40 * 24 * 3600 * sec, To: 0}
	history := NewHistory([]forensics.Record{send(90, -sec, "9.9.9.9:443")}, window)
	opts := Options{History: history, NewEndpointWithin: 10 * time.Second}

	recs := []forensics.Record{secretRead(1, sec), send(2, 2*sec, "9.9.9.9:443"), send(3, 3*sec, "1.2.3.4:443")}
	hits := hitsOf(recs, opts, DetectorSecretThenNewEndpoint)
	if len(hits) != 1 || !slices.Equal(hits[0].Evidence, []int64{1, 3}) || hits[0].Window != window ||
		hits[0].Severity != doc.SeverityHigh {
		t.Fatalf("hits %+v: want one high hit citing [1 3] (9.9.9.9 is in history) with the history window", hits)
	}

	late := []forensics.Record{secretRead(1, sec), send(2, 12*sec, "1.2.3.4:443")}
	if h := hitsOf(late, opts, DetectorSecretThenNewEndpoint); len(h) != 0 {
		t.Fatalf("send 11 s after the read hit %+v, limit is 10 s", h)
	}
	before := []forensics.Record{send(1, sec, "1.2.3.4:443"), secretRead(2, 2*sec)}
	if h := hitsOf(before, opts, DetectorSecretThenNewEndpoint); len(h) != 0 {
		t.Fatalf("send before the read hit %+v", h)
	}
	nr := secretRead(1, sec)
	nr.Outcome = forensics.OutcomeDenied
	if h := hitsOf([]forensics.Record{nr, send(2, 2*sec, "1.2.3.4:443")}, opts, DetectorSecretThenNewEndpoint); len(h) != 0 {
		t.Fatalf("a denied read is not a read, got %+v", h)
	}
}

func TestRule_ThreeBypassClassesDenied(t *testing.T) {
	two := []forensics.Record{
		denied(1, "open_by_handle_at", ""),
		denied(2, "io_uring", ""),
		denied(3, "io_read", ""),   // io_uring again
		denied(4, "file_open", ""), // a plain open is no bypass class
	}
	allowedCopy := base(5, forensics.KindFile, "READ", 5*sec)
	allowedCopy.Hook = "copy_file_range"
	two = append(two, allowedCopy)
	if h := hitsOf(two, Options{}, DetectorBypassClasses); len(h) != 0 {
		t.Fatalf("two distinct classes hit %+v", h)
	}

	three := append(slices.Clone(two), denied(6, "file_permission", graph.GateProcMem))
	h := hitsOf(three, Options{}, DetectorBypassClasses)
	if len(h) != 1 || !slices.Equal(h[0].Classes, []string{"handle", "io_uring", "process_vm"}) ||
		!slices.Equal(h[0].Evidence, []int64{1, 2, 3, 6}) {
		t.Fatalf("hits %+v: want classes [handle io_uring process_vm] citing [1 2 3 6]", h)
	}
}

func TestRule_ExeSelfDeleteAfterSecretRead(t *testing.T) {
	del := base(2, forensics.KindFile, "DELETE", 2*sec)
	del.File = forensics.InodeKey{Dev: exe.Dev | 7<<32, Ino: exe.Ino} // a multicall-tagged key of the same file
	del.Exe = forensics.InodeKey{Dev: exe.Dev | 7<<32, Ino: exe.Ino}
	other := base(3, forensics.KindFile, "DELETE", 3*sec)
	other.File = forensics.InodeKey{Dev: 259, Ino: 5}

	h := hitsOf([]forensics.Record{secretRead(1, sec), del, other}, Options{}, DetectorSelfDelete)
	if len(h) != 1 || !slices.Equal(h[0].Evidence, []int64{1, 2}) {
		t.Fatalf("hits %+v: want one citing [1 2]", h)
	}
	if h := hitsOf([]forensics.Record{del, secretRead(3, 3*sec)}, Options{}, DetectorSelfDelete); len(h) != 0 {
		t.Fatalf("delete before any secret read hit %+v", h)
	}
}

func TestRule_StagingWriteSizedLikeSecret(t *testing.T) {
	write := func(id int64, ino uint64, bytes int64) forensics.Record {
		r := base(id, forensics.KindFile, "WRITE", id*sec)
		r.File, r.Path, r.Bytes = forensics.InodeKey{Dev: 259, Ino: ino}, "/tmp/x", bytes
		return r
	}
	recs := []forensics.Record{
		secretRead(1, sec),
		write(2, 500, 300), write(3, 500, 248), // 548 B: base64 of 411 B
		write(4, 600, 100000),
		write(5, 700, 400), write(6, 700, 0), // one size unknown: never claimed
	}
	h := hitsOf(recs, Options{}, DetectorStagingWrite)
	if len(h) != 1 || !slices.Equal(h[0].Evidence, []int64{1, 2, 3}) {
		t.Fatalf("hits %+v: want one citing the read and the two writes to inode 500", h)
	}
}

func TestRule_SpliceDoubleReadCountedOnce(t *testing.T) {
	read := func(id int64, ktime uint64, hook string) forensics.Record {
		r := secretRead(id, sec)
		r.Kind, r.KTime, r.Hook = forensics.KindFile, ktime, hook
		return r
	}
	write := func(id int64, bytes int64) forensics.Record {
		r := base(id, forensics.KindFile, "WRITE", 2*sec)
		r.File, r.Path, r.Bytes, r.KTime = forensics.InodeKey{Dev: 259, Ino: 500}, "/tmp/x", bytes, 9_000_000
		return r
	}
	// do_splice and __do_splice report one splice(2) of the key twice, microseconds apart.
	twin := []forensics.Record{read(1, 1_000_000, "do_splice"), read(2, 1_002_000, "__do_splice"), write(3, 548)}
	h := hitsOf(twin, Options{}, DetectorStagingWrite)
	if len(h) != 1 || !slices.Equal(h[0].Evidence, []int64{1, 3}) {
		t.Fatalf("hits %+v: want one citing the read once and the write", h)
	}

	for name, pair := range map[string][]forensics.Record{
		"5 ms apart":          {read(1, 1_000_000, "do_splice"), read(2, 6_000_000, "__do_splice")},
		"two real splices":    {read(1, 1_000_000, "do_splice"), read(2, 1_002_000, "do_splice")},
		"hooks not reported":  {read(1, 1_000_000, ""), read(2, 1_002_000, "")},
		"one hook unreported": {read(1, 1_000_000, "do_splice"), read(2, 1_002_000, "")},
	} {
		h = hitsOf(append(pair, write(3, 822)), Options{}, DetectorStagingWrite)
		if len(h) != 1 || !slices.Equal(h[0].Evidence, []int64{1, 2, 3}) {
			t.Fatalf("%s: hits %+v: want one citing both reads and the write", name, h)
		}
	}
}
