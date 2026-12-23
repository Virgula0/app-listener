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
		write(5, 700, 0), // no size at all: never claimed
	}
	h := hitsOf(recs, Options{}, DetectorStagingWrite)
	if len(h) != 1 || !slices.Equal(h[0].Evidence, []int64{1, 2, 3}) {
		t.Fatalf("hits %+v: want one citing the read and the two writes to inode 500", h)
	}
}

// `grep secret > /tmp/x`: the monitor's sized read, its end-of-file read (0 bytes) and the guard's
// unsized copy are one read of 411 B. A process whose reads of a file carry no size at all leaves
// the total unknown.
func TestRule_StagingWriteUnsizedTailOfASizedRead(t *testing.T) {
	read := func(id int64, kind forensics.Kind, bytes int64) forensics.Record {
		r := secretRead(id, sec)
		r.Kind, r.Bytes = kind, bytes
		return r
	}
	write := base(4, forensics.KindFile, "WRITE", 2*sec)
	write.File, write.Path, write.Bytes = forensics.InodeKey{Dev: 259, Ino: 500}, "/tmp/x", 411
	recs := []forensics.Record{read(1, forensics.KindFile, 411), read(2, forensics.KindFile, 0),
		read(3, forensics.KindGuard, 0), write}
	h := hitsOf(recs, Options{}, DetectorStagingWrite)
	if len(h) != 1 || !slices.Equal(h[0].Evidence, []int64{1, 2, 3, 4}) {
		t.Fatalf("hits %+v: want one citing the three reads and the write", h)
	}
	other := read(5, forensics.KindGuard, 0)
	other.File = forensics.InodeKey{Dev: 259, Ino: 9}
	if h := hitsOf([]forensics.Record{read(1, forensics.KindFile, 411), other, write}, Options{},
		DetectorStagingWrite); len(h) != 0 {
		t.Fatalf("hits %+v: a read of another secret file of unknown size must leave no claim", h)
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

// A rename over the process's own exe removes it like an unlink: the monitor's victim record (the
// replaced inode, kernel-keyed) is the signal. Moving the exe away is not a deletion.
func TestRule_RenameOverOwnExeIsSelfDelete(t *testing.T) {
	victim := base(2, forensics.KindFile, "RENAME", 2*sec)
	victim.File, victim.Hook, victim.Path, victim.Dest = exe, "vfs_rename_victim", "/tmp/stealer", "/tmp/.x"
	h := hitsOf([]forensics.Record{secretRead(1, sec), victim}, Options{}, DetectorSelfDelete)
	if len(h) != 1 || !slices.Equal(h[0].Evidence, []int64{1, 2}) {
		t.Fatalf("hits %+v: want one citing the read and the rename over the exe [1 2]", h)
	}

	moved := base(2, forensics.KindFile, "RENAME", 2*sec)
	moved.File, moved.Hook, moved.Path, moved.Dest = exe, "vfs_rename", "/tmp/stealer", "/tmp/.y"
	if h := hitsOf([]forensics.Record{secretRead(1, sec), moved}, Options{}, DetectorSelfDelete); len(h) != 0 {
		t.Fatalf("moving the exe to another name hit %+v", h)
	}
	other := victim
	other.File = forensics.InodeKey{Dev: 259, Ino: 5}
	if h := hitsOf([]forensics.Record{secretRead(1, sec), other}, Options{}, DetectorSelfDelete); len(h) != 0 {
		t.Fatalf("a rename over another file hit %+v", h)
	}
	guardRename := victim
	guardRename.Kind = forensics.KindGuard
	if h := hitsOf([]forensics.Record{secretRead(1, sec), guardRename}, Options{}, DetectorSelfDelete); len(h) != 0 {
		t.Fatalf("only the monitor reports a rename's victim, got %+v", h)
	}
}

// A denied open_by_handle_at: the guard's record is a plain denied file_open, and the monitor's names
// the syscall. An open denial pairs with nothing else, and a handle open with no read denial.
func TestRule_HandleClassDeniedFires(t *testing.T) {
	guardDeny := func(op, hook string) forensics.Record {
		r := base(3, forensics.KindGuard, op, 3*sec)
		r.Proc.StartTime = 0
		r.File, r.Resource, r.Outcome, r.Hook = keyIno, "ssh", forensics.OutcomeDenied, hook
		return r
	}
	probe := func(op, hook string, outcome forensics.Outcome, errno string) forensics.Record {
		r := base(4, forensics.KindFile, op, 4*sec)
		r.File, r.Outcome, r.Hook, r.Reason = keyIno, outcome, hook, errno
		return r
	}
	others := []forensics.Record{denied(1, "file_permission", graph.GatePtrace), denied(2, "file_permission", graph.GateProcMem)}
	open, handle := guardDeny("OPEN", "file_open"), probe("OPEN", "open_by_handle_at", forensics.OutcomeFailed, "EPERM")

	h := hitsOf(append(slices.Clone(others), open, handle), Options{}, DetectorBypassClasses)
	if len(h) != 1 || !slices.Equal(h[0].Classes, []string{"handle", "process_vm", "ptrace"}) ||
		!slices.Equal(h[0].Evidence, []int64{1, 2, 3, 4}) {
		t.Fatalf("hits %+v: want classes [handle process_vm ptrace] citing [1 2 3 4]", h)
	}
	if c := DenialClasses([]forensics.Record{open, handle}); c[3] != ClassHandle || c[4] != ClassHandle {
		t.Fatalf("classes %v: want both records handle", c)
	}
	for name, recs := range map[string][]forensics.Record{
		"a plain denied open":           {open, probe("OPEN", "vfs_open", forensics.OutcomeAllowed, "")},
		"an open that worked":           {open, probe("OPEN", "open_by_handle_at", forensics.OutcomeAllowed, "")},
		"not the guard's errno":         {open, probe("OPEN", "open_by_handle_at", forensics.OutcomeFailed, "EACCES")},
		"a handle open, a read refused": {guardDeny("READ", "file_permission"), handle},
		"a copy failing, open refused":  {open, probe("READ", "do_sendfile", forensics.OutcomeFailed, "EPERM")},
		"no guard denial":               {handle},
	} {
		if c := DenialClasses(recs); len(c) != 0 {
			t.Fatalf("%s: classes %v", name, c)
		}
	}
}

// A copy syscall (splice, sendfile, copy_file_range) the guard denied: the guard's own record names
// only its LSM hook, so the copy class rests on the monitor's copy-probe record of the same process
// and file failing with EPERM. Either alone is no copy class.
func TestRule_CopyClassDeniedFires(t *testing.T) {
	guardDeny := func(id int64) forensics.Record {
		r := base(id, forensics.KindGuard, "READ", id*sec)
		r.Proc.StartTime = 0 // the guard reports none: graph.ResolveProcs fills it when lineage has it
		r.File, r.Resource, r.Outcome, r.Hook = keyIno, "ssh", forensics.OutcomeDenied, "file_permission"
		return r
	}
	probeFail := func(id int64, hook, errno string) forensics.Record {
		r := base(id, forensics.KindFile, "READ", id*sec)
		r.File, r.Path, r.Outcome, r.Hook, r.Reason = keyIno, "/home/u/.ssh/id_ed25519", forensics.OutcomeFailed, hook, errno
		return r
	}
	others := []forensics.Record{denied(1, "open_by_handle_at", ""), denied(2, "file_permission", graph.GateProcMem)}

	for _, hook := range []string{"do_splice", "__do_splice", "do_sendfile", "splice_file_to_pipe",
		"vfs_copy_file_range", "do_splice_direct", "splice_file_range"} {
		recs := append(slices.Clone(others), guardDeny(3), probeFail(4, hook, "EPERM"))
		h := hitsOf(recs, Options{}, DetectorBypassClasses)
		if len(h) != 1 || !slices.Equal(h[0].Classes, []string{"copy", "handle", "process_vm"}) ||
			!slices.Equal(h[0].Evidence, []int64{1, 2, 3, 4}) {
			t.Fatalf("%s: hits %+v: want classes [copy handle process_vm] citing [1 2 3 4]", hook, h)
		}
	}

	otherFile := probeFail(4, "do_splice", "EPERM")
	otherFile.File = forensics.InodeKey{Dev: 259, Ino: 5}
	otherProc := probeFail(4, "do_splice", "EPERM")
	otherProc.Proc.PID = 12
	for name, recs := range map[string][]forensics.Record{
		"guard denial alone":      {guardDeny(3)},
		"probe failure alone":     {probeFail(4, "do_splice", "EPERM")},
		"not the guard's errno":   {guardDeny(3), probeFail(4, "do_splice", "EINVAL")},
		"a plain read failing":    {guardDeny(3), probeFail(4, "vfs_read", "EPERM")},
		"another file's failure":  {guardDeny(3), otherFile},
		"another process failing": {guardDeny(3), otherProc},
	} {
		if h := hitsOf(append(slices.Clone(others), recs...), Options{}, DetectorBypassClasses); len(h) != 0 {
			t.Fatalf("%s: hit %+v", name, h)
		}
	}
}

// inherited is a read by an older program of the same tree, and what the program it started 30 s
// later does: their episode holds the read, that program never had it.
func inherited(kind forensics.Kind, op string) (read, act forensics.Record) {
	reader := forensics.ProcKey{BootID: "b1", PID: 5, StartTime: 1}
	actor := forensics.ProcKey{BootID: "b1", PID: 40, StartTime: uint64(40 * sec)}
	read, act = secretRead(1, 10*sec), base(2, kind, op, 41*sec)
	read.Proc, read.Exe, read.KTime = reader, forensics.InodeKey{Dev: 259, Ino: 9}, uint64(10*sec)
	act.Proc, act.KTime = actor, uint64(41*sec)
	return read, act
}

func TestRule_OlderProgramsReadIsNotTheActors(t *testing.T) {
	read, write := inherited(forensics.KindFile, "WRITE")
	write.File, write.Path, write.Bytes = forensics.InodeKey{Dev: 40, Ino: 7}, "/tmp/test.db", 411
	if h := hitsOf([]forensics.Record{read, write}, Options{}, DetectorStagingWrite); len(h) != 0 {
		t.Errorf("staging hit %+v: the writer never read the secret", h)
	}
	read, del := inherited(forensics.KindFile, "DELETE")
	del.File = exe
	if h := hitsOf([]forensics.Record{read, del}, Options{}, DetectorSelfDelete); len(h) != 0 {
		t.Errorf("self-delete hit %+v: the program never read the secret", h)
	}
}

// The ways a secret reaches a process that did not read it itself.
func TestRule_SecretHandedOverStillCounts(t *testing.T) {
	for name, change := range map[string]func(read, act *forensics.Record){
		"cat key | base64 > x": func(read, act *forensics.Record) {
			read.Proc.StartTime, read.KTime = act.Proc.StartTime-uint64(2*time.Millisecond), act.Proc.StartTime+1
		},
		"x=$(cat key); echo $x > f": func(read, act *forensics.Record) {
			read.Proc.StartTime, read.KTime = act.Proc.StartTime+uint64(sec/2), act.Proc.StartTime+uint64(sec/2)+1
		},
		"read, then popen": func(read, act *forensics.Record) { read.KTime = act.Proc.StartTime - uint64(sec/10) },
		"popen, then read": func(read, act *forensics.Record) { read.KTime = act.Proc.StartTime + uint64(sec/10) },
		"forked copy":      func(read, act *forensics.Record) { read.Exe = act.Exe },
		"start unknown":    func(read, act *forensics.Record) { read.Proc.StartTime = 0 },
		"time unknown":     func(read, act *forensics.Record) { read.KTime = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			read, write := inherited(forensics.KindFile, "WRITE")
			write.File, write.Bytes = forensics.InodeKey{Dev: 40, Ino: 7}, 548
			change(&read, &write)
			if h := hitsOf([]forensics.Record{read, write}, Options{}, DetectorStagingWrite); len(h) != 1 {
				t.Errorf("staging hits %+v, want 1", h)
			}
			read, del := inherited(forensics.KindFile, "DELETE")
			del.File = exe
			change(&read, &del)
			if h := hitsOf([]forensics.Record{read, del}, Options{}, DetectorSelfDelete); len(h) != 1 {
				t.Errorf("self-delete hits %+v, want 1", h)
			}
		})
	}
}

// A process that never read it writing to the file first must not hide the one that did.
func TestRule_StagingCountsEveryWriter(t *testing.T) {
	read, write := inherited(forensics.KindFile, "WRITE")
	write.File, write.Bytes = forensics.InodeKey{Dev: 40, Ino: 7}, 10
	own := write
	own.ID, own.Proc, own.Exe, own.Bytes = 3, read.Proc, read.Exe, 411
	if h := hitsOf([]forensics.Record{read, write, own}, Options{}, DetectorStagingWrite); len(h) != 1 {
		t.Fatalf("hits %+v, want 1", h)
	}
}
