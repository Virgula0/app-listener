package episode

import (
	"slices"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
)

const boot = "b1"

func proc(pid uint32, start uint64) forensics.ProcKey {
	return forensics.ProcKey{BootID: boot, PID: pid, StartTime: start}
}

func rec(id int64, kind forensics.Kind, op string, wall int64, p forensics.ProcKey) forensics.Record {
	return forensics.Record{ID: id, Kind: kind, Op: op, Wall: wall, Proc: p,
		Exe: forensics.InodeKey{Dev: 259, Ino: uint64(p.PID)}, Outcome: forensics.OutcomeAllowed}
}

func TestEpisode_TriggerClosesEarly(t *testing.T) {
	npm, node := proc(10, 100), proc(11, 200)
	fork := rec(2, forensics.KindLineage, "FORK", 1100, node)
	fork.Parent = npm
	read := rec(4, forensics.KindGuard, "READ", 1300, forensics.ProcKey{BootID: boot, PID: 11})
	read.File, read.Path, read.Resource, read.Bytes = forensics.InodeKey{Dev: 259, Ino: 77}, "/home/u/.ssh/id_ed25519", "ssh", 411
	const grace = int64(TriggerGrace)
	recs := []forensics.Record{
		rec(1, forensics.KindLineage, "EXEC", 1000, npm),
		fork,
		rec(3, forensics.KindLineage, "EXEC", 1200, node),
		read,
		rec(5, forensics.KindNet, "CONNECT", 1400, node),
		rec(6, forensics.KindNet, "SEND", 1400+grace, node),
		rec(7, forensics.KindNet, "SEND", 1401+grace, node),
		rec(8, forensics.KindNet, "SEND", 1402+2*grace, node),
		rec(9, forensics.KindLineage, "EXIT", 1500+2*grace, node),
		rec(10, forensics.KindLineage, "EXIT", 1600+2*grace, npm),
	}
	eps := Build(recs, Options{})
	if len(eps) != 3 {
		t.Fatalf("%d episodes %+v, want 3", len(eps), eps)
	}
	first := eps[0]
	if first.Closed != "trigger" || first.Root != npm || first.End != 1400+grace ||
		!slices.Equal(first.Records, []int64{1, 2, 3, 4, 5, 6}) {
		t.Fatalf("first episode %+v: want the connect and what followed it within the grace, rooted at npm", first)
	}
	if !slices.Contains(first.Procs, node) || !slices.Contains(first.Procs, npm) {
		t.Fatalf("first episode procs %v: want npm and the resolved node", first.Procs)
	}
	// Later episodes start with the read (before their own Start) and the read re-arms the trigger.
	second, rest := eps[1], eps[2]
	if second.Closed != "trigger" || second.Start != 1401+grace || second.ID == first.ID ||
		!slices.Equal(second.Records, []int64{4, 7}) || !slices.Contains(second.Procs, node) {
		t.Fatalf("second episode %+v: want the carried read and the next send, closed by trigger", second)
	}
	if rest.Closed != "exit" || rest.Root != npm || !slices.Equal(rest.Records, []int64{4, 8, 9, 10}) {
		t.Fatalf("last episode %+v: want the carried read and the tree's remainder, closed on exit", rest)
	}
}

func TestEpisode_CarriedReadsExpireAndClearOnExit(t *testing.T) {
	sh := proc(20, 100)
	read := rec(2, forensics.KindGuard, "READ", 10, sh)
	read.File, read.Resource = forensics.InodeKey{Dev: 259, Ino: 77}, "ssh"
	recs := []forensics.Record{
		rec(1, forensics.KindLineage, "EXEC", 0, sh),
		read,
		rec(3, forensics.KindNet, "SEND", 20, sh),
		rec(4, forensics.KindNet, "SEND", 20+int64(time.Minute), sh),
		rec(5, forensics.KindLineage, "EXIT", 30+int64(time.Minute), sh),
	}
	eps := Build(recs, Options{MaxWindow: 30 * time.Second})
	if len(eps) != 2 || !slices.Equal(eps[0].Records, []int64{1, 2, 3}) ||
		!slices.Equal(eps[1].Records, []int64{4, 5}) || eps[1].Closed != "exit" {
		t.Fatalf("episodes %+v: want the read dropped once older than MaxWindow", eps)
	}
}

func TestEpisode_WindowAndExit(t *testing.T) {
	sh := proc(20, 100)
	win := int64(time.Minute)
	recs := []forensics.Record{
		rec(1, forensics.KindLineage, "EXEC", 0, sh),
		rec(2, forensics.KindNet, "SEND", win, sh),
		rec(3, forensics.KindNet, "SEND", 3*win, sh),
		rec(4, forensics.KindLineage, "EXIT", 3*win+1, sh),
	}
	eps := Build(recs, Options{MaxWindow: 2 * time.Minute})
	if len(eps) != 2 || eps[0].Closed != "window" || !slices.Equal(eps[0].Records, []int64{1, 2}) ||
		eps[1].Closed != "exit" || !slices.Equal(eps[1].Records, []int64{3, 4}) {
		t.Fatalf("episodes %+v: want [1 2] closed by window, [3 4] closed on exit", eps)
	}
}

// Without a KTime (an older dataset) a short-lived process's denials can trail its EXIT: within
// graph.ReceiveLag they join the episode that exit closed, rather than opening one of their own.
func TestEpisode_GuardRecordsTrailingExitJoinItsEpisode(t *testing.T) {
	helper := proc(30, 300)
	fail := rec(2, forensics.KindFile, "READ", 100, helper)
	fail.Outcome, fail.Reason, fail.KTime = forensics.OutcomeFailed, "EPERM", 1
	exit := rec(3, forensics.KindLineage, "EXIT", 200, helper)
	exit.KTime = 2
	denied := rec(4, forensics.KindGuard, "READ", 200+int64(5*time.Millisecond), proc(30, 0))
	denied.Outcome = forensics.OutcomeDenied
	later := rec(5, forensics.KindGuard, "READ", 200+int64(2*graph.ReceiveLag), proc(30, 0))
	recs := []forensics.Record{rec(1, forensics.KindLineage, "EXEC", 0, helper), fail, exit, denied, later}
	eps := Build(recs, Options{})
	if len(eps) == 0 || !slices.Equal(eps[0].Records, []int64{1, 2, 3, 4}) || eps[0].Closed != ClosedExit {
		t.Fatalf("episodes %+v: want the trailing denial (4) in the episode its process's exit closed", eps)
	}
	for _, ep := range eps[1:] {
		if slices.Contains(ep.Records, 4) {
			t.Fatalf("the trailing denial also opened episode %+v", ep)
		}
	}
}

// A shell's quick commands stay apart: each is an episode, not one of all in a grace.
func TestEpisode_AnotherProgramEndsTheGrace(t *testing.T) {
	sh := forensics.ProcKey{BootID: "b1", PID: 10, StartTime: 100}
	recs := []forensics.Record{rec(1, forensics.KindLineage, "EXEC", 1000, sh)}
	add := func(kind forensics.Kind, op string, p forensics.ProcKey) {
		recs = append(recs, rec(int64(len(recs)+1), kind, op, 1000+int64(len(recs)), p))
	}
	for i := range uint32(3) {
		p := forensics.ProcKey{BootID: "b1", PID: 11 + i, StartTime: uint64(200 + i)}
		add(forensics.KindLineage, "FORK", p)
		recs[len(recs)-1].Parent = sh
		add(forensics.KindLineage, "EXEC", p)
		add(forensics.KindFile, "READ", p)
		read := &recs[len(recs)-1]
		read.File, read.Path, read.Resource, read.Bytes = forensics.InodeKey{Dev: 259, Ino: 77}, "/home/u/.ssh/id_ed25519", "ssh", 411
		add(forensics.KindNet, "CONNECT", p)
		add(forensics.KindNet, "SEND", p)
		add(forensics.KindLineage, "EXIT", p)
	}
	eps := Build(recs, Options{})
	for i, ep := range eps {
		sends := 0
		for _, id := range ep.Records {
			if recs[id-1].Op == "SEND" {
				sends++
			}
		}
		if sends != 1 {
			t.Errorf("episode %d (%v) has %d sends", i, ep.Records, sends)
		}
	}
	if len(eps) != 3 {
		t.Errorf("%d episodes, want 3", len(eps))
	}
}
