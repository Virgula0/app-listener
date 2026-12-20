package rules

import (
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics"
)

func TestHistory_FirstSeenAndPairCounts(t *testing.T) {
	shell := forensics.ProcKey{BootID: "b1", PID: 5, StartTime: 1}
	shExe := forensics.InodeKey{Dev: 8, Ino: 1}
	curl := forensics.InodeKey{Dev: 8, Ino: 2}
	tar := forensics.InodeKey{Dev: 8, Ino: 3}
	child := func(pid uint32) forensics.ProcKey { return forensics.ProcKey{BootID: "b1", PID: pid, StartTime: 9} }
	exec := func(id int64, p forensics.ProcKey, exe forensics.InodeKey, wall int64) forensics.Record {
		return forensics.Record{ID: id, Kind: forensics.KindLineage, Op: "EXEC", Wall: wall, Proc: p, Parent: shell, Exe: exe}
	}
	read := func(id int64, file uint64, wall int64) forensics.Record {
		r := base(id, forensics.KindFile, "READ", wall)
		r.Proc, r.Exe, r.Resource, r.File = child(20), curl, "ssh", forensics.InodeKey{Dev: 9, Ino: file}
		return r
	}
	shRec := base(1, forensics.KindFile, "STAT", 1*sec)
	shRec.Proc, shRec.Exe = shell, shExe
	dns := base(8, forensics.KindNet, "DNS", 8*sec)
	dns.Proc, dns.Exe, dns.Domain = child(20), curl, "example.com"
	contact := send(9, 9*sec, "1.2.3.4:443")
	contact.Proc, contact.Exe = child(20), curl
	recs := []forensics.Record{
		shRec,
		exec(2, child(20), curl, 2*sec), exec(3, child(21), curl, 3*sec), exec(4, child(22), tar, 4*sec),
		read(5, 70, 5*sec), read(6, 71, 6*sec), read(7, 70, 7*sec), dns, contact,
		exec(10, child(23), tar, 20*sec),
	}
	x := NewHistoryIndex()
	x.Add(recs)

	b := x.Before(10 * sec)
	if b == nil {
		t.Fatal("no baseline before 10s")
	}
	if w, ok := b.FirstSeen(curl); !ok || w != 2*sec {
		t.Fatalf("FirstSeen(curl) = %d, %v; want 2s", w, ok)
	}
	if _, ok := b.FirstSeen(forensics.InodeKey{Dev: 8, Ino: 99}); ok {
		t.Fatal("an exe never recorded has no FirstSeen")
	}
	if pair, from, kids := b.Execs(shExe, curl); pair != 2 || from != 3 || kids != 2 {
		t.Fatalf("Execs(sh, curl) = %d, %d, %d; want 2, 3, 2", pair, from, kids)
	}
	if execs, parents := b.ExecTotals(); execs != 3 || parents != 1 {
		t.Fatalf("ExecTotals = %d, %d; want 3, 1 (the exec at 20s is after the window)", execs, parents)
	}
	if !b.SeenEndpointAny("1.2.3.4:443") || b.SeenEndpointAny("5.6.7.8:443") {
		t.Fatal("SeenEndpointAny")
	}
	if !b.SeenDomain("example.com") || b.SeenDomain("evil.test") {
		t.Fatal("SeenDomain")
	}
	if n := b.ResourceFiles("ssh"); n != 2 {
		t.Fatalf("ResourceFiles(ssh) = %d, want 2 distinct files", n)
	}
	if b6 := x.Before(6 * sec); b6.ResourceFiles("ssh") != 1 || b6.SeenDomain("example.com") {
		t.Fatal("Before(6s) must not count what came after it")
	}
}
