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

func TestHistory_ContactsAfterReadsAndSizes(t *testing.T) {
	exe := forensics.InodeKey{Dev: 8, Ino: 2}
	proc := func(pid uint32) forensics.ProcKey { return forensics.ProcKey{BootID: "b1", PID: pid, StartTime: 9} }
	var recs []forensics.Record
	add := func(r forensics.Record, pid uint32) {
		r.ID, r.Proc, r.Exe = int64(len(recs)+1), proc(pid), exe
		recs = append(recs, r)
	}
	read := func(pid uint32, res string, wall int64) {
		r := base(0, forensics.KindFile, "READ", wall)
		r.Resource, r.File = res, forensics.InodeKey{Dev: 9, Ino: 70}
		if pid == 21 { // the guard reports no start time
			r.Kind = forensics.KindGuard
		}
		add(r, pid)
		if pid == 21 {
			recs[len(recs)-1].Proc.StartTime = 0
		}
	}
	sent := func(pid uint32, ep string, n, wall int64) {
		r := send(0, wall, ep)
		r.Bytes = n
		add(r, pid)
	}
	const known, other = "1.2.3.4:443", "5.6.7.8:443"
	sent(20, known, 1050, 6*sec) // stored before the read it followed
	read(20, "ssh", 5*sec)
	read(21, "ssh", 7*sec)
	sent(21, known, 1000, 8*sec)
	sent(22, other, 90_000, 9*sec) // read nothing
	read(23, "npm", 10*sec)
	sent(23, other, 100, 10*sec+int64(DefaultNewEndpointWithin)+1) // too late
	x := NewHistoryIndex()
	x.Add(recs)
	b := x.Before(1000 * sec)
	for _, tc := range []struct {
		res, ep   string
		pair, all int
	}{{"ssh", known, 2, 2}, {"ssh", other, 0, 2}, {"npm", other, 0, 0}} {
		if pair, all, _ := b.ReadThenContact(exe, tc.res, tc.ep); pair != tc.pair || all != tc.all {
			t.Errorf("after %s, %s: %d of %d, want %d of %d", tc.res, tc.ep, pair, all, tc.pair, tc.all)
		}
	}
	for _, tc := range []struct {
		ep        string
		size      int64
		like, all int
	}{{known, 1020, 2, 2}, {known, 90_000, 0, 2}, {"", 90_000, 1, 4}, {other, 1000, 0, 2}} {
		if like, all := b.SentLike(exe, tc.ep, tc.size); like != tc.like || all != tc.all {
			t.Errorf("%d bytes to %q: %d of %d, want %d of %d", tc.size, tc.ep, like, all, tc.like, tc.all)
		}
	}
	if pair, all, _ := x.Before(7*sec).ReadThenContact(exe, "ssh", known); pair != 1 || all != 1 {
		t.Errorf("before 7s: %d of %d, want 1 of 1", pair, all)
	}
}
