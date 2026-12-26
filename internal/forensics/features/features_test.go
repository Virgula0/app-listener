package features

import (
	"math"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
)

const (
	sec = int64(time.Second)
	day = 24 * 3600 * sec
)

var (
	shellProc = forensics.ProcKey{BootID: "b", PID: 2, StartTime: 1}
	rootProc  = forensics.ProcKey{BootID: "b", PID: 10, StartTime: 5}
	shellExe  = forensics.InodeKey{Dev: 8, Ino: 1}
	toolExe   = forensics.InodeKey{Dev: 8, Ino: 2}
	curlExe   = forensics.InodeKey{Dev: 8, Ino: 3}
)

func proc(pid uint32) forensics.ProcKey {
	return forensics.ProcKey{BootID: "b", PID: pid, StartTime: 7}
}

type fixture struct {
	recs []forensics.Record
	next int64
}

func (f *fixture) add(r forensics.Record) *forensics.Record {
	f.next++
	r.ID = f.next
	if r.Outcome == 0 {
		r.Outcome = forensics.OutcomeAllowed
	}
	f.recs = append(f.recs, r)
	return &f.recs[len(f.recs)-1]
}

func (f *fixture) episode() *graph.Episode {
	ep := &graph.Episode{ID: "ep", Root: rootProc}
	seen := map[forensics.ProcKey]bool{}
	for i := range f.recs {
		r := &f.recs[i]
		ep.Records = append(ep.Records, r.ID)
		if !seen[r.Proc] {
			seen[r.Proc] = true
			ep.Procs = append(ep.Procs, r.Proc)
		}
		if i == 0 || r.Wall < ep.Start {
			ep.Start = r.Wall
		}
		ep.End = max(ep.End, r.Wall)
	}
	return ep
}

func (f *fixture) extract(t *testing.T, b rules.Baseline, cx ExeContext) Vector {
	t.Helper()
	v := Extract(&Input{Episode: f.episode(), Records: f.recs, Baseline: b, Context: cx,
		ProcExe: func(p forensics.ProcKey) forensics.InodeKey {
			if p == shellProc {
				return shellExe
			}
			return forensics.InodeKey{}
		}})
	if v.Schema != SchemaVersion || len(v.Values) != len(Schema) || len(v.Raw) != len(Schema) {
		t.Fatalf("vector shape: schema %d, %d values, %d raw", v.Schema, len(v.Values), len(v.Raw))
	}
	return v
}

func baselineOf(t *testing.T, before int64, recs ...forensics.Record) rules.Baseline {
	t.Helper()
	x := rules.NewHistoryIndex()
	for i := range recs {
		recs[i].ID = int64(1000 + i)
		if recs[i].Outcome == 0 {
			recs[i].Outcome = forensics.OutcomeAllowed
		}
	}
	x.Add(recs)
	b := x.Before(before)
	if b == nil {
		t.Fatal("empty baseline")
	}
	return b
}

type fakeContext map[forensics.InodeKey]ExeInfo

func (c fakeContext) Exe(k forensics.InodeKey, _ string) ExeInfo { return c[k] }

type want map[string]float64

func check(t *testing.T, v Vector, w want) {
	t.Helper()
	for name, x := range w {
		i := Index(name)
		if i < 0 {
			t.Fatalf("no feature %q", name)
		}
		if math.Abs(v.Raw[i]-x) > 1e-9 {
			t.Errorf("%s = %v, want %v", name, v.Raw[i], x)
		}
	}
}

func exec(p, parent forensics.ProcKey, exe forensics.InodeKey, path string, wall int64) forensics.Record {
	return forensics.Record{Kind: forensics.KindLineage, Op: "EXEC", Wall: wall, Proc: p, Parent: parent,
		Exe: exe, ExePath: path, UID: 1000}
}

func fork(child, parent forensics.ProcKey, wall int64) forensics.Record {
	return forensics.Record{Kind: forensics.KindLineage, Op: "FORK", Wall: wall, Proc: child, Parent: parent}
}

func fileOp(p forensics.ProcKey, exe forensics.InodeKey, op, res string, ino uint64, bytes int64, wall int64) forensics.Record {
	return forensics.Record{Kind: forensics.KindFile, Op: op, Wall: wall, Proc: p, Exe: exe, Resource: res,
		File: forensics.InodeKey{Dev: 9, Ino: ino}, Bytes: bytes}
}

func netOp(p forensics.ProcKey, exe forensics.InodeKey, op, endpoint string, bytes int64, wall int64) forensics.Record {
	return forensics.Record{Kind: forensics.KindNet, Op: op, Wall: wall, Proc: p, Exe: exe, Endpoint: endpoint,
		Bytes: bytes, Proto: 6}
}

func TestFeatures_Identity(t *testing.T) {
	memfd := forensics.InodeKey{Dev: 1, Ino: 50}
	homeExe := forensics.InodeKey{Dev: 8, Ino: 60}
	tmpExe := forensics.InodeKey{Dev: 8, Ino: 70}
	// Baseline: the shell execs curl 9 times and the tool once, from day 0.
	var base []forensics.Record
	base = append(base, forensics.Record{Kind: forensics.KindFile, Op: "STAT", Wall: 0, Proc: shellProc, Exe: shellExe})
	for i := range 9 {
		base = append(base, exec(proc(uint32(100+i)), shellProc, curlExe, "/usr/bin/curl", int64(i+1)*sec))
	}
	base = append(base, exec(proc(200), shellProc, toolExe, "/usr/bin/tool", 20*sec))
	b := baselineOf(t, 3*day, base...)

	var f fixture
	start := 3 * day
	f.add(exec(rootProc, shellProc, toolExe, "/usr/bin/tool", start))
	f.add(fileOp(rootProc, toolExe, "READ", "ssh", 1, 10, start+sec))
	k, g, h := proc(11), proc(12), proc(13)
	f.add(fork(k, rootProc, start+2*sec))
	f.add(exec(k, rootProc, memfd, "/memfd:x (deleted)", start+3*sec))
	f.add(forensics.Record{Kind: forensics.KindGuard, Op: "OPEN", Wall: start + 4*sec, Proc: k, Exe: memfd,
		Resource: "ssh", File: forensics.InodeKey{Dev: 9, Ino: 1}, Outcome: forensics.OutcomeDenied})
	f.add(fork(g, k, start+5*sec))
	f.add(exec(g, k, tmpExe, "/tmp/g", start+6*sec))
	f.add(fork(h, rootProc, start+7*sec))
	f.add(exec(h, rootProc, homeExe, "/home/u/.local/bin/h", start+8*sec))

	cx := fakeContext{
		toolExe: {Trust: TrustAllowed, PlacedKnown: true, RootPlaced: true},
		memfd:   {Superseded: true},
		homeExe: {PlacedKnown: true},
	}
	v := f.extract(t, b, cx)
	check(t, v, want{
		"has_baseline": 1, "exe_unseen": 0, "has_exe_age": 1, "exe_age_days": 3 - 20.0/86400,
		"has_trust": 1, "actors_allowed": 1, "actors_blocked": 0, "actors_unlisted": 1, "actor_confined": 0,
		"exe_superseded": 1, "has_root_placed": 1, "exe_not_root_placed": 1,
		"exe_in_home": 1, "exe_unnamed": 1, "exe_tmp_origin": 1,
		"has_lineage": 1,
		// (1+1)/(10+2+1): the tool once of the shell's 10 execs, 2 distinct children.
		"lineage_rarity": -math.Log(2.0 / 13), "parent_rarity": -math.Log(11.0 / 12),
		"tree_depth": 2, "tree_procs": 4, "uid_root": 0, "uid_system": 0,
	})

	// No baseline, no context: nothing new is claimed, and the has_* say so.
	v = f.extract(t, nil, nil)
	check(t, v, want{"has_baseline": 0, "exe_unseen": 0, "has_exe_age": 0, "has_trust": 0, "has_lineage": 0,
		"lineage_rarity": 0, "has_root_placed": 0, "exe_not_root_placed": 0, "exe_unnamed": 1})
}

func TestFeatures_FileAccess(t *testing.T) {
	other := forensics.InodeKey{Dev: 8, Ino: 9}
	b := baselineOf(t, 10*sec,
		fileOp(proc(90), other, "READ", "ssh", 1, 5, 0), fileOp(proc(90), other, "READ", "ssh", 2, 5, 0),
		fileOp(proc(90), other, "READ", "ssh", 3, 5, 0), fileOp(proc(90), other, "READ", "ssh", 4, 5, 0),
		fileOp(proc(91), toolExe, "READ", "gpg", 20, 5, 0), fileOp(proc(90), other, "READ", "gpg", 21, 5, 0))

	var f fixture
	read := f.add(fileOp(rootProc, toolExe, "READ", "ssh", 1, 200, 10*sec))
	read.Count = 2
	f.add(fileOp(rootProc, toolExe, "READ", "ssh", 2, 50, 11*sec))
	f.add(fileOp(rootProc, toolExe, "READ", "gpg", 20, 10, 12*sec))
	st := f.add(fileOp(rootProc, toolExe, "STAT", "ssh", 1, 0, 12*sec))
	st.Count = 3
	f.add(fileOp(rootProc, toolExe, "READDIR", "ssh", 5, 0, 12*sec))
	f.add(fileOp(rootProc, toolExe, "WRITE", "ssh", 1, 3, 12*sec))
	f.add(fileOp(rootProc, toolExe, "RENAME", "ssh", 2, 0, 12*sec))
	f.add(fileOp(rootProc, toolExe, "DELETE", "ssh", 2, 0, 12*sec))
	f.add(fileOp(rootProc, toolExe, "MMAP", "ssh", 1, 0, 12*sec))
	f.add(fileOp(rootProc, toolExe, "WRITE", "", 99, 3, 12*sec)) // outside every resource

	v := f.extract(t, b, nil)
	check(t, v, want{
		"resources_touched": 2, "guarded_files": 4, "has_secret_bytes": 1, "secret_bytes_read": 260,
		"secret_files_read": 3, "has_bulk_fraction": 1, "bulk_fraction": 0.5, "secret_read_rate": 130,
		"stat_count": 4, "guarded_writes": 1, "guarded_renames": 1, "guarded_unlinks": 1, "guarded_mmaps": 1,
		"new_exe_resource_pairs": 1,
	})

	// A file read without any size makes the byte total unknown, not 0.
	var g fixture
	g.add(fileOp(rootProc, toolExe, "READ", "ssh", 1, 0, 10*sec))
	check(t, g.extract(t, nil, nil), want{"has_secret_bytes": 0, "secret_bytes_read": 0, "secret_files_read": 1,
		"has_bulk_fraction": 0})
}

func TestFeatures_Denials(t *testing.T) {
	denied := func(op, res, hook, reason string, wall int64) forensics.Record {
		return forensics.Record{Kind: forensics.KindGuard, Op: op, Wall: wall, Proc: rootProc, Exe: toolExe,
			Resource: res, File: forensics.InodeKey{Dev: 9, Ino: 1}, Hook: hook, Reason: reason,
			Outcome: forensics.OutcomeDenied}
	}
	var f fixture
	open := f.add(denied("OPEN", "ssh", "file_open", "", 10*sec))
	open.Count = 3
	f.add(denied("READ", "ssh", "file_permission", "", 10*sec+100))
	// The monitor's record of the same denied sendfile: names the syscall path, pairs as copy.
	f.add(forensics.Record{Kind: forensics.KindFile, Op: "READ", Wall: 10*sec + 200, Proc: rootProc,
		Exe: toolExe, Resource: "ssh", File: forensics.InodeKey{Dev: 9, Ino: 1}, Hook: "do_sendfile",
		Reason: "EPERM", Outcome: forensics.OutcomeFailed})
	f.add(denied("OPEN", "ssh", "open_by_handle_at", "", 10*sec+300))
	ptrace := denied("PTRACE", "", "ptrace", "PTRACE", 20*sec)
	ptrace.File = forensics.InodeKey{}
	f.add(ptrace)
	raw := denied("OPEN", "raw-block-device", "file_open", graph.GateRawDevice, 30*sec)
	raw.File = forensics.InodeKey{}
	f.add(raw)
	pre := denied("OPEN", "ssh", "file_open", "PRELOADED", 31*sec)
	pre.Outcome = forensics.OutcomeAllowed
	f.add(pre)
	f.add(denied("OPEN", "ssh", "file_open", "ARGV", 32*sec))

	v := f.extract(t, nil, nil)
	check(t, v, want{
		// open x3 + the sendfile's guard denial + handle + ptrace + raw + the ARGV-marked open.
		"denials_total": 8, "deny_open": 4, "deny_copy": 1, "deny_handle": 1, "deny_ptrace": 1,
		"deny_raw_block": 1, "deny_io_uring": 0, "deny_process_vm": 0, "deny_coredump": 0, "deny_btrfs_ioctl": 0,
		"denied_classes": 4, "denial_burst": 5,
		"suspect_preloaded": 1, "suspect_launch": 0, "suspect_argv": 1,
	})
}

func TestFeatures_Network(t *testing.T) {
	other := forensics.InodeKey{Dev: 8, Ino: 9}
	dnsRec := func(exe forensics.InodeKey, domain string, wall int64) forensics.Record {
		r := netOp(rootProc, exe, "DNS", "127.0.0.53:53", 0, wall)
		r.Domain = domain
		return r
	}
	b := baselineOf(t, 10*sec,
		netOp(proc(90), toolExe, "CONNECT", "1.2.3.4:443", 0, 0),
		netOp(proc(91), other, "CONNECT", "5.6.7.8:8443", 0, 0),
		dnsRec(other, "example.com", 0))

	var f fixture
	f.add(netOp(rootProc, toolExe, "CONNECT", "1.2.3.4:443", 0, 10*sec))
	f.add(netOp(rootProc, toolExe, "CONNECT", "5.6.7.8:8443", 0, 11*sec))
	c := f.add(netOp(rootProc, toolExe, "CONNECT", "9.9.9.9:4444", 0, 12*sec))
	c.Count = 2
	f.add(netOp(rootProc, toolExe, "SEND", "9.9.9.9:4444", 1000, 13*sec))
	f.add(netOp(rootProc, toolExe, "RECV", "9.9.9.9:4444", 250, 13*sec))
	f.add(dnsRec(toolExe, "evil.test", 9*sec))
	f.add(dnsRec(toolExe, "example.com", 9*sec))
	f.add(forensics.Record{Kind: forensics.KindGuard, Op: "CONNECT", Wall: 14 * sec, Proc: rootProc,
		Exe: toolExe, Resource: "ssh-agent", Path: "/run/user/1000/ssh-agent/socket"})

	v := f.extract(t, b, nil)
	check(t, v, want{
		"net_connects": 4, "net_endpoints": 3, "new_endpoints_exe": 2, "new_endpoints_global": 1,
		"bytes_sent": 1000, "bytes_recv": 250, "has_send_recv_ratio": 1, "send_recv_ratio": 4,
		"dns_lookups": 2, "new_domains": 1, "nonstd_ports": 2, "agent_connects": 1,
	})
	// No baseline: no endpoint or domain is "new".
	check(t, f.extract(t, nil, nil), want{"new_endpoints_exe": 0, "new_endpoints_global": 0, "new_domains": 0})
}

func TestFeatures_Causal(t *testing.T) {
	bashExe := forensics.InodeKey{Dev: 8, Ino: 30}
	var f fixture
	read := f.add(fileOp(rootProc, toolExe, "READ", "ssh", 1, 411, 10*sec))
	read.KTime = uint64(10 * sec)
	sendRec := f.add(netOp(rootProc, toolExe, "SEND", "9.9.9.9:443", 4100, 10*sec+282*int64(time.Millisecond)))
	sendRec.KTime = uint64(10*sec + 282*int64(time.Millisecond))
	k1, k2 := proc(21), proc(22)
	f.add(fork(k1, rootProc, 11*sec))
	f.add(exec(k1, rootProc, bashExe, "/usr/bin/bash", 11*sec))
	f.add(fork(k2, rootProc, 12*sec))
	f.add(exec(k2, rootProc, curlExe, "/usr/bin/curl", 12*sec))
	f.add(fileOp(rootProc, toolExe, "WRITE", "", 500, 411, 13*sec))
	f.add(netOp(rootProc, toolExe, "SEND", "9.9.9.9:443", 999, 80*sec)) // past the 60s window
	del := f.add(fileOp(rootProc, toolExe, "DELETE", "", 0, 0, 81*sec))
	del.File = toolExe

	cx := fakeContext{bashExe: {Category: CategoryShell}, curlExe: {Category: CategoryDownloader}}
	v := f.extract(t, nil, cx)
	check(t, v, want{
		"has_read_to_send": 1, "read_to_send_ms": 282, "read_to_send_exact": 1,
		"bytes_sent_after_read": 4100, "has_sent_read_ratio": 1, "sent_read_ratio": 4100.0 / 411,
		"read_then_new_endpoint": 1, "children_after_read": 2,
		"child_shell": 1, "child_interpreter": 0, "child_downloader": 1, "child_archiver": 0, "child_encoder": 0,
		"staging_match": 1, "self_delete": 1,
	})

	// A send with no read before it: no interval, no ratio.
	var g fixture
	g.add(netOp(rootProc, toolExe, "SEND", "9.9.9.9:443", 10, 10*sec))
	check(t, g.extract(t, nil, nil), want{"has_read_to_send": 0, "read_to_send_ms": 0, "has_sent_read_ratio": 0,
		"children_after_read": 0})
}

// A server the program knows, but not after this folder, and a volume it never sent there.
func TestFeatures_UnusualContact(t *testing.T) {
	const npmSrv, sshSrv = "1.2.3.4:443", "5.6.7.8:22"
	var base []forensics.Record
	for i := range uint32(30) {
		p, at := proc(100+i), int64(i)*100*sec
		res, to := "npm", npmSrv
		if i >= 20 {
			res, to = "ssh", sshSrv
		}
		base = append(base, fileOp(p, toolExe, "READ", res, 1, 400, at), netOp(p, toolExe, "SEND", to, 1000, at+sec))
	}
	const now = 4000 * sec
	b := baselineOf(t, now, base...)
	of := func(res, to string, bytes int64) Vector {
		var f fixture
		f.add(fileOp(rootProc, toolExe, "READ", res, 1, 400, now))
		f.add(netOp(rootProc, toolExe, "SEND", to, bytes, now+sec))
		return f.extract(t, b, nil)
	}
	check(t, of("npm", npmSrv, 1000), want{"has_read_contact": 1, "read_contact_rarity": -math.Log(21.0 / 22),
		"has_sent_size": 1, "sent_size_rarity": 0})
	check(t, of("ssh", npmSrv, 9000), want{"has_read_contact": 1, "read_contact_rarity": -math.Log(1.0 / 12),
		"has_sent_size": 1, "sent_size_rarity": -math.Log(1.0 / 21), "read_then_new_endpoint": 0})
	// Ten sends to that server are too few to say what is usual there: the program's own decide.
	check(t, of("ssh", sshSrv, 1000), want{"has_sent_size": 1, "sent_size_rarity": 0})

	var f fixture // no secret read: nothing to say
	f.add(netOp(rootProc, toolExe, "SEND", npmSrv, 9000, now))
	check(t, f.extract(t, b, nil), want{"has_read_contact": 0, "read_contact_rarity": 0, "has_sent_size": 0, "sent_size_rarity": 0})
}

func TestFeatures_EncodingByKind(t *testing.T) {
	raw := make([]float64, numFeatures)
	raw[hasBaseline], raw[secretBytesRead], raw[bulkFraction], raw[lineageRarity], raw[readToSendMillis] =
		5, 411, 3, 1.5, 282
	raw[netConnects] = math.NaN()
	v := encode(raw)
	for i, w := range map[int]float64{hasBaseline: 1, secretBytesRead: math.Log1p(411), bulkFraction: 1,
		lineageRarity: 1.5, readToSendMillis: math.Log1p(282), netConnects: 0} {
		if math.Abs(float64(v[i])-w) > 1e-6 {
			t.Errorf("%s encoded %v, want %v", Schema[i].Name, v[i], w)
		}
	}
}

// A coalesced row (Count n, bytes summed) must give the vector its n events would.
func TestFeatures_CoalescedCountsWeighted(t *testing.T) {
	var one, many fixture
	c := one.add(netOp(rootProc, toolExe, "CONNECT", "9.9.9.9:4444", 0, 10*sec))
	c.Count = 5
	d := one.add(forensics.Record{Kind: forensics.KindGuard, Op: "OPEN", Wall: 11 * sec, Proc: rootProc,
		Exe: toolExe, Resource: "ssh", File: forensics.InodeKey{Dev: 9, Ino: 1}, Outcome: forensics.OutcomeDenied})
	d.Count = 4
	for i := range 5 {
		many.add(netOp(rootProc, toolExe, "CONNECT", "9.9.9.9:4444", 0, 10*sec+int64(i)))
	}
	for i := range 4 {
		many.add(forensics.Record{Kind: forensics.KindGuard, Op: "OPEN", Wall: 11*sec + int64(i), Proc: rootProc,
			Exe: toolExe, Resource: "ssh", File: forensics.InodeKey{Dev: 9, Ino: 1}, Outcome: forensics.OutcomeDenied})
	}
	a, b := one.extract(t, nil, nil), many.extract(t, nil, nil)
	for i := range a.Raw {
		if a.Raw[i] != b.Raw[i] {
			t.Errorf("%s: coalesced %v, expanded %v", Schema[i].Name, a.Raw[i], b.Raw[i])
		}
	}
	check(t, a, want{"net_connects": 5, "denials_total": 4, "deny_open": 4, "denial_burst": 4})
}
