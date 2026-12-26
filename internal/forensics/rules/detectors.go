package rules

import (
	"cmp"
	"slices"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
)

const tagDefenseEvasion = "defense-evasion"

type exeEndpoint struct {
	exe      forensics.InodeKey
	endpoint string
}

// procExes remembers each process's exe from any record that names it, for records that don't.
type procExes map[forensics.ProcKey]forensics.InodeKey

// at is r's exe when it happened: its own, else the process's.
func (p procExes) at(r *forensics.Record) forensics.InodeKey {
	if !r.Exe.IsZero() {
		return r.Exe
	}
	return p[r.Proc]
}

func (p procExes) of(r *forensics.Record) forensics.InodeKey {
	if !r.Exe.IsZero() {
		p[r.Proc] = r.Exe
		return r.Exe
	}
	return p[r.Proc]
}

// handOver is how far from a process's start an older program can read a secret and still pass it on
// (a pipe opened around the start). Pipes and arguments are not recorded.
const handOver = uint64(time.Second)

// couldHold: act's process could have the bytes of read, an earlier read in its episode. An episode
// also holds what the programs that led to it read, however long before: an older program's read
// counts only near the process's start, or when the process is a forked copy of it. A younger one's
// always does (`x=$(cat key)`), and so does one whose times aren't known.
func couldHold(act, read *forensics.Record, exes procExes) bool {
	p, q := act.Proc, read.Proc
	if p.BootID != q.BootID || p.StartTime == 0 || q.StartTime == 0 || read.KTime == 0 || p == q ||
		q.StartTime+handOver >= p.StartTime {
		return true
	}
	exe := exes.at(act)
	return !exe.IsZero() && RealKey(exe) == RealKey(exes.at(read)) ||
		max(read.KTime, p.StartTime)-min(read.KTime, p.StartTime) <= handOver
}

func isContact(r *forensics.Record) bool {
	return r.Kind == forensics.KindNet && (r.Op == "CONNECT" || r.Op == "SEND") && r.Endpoint != "" &&
		r.Outcome != forensics.OutcomeDenied
}

// newEndpoints: a secret read, then within NewEndpointWithin a contact by any process of the
// episode with an endpoint its exe never contacted (in History, or earlier in the episode).
func newEndpoints(ev []forensics.Record, o *Options) []Hit {
	exes, seen := procExes{}, map[exeEndpoint]bool{}
	var window doc.Window
	if o.History != nil {
		window = o.History.Window()
	}
	var reads secretReads
	var hits []Hit
	for i := range ev {
		r := &ev[i]
		exe := exes.of(r)
		if graph.IsSecretRead(r, o.Classify) {
			reads.add(exe, r)
			continue
		}
		if !isContact(r) || exe.IsZero() {
			continue
		}
		k := exeEndpoint{exe, r.Endpoint}
		known := seen[k] || o.History != nil && o.History.SeenEndpoint(exe, r.Endpoint)
		seen[k] = true
		if known {
			continue
		}
		openWorld := o.openWorld(exe)
		read := reads.cite(r, exe, openWorld > 0, o)
		if read == nil {
			continue
		}
		hits = append(hits, Hit{Detector: DetectorSecretThenNewEndpoint, Severity: doc.SeverityHigh,
			Tags: []string{"credential-access", "exfiltration"}, Evidence: []int64{read.ID, r.ID},
			Window: window, OpenWorld: openWorld})
	}
	return hits
}

// openWorld is exe's History endpoint count when it makes exe open-world, else 0. No History, no
// exemption.
func (o *Options) openWorld(exe forensics.InodeKey) int {
	if o.History == nil {
		return 0
	}
	if n := o.History.Endpoints(exe); n >= o.OpenWorldEndpoints {
		return n
	}
	return 0
}

// secretReads is an episode's latest secret read, overall and per reader exe and resource.
type secretReads struct {
	last *forensics.Record
	by   map[exeResource]*forensics.Record
}

func (s *secretReads) add(exe forensics.InodeKey, r *forensics.Record) {
	s.last = latestRead(s.last, r)
	if s.by == nil {
		s.by = map[exeResource]*forensics.Record{}
	}
	k := exeResource{exe, r.Resource}
	s.by[k] = latestRead(s.by[k], r)
}

func readWithin(read, contact *forensics.Record, o *Options) bool {
	d, _ := Interval(read, contact)
	return d >= 0 && d <= o.NewEndpointWithin
}

// cite is the read a new-endpoint hit on contact rests on, nil for none. An open-world exe's own
// reads of resources it read in History are its habit (a browser's profile), so only a foreign
// read counts for it: by another exe, or of a resource it never read there. Every read in the
// window is considered, so a later habitual read never hides a foreign one.
func (s *secretReads) cite(contact *forensics.Record, exe forensics.InodeKey, openWorld bool, o *Options) *forensics.Record {
	if !openWorld {
		if s.last != nil && readWithin(s.last, contact, o) {
			return s.last
		}
		return nil
	}
	var best *forensics.Record
	for k, r := range s.by {
		if k.exe == exe && k.resource != "" && o.History.ReadResource(exe, k.resource) {
			continue
		}
		if readWithin(r, contact, o) && (best == nil || cmp.Or(cmp.Compare(r.Wall, best.Wall), cmp.Compare(r.ID, best.ID)) > 0) {
			best = r
		}
	}
	return best
}

// sameReadGap bounds how far apart two engines' records of one read are: the guard stamps its start,
// the monitor its return, and a guard copy without KTime (older datasets) its receive time.
const sameReadGap = 10 * time.Millisecond

// latestRead is the read evidence should cite after r: r, unless r is an unsized copy (the guard's,
// or an EOF read) of the sized read prev of the same process and file.
func latestRead(prev, r *forensics.Record) *forensics.Record {
	if prev == nil || r.Bytes > 0 || prev.Bytes <= 0 || prev.Proc.BootID != r.Proc.BootID ||
		prev.Proc.PID != r.Proc.PID || !sameStart(prev.Proc.StartTime, r.Proc.StartTime) ||
		RealKey(prev.File) != RealKey(r.File) {
		return r
	}
	if d, _ := Interval(prev, r); d < 0 || d > sameReadGap {
		return r
	}
	return prev
}

// Bypass classes (Hit.Classes).
const (
	ClassHandle     = "handle"
	ClassIOUring    = "io_uring"
	ClassCopy       = "copy"
	ClassProcessVM  = "process_vm"
	ClassPtrace     = "ptrace"
	ClassCoredump   = "coredump"
	ClassRawBlock   = "raw_block"
	ClassBtrfsIoctl = "btrfs_ioctl"
)

// hookClasses maps a denied record's Hook, when it names the syscall path, to its bypass class. A
// guard denial names only its LSM hook: copies and io_uring reads pair with the monitor instead
// (probeDenials).
var hookClasses = map[string]string{
	"open_by_handle_at": ClassHandle,
	"io_uring":          ClassIOUring, "io_read": ClassIOUring, "io_write": ClassIOUring,
	"splice": ClassCopy, "sendfile": ClassCopy, "copy_file_range": ClassCopy,
	"process_vm_readv": ClassProcessVM, "process_vm_writev": ClassProcessVM,
	"ptrace": ClassPtrace, "cred_prepare": ClassCoredump,
}

// probeClasses maps a monitor probe (FileEvent.Hook) to the bypass class of the syscall it sits in.
var probeClasses = map[string]string{
	hookDoSplice: ClassCopy, hookDunderDoSplice: ClassCopy, "do_splice_direct": ClassCopy,
	"splice_file_range": ClassCopy, "do_sendfile": ClassCopy, "splice_file_to_pipe": ClassCopy,
	"vfs_copy_file_range": ClassCopy, "io_read": ClassIOUring, "io_write": ClassIOUring,
	"open_by_handle_at": ClassHandle,
}

const opOpen = "OPEN"

var gateClasses = map[string]string{
	graph.GatePtrace: ClassPtrace, graph.GateTracedExec: ClassPtrace, graph.GateProcMem: ClassProcessVM,
	graph.GateCoredump: ClassCoredump, graph.GateRawDevice: ClassRawBlock, graph.GateBtrfsIoctl: ClassBtrfsIoctl,
}

// BypassClass is a denied record's bypass class (a known way around a plain open), "" for none.
func BypassClass(r *forensics.Record) string {
	if r.Outcome != forensics.OutcomeDenied {
		return ""
	}
	if c := gateClasses[graph.GateOf(r)]; c != "" {
		return c
	}
	return hookClasses[r.Hook]
}

// isGuardFileDenial: the guard denied an open, read or write of a file (no gate).
func isGuardFileDenial(r *forensics.Record) bool {
	return r.Kind == forensics.KindGuard && r.Outcome == forensics.OutcomeDenied &&
		(r.Op == opOpen || r.Op == "READ" || r.Op == "WRITE") && !r.File.IsZero() && graph.GateOf(r) == ""
}

// probeDenialClass is the class of a monitor probe record failing with the guard's EPERM, "" else.
func probeDenialClass(r *forensics.Record) string {
	if r.Kind != forensics.KindFile || r.Outcome != forensics.OutcomeFailed || r.Reason != "EPERM" || r.File.IsZero() {
		return ""
	}
	return probeClasses[r.Hook]
}

// sameStart: the guard reports no start time, so a 0 on either side matches (graph.ResolveProcs
// fills it from lineage when it can).
func sameStart(a, b uint64) bool { return a == b || a == 0 || b == 0 }

type pidFile struct {
	boot string
	pid  uint32
	file forensics.InodeKey
}

// probeDenials pairs each monitor record a guard denial explains: the guard's record names only its
// LSM hook (file_permission), the monitor's names the syscall path (do_splice, io_read, ...), and
// an EPERM alone could come from elsewhere. Both are the kernel's: same process, same file dev:ino.
func probeDenials(ev []forensics.Record) map[int64]string {
	denials := map[pidFile][]*forensics.Record{}
	for i := range ev {
		if r := &ev[i]; isGuardFileDenial(r) {
			k := pidFile{r.Proc.BootID, r.Proc.PID, RealKey(r.File)}
			denials[k] = append(denials[k], r)
		}
	}
	out := map[int64]string{}
	for i := range ev {
		r := &ev[i]
		c := probeDenialClass(r)
		if c == "" {
			continue
		}
		for _, d := range denials[pidFile{r.Proc.BootID, r.Proc.PID, RealKey(r.File)}] {
			// A handle open is refused at its open; every other class at a read or write.
			if (c == ClassHandle) == (d.Op == opOpen) && sameStart(d.Proc.StartTime, r.Proc.StartTime) {
				out[r.ID], out[d.ID] = c, c
			}
		}
	}
	return out
}

func bypassClasses(ev []forensics.Record, o *Options) []Hit {
	paired := probeDenials(ev)
	var ids []int64
	var classes []string
	for i := range ev {
		c := BypassClass(&ev[i])
		if c == "" {
			c = paired[ev[i].ID]
		}
		if c != "" {
			ids = append(ids, ev[i].ID)
			if !slices.Contains(classes, c) {
				classes = append(classes, c)
			}
		}
	}
	if len(classes) < o.MinBypassClasses {
		return nil
	}
	slices.Sort(classes)
	return []Hit{{Detector: DetectorBypassClasses, Severity: doc.SeverityHigh,
		Tags: []string{tagDefenseEvasion}, Evidence: ids, Classes: classes}}
}

// RenameVictimHook is the monitor's label for a rename's replaced inode (File = that inode): the
// probe emits it only when that inode is the renaming process's own exe.
const RenameVictimHook = "vfs_rename_victim"

// removesFile: r took a name off its File, by unlink or by a rename over it (the monitor's victim
// record; a plain RENAME's File is the inode moved, which lives on).
func removesFile(r *forensics.Record) bool {
	return r.Op == "DELETE" || r.Op == "RENAME" && r.Kind == forensics.KindFile && r.Hook == RenameVictimHook
}

// selfDelete: a process that could hold a secret read before (couldHold) unlinks or renames over its
// own executable (same real dev:ino).
func selfDelete(ev []forensics.Record, o *Options) []Hit {
	exes := procExes{}
	var reads []*forensics.Record
	var hits []Hit
	for i := range ev {
		r := &ev[i]
		exe := exes.of(r)
		switch {
		case graph.IsSecretRead(r, o.Classify):
			reads = append(reads, r)
		case removesFile(r) && r.Outcome == forensics.OutcomeAllowed &&
			!r.File.IsZero() && !exe.IsZero() && RealKey(r.File) == RealKey(exe):
			var last *forensics.Record
			for _, read := range reads {
				if couldHold(r, read, exes) {
					last = latestRead(last, read)
				}
			}
			if last != nil {
				hits = append(hits, Hit{Detector: DetectorSelfDelete, Severity: doc.SeverityHigh,
					Tags: []string{tagDefenseEvasion}, Evidence: []int64{last.ID, r.ID}})
			}
		}
	}
	return hits
}

// sizeSum totals records' bytes. A record without a size counts as unknown only when its process
// has no sized record of that file: an end-of-file read (0 bytes) and the guard's unsized copy of a
// monitor read are the same calls' tail, not lost bytes. Keyed by pid, since the guard's records
// may lack the start time.
type sizeSum struct {
	ids   []int64
	bytes int64
	sized map[pidFile]bool
}

func (s *sizeSum) add(r *forensics.Record) {
	s.ids = append(s.ids, r.ID)
	if s.sized == nil {
		s.sized = map[pidFile]bool{}
	}
	k := pidFile{r.Proc.BootID, r.Proc.PID, r.File}
	if r.Bytes > 0 {
		s.bytes += r.Bytes
		s.sized[k] = true
	} else if !s.sized[k] {
		s.sized[k] = false
	}
}

func (s *sizeSum) unknown() bool {
	for _, sized := range s.sized {
		if !sized {
			return true
		}
	}
	return false
}

// staged is one file's writes and the number of secret reads that preceded its first write.
type staged struct {
	before int
	writes sizeSum
	by     []*forensics.Record // a write of each writer
}

func (f *staged) add(r *forensics.Record) {
	f.writes.add(r)
	if !slices.ContainsFunc(f.by, func(w *forensics.Record) bool { return w.Proc == r.Proc && w.Exe == r.Exe }) {
		f.by = append(f.by, r)
	}
}

// readsOf totals the reads a writer of f could hold.
func (f *staged) readsOf(reads []*forensics.Record, exes procExes) sizeSum {
	var sum sizeSum
	for _, read := range reads[:f.before] {
		if slices.ContainsFunc(f.by, func(w *forensics.Record) bool { return couldHold(w, read, exes) }) {
			sum.add(read)
		}
	}
	return sum
}

func stagedSize(reads, writes *sizeSum, o *Options) bool {
	s, w := float64(reads.bytes), float64(writes.bytes)
	return len(reads.ids) > 0 && !reads.unknown() && !writes.unknown() &&
		w >= s*o.StagingMinRatio && w <= s*o.StagingMaxRatio
}

func isStagingWrite(r *forensics.Record, o *Options) bool {
	return r.Op == "WRITE" && r.Outcome == forensics.OutcomeAllowed && !r.File.IsZero() &&
		o.Classify(r) != graph.ClassSecret
}

// spliceTwinGap bounds the KTime gap between the two READs one splice(2) reports (the do_splice
// and __do_splice fexits nest, so the outer one follows within the inner handler's run).
const spliceTwinGap = 20 * time.Microsecond

type procFile struct {
	proc forensics.ProcKey
	file forensics.InodeKey
}

// spliceTwins tells a splice's second READ record from a new read: one __do_splice and one
// do_splice record of the same engine, process, file and size, KTime-adjacent. An unknown hook never
// pairs (a fixed-buffer read loop looks the same), so this needs Record.Hook set by the collector.
type spliceTwins map[procFile]*forensics.Record

// The two nested probes of one splice(2).
const (
	hookDoSplice       = "do_splice"
	hookDunderDoSplice = "__do_splice"
)

func nestedSplice(a, b string) bool {
	return a == hookDunderDoSplice && b == hookDoSplice || a == hookDoSplice && b == hookDunderDoSplice
}

func (s spliceTwins) twin(r *forensics.Record) bool {
	k := procFile{r.Proc, r.File}
	prev := s[k]
	if prev == nil || !nestedSplice(prev.Hook, r.Hook) || prev.Kind != r.Kind ||
		prev.Bytes != r.Bytes || r.Bytes <= 0 || prev.KTime == 0 || r.KTime == 0 {
		s[k] = r
		return false
	}
	gap := time.Duration(int64(r.KTime) - int64(prev.KTime)) //nolint:gosec // boottime ns fits int64
	if gap < 0 {
		gap = -gap
	}
	if gap > spliceTwinGap {
		s[k] = r
		return false
	}
	delete(s, k)
	return true
}

// stagingWrites: a file outside the secret class whose allowed writes total about the secret bytes
// its writers could hold (couldHold) from before its first write. Any unknown size: no claim.
func stagingWrites(ev []forensics.Record, o *Options) []Hit {
	var reads []*forensics.Record
	exes, twins := procExes{}, spliceTwins{}
	files := map[forensics.InodeKey]*staged{}
	var order []*staged
	for i := range ev {
		r := &ev[i]
		exes.of(r)
		switch {
		case graph.IsSecretRead(r, o.Classify):
			if !twins.twin(r) {
				reads = append(reads, r)
			}
		case len(reads) > 0 && isStagingWrite(r, o):
			f := files[r.File]
			if f == nil {
				f = &staged{before: len(reads)}
				files[r.File] = f
				order = append(order, f)
			}
			f.add(r)
		}
	}
	var hits []Hit
	for _, f := range order {
		held := f.readsOf(reads, exes)
		if !stagedSize(&held, &f.writes, o) {
			continue
		}
		ids := slices.Concat(held.ids, f.writes.ids)
		slices.SortFunc(ids, cmp.Compare[int64])
		hits = append(hits, Hit{Detector: DetectorStagingWrite, Severity: doc.SeverityMedium,
			Tags: []string{"collection"}, Evidence: ids})
	}
	return hits
}

// DenialClasses is the bypass class of every denied record in ev that has one: its own
// (BypassClass), or the monitor record's it pairs with (a denied copy or io_uring read).
func DenialClasses(ev []forensics.Record) map[int64]string {
	out := probeDenials(ev)
	for i := range ev {
		if c := BypassClass(&ev[i]); c != "" {
			out[ev[i].ID] = c
		}
	}
	return out
}

// SecretReadBytes totals ev's secret reads as the staging rule does (a splice's twin READ once, an
// unsized tail of a sized read ignored); known is false when some read's size is unknown.
func SecretReadBytes(ev []forensics.Record, classify graph.ClassifyFunc) (bytes int64, known bool) {
	var reads sizeSum
	twins := spliceTwins{}
	for i := range ev {
		if r := &ev[i]; graph.IsSecretRead(r, classify) && !twins.twin(r) {
			reads.add(r)
		}
	}
	return reads.bytes, len(reads.ids) > 0 && !reads.unknown()
}
