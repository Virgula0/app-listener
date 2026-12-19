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

func (p procExes) of(r *forensics.Record) forensics.InodeKey {
	if !r.Exe.IsZero() {
		p[r.Proc] = r.Exe
		return r.Exe
	}
	return p[r.Proc]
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
	var lastRead *forensics.Record
	var hits []Hit
	for i := range ev {
		r := &ev[i]
		exe := exes.of(r)
		if graph.IsSecretRead(r, o.Classify) {
			lastRead = r
			continue
		}
		if !isContact(r) || exe.IsZero() {
			continue
		}
		k := exeEndpoint{exe, r.Endpoint}
		known := seen[k] || o.History != nil && o.History.SeenEndpoint(exe, r.Endpoint)
		seen[k] = true
		if known || lastRead == nil {
			continue
		}
		if d, _ := Interval(lastRead, r); d < 0 || d > o.NewEndpointWithin {
			continue
		}
		hits = append(hits, Hit{Detector: DetectorSecretThenNewEndpoint, Severity: doc.SeverityHigh,
			Tags: []string{"credential-access", "exfiltration"}, Evidence: []int64{lastRead.ID, r.ID},
			Window: window})
	}
	return hits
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

// hookClasses maps a record's Hook (the probe or syscall path that observed it) to its bypass class.
var hookClasses = map[string]string{
	"open_by_handle_at": ClassHandle,
	"io_uring":          ClassIOUring, "io_read": ClassIOUring, "io_write": ClassIOUring,
	"splice": ClassCopy, "sendfile": ClassCopy, "copy_file_range": ClassCopy,
	"process_vm_readv": ClassProcessVM, "process_vm_writev": ClassProcessVM,
	"ptrace": ClassPtrace, "cred_prepare": ClassCoredump,
}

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

func bypassClasses(ev []forensics.Record, o *Options) []Hit {
	var ids []int64
	var classes []string
	for i := range ev {
		if c := BypassClass(&ev[i]); c != "" {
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

// selfDelete: after a secret read, a process unlinks its own executable (same real dev:ino).
func selfDelete(ev []forensics.Record, o *Options) []Hit {
	exes := procExes{}
	var lastRead *forensics.Record
	var hits []Hit
	for i := range ev {
		r := &ev[i]
		exe := exes.of(r)
		switch {
		case graph.IsSecretRead(r, o.Classify):
			lastRead = r
		case lastRead != nil && r.Op == "DELETE" && r.Outcome == forensics.OutcomeAllowed &&
			!r.File.IsZero() && !exe.IsZero() && RealKey(r.File) == RealKey(exe):
			hits = append(hits, Hit{Detector: DetectorSelfDelete, Severity: doc.SeverityHigh,
				Tags: []string{tagDefenseEvasion}, Evidence: []int64{lastRead.ID, r.ID}})
		}
	}
	return hits
}

// sizeSum totals records' bytes; unknown once any record's size was not reported.
type sizeSum struct {
	ids     []int64
	bytes   int64
	unknown bool
}

func (s *sizeSum) add(r *forensics.Record) {
	s.ids = append(s.ids, r.ID)
	s.bytes += r.Bytes
	s.unknown = s.unknown || r.Bytes <= 0
}

// staged is one file's writes and the secret reads that preceded its first write.
type staged struct{ reads, writes sizeSum }

func (f *staged) matches(o *Options) bool {
	s, w := float64(f.reads.bytes), float64(f.writes.bytes)
	return !f.reads.unknown && !f.writes.unknown && w >= s*o.StagingMinRatio && w <= s*o.StagingMaxRatio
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

func nestedSplice(a, b string) bool {
	return a == "__do_splice" && b == "do_splice" || a == "do_splice" && b == "__do_splice"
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
// read before its first write. Any unknown size on either side: no claim.
func stagingWrites(ev []forensics.Record, o *Options) []Hit {
	var reads sizeSum
	twins := spliceTwins{}
	files := map[forensics.InodeKey]*staged{}
	var order []*staged
	for i := range ev {
		r := &ev[i]
		switch {
		case graph.IsSecretRead(r, o.Classify):
			if !twins.twin(r) {
				reads.add(r)
			}
		case len(reads.ids) > 0 && isStagingWrite(r, o):
			f := files[r.File]
			if f == nil {
				f = &staged{reads: sizeSum{ids: slices.Clone(reads.ids), bytes: reads.bytes, unknown: reads.unknown}}
				files[r.File] = f
				order = append(order, f)
			}
			f.writes.add(r)
		}
	}
	var hits []Hit
	for _, f := range order {
		if !f.matches(o) {
			continue
		}
		ids := append(slices.Clone(f.reads.ids), f.writes.ids...)
		slices.SortFunc(ids, cmp.Compare[int64])
		hits = append(hits, Hit{Detector: DetectorStagingWrite, Severity: doc.SeverityMedium,
			Tags: []string{"collection"}, Evidence: ids})
	}
	return hits
}
