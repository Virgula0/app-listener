package rules

import (
	"math"
	"slices"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
)

// NewHistory is what each exe did in recs within window (wall ns, inclusive).
func NewHistory(recs []forensics.Record, window doc.Window) History {
	x := NewHistoryIndex()
	x.add(recs, func(wall int64) bool { return wall >= window.From && wall <= window.To })
	return x.view(window)
}

type exeResource struct {
	exe      forensics.InodeKey
	resource string
}

// HistoryIndex is each exe's first contact of each endpoint and first read of each resource over
// the records added to it, so a rolling analysis can ask "seen before this episode began" without
// reloading the dataset.
type HistoryIndex struct {
	contacts         map[forensics.InodeKey]map[string]int64
	reads            map[exeResource]int64
	earliest, latest int64
	any              bool

	// Baseline facts (features): each exe's first record, every endpoint's and domain's first
	// contact, each resource file's first read, and exec counts per (parent exe, child exe).
	firstSeen map[forensics.InodeKey]int64
	endpoints map[string]int64
	domains   map[string]int64
	resFiles  map[string]map[forensics.InodeKey]int64
	// procs is each live process's exe across batches (an exec's parent may be in an earlier one).
	procs    map[forensics.ProcKey]forensics.InodeKey
	pairs    map[[2]forensics.InodeKey]*stamps
	parents  map[forensics.InodeKey]*stamps
	children map[forensics.InodeKey]map[forensics.InodeKey]int64
	execs    stamps

	reading *RecentReads
	// after are the contacts after a read of each resource; sent the sends to each endpoint, and to
	// any (""), by sizeBin.
	after map[exeResource]*contactsAfter
	sent  map[exeEndpoint]map[int]*stamps
}

func NewHistoryIndex() *HistoryIndex {
	return &HistoryIndex{contacts: map[forensics.InodeKey]map[string]int64{}, reads: map[exeResource]int64{},
		firstSeen: map[forensics.InodeKey]int64{}, endpoints: map[string]int64{}, domains: map[string]int64{},
		resFiles: map[string]map[forensics.InodeKey]int64{}, procs: map[forensics.ProcKey]forensics.InodeKey{},
		pairs: map[[2]forensics.InodeKey]*stamps{}, parents: map[forensics.InodeKey]*stamps{},
		children: map[forensics.InodeKey]map[forensics.InodeKey]int64{},
		reading:  NewRecentReads(), after: map[exeResource]*contactsAfter{}, sent: map[exeEndpoint]map[int]*stamps{}}
}

// contactsAfter: a browser has thousands of endpoints, so their totals are kept, not summed.
type contactsAfter struct {
	by         map[string]*stamps
	all, first stamps // every contact; each endpoint's first
}

// RecentReads is what each process read of the resources, by pid: guard records may carry no start
// time. Feed it records in time order.
type RecentReads struct{ by map[pidOf]map[string]int64 }

type pidOf struct {
	boot string
	pid  uint32
}

func NewRecentReads() *RecentReads { return &RecentReads{by: map[pidOf]map[string]int64{}} }

func (t *RecentReads) Note(r *forensics.Record) {
	k := pidOf{r.Proc.BootID, r.Proc.PID}
	switch {
	case r.Kind == forensics.KindLineage && r.Op == "EXIT":
		delete(t.by, k)
	case isResourceRead(r):
		if t.by[k] == nil {
			t.by[k] = map[string]int64{}
		}
		t.by[k][r.Resource] = r.Wall
	}
}

// Before are the resources contact r's process read within DefaultNewEndpointWithin before it; none
// when r is no contact.
func (t *RecentReads) Before(r *forensics.Record) []string {
	if !isContact(r) {
		return nil
	}
	var out []string
	for res, wall := range t.by[pidOf{r.Proc.BootID, r.Proc.PID}] {
		if d := r.Wall - wall; d >= 0 && d <= int64(DefaultNewEndpointWithin) {
			out = append(out, res)
		}
	}
	return out
}

// sizeBin puts sizes within about a fifth of each other together.
func sizeBin(n int64) int { return int(4 * math.Log2(float64(max(n, 1)))) }

func stamp[K comparable](m map[K]*stamps, k K, wall int64) {
	if m[k] == nil {
		m[k] = &stamps{}
	}
	m[k].add(wall)
}

// addExchange notes contact r of exe: after which reads it came, and how much it sent.
func (x *HistoryIndex) addExchange(r *forensics.Record, exe forensics.InodeKey) {
	for _, res := range x.reading.Before(r) {
		k := exeResource{exe, res}
		c := x.after[k]
		if c == nil {
			c = &contactsAfter{by: map[string]*stamps{}}
			x.after[k] = c
		}
		if c.by[r.Endpoint] == nil {
			c.first.add(r.Wall)
		}
		stamp(c.by, r.Endpoint, r.Wall)
		c.all.add(r.Wall)
	}
	if r.Op != "SEND" || r.Bytes <= 0 {
		return
	}
	for _, ep := range []string{r.Endpoint, ""} {
		k := exeEndpoint{exe, ep}
		if x.sent[k] == nil {
			x.sent[k] = map[int]*stamps{}
		}
		stamp(x.sent[k], sizeBin(r.Bytes), r.Wall)
	}
}

// stamps counts events up to a time: walls appended in any order, sorted on the next count.
type stamps struct {
	walls  []int64
	sorted bool
}

func (s *stamps) add(w int64) { s.walls, s.sorted = append(s.walls, w), false }

func (s *stamps) upTo(t int64) int {
	if s == nil {
		return 0
	}
	if !s.sorted {
		slices.Sort(s.walls)
		s.sorted = true
	}
	n, found := slices.BinarySearch(s.walls, t)
	for found && n < len(s.walls) && s.walls[n] == t {
		n++
	}
	return n
}

func earliest(m map[string]int64, k string, w int64) {
	if old, ok := m[k]; !ok || w < old {
		m[k] = w
	}
}

// Add indexes recs; a record's exe comes from its own record or an earlier one of the same
// process in this batch. Records may be added again or out of order.
func (x *HistoryIndex) Add(recs []forensics.Record) { x.add(recs, func(int64) bool { return true }) }

func (x *HistoryIndex) add(recs []forensics.Record, keep func(wall int64) bool) {
	recs = slices.Clone(recs)
	graph.SortRecords(recs) // RecentReads
	exes := procExes{}
	for i := range recs {
		r := &recs[i]
		exe := exes.of(r)
		x.reading.Note(r)
		if !keep(r.Wall) {
			continue
		}
		if !x.any {
			x.earliest, x.latest, x.any = r.Wall, r.Wall, true
		}
		x.earliest, x.latest = min(x.earliest, r.Wall), max(x.latest, r.Wall)
		x.addBaselineFacts(r, exe)
		if exe.IsZero() {
			continue
		}
		switch {
		case isContact(r):
			m := x.contacts[exe]
			if m == nil {
				m = map[string]int64{}
				x.contacts[exe] = m
			}
			earliest(m, r.Endpoint, r.Wall)
			x.addExchange(r, exe)
		case isResourceRead(r):
			k := exeResource{exe, r.Resource}
			if w, ok := x.reads[k]; !ok || r.Wall < w {
				x.reads[k] = r.Wall
			}
			x.addResourceFile(r)
		}
	}
}

func (x *HistoryIndex) addResourceFile(r *forensics.Record) {
	if r.File.IsZero() {
		return
	}
	files := x.resFiles[r.Resource]
	if files == nil {
		files = map[forensics.InodeKey]int64{}
		x.resFiles[r.Resource] = files
	}
	f := RealKey(r.File)
	if w, ok := files[f]; !ok || r.Wall < w {
		files[f] = r.Wall
	}
}

func (x *HistoryIndex) addBaselineFacts(r *forensics.Record, exe forensics.InodeKey) {
	if !exe.IsZero() {
		if w, ok := x.firstSeen[exe]; !ok || r.Wall < w {
			x.firstSeen[exe] = r.Wall
		}
	}
	switch {
	case isContact(r):
		earliest(x.endpoints, r.Endpoint, r.Wall)
	case r.Kind == forensics.KindNet && r.Domain != "":
		earliest(x.domains, r.Domain, r.Wall)
	case r.Kind == forensics.KindLineage && r.Op == "EXIT":
		delete(x.procs, r.Proc)
		return
	case r.Kind == forensics.KindLineage && r.Op == "EXEC" && !r.Exe.IsZero():
		if parent := x.procs[r.Parent]; !parent.IsZero() {
			x.addExec(parent, r.Exe, r.Wall)
		}
	}
	if !exe.IsZero() {
		x.procs[r.Proc] = exe
	}
}

func (x *HistoryIndex) addExec(parent, child forensics.InodeKey, wall int64) {
	k := [2]forensics.InodeKey{parent, child}
	if x.pairs[k] == nil {
		x.pairs[k] = &stamps{}
	}
	x.pairs[k].add(wall)
	if x.parents[parent] == nil {
		x.parents[parent] = &stamps{}
	}
	x.parents[parent].add(wall)
	kids := x.children[parent]
	if kids == nil {
		kids = map[forensics.InodeKey]int64{}
		x.children[parent] = kids
	}
	if w, ok := kids[child]; !ok || wall < w {
		kids[child] = wall
	}
	x.execs.add(wall)
}

func isResourceRead(r *forensics.Record) bool {
	return r.Kind != forensics.KindLineage && r.Op == "READ" && r.Outcome == forensics.OutcomeAllowed &&
		r.Resource != ""
}

// Before is the history strictly before wall t: its window spans the records added, up to t.
// nil when nothing precedes t, so no "never seen" claim rests on an empty history.
func (x *HistoryIndex) Before(t int64) Baseline {
	if !x.any || x.earliest >= t {
		return nil
	}
	return x.view(doc.Window{From: x.earliest, To: min(t-1, x.latest)})
}

func (x *HistoryIndex) view(window doc.Window) *indexView {
	return &indexView{x: x, window: window, counts: map[forensics.InodeKey]int{}, files: map[string]int{}}
}

type indexView struct {
	x      *HistoryIndex
	window doc.Window
	counts map[forensics.InodeKey]int
	files  map[string]int
}

func (v *indexView) Window() doc.Window { return v.window }

func (v *indexView) SeenEndpoint(exe forensics.InodeKey, endpoint string) bool {
	w, ok := v.x.contacts[exe][endpoint]
	return ok && w <= v.window.To
}

func (v *indexView) Endpoints(exe forensics.InodeKey) int {
	if n, ok := v.counts[exe]; ok {
		return n
	}
	n := 0
	for _, w := range v.x.contacts[exe] {
		if w <= v.window.To {
			n++
		}
	}
	v.counts[exe] = n
	return n
}

func (v *indexView) ReadResource(exe forensics.InodeKey, resource string) bool {
	w, ok := v.x.reads[exeResource{exe, resource}]
	return ok && w <= v.window.To
}

func (v *indexView) FirstSeen(exe forensics.InodeKey) (int64, bool) {
	w, ok := v.x.firstSeen[exe]
	return w, ok && w <= v.window.To
}

func (v *indexView) SeenEndpointAny(endpoint string) bool {
	w, ok := v.x.endpoints[endpoint]
	return ok && w <= v.window.To
}

func (v *indexView) SeenDomain(domain string) bool {
	w, ok := v.x.domains[domain]
	return ok && w <= v.window.To
}

func (v *indexView) ResourceFiles(resource string) int {
	if n, ok := v.files[resource]; ok {
		return n
	}
	n := 0
	for _, w := range v.x.resFiles[resource] {
		if w <= v.window.To {
			n++
		}
	}
	v.files[resource] = n
	return n
}

func (v *indexView) Execs(parent, child forensics.InodeKey) (pair, fromParent, children int) {
	to := v.window.To
	for _, w := range v.x.children[parent] {
		if w <= to {
			children++
		}
	}
	return v.x.pairs[[2]forensics.InodeKey{parent, child}].upTo(to), v.x.parents[parent].upTo(to), children
}

func (v *indexView) ExecTotals() (execs, parents int) {
	to := v.window.To
	for _, s := range v.x.parents {
		if s.upTo(to) > 0 {
			parents++
		}
	}
	return v.x.execs.upTo(to), parents
}

func (v *indexView) ReadThenContact(exe forensics.InodeKey, resource, endpoint string) (pair, all, endpoints int) {
	c := v.x.after[exeResource{exe, resource}]
	if c == nil {
		return 0, 0, 0
	}
	if s := c.by[endpoint]; s != nil {
		pair = s.upTo(v.window.To)
	}
	return pair, c.all.upTo(v.window.To), c.first.upTo(v.window.To)
}

func (v *indexView) SentLike(exe forensics.InodeKey, endpoint string, size int64) (like, all int) {
	at := sizeBin(size)
	for bin, s := range v.x.sent[exeEndpoint{exe, endpoint}] {
		n := s.upTo(v.window.To)
		all += n
		if bin >= at-1 && bin <= at+1 {
			like += n
		}
	}
	return like, all
}
