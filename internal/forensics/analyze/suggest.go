package analyze

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/store"
)

// MinHabit is how much baseline a program must have been seen in before a rule is proposed on what it
// never did there.
const MinHabit = 24 * time.Hour

// Policy is the whitelist the running daemon enforces, as rule proposals need it.
type Policy struct {
	Sections func() []Section
	// Exe is the program the whitelist line for a path admits now; false when that can't be told, or
	// the file is several programs in one.
	Exe func(line string) (forensics.InodeKey, bool)
	// MinHabit overrides the package's in tests.
	MinHabit time.Duration
}

// Section is one [watch] section with a whitelist. ByHand: parts of it have lists of their own, so
// editing its lines alone would not say what the program may do.
type Section struct {
	Path      string
	Resources []string
	Lines     []SectionLine
	ByHand    bool
}

// SectionLine is one whitelist line: the path as written and its events (none = all).
type SectionLine struct {
	Path   string
	Events []string
}

// WithPolicy lets an opened finding carry a rule proposal.
func WithPolicy(p *Policy) ServiceOption {
	return func(s *Service) { s.policy = p }
}

// suggest sets f's rule proposal: what the running configuration could take away from a program that
// did here something it never did in the baseline. It only ever proposes less access.
func (s *Service) suggest(ctx context.Context, f *doc.Finding) error {
	f.SuggestedRule, f.RuleEdits = "", nil
	if s.policy == nil || f.Verdict == doc.VerdictBenign || f.Verdict == doc.VerdictIgnoreExe {
		return nil
	}
	uses := citedUses(f)
	if len(uses) == 0 {
		return nil
	}
	segs, err := s.st.Segments(ctx, f.Dataset)
	if err != nil {
		return err
	}
	var texts []string
	for _, sec := range s.policy.Sections() {
		for _, u := range uses {
			text, edits, err := s.suggestFor(ctx, f, &sec, u, segs)
			if err != nil {
				return err
			}
			if text != "" {
				texts, f.RuleEdits = append(texts, text), append(f.RuleEdits, edits...)
			}
		}
	}
	f.SuggestedRule = strings.Join(texts, " ")
	return nil
}

// suggestFor is suggest for one program in one section.
func (s *Service) suggestFor(ctx context.Context, f *doc.Finding, sec *Section, u *use, segs []store.Segment,
) (string, []doc.RuleEdit, error) {
	ops := u.on(sec.Resources)
	if len(ops) == 0 {
		return "", nil, nil
	}
	lines := s.policy.linesOf(sec, u.exe)
	// Without its last program everything in the section would be denied.
	if len(lines) == 0 || len(lines) == len(sec.Lines) {
		return "", nil, nil
	}
	habit, err := s.st.Habit(ctx, store.HabitQuery{Dataset: f.Dataset, Exe: u.exe, Resources: sec.Resources,
		Before: f.Episode.Start})
	if err != nil {
		return "", nil, err
	}
	// A program updated since looks new too, and what it always did would look unusual: one the
	// baseline didn't see for long enough says nothing.
	seen := covered(segs, habit.First, f.Episode.Start)
	if habit.First == 0 || seen < s.policy.minHabit() {
		return "", nil, nil
	}
	text, edits := propose(sec, lines, ops, habit.Ops, seen)
	return text, edits, nil
}

func (p *Policy) minHabit() time.Duration {
	if p.MinHabit != 0 {
		return p.MinHabit
	}
	return MinHabit
}

// linesOf is every line of sec that admits exe: they change together, or one would keep its access.
func (p *Policy) linesOf(sec *Section, exe forensics.InodeKey) []SectionLine {
	var out []SectionLine
	for _, l := range sec.Lines {
		if k, ok := p.Exe(l.Path); ok && k == exe {
			out = append(out, l)
		}
	}
	return out
}

// use is one program's allowed accesses to protected folders that a finding's reasons cite.
type use struct {
	exe forensics.InodeKey
	ops map[string][]string // by resource
}

func citedUses(f *doc.Finding) []*use {
	recs := make([]forensics.Record, len(f.Timeline))
	byID := make(map[int64]int, len(recs))
	for i := range f.Timeline {
		recs[i] = f.Timeline[i].Record
		byID[recs[i].ID] = i
	}
	var out []*use
	for _, reason := range f.Reasons {
		for _, id := range reason.Evidence {
			i, ok := byID[id]
			if !ok {
				continue
			}
			r := &recs[i]
			exe := doc.ExeOf(r, recs)
			if r.Resource == "" || r.Outcome != forensics.OutcomeAllowed || exe.IsZero() ||
				r.Kind != forensics.KindFile && r.Kind != forensics.KindGuard {
				continue
			}
			at := slices.IndexFunc(out, func(u *use) bool { return u.exe == exe })
			if at < 0 {
				at, out = len(out), append(out, &use{exe: exe, ops: map[string][]string{}})
			}
			out[at].ops[r.Resource] = append(out[at].ops[r.Resource], r.Op)
		}
	}
	return out
}

func (u *use) on(resources []string) []string {
	var out []string
	for _, r := range resources {
		out = append(out, u.ops[r]...)
	}
	return out
}

// propose compares ops, what the finding cites, with habit, what the program did in the section
// during seen of baseline; "" when there is nothing to take away.
func propose(sec *Section, lines []SectionLine, ops, habit []string, seen time.Duration) (string, []doc.RuleEdit) {
	did, known := eventsOf(ops)
	used, all := eventsOf(habit)
	if !known || !all {
		return "", nil // something no whitelist line can name
	}
	var edits []doc.RuleEdit
	var names, added, limits []string
	for _, l := range lines {
		var left []string
		if len(used) > 0 {
			if left = needed(used, l.Events); len(left) == 0 {
				continue // no events would remove the line
			}
		}
		lost := slices.DeleteFunc(slices.Clone(did), func(e string) bool {
			return !allows(l.Events, e) || len(left) > 0 && allows(left, e)
		})
		if len(lost) == 0 {
			continue // it doesn't allow the new operation today, or its habits need it
		}
		edits = append(edits, doc.RuleEdit{Section: sec.Path, Line: l.Path, Events: left})
		names = append(names, l.Path)
		limits = append(limits, l.Path+" to "+strings.Join(left, ","))
		for _, e := range lost {
			if !slices.Contains(added, e) {
				added = append(added, e)
			}
		}
	}
	if len(edits) == 0 {
		return "", nil
	}
	what, how := "never used "+sec.Path, "remove "+strings.Join(names, " and ")
	if len(used) > 0 {
		what, how = "never did "+strings.Join(added, ", ")+" in "+sec.Path, "limit "+strings.Join(limits, " and ")
	}
	text := fmt.Sprintf("In the %s of baseline it was seen in, %s %s: %s in [watch %s]. A use rarer than that would be "+
		"denied too.", spanText(seen), strings.Join(names, " and "), what, how, sec.Path)
	if sec.ByHand {
		return text + " Parts of the section have rules of their own, so make this change by hand.", nil
	}
	return text, edits
}

func spanText(d time.Duration) string {
	if days := int(d / (24 * time.Hour)); days > 1 {
		return strconv.Itoa(days) + " days"
	}
	return strconv.Itoa(int(d/time.Hour)) + " hours"
}

// lineEvents are the events a whitelist line can name (infrastructure.EventTypes).
var lineEvents = []string{opOpen, opRead, "WRITE", "DELETE", "RENAME", "SYMLINK", "HARDLINK", "MKDIR", opMmap, "ATTR",
	opStat, "MKNOD", "CONNECT"}

const (
	opOpen = "OPEN"
	opRead = "READ"
	opMmap = "MMAP"
	opStat = "STAT"
)

// eventsOf is the events ops need, each once; false when a line can name one of them by none.
func eventsOf(ops []string) ([]string, bool) {
	var out []string
	for _, op := range ops {
		if op == string(graph.EdgeReaddir) {
			op = opRead // the guard judges a listing as a READ of the directory
		}
		if !slices.Contains(lineEvents, op) {
			return nil, false
		}
		if !slices.Contains(out, op) {
			out = append(out, op)
		}
	}
	return out, true
}

// needed is the events a line needs for used, among those it allows now. STAT goes with nearly every
// access, and an OPEN is for a READ.
func needed(used, line []string) []string {
	var out []string
	for _, e := range lineEvents {
		want := slices.Contains(used, e) || e == opStat || e == opRead && slices.Contains(used, opOpen)
		if want && allows(line, e) {
			out = append(out, e)
		}
	}
	return out
}

// allows: READ, WRITE and MMAP imply OPEN and STAT, as in the guard (guard.eventMask).
func allows(line []string, event string) bool {
	implied := (event == opOpen || event == opStat) && slices.ContainsFunc(line, func(e string) bool {
		return e == opRead || e == "WRITE" || e == opMmap
	})
	return len(line) == 0 || implied || slices.Contains(line, event)
}

// covered is how long the baseline segments collected between from and to (wall ns).
func covered(segs []store.Segment, from, to int64) time.Duration {
	var sum int64
	for i := range segs {
		g := &segs[i]
		if g.Phase != store.PhaseBaseline || g.Pruned {
			continue
		}
		end := to
		if !g.End.IsZero() {
			end = min(to, g.End.UnixNano())
		}
		sum += max(0, end-max(from, g.Start.UnixNano()))
	}
	return time.Duration(sum)
}
