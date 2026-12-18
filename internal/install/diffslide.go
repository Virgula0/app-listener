package install

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/pmezard/go-difflib/difflib"
)

// unifiedDiffLines is difflib's unified diff (same format, 3 lines of context) with every pure
// insertion or deletion slid to start at a section header when it can: difflib aligns a removed
// section with identical lines above it, so the review showed the PREVIOUS section's
// `need_encryption: true` removed instead of the one that goes.
func unifiedDiffLines(a, b []string, fromFile, toFile string) string {
	ops := slideToHeaders(difflib.NewMatcher(a, b).GetOpCodes(), a, b)
	groups := groupOpCodes(ops, 3)
	if len(groups) == 0 {
		return ""
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "--- %s\n+++ %s\n", fromFile, toFile)
	for _, g := range groups {
		first, last := g[0], g[len(g)-1]
		fmt.Fprintf(&sb, "@@ -%s +%s @@\n", unifiedRange(first.I1, last.I2), unifiedRange(first.J1, last.J2))
		for _, c := range g {
			if c.Tag == 'e' {
				writePrefixed(&sb, " ", a[c.I1:c.I2])
				continue
			}
			if c.Tag == 'r' || c.Tag == 'd' {
				writePrefixed(&sb, "-", a[c.I1:c.I2])
			}
			if c.Tag == 'r' || c.Tag == 'i' {
				writePrefixed(&sb, "+", b[c.J1:c.J2])
			}
		}
	}
	return sb.String()
}

func writePrefixed(sb *strings.Builder, prefix string, lines []string) {
	for _, l := range lines {
		sb.WriteString(prefix)
		sb.WriteString(l)
	}
}

func unifiedRange(start, stop int) string {
	switch n := stop - start; n {
	case 1:
		return strconv.Itoa(start + 1)
	case 0:
		return fmt.Sprintf("%d,0", start)
	default:
		return fmt.Sprintf("%d,%d", start+1, n)
	}
}

func isHeaderLine(l string) bool { return strings.HasPrefix(strings.TrimSpace(l), "[") }

// slideToHeaders moves each pure 'd'/'i' op, between its equal neighbors, to the topmost
// equivalent position whose first line is a section header; one with no such position stays.
func slideToHeaders(codes []difflib.OpCode, a, b []string) []difflib.OpCode {
	ops := make([]difflib.OpCode, 0, len(codes)+2)
	if len(codes) > 0 && codes[0].Tag != 'e' {
		ops = append(ops, difflib.OpCode{Tag: 'e'})
	}
	ops = append(ops, codes...)
	if n := len(ops); n > 0 && ops[n-1].Tag != 'e' {
		end := ops[n-1]
		ops = append(ops, difflib.OpCode{Tag: 'e', I1: end.I2, I2: end.I2, J1: end.J2, J2: end.J2})
	}
	for k := 1; k+1 < len(ops); k++ {
		switch ops[k].Tag {
		case 'd':
			slideOp(ops[k-1:k+2], a, func(c *difflib.OpCode) (int, int) { return c.I1, c.I2 })
		case 'i':
			slideOp(ops[k-1:k+2], b, func(c *difflib.OpCode) (int, int) { return c.J1, c.J2 })
		}
	}
	out := ops[:0]
	for _, c := range ops {
		if c.Tag != 'e' || c.I2 > c.I1 {
			out = append(out, c)
		}
	}
	return out
}

// slideOp slides win[1] (its lines in seq, span read by span) within its equal neighbors win[0]
// and win[2]: all the way down, then up, stopping at the topmost header start seen.
func slideOp(win []difflib.OpCode, seq []string, span func(*difflib.OpCode) (int, int)) {
	shift := func(d int) {
		win[0].I2 += d
		win[0].J2 += d
		win[2].I1 += d
		win[2].J1 += d
		// The empty side of a pure op sits at the neighbors' boundary: it moves too.
		win[1].I1 += d
		win[1].I2 += d
		win[1].J1 += d
		win[1].J2 += d
	}
	orig := win[1]
	for s, e := span(&win[1]); win[2].I2 > win[2].I1 && e < len(seq) && seq[s] == seq[e]; s, e = span(&win[1]) {
		shift(1)
	}
	best := -1
	for {
		s, e := span(&win[1])
		if isHeaderLine(seq[s]) {
			best = s
		}
		if win[0].I2 <= win[0].I1 || s == 0 || seq[s-1] != seq[e-1] {
			break
		}
		shift(-1)
	}
	if best < 0 {
		best, _ = span(&orig)
	}
	for s, _ := span(&win[1]); s < best; s, _ = span(&win[1]) {
		shift(1)
	}
}

// groupOpCodes is difflib's GetGroupedOpCodes over the given codes: hunks with n lines of context.
func groupOpCodes(codes []difflib.OpCode, n int) [][]difflib.OpCode {
	if len(codes) == 0 || (len(codes) == 1 && codes[0].Tag == 'e') {
		return nil
	}
	codes = append([]difflib.OpCode(nil), codes...)
	if c := codes[0]; c.Tag == 'e' {
		codes[0] = difflib.OpCode{Tag: 'e', I1: max(c.I1, c.I2-n), I2: c.I2, J1: max(c.J1, c.J2-n), J2: c.J2}
	}
	if c := codes[len(codes)-1]; c.Tag == 'e' {
		codes[len(codes)-1] = difflib.OpCode{Tag: 'e', I1: c.I1, I2: min(c.I2, c.I1+n), J1: c.J1, J2: min(c.J2, c.J1+n)}
	}
	var groups [][]difflib.OpCode
	var group []difflib.OpCode
	for _, c := range codes {
		i1, j1 := c.I1, c.J1
		if c.Tag == 'e' && c.I2-c.I1 > 2*n {
			group = append(group, difflib.OpCode{Tag: 'e', I1: i1, I2: min(c.I2, i1+n), J1: j1, J2: min(c.J2, j1+n)})
			groups = append(groups, group)
			group = nil
			i1, j1 = max(i1, c.I2-n), max(j1, c.J2-n)
		}
		group = append(group, difflib.OpCode{Tag: c.Tag, I1: i1, I2: c.I2, J1: j1, J2: c.J2})
	}
	if len(group) > 0 && (len(group) != 1 || group[0].Tag != 'e') {
		groups = append(groups, group)
	}
	return groups
}
