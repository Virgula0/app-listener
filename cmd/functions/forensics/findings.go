package forensics

import (
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/charmbracelet/x/term"
	"github.com/spf13/cobra"

	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

func init() {
	register(newFindingsCmd)
	register(newVerdictCmd)
}

func newFindingsCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "findings",
		Short: "List the findings the daemon raised",
		Args:  cobra.NoArgs,
	}
	ls := &cobra.Command{
		Use:   "ls",
		Short: "List findings, newest first",
		Args:  cobra.NoArgs,
		RunE:  runFindingsLs,
	}
	ls.Flags().String(flagSince, "",
		"Only findings from this time on: RFC 3339, YYYY-MM-DD, or a span ago (24h, 7d)")
	ls.Flags().String(flagSeverity, "", "Only findings of at least this severity: low, medium, high, critical")
	c.AddCommand(ls)
	return c
}

func newVerdictCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "verdict FINDING[,FINDING|START..END] benign|malicious|ignore-exe",
		Short: "Mark findings (single id, start..end range, or comma-separated ids) benign, malicious, or ignore-exe",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 2 {
				return fmt.Errorf("accepts 2 arg(s), received %d", len(args))
			}
			if _, err := parseFindingIDs(args[0]); err != nil {
				return err
			}
			_, err := parseVerdict(args[1])
			return err
		},
		RunE: runVerdict,
	}
}

func parseVerdict(s string) (doc.Verdict, error) {
	switch v := doc.Verdict(s); v {
	case doc.VerdictBenign, doc.VerdictMalicious, doc.VerdictIgnoreExe:
		return v, nil
	}
	return "", fmt.Errorf("unknown verdict %q (benign, malicious, ignore-exe)", s)
}

const maxVerdictIDs = 10_000

// parseFindingIDs accepts a single id ("211"), an inclusive range ("211..218"), comma-separated
// ids ("211,213,214"), or a combination, returning unique ids in order.
func parseFindingIDs(s string) ([]int64, error) {
	if s == "" {
		return nil, fmt.Errorf("bad finding id %q: want a positive number, start..end range, or comma-separated list", s)
	}
	var out []int64
	seen := map[int64]bool{}
	for part := range strings.SplitSeq(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, fmt.Errorf("bad finding id list %q: empty entry", s)
		}
		ids, err := parseIDToken(part, maxVerdictIDs-len(out))
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	return out, nil
}

func parseIDToken(part string, remaining int) ([]int64, error) {
	startStr, endStr, isRange := strings.Cut(part, "..")
	if !isRange {
		if remaining < 1 {
			return nil, fmt.Errorf("too many finding ids (max %d)", maxVerdictIDs)
		}
		id, err := parseFindingID(part)
		if err != nil {
			return nil, err
		}
		return []int64{id}, nil
	}
	if strings.Contains(endStr, "..") {
		return nil, fmt.Errorf("bad finding range %q: want START..END", part)
	}
	start, err := parseFindingID(strings.TrimSpace(startStr))
	if err != nil {
		return nil, err
	}
	end, err := parseFindingID(strings.TrimSpace(endStr))
	if err != nil {
		return nil, err
	}
	if start > end {
		return nil, fmt.Errorf("bad finding range %q: start %d > end %d", part, start, end)
	}
	if end-start+1 > int64(remaining) {
		return nil, fmt.Errorf("too many finding ids in %q (max %d)", part, maxVerdictIDs)
	}
	out := make([]int64, 0, end-start+1)
	for id := start; id <= end; id++ {
		out = append(out, id)
	}
	return out, nil
}

func runFindingsLs(cmd *cobra.Command, _ []string) error {
	req := &wire.Request{Op: wire.OpFindingsLs}
	if v, _ := cmd.Flags().GetString(flagSince); v != "" {
		since, err := parseSince(v)
		if err != nil {
			return fmt.Errorf("--since: %w", err)
		}
		req.Since = since.UTC()
	}
	if v, _ := cmd.Flags().GetString(flagSeverity); v != "" {
		sev, err := parseSeverity(v)
		if err != nil {
			return err
		}
		req.Severity = sev
	}
	resp, err := exchange(cmd, req)
	if err != nil {
		return err
	}
	if len(resp.Findings) == 0 {
		fmt.Fprintln(cmd.OutOrStdout(), "no findings")
		return nil
	}
	return renderFindingsTable(cmd.OutOrStdout(), resp.Findings, useColor(cmd.OutOrStdout()))
}

func useColor(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(f.Fd())
}

const (
	ansiReset  = "\x1b[0m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
	ansiGrey   = "\x1b[90m"
)

func verdictDisplay(v doc.Verdict, colored bool) (plain, styled string) {
	var code string
	switch v {
	case doc.VerdictBenign:
		plain, code = string(v), ansiGreen
	case doc.VerdictMalicious:
		plain, code = string(v), ansiRed
	case doc.VerdictIgnoreExe:
		plain, code = string(v), ansiGrey
	case doc.VerdictNone:
		plain, code = "unmarked", ansiYellow
	default:
		plain = clean(string(v))
	}
	if !colored || code == "" {
		return plain, plain
	}
	return plain, code + plain + ansiReset
}

func renderFindingsTable(w io.Writer, findings []*doc.Finding, colored bool) error {
	const colGap = 2
	type row struct {
		f      *doc.Finding
		plain  string
		styled string
	}
	verdictW := len("VERDICT")
	rows := make([]row, 0, len(findings))
	for _, f := range findings {
		if f == nil {
			continue
		}
		plain, styled := verdictDisplay(f.Verdict, colored)
		verdictW = max(verdictW, utf8.RuneCountInString(plain))
		rows = append(rows, row{f: f, plain: plain, styled: styled})
	}
	tw := tabwriter.NewWriter(w, 0, 8, colGap, ' ', 0)
	// Place VERDICT before TITLE (last column, un-tabbed after VERDICT) so long titles never push
	// VERDICT off-screen and ANSI color codes never skew tabwriter alignment.
	fmt.Fprintf(tw, "ID\tTIME\tSEVERITY\tSOURCE\tSCORE\tVERDICT%sTITLE\n",
		strings.Repeat(" ", verdictW-len("VERDICT")+colGap))
	for _, r := range rows {
		f := r.f
		srcs := make([]string, len(f.Sources))
		for i, s := range f.Sources {
			srcs[i] = string(s)
		}
		pad := strings.Repeat(" ", verdictW-utf8.RuneCountInString(r.plain)+colGap)
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s%s%s\n", f.ID, time.Unix(0, f.Episode.Start).Local().Format(time.DateTime),
			clean(string(f.Severity)), clean(strings.Join(srcs, ",")), view.ListRowOf(f).Score, r.styled, pad, clean(findingTitle(f)))
	}
	return tw.Flush()
}

// findingTitle is view.FindingTitle, cut to fit a table row.
func findingTitle(f *doc.Finding) string {
	text := view.FindingTitle(f)
	if r := []rune(text); len(r) > maxTitleRunes {
		text = string(r[:maxTitleRunes-1]) + "…"
	}
	return text
}

const maxTitleRunes = 96

// parseSince takes an RFC 3339 time, a local date, or a span back from now.
func parseSince(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if t, err := time.ParseInLocation(time.DateOnly, s, time.Local); err == nil {
		return t, nil
	}
	d, err := parseSpan(s)
	if err != nil {
		return time.Time{}, fmt.Errorf("bad time %q: want RFC 3339, YYYY-MM-DD, or a span ago (24h, 7d)", s)
	}
	return sys.now().Add(-d), nil
}

func parseSeverity(s string) (doc.Severity, error) {
	switch v := doc.Severity(s); v {
	case doc.SeverityLow, doc.SeverityMedium, doc.SeverityHigh, doc.SeverityCritical:
		return v, nil
	}
	return "", fmt.Errorf("unknown severity %q (low, medium, high, critical)", s)
}

func runVerdict(cmd *cobra.Command, args []string) error {
	ids, err := parseFindingIDs(args[0])
	if err != nil {
		return err
	}
	v, err := parseVerdict(args[1])
	if err != nil {
		return err
	}
	s, err := openSession()
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	for _, id := range ids {
		resp, err := s.Do(&wire.Request{Op: wire.OpVerdict, Finding: id, Verdict: v})
		if err != nil {
			return err
		}
		for _, n := range resp.Notes {
			fmt.Fprintf(cmd.ErrOrStderr(), "note: %s\n", clean(n))
		}
		fmt.Fprintf(cmd.OutOrStdout(), "finding %d marked %s\n", id, v)
	}
	return nil
}
