package forensics

import (
	"cmp"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/charmbracelet/x/term"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/store"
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
		Short: "List findings, newest first, or grouped by rule and program",
		Args:  cobra.NoArgs,
		RunE:  runFindingsLs,
	}
	fl := ls.Flags()
	fl.String(flagSince, "", "Only findings from this time on: RFC 3339, YYYY-MM-DD, or a span ago (24h, 7d)")
	fl.String(flagSeverity, "", "Only findings of at least this severity: low, medium, high, critical")
	fl.String(flagDataset, "", "Only findings of this dataset (its name or id)")
	fl.String(flagSource, "", "Only findings raised by: rule, model")
	fl.String(flagVerdict, "", "Only findings marked: unmarked, benign, malicious, ignore-exe")
	fl.Int(flagLimit, defaultListLimit, "How many to list")
	fl.Bool(flagAll, false, "List everything the filters select")
	fl.Int64(flagBefore, 0, "Continue below this finding id (the last one of an earlier list)")
	fl.Bool(flagGroup, false, "One row per rule and program, with the finding ids for verdict")
	ls.MarkFlagsMutuallyExclusive(flagLimit, flagAll)
	ls.MarkFlagsMutuallyExclusive(flagBefore, flagGroup)
	c.AddCommand(ls)
	return c
}

func newVerdictCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "verdict FINDING[,FINDING|START..END] benign|malicious|ignore-exe|unmarked",
		Short: "Mark findings (single id, start..end range, or comma-separated ids) benign, malicious, or ignore-exe",
		Long: "Mark findings, or clear the mark (unmarked).\n\n" +
			"benign: when the same rule or model finds the same program doing the same again, and nothing more,\n" +
			"it is counted on this finding instead of raised.\n" +
			"malicious: your assessment; it changes nothing that is raised.\n" +
			"ignore-exe: nothing more is raised about this program (by inode).\n\n" +
			"Each counts within the finding's dataset, until the mark is cleared.",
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
	case verdictUnmarked:
		return doc.VerdictNone, nil
	}
	return "", fmt.Errorf("unknown verdict %q (benign, malicious, ignore-exe, unmarked)", s)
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

const (
	flagSource  = "source"
	flagVerdict = "verdict"
	flagLimit   = "limit"
	flagAll     = "all"
	flagBefore  = "before"
	flagGroup   = "group"

	defaultListLimit = 100
	// listPage bounds one request: a longer list takes several.
	listPage = 1000
	// allGroups is the most groups the daemon answers with.
	allGroups = 100_000
)

func runFindingsLs(cmd *cobra.Command, _ []string) error {
	req, limit, err := findingsQuery(cmd)
	if err != nil {
		return err
	}
	s, err := openSession()
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	out := cmd.OutOrStdout()
	if req.Grouped {
		return listGroups(cmd, s, req)
	}
	fs, last, err := listFindings(cmd, s, req, limit)
	if err != nil {
		return err
	}
	if len(fs) == 0 {
		fmt.Fprintln(out, "no findings")
		return nil
	}
	if err := renderFindingsTable(out, fs, useColor(out)); err != nil {
		return err
	}
	if last.More {
		fmt.Fprintf(cmd.ErrOrStderr(), "%s. Older: --before %d. Everything: --all\n",
			view.FindingSummary(len(fs), last.Tally), fs[len(fs)-1].ID)
	}
	return nil
}

func listGroups(cmd *cobra.Command, s session, req *wire.Request) error {
	resp, err := doNoted(cmd, s, req)
	if err != nil {
		return err
	}
	if len(resp.Groups) == 0 {
		fmt.Fprintln(cmd.OutOrStdout(), "no findings")
		return nil
	}
	if err := renderGroupsTable(cmd.OutOrStdout(), resp.Groups); err != nil {
		return err
	}
	if resp.More {
		fmt.Fprintf(cmd.ErrOrStderr(), "%s. Everything: --all\n",
			view.GroupSummary(len(resp.Groups), resp.GroupTotal, resp.Tally))
	}
	return nil
}

// findingsQuery is the flags as the first request, and how many findings to list (0: all).
func findingsQuery(cmd *cobra.Command) (req *wire.Request, limit int, err error) {
	fl := cmd.Flags()
	req = &wire.Request{Op: wire.OpFindingsLs}
	req.Dataset, _ = fl.GetString(flagDataset)
	req.Grouped, _ = fl.GetBool(flagGroup)
	req.Before, _ = fl.GetInt64(flagBefore)
	if fl.Changed(flagBefore) && req.Before <= 0 {
		return nil, 0, fmt.Errorf("--before: bad finding id %d", req.Before)
	}
	if limit, _ = fl.GetInt(flagLimit); limit < 1 {
		return nil, 0, fmt.Errorf("--limit: want at least 1, got %d", limit)
	}
	if all, _ := fl.GetBool(flagAll); all {
		limit = 0
	}
	if err := findingsFilters(fl, req); err != nil {
		return nil, 0, err
	}
	if req.Grouped {
		req.Limit = cmp.Or(limit, allGroups)
	}
	return req, limit, nil
}

func findingsFilters(fl *pflag.FlagSet, req *wire.Request) (err error) {
	if v, _ := fl.GetString(flagSince); v != "" {
		var since time.Time
		if since, err = parseSince(v); err != nil {
			return fmt.Errorf("--since: %w", err)
		}
		req.Since = since.UTC()
	}
	if v, _ := fl.GetString(flagSeverity); v != "" {
		if req.Severity, err = parseSeverity(v); err != nil {
			return err
		}
	}
	if v, _ := fl.GetString(flagSource); v != "" {
		if req.Source = doc.Source(v); req.Source != doc.SourceRule && req.Source != doc.SourceModel {
			return fmt.Errorf("unknown source %q (rule, model)", v)
		}
	}
	if v, _ := fl.GetString(flagVerdict); v != "" {
		verdict := doc.VerdictNone
		if v != verdictUnmarked {
			if verdict, err = parseVerdict(v); err != nil {
				return fmt.Errorf("unknown verdict %q (unmarked, benign, malicious, ignore-exe)", v)
			}
		}
		req.VerdictFilter = &verdict
	}
	return nil
}

// listFindings pages through what req selects until limit findings (0: all), and returns the last
// answer: its More says some were left out.
func listFindings(cmd *cobra.Command, s session, req *wire.Request, limit int) ([]*doc.Finding, *wire.Response, error) {
	var out []*doc.Finding
	seen := map[int64]bool{}
	for {
		page := *req
		page.Limit = listPage
		if limit > 0 {
			page.Limit = min(listPage, limit-len(out))
		}
		resp, err := doNoted(cmd, s, &page)
		if err != nil {
			return nil, nil, err
		}
		n := len(out)
		for _, f := range resp.Findings {
			if f != nil && !seen[f.ID] {
				seen[f.ID] = true
				out = append(out, f)
			}
		}
		if !resp.More || len(out) == n || len(out) == limit {
			return out, resp, nil
		}
		req.Before = out[len(out)-1].ID
	}
}

func useColor(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(f.Fd())
}

const verdictUnmarked = "unmarked"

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
		plain, code = verdictUnmarked, ansiYellow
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
			clean(string(f.Severity)), clean(strings.Join(srcs, ",")), view.ListRowOf(f).Score, r.styled, pad, clean(cutTitle(view.FindingTitle(f))))
	}
	return tw.Flush()
}

// renderGroupsTable puts the ids last, uncut: they are what verdict takes.
func renderGroupsTable(w io.Writer, groups []store.FindingGroup) error {
	tw := tabwriter.NewWriter(w, 0, 8, 2, ' ', 0)
	fmt.Fprintln(tw, "FINDINGS\tUNMARKED\tSEVERITY\tSCORE\tLAST\tRULE\tDEV:INO\tNEWEST\tIDS")
	for i := range groups {
		g := &groups[i]
		if g.Newest == nil {
			continue
		}
		r, exe := view.GroupRowOf(g), "-"
		if !g.Key.Exe.IsZero() {
			exe = g.Key.Exe.String()
		}
		fmt.Fprintf(tw, "%d\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", len(g.IDs), g.Unmarked, clean(r.Severity), r.Score, r.Time,
			clean(g.Key.Detector), exe, clean(cutTitle(view.FindingTitle(g.Newest))), idList(g.IDs))
	}
	return tw.Flush()
}

// idList writes ascending ids as parseFindingIDs reads them: "211..214,216". Only consecutive ids
// make a range, so it names no other finding.
func idList(ids []int64) string {
	var parts []string
	for i := 0; i < len(ids); {
		j := i
		for j+1 < len(ids) && ids[j+1] == ids[j]+1 {
			j++
		}
		part := strconv.FormatInt(ids[i], 10)
		if j > i {
			part += ".." + strconv.FormatInt(ids[j], 10)
		}
		parts = append(parts, part)
		i = j + 1
	}
	return strings.Join(parts, ",")
}

// cutTitle cuts a title to fit a table row.
func cutTitle(text string) string {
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
		if _, err := doNoted(cmd, s, &wire.Request{Op: wire.OpVerdict, Finding: id, Verdict: v}); err != nil {
			return err
		}
		fmt.Fprintf(cmd.OutOrStdout(), "finding %d marked %s\n", id, args[1])
	}
	return nil
}
