package report

import (
	"bytes"
	"encoding/csv"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
)

// Both tables share one file: a row whose first cell is "table" is the header of the rows after
// it, and each data row's first cell names its table.
const (
	colTable   = "table"
	colOutcome = "outcome"
	colFinding = "finding"
)

func csvHeader(cols ...string) []string { return append([]string{colTable}, cols...) }

var (
	csvEventHeader = csvHeader("id", "kind", "op", "wall", "wall_utc", "ktime",
		"boot_id", "pid", "start_time", "parent_boot_id", "parent_pid", "parent_start_time",
		"uid", "exe_dev", "exe_ino", "exe_path", "comm", "file_dev", "file_ino", "path", "dest",
		"resource", "endpoint", "proto", "domain", "bytes", colOutcome, "hook", "reason", "count")
	csvEdgeHeader = csvHeader("src", "dst", "type", colOutcome, "hook", "reason",
		"first_ts", "last_ts", "count", "bytes", "bytes_known", "events")
	csvModelHeader   = csvHeader("name", "hash", "threshold", "kind", "raw", "percentile", "unscored")
	csvFeatureHeader = csvHeader("name", "group", "raw", "value")
)

func renderCSV(f *doc.Finding) ([]byte, error) {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	write := func(row []string) {
		for i, c := range row {
			row[i] = csvCell(c)
		}
		_ = w.Write(row) // a bytes.Buffer write can't fail; w.Error() below reports csv errors
	}
	write(append([]string(nil), csvEventHeader...))
	for i := range f.Timeline {
		write(csvEventRow(&f.Timeline[i].Record))
	}
	write(append([]string(nil), csvEdgeHeader...))
	for _, e := range f.Graph.Edges {
		write(csvEdgeRow(e))
	}
	if f.Model != nil {
		write(append([]string(nil), csvModelHeader...))
		for _, row := range csvModelRows(f.Model) {
			write(row)
		}
	}
	if f.Features != nil {
		write(append([]string(nil), csvFeatureHeader...))
		for _, v := range f.Features.Values {
			write([]string{"feature", v.Name, v.Group, strconv.FormatFloat(v.Raw, 'g', -1, 64),
				strconv.FormatFloat(float64(v.Value), 'g', -1, 32)})
		}
	}
	w.Flush()
	return b.Bytes(), w.Error()
}

// csvModelRows is one row per model kind, one without a kind when the episode has no scores.
func csvModelRows(m *doc.ModelScore) [][]string {
	num := func(x float64) string { return strconv.FormatFloat(x, 'g', -1, 64) }
	row := func(cells ...string) []string {
		return append([]string{"model", m.Name, m.Hash, num(m.Threshold)}, append(cells, m.Unscored)...)
	}
	if len(m.Scores) == 0 {
		return [][]string{row("", "", "")}
	}
	var out [][]string
	for _, k := range m.Scores {
		out = append(out, row(k.Kind, num(k.Raw), num(k.Percentile)))
	}
	return out
}

// csvCell neutralizes formula injection: a spreadsheet runs a cell starting with = + - @ (or a
// tab / CR before one) as a formula. Such cells get a leading quote, as do cells already starting
// with one, so stripping a single leading quote always restores the value. Invalid UTF-8 becomes
// U+FFFD per byte, as encoding/json writes it, so csv and json state the same name.
func csvCell(c string) string {
	if !utf8.ValidString(c) {
		var b strings.Builder
		for i := 0; i < len(c); {
			r, n := utf8.DecodeRuneInString(c[i:])
			b.WriteRune(r)
			i += n
		}
		c = b.String()
	}
	if c != "" && strings.ContainsRune("=+-@\t\r'", rune(c[0])) {
		return "'" + c
	}
	return c
}

func csvEventRow(r *forensics.Record) []string {
	i := func(v int64) string { return strconv.FormatInt(v, 10) }
	u := func(v uint64) string { return strconv.FormatUint(v, 10) }
	return []string{"event", i(r.ID), r.Kind.String(), r.Op, i(r.Wall), wallUTC(r.Wall), u(r.KTime),
		r.Proc.BootID, u(uint64(r.Proc.PID)), u(r.Proc.StartTime),
		r.Parent.BootID, u(uint64(r.Parent.PID)), u(r.Parent.StartTime),
		u(uint64(r.UID)), u(r.Exe.Dev), u(r.Exe.Ino), r.ExePath, r.Comm,
		u(r.File.Dev), u(r.File.Ino), r.Path, r.Dest, r.Resource,
		r.Endpoint, u(uint64(r.Proto)), r.Domain, i(r.Bytes), r.Outcome.String(), r.Hook, r.Reason,
		u(uint64(r.Count))}
}

func csvEdgeRow(e *graph.Edge) []string {
	ev := make([]string, len(e.Events))
	for i, id := range e.Events {
		ev[i] = strconv.FormatInt(id, 10)
	}
	return []string{"edge", string(e.Src), string(e.Dst), string(e.Type), e.Outcome.String(),
		e.Hook, e.Reason, strconv.FormatInt(e.FirstTS, 10), strconv.FormatInt(e.LastTS, 10),
		strconv.FormatUint(e.Count, 10), strconv.FormatInt(e.Bytes, 10),
		strconv.FormatBool(e.BytesKnown), strings.Join(ev, " ")}
}
