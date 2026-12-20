package analyze

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"

	_ "github.com/mattn/go-sqlite3"

	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/store"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

func datasetReport(t *testing.T, s *Service, req *wire.Request) (*doc.DatasetReport, *wire.Response) {
	t.Helper()
	req.Op, req.Format = wire.OpReport, "json"
	resp := handle(t, s, req)
	var r doc.DatasetReport
	if err := json.Unmarshal(resp.Report, &r); err != nil {
		t.Fatal(err)
	}
	return &r, resp
}

func rawExec(t *testing.T, path, q string) {
	t.Helper()
	db, err := sql.Open("sqlite3", "file:"+path+"?_busy_timeout=10000")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	res, err := db.ExecContext(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		t.Fatalf("raw edit %q touched no row", q)
	}
}

func TestService_ReportDataset(t *testing.T) {
	f := newFixture(t)
	stored := oneFinding(t, f)
	s := NewService(f.st)

	r, _ := datasetReport(t, s, &wire.Request{Dataset: f.ds})
	if r.Dataset.ID != f.ds || r.Dataset.Name != "t" || r.Dataset.Open != f.seg || r.Dataset.Phase != "detection" {
		t.Fatalf("dataset %+v", r.Dataset)
	}
	if len(r.Segments) != 2 || !r.Segments[0].Sealed || r.Segments[0].Phase != "baseline" ||
		r.Segments[1].Sealed || r.Segments[1].ID != f.seg {
		t.Fatalf("segments %+v", r.Segments)
	}
	if !r.Integrity.Verified || r.Integrity.Problem != "" {
		t.Fatalf("integrity %+v, want verified", r.Integrity)
	}
	if want := []doc.FindingSummary{doc.Summarize(stored)}; !reflect.DeepEqual(r.Findings, want) {
		t.Fatalf("findings\n%+v\nwant\n%+v", r.Findings, want)
	}
	for _, format := range []string{"html", "csv", "yaml"} {
		if resp := handle(t, s, &wire.Request{Op: wire.OpReport, Dataset: f.ds, Format: format}); len(resp.Report) == 0 {
			t.Errorf("%s report empty", format)
		}
	}

	// The baseline row is in the sealed segment: editing it must show, not fail the report.
	rawExec(t, f.path, `UPDATE records SET bytes = 1 WHERE id = (SELECT MIN(id) FROM records)`)
	r, _ = datasetReport(t, s, &wire.Request{Dataset: f.ds})
	if r.Integrity.Verified || !strings.Contains(r.Integrity.Problem, "integrity check failed") {
		t.Fatalf("integrity after a row edit %+v, want a failure", r.Integrity)
	}

	_, err := s.Handle(context.Background(), &wire.Request{Op: wire.OpReport, Dataset: "nope", Format: "json"})
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown dataset: %v, want ErrNotFound", err)
	}
}

func saveCopies(t *testing.T, f *fixture, base *doc.Finding, n int, title string) {
	t.Helper()
	for i := range n {
		c := *base
		c.ID, c.Title = 0, title
		c.Episode.ID = "ep-" + strconv.Itoa(i)
		if _, err := f.st.SaveFinding(context.Background(), &c); err != nil {
			t.Fatal(err)
		}
	}
}

func TestService_ReportDatasetLimit(t *testing.T) {
	f := newFixture(t)
	saveCopies(t, f, oneFinding(t, f), 4, "copy")
	s := NewService(f.st)
	r, _ := datasetReport(t, s, &wire.Request{Dataset: f.ds, Limit: 2})
	if len(r.Findings) != 2 || len(r.Notes) == 0 || !strings.Contains(r.Notes[0], "truncated") {
		t.Fatalf("%d findings, notes %q: want 2 with a note in the report", len(r.Findings), r.Notes)
	}
}

func TestService_ReportDatasetFitsFrame(t *testing.T) {
	f := newFixture(t)
	saveCopies(t, f, oneFinding(t, f), 40, strings.Repeat("x", 4000))
	s := NewService(f.st)
	s.budget = 64 << 10
	for _, format := range []string{"json", "html", "csv", "yaml"} {
		resp := handle(t, s, &wire.Request{Op: wire.OpReport, Dataset: f.ds, Format: format})
		if n := encodedLen(t, resp); n > s.budget {
			t.Fatalf("%s: response %d bytes, budget %d", format, n, s.budget)
		}
		if len(resp.Notes) == 0 {
			t.Errorf("%s: no truncation note on the response", format)
		}
		if !strings.Contains(string(resp.Report), "to fit one response frame") {
			t.Errorf("%s: the report does not say it was cut", format)
		}
	}
	r, _ := datasetReport(t, s, &wire.Request{Dataset: f.ds})
	if len(r.Findings) == 0 || len(r.Findings) >= 41 {
		t.Fatalf("%d findings, want a cut list", len(r.Findings))
	}
}
