package tui

import (
	"errors"
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/view"
)

// The requests run as commands, off the UI goroutine (view.Session is safe there); their
// results come back as these messages and only Update touches the model.
type (
	fListMsg struct {
		at   view.Fetch
		page *view.Page
		err  error
	}
	fPageMsg struct {
		page  *fpage
		notes []string
		err   error
	}
	fVerdictMsg struct {
		f   *doc.Finding
		err error
	}
	fStatusMsg struct {
		text string
		err  error
	}
)

// loadList loads the list from its top.
func (m *forensicsModel) loadList() tea.Cmd { return m.fetchList("loading findings", m.list.First()) }

// loadMore loads the next page once the cursor is near the end of what is listed.
func (m *forensicsModel) loadMore() tea.Cmd {
	at, ok := m.list.Next(m.listCursor)
	if !ok {
		return nil
	}
	return m.fetchList("loading more findings", at)
}

func (m *forensicsModel) fetchList(label string, at view.Fetch) tea.Cmd {
	s, f := m.s, m.filter
	return m.begin(label, func() tea.Msg {
		page, err := s.List(f, at)
		return fListMsg{at: at, page: page, err: err}
	})
}

func (m *forensicsModel) loadFinding(id int64) tea.Cmd {
	s := m.s
	return m.begin(fmt.Sprintf("opening finding %d", id), func() tea.Msg {
		f, err := s.Finding(id)
		if err != nil {
			return fPageMsg{err: fmt.Errorf("loading finding %d: %w", id, err)}
		}
		return fPageMsg{page: findingPage(f)}
	})
}

func (m *forensicsModel) pivot(dataset string, row view.Row) tea.Cmd {
	s, node := m.s, row.Node
	return m.begin("collecting all activity of "+string(node), func() tea.Msg {
		res, err := s.Pivot(dataset, node)
		if err != nil {
			return fPageMsg{err: fmt.Errorf("pivot: %w", err)}
		}
		if res.Graph == nil {
			res.Graph = &graph.Graph{}
		}
		return fPageMsg{page: pivotPage(dataset, res), notes: res.Notes}
	})
}

func (m *forensicsModel) drill(dataset string, row view.Row) tea.Cmd {
	s, e, title := m.s, row.Edge, "events of "+row.Text
	return m.begin("loading events", func() tea.Msg {
		recs, notes, err := s.Drill(dataset, e)
		if err != nil {
			return fPageMsg{err: fmt.Errorf("drill-down: %w", err)}
		}
		return fPageMsg{page: recordsPage(title, dataset, recs), notes: notes}
	})
}

// evidence opens the records a line rests on: those in the finding's timeline at once, the rest
// loaded from the dataset.
func (m *forensicsModel) evidence(p *fpage, line *view.Line) tea.Cmd {
	f := m.findingOf(p)
	if f == nil {
		return nil
	}
	found, missing := view.Evidence(f, line.Evidence)
	title := "evidence of: " + line.Text
	if len(missing) == 0 {
		m.onPage(fPageMsg{page: recordsPage(title, p.dataset, found)})
		return nil
	}
	s, dataset := m.s, p.dataset
	return m.begin("loading evidence", func() tea.Msg {
		more, notes, err := s.Records(dataset, missing)
		if err != nil {
			return fPageMsg{err: fmt.Errorf("loading evidence: %w", err)}
		}
		return fPageMsg{page: recordsPage(title, dataset, append(append([]forensics.Record(nil), found...), more...)),
			notes: notes}
	})
}

func (m *forensicsModel) setVerdict(id int64, v doc.Verdict) tea.Cmd {
	s := m.s
	return m.begin("saving the verdict", func() tea.Msg {
		f, err := s.SetVerdict(id, v)
		return fVerdictMsg{f: f, err: err}
	})
}

func (m *forensicsModel) exportFinding(id int64, format, path string) tea.Cmd {
	s, write := m.s, m.opts.Export
	return m.begin("rendering the report", func() tea.Msg {
		data, err := s.Export(id, format)
		if err != nil {
			return fStatusMsg{err: fmt.Errorf("export: %w", err)}
		}
		if len(data) == 0 {
			return fStatusMsg{err: errors.New("export: the daemon returned no report")}
		}
		if err := write(path, data); err != nil {
			return fStatusMsg{err: fmt.Errorf("export: %w", err)}
		}
		return fStatusMsg{text: fmt.Sprintf("wrote %s report of finding %d to %s (%d bytes)", format, id, path, len(data))}
	})
}

func (m *forensicsModel) exportDatasetCmd(dataset, format, path string) tea.Cmd {
	s, write := m.s, m.opts.Export
	return m.begin("verifying the dataset and rendering its report", func() tea.Msg {
		data, notes, err := s.ExportDataset(dataset, format)
		if err != nil {
			return fStatusMsg{err: fmt.Errorf("export: %w", err)}
		}
		if len(data) == 0 {
			return fStatusMsg{err: errors.New("export: the daemon returned no report")}
		}
		if err := write(path, data); err != nil {
			return fStatusMsg{err: fmt.Errorf("export: %w", err)}
		}
		text := fmt.Sprintf("wrote %s report of dataset %s to %s (%d bytes)", format, dataset, path, len(data))
		if len(notes) > 0 {
			text += "; note: " + strings.Join(notes, "; ")
		}
		return fStatusMsg{text: text}
	})
}
