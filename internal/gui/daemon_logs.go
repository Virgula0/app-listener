//go:build gui

package gui

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/journal"
	"github.com/Virgula0/app-listener/internal/systemd"
)

// followJournal and vacuumJournal are test seams.
var (
	followJournal = journal.Follow
	vacuumJournal = journal.Vacuum
)

const logsHint = "Select a line to see it whole."

var logColumns = []column{{"Time", 170}, {"Level", 90}, {"Message", 1100}}

// logsView is the Daemon page's Logs tab: the unit's journal, filtered, with copy, export and
// clear. Every method runs on the UI goroutine.
type logsView struct {
	s       *shell
	root    fyne.CanvasObject
	search  *widget.Entry
	blocked *handCheck
	pause   *handButton
	clear   *handButton
	table   *dataTable
	info    *widget.Label
	status  *widget.Label
	note    *widget.Label
	copyOne *handButton

	all    []journal.Entry
	rows   []journal.Entry
	filter journal.Filter
	paused bool
	// sel is the selected row (-1 = none): new lines don't scroll the table away from it.
	sel     int
	started bool
	cancel  context.CancelFunc
	// gen numbers the tails: a batch from a canceled one is dropped.
	gen int
}

func newLogsView(s *shell) *logsView {
	l := &logsView{s: s, sel: -1}
	l.table = newDataTable(logColumns, func() int { return len(l.rows) },
		func(row, col int) cell { return logCell(&l.rows[row], col) }, l.onSelect)
	l.search = newSearchEntry("Filter logs", func(t string) { l.filter.Text = t; l.render(true) })
	l.blocked = newCheck("Blocked only", func(on bool) { l.filter.BlockedOnly = on; l.render(true) })
	l.pause = newButton("Pause", icon("pause"), l.togglePause)
	copyAll := newButton("Copy", icon("copy"), func() { s.app.Clipboard().SetContent(l.text()) })
	export := newButton("Export", icon("export"), l.export)
	l.clear = newButton("Clear", icon("trash"), l.confirmClear)
	l.clear.Importance = widget.DangerImportance
	toolbar := container.NewBorder(nil, nil, nil,
		container.NewHBox(l.blocked, l.pause, copyAll, export, l.clear), l.search)

	l.status = mutedText("")
	l.note = warnText()
	l.info = selectable(logsHint)
	l.info.Wrapping = fyne.TextWrapWord
	l.copyOne = newButton("Copy line", icon("copy"), func() {
		if l.sel >= 0 && l.sel < len(l.rows) {
			s.app.Clipboard().SetContent(journal.Format(&l.rows[l.sel]))
		}
	})
	l.copyOne.Disable()
	bar := newPanel(container.NewBorder(nil, nil, nil, l.copyOne, l.info))
	bar.inset = 10
	top := container.NewVBox(container.NewPadded(toolbar), container.NewHBox(l.status), l.note)
	l.root = container.NewBorder(top, bar, nil, nil, l.table)
	l.renderClear()
	l.render(true)
	return l
}

func logCell(e *journal.Entry, col int) cell {
	switch col {
	case 0:
		return cell{text: e.Time.Format(time.DateTime)}
	case 1:
		c := cell{text: strings.ToUpper(e.Level.String())}
		switch {
		case e.Level <= log.ErrorLevel:
			c.importance = widget.DangerImportance
		case e.Level == log.WarnLevel:
			c.importance = widget.WarningImportance
		case e.Level >= log.DebugLevel:
			c.importance = widget.LowImportance
		}
		return c
	}
	if e.Blocked() {
		return cell{text: e.Text, importance: widget.DangerImportance, bold: true}
	}
	return cell{text: e.Text}
}

// show starts the tail the first time the tab is shown.
func (l *logsView) show() {
	if !l.started {
		l.started = true
		l.startTail()
	}
}

// logBatch carries a tail's entries to the UI goroutine in batches: the first read is up to
// maxLogLines lines at once.
type logBatch struct {
	mu      sync.Mutex
	pending []journal.Entry
	done    bool
	err     error
}

func (b *logBatch) add(e journal.Entry) {
	b.mu.Lock()
	b.pending = append(b.pending, e)
	b.mu.Unlock()
}

func (b *logBatch) end(err error) {
	b.mu.Lock()
	b.done, b.err = true, err
	b.mu.Unlock()
}

func (b *logBatch) take() (es []journal.Entry, done bool, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	es, b.pending = b.pending, nil
	return es, b.done, b.err
}

func (l *logsView) startTail() {
	ctx, cancel := context.WithCancel(context.Background())
	l.cancel = cancel
	l.gen++
	gen := l.gen
	l.status.SetText("Reading the journal…")
	b := &logBatch{}
	go func() { b.end(followJournal(ctx, journal.Options{Lines: maxLogLines, Follow: true}, b.add)) }()
	go func() {
		tick := time.NewTicker(200 * time.Millisecond)
		defer tick.Stop()
		for range tick.C {
			es, done, err := b.take()
			if len(es) > 0 || done {
				fyne.Do(func() {
					if gen != l.gen {
						return
					}
					l.append(es)
					if done {
						l.ended(err)
					}
				})
			}
			if done {
				return
			}
		}
	}()
}

// stop ends the tail (window close, clear).
func (l *logsView) stop() {
	if l.cancel != nil {
		l.cancel()
		l.cancel = nil
	}
	l.gen++
}

func (l *logsView) ended(err error) {
	if err != nil {
		setWarn(l.note, "The journal can't be read: "+err.Error())
	} else {
		setWarn(l.note, "journalctl stopped following the journal: reopen the window to resume.")
	}
	l.render(false)
}

// append adds entries, keeping the newest maxLogLines.
func (l *logsView) append(es []journal.Entry) {
	l.all = append(l.all, es...)
	if over := len(l.all) - maxLogLines; over > 0 {
		l.all = append([]journal.Entry(nil), l.all[over:]...)
	}
	if !l.paused {
		l.render(false)
	} else {
		l.renderStatus()
	}
}

// render re-filters the rows; force drops the selection (the filter changed).
func (l *logsView) render(force bool) {
	var keep *journal.Entry
	if !force && l.sel >= 0 && l.sel < len(l.rows) {
		e := l.rows[l.sel]
		keep = &e
	}
	l.rows = l.rows[:0]
	l.sel = -1
	for i := range l.all {
		if l.filter.Match(&l.all[i]) {
			if keep != nil && l.all[i] == *keep {
				l.sel = len(l.rows)
			}
			l.rows = append(l.rows, l.all[i])
		}
	}
	l.table.selected = l.sel
	if l.sel < 0 {
		l.info.SetText(logsHint)
		l.copyOne.Disable()
		l.table.Refresh()
		l.table.ScrollToBottom()
	} else {
		l.table.Refresh()
	}
	l.renderStatus()
}

func (l *logsView) renderStatus() {
	switch {
	case len(l.all) == 0 && l.started:
		l.status.SetText("No lines from " + systemd.DaemonServiceName + " in the journal.")
	case len(l.all) == 0:
		l.status.SetText("")
	case l.paused:
		l.status.SetText(fmt.Sprintf("Paused: %d of %d lines shown, new lines are kept.", len(l.rows), len(l.all)))
	default:
		l.status.SetText(fmt.Sprintf("%d of %d lines shown (the newest %d are kept).", len(l.rows), len(l.all),
			maxLogLines))
	}
}

func (l *logsView) onSelect(row int) {
	if row < 0 || row >= len(l.rows) {
		return
	}
	l.sel = row
	l.info.SetText(journal.Format(&l.rows[row]))
	l.copyOne.Enable()
}

func (l *logsView) togglePause() {
	l.paused = !l.paused
	if l.paused {
		l.pause.SetText("Resume")
		l.pause.SetIcon(icon("play"))
		l.renderStatus()
		return
	}
	l.pause.SetText("Pause")
	l.pause.SetIcon(icon("pause"))
	l.render(false)
}

// text is the shown rows, one journal.Format line each.
func (l *logsView) text() string {
	var b strings.Builder
	for i := range l.rows {
		b.WriteString(journal.Format(&l.rows[i]))
		b.WriteByte('\n')
	}
	return b.String()
}

func (l *logsView) export() {
	headers, rows := l.table.texts()
	text := l.text()
	l.s.exportRows("Export logs", "daemon-logs", append([]string{formatText}, exportFormats...), len(rows),
		func(format string) ([]byte, error) {
			if format == formatText {
				return []byte(text), nil
			}
			return encodeTable(format, headers, rows)
		})
}

const clearNeedsRoot = "Clear needs root: restart the window with sudo."

// renderClear allows Clear only as root: journalctl's vacuum needs it.
func (l *logsView) renderClear() {
	if daemonEUID() != 0 {
		l.clear.Disable()
		setWarn(l.note, clearNeedsRoot)
		return
	}
	if l.note.Text == clearNeedsRoot {
		setWarn(l.note, "")
	}
	l.clear.Enable()
}

const clearLogsWarning = "journald can't delete one service's lines, so this deletes the whole journal of " +
	"this host: every service's logs, including the daemon's records of what it denied. It can't be undone."

func (l *logsView) confirmClear() {
	showConfirm("Delete the whole system journal?", clearLogsWarning, func(ok bool) {
		if ok {
			l.clearJournal()
		}
	}, l.s.win)
}

// clearJournal vacuums the journal, then follows it again from empty: a follower would stay on the
// rotated files.
func (l *logsView) clearJournal() {
	l.stop()
	l.clear.Disable()
	var report string
	var err error
	l.s.background(func() { report, err = vacuumJournal() }, func() {
		l.all, l.rows, l.sel = nil, nil, -1
		setWarn(l.note, "")
		l.renderClear()
		l.render(true)
		if l.started {
			l.startTail()
		}
		if err != nil {
			showErrorDialog(fmt.Errorf("clearing the journal: %w", err), l.s.win)
			return
		}
		showInformation("Journal cleared", orDefault(report, "The journal was rotated and vacuumed."), l.s.win)
	})
}
