//go:build gui

package gui

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/theme"
	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/journal"
)

// daemonTestPage opens the Daemon page of a fresh window, as root, with no journal to read.
func daemonTestPage(t *testing.T, w fyne.Window, a fyne.App) *daemonPage {
	t.Helper()
	daemonEUID = func() int { return 0 }
	prevFollow := followJournal
	followJournal = func(ctx context.Context, _ journal.Options, _ func(journal.Entry)) error {
		<-ctx.Done()
		return nil
	}
	t.Cleanup(func() { daemonEUID, followJournal = os.Geteuid, prevFollow })
	s := newShell(a, w, &Options{Version: "dev"})
	s.syncBackground = true
	w.SetContent(s.view())
	s.show(pageDaemon)
	t.Cleanup(func() { s.daemon.logs.stop() })
	return s.daemon
}

func newTestWindow(t *testing.T) (fyne.App, fyne.Window) {
	t.Helper()
	a := test.NewApp()
	t.Cleanup(a.Quit)
	a.Settings().SetTheme(&appTheme{variant: theme.VariantDark})
	return a, a.NewWindow("app-listener")
}

func TestDaemonPageGates(t *testing.T) {
	a, w := newTestWindow(t)
	d := daemonTestPage(t, w, a)
	cases := []struct {
		st              daemonState
		note            string
		startOn, stopOn bool
	}{
		{daemonState{}, "No daemon unit", false, false},
		{daemonState{installed: true, active: "inactive", proc: true}, outsideSystemdNote, false, false},
		{daemonState{installed: true, active: "deactivating"}, "wait for it", false, false},
		{daemonState{installed: true, active: "inactive"}, "", true, false},
		{daemonState{installed: true, active: "failed"}, "", true, false},
		{daemonState{installed: true, active: unitActive, proc: true}, "", false, true},
	}
	for _, c := range cases {
		d.state, d.loaded = c.st, true
		d.render()
		if (c.note == "") != (d.note.Text == "") || !strings.Contains(d.note.Text, c.note) {
			t.Errorf("%+v: note %q, want %q", c.st, d.note.Text, c.note)
		}
		if d.startBtn.Disabled() == c.startOn || d.stopBtn.Disabled() == c.stopOn {
			t.Errorf("%+v: start disabled=%v stop disabled=%v", c.st, d.startBtn.Disabled(), d.stopBtn.Disabled())
		}
	}
	daemonEUID = func() int { return 1000 }
	d.render()
	if !strings.Contains(d.note.Text, "needs root") || !d.stopBtn.Disabled() {
		t.Errorf("non-root: note %q, stop disabled=%v", d.note.Text, d.stopBtn.Disabled())
	}
}

func logEntries() []journal.Entry {
	at := time.Date(2026, 12, 18, 9, 0, 0, 0, time.Local)
	return []journal.Entry{
		{Time: at, Level: log.InfoLevel, Text: "daemon started"},
		{Time: at, Level: log.WarnLevel, Text: "DAEMON DENIED  op=OPEN  comm=cat  path=/home/a/.ssh/id"},
		{Time: at, Level: log.InfoLevel, Text: "DAEMON ALLOWED  op=OPEN  comm=ssh"},
		{Time: at, Level: log.WarnLevel, Text: "DAEMON DENIED-REPEAT  op=PTRACE  comm=gdb"},
	}
}

func TestDaemonLogsFilter(t *testing.T) {
	a, w := newTestWindow(t)
	d := daemonTestPage(t, w, a)
	d.tabs.SelectIndex(1)
	l := d.logs
	if !l.started {
		t.Fatal("showing the Logs tab didn't start the tail")
	}
	l.append(logEntries())
	if len(l.rows) != 4 {
		t.Fatalf("unfiltered: %d rows", len(l.rows))
	}
	l.blocked.SetChecked(true)
	if len(l.rows) != 2 {
		t.Errorf("blocked only: %d rows, want 2", len(l.rows))
	}
	l.search.SetText("gdb")
	if len(l.rows) != 1 || !strings.Contains(l.rows[0].Text, "gdb") {
		t.Errorf("blocked + gdb: %+v", l.rows)
	}
	if got := l.text(); got != journal.Format(&l.rows[0])+"\n" {
		t.Errorf("copied text %q", got)
	}
	l.blocked.SetChecked(false)
	l.search.SetText("")

	l.onSelect(1)
	l.togglePause()
	l.append(logEntries()[:1])
	if len(l.rows) != 4 || len(l.all) != 5 {
		t.Errorf("paused: %d rows of %d lines, want 4 of 5", len(l.rows), len(l.all))
	}
	l.togglePause()
	if len(l.rows) != 5 || l.sel != 1 {
		t.Errorf("resumed: %d rows, selection %d (want 5, 1)", len(l.rows), l.sel)
	}
}

func TestDaemonLogsKeepNewest(t *testing.T) {
	a, w := newTestWindow(t)
	l := daemonTestPage(t, w, a).logs
	es := make([]journal.Entry, maxLogLines+10)
	for i := range es {
		es[i] = journal.Entry{Text: "line"}
	}
	es[len(es)-1].Text = "newest"
	l.append(es)
	if len(l.all) != maxLogLines || l.all[len(l.all)-1].Text != "newest" {
		t.Errorf("kept %d lines, last %q", len(l.all), l.all[len(l.all)-1].Text)
	}
}

func TestDaemonLogsClear(t *testing.T) {
	a, w := newTestWindow(t)
	l := daemonTestPage(t, w, a).logs
	l.show()
	l.append(logEntries())
	vacuums := 0
	prev := vacuumJournal
	vacuumJournal = func() (string, error) { vacuums++; return "freed 8.0M", nil }
	t.Cleanup(func() { vacuumJournal = prev })
	gen := l.gen

	l.clearJournal()
	if vacuums != 1 || len(l.all) != 0 || len(l.rows) != 0 {
		t.Errorf("after clear: %d vacuums, %d lines", vacuums, len(l.all))
	}
	if l.gen <= gen+1 || l.cancel == nil {
		t.Error("the tail was not restarted after the vacuum")
	}
	if l.clear.Disabled() {
		t.Error("Clear stays disabled after a clear")
	}
}

func TestDaemonLogsClearNeedsRoot(t *testing.T) {
	a, w := newTestWindow(t)
	l := daemonTestPage(t, w, a).logs
	daemonEUID = func() int { return 1000 }
	l.renderClear()
	if !l.clear.Disabled() || !strings.Contains(l.note.Text, "root") {
		t.Errorf("non-root: clear disabled=%v note %q", l.clear.Disabled(), l.note.Text)
	}
	daemonEUID = func() int { return 0 }
	l.renderClear()
	if l.clear.Disabled() || l.note.Text != "" {
		t.Errorf("root: clear disabled=%v note %q", l.clear.Disabled(), l.note.Text)
	}
}

func TestCloseRunWarningNamesMigrationLeftovers(t *testing.T) {
	prev := migrating
	t.Cleanup(func() { migrating = prev })
	migrating = func() bool { return false }
	if title, _ := closeRunWarning(); title != "Quit during a run?" {
		t.Errorf("idle run: %q", title)
	}
	migrating = func() bool { return true }
	title, msg := closeRunWarning()
	if !strings.Contains(title, "encrypted or decrypted") || !strings.Contains(msg, ".app_listener.decrypt") ||
		!strings.Contains(msg, ".app_listener.backup") {
		t.Errorf("migration: %q / %q", title, msg)
	}
}
