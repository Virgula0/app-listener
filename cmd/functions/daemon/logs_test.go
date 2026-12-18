package daemon

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/journal"
)

func TestLogsPrintsFilteredEntries(t *testing.T) {
	at := time.Date(2026, 12, 18, 9, 0, 0, 0, time.Local)
	var gotOpts journal.Options
	prev := followJournal
	followJournal = func(_ context.Context, o journal.Options, emit func(journal.Entry)) error {
		gotOpts = o
		emit(journal.Entry{Time: at, Level: log.InfoLevel, Text: "DAEMON ALLOWED  op=OPEN  comm=ssh"})
		emit(journal.Entry{Time: at, Level: log.WarnLevel, Text: "DAEMON DENIED  op=OPEN  comm=cat"})
		emit(journal.Entry{Time: at, Level: log.WarnLevel, Text: "DAEMON DENIED  op=STAT  comm=ls"})
		return nil
	}
	t.Cleanup(func() { followJournal = prev })

	var out bytes.Buffer
	err := printLogs(context.Background(), &out, journal.Filter{Text: "CAT", BlockedOnly: true},
		journal.Options{Lines: 50, Follow: true})
	if err != nil {
		t.Fatal(err)
	}
	if want := "2026-12-18 09:00:00 WARNING DAEMON DENIED  op=OPEN  comm=cat\n"; out.String() != want {
		t.Errorf("got %q, want %q", out.String(), want)
	}
	if gotOpts.Lines != 50 || !gotOpts.Follow {
		t.Errorf("options: %+v", gotOpts)
	}
}

func stubClear(t *testing.T, euid int, answer bool) *int {
	t.Helper()
	calls := 0
	pe, pc, pv := logsEUID, confirmClear, vacuumJournal
	logsEUID = func() int { return euid }
	confirmClear = func() (bool, error) { return answer, nil }
	vacuumJournal = func() (string, error) { calls++; return "freed 1M", nil }
	t.Cleanup(func() { logsEUID, confirmClear, vacuumJournal = pe, pc, pv })
	return &calls
}

func TestLogsClear(t *testing.T) {
	calls := stubClear(t, 1000, true)
	if err := clearLogs(); err == nil || !strings.Contains(err.Error(), "root") {
		t.Errorf("non-root: got %v", err)
	}
	if *calls != 0 {
		t.Error("vacuumed without root")
	}

	calls = stubClear(t, 0, false)
	if err := clearLogs(); err != nil || *calls != 0 {
		t.Errorf("declined: err %v, %d vacuums", err, *calls)
	}

	calls = stubClear(t, 0, true)
	if err := clearLogs(); err != nil || *calls != 1 {
		t.Errorf("confirmed: err %v, %d vacuums", err, *calls)
	}
}

func TestLogsClearReportsVacuumError(t *testing.T) {
	stubClear(t, 0, true)
	vacuumJournal = func() (string, error) { return "", errors.New("boom") }
	if err := clearLogs(); err == nil {
		t.Fatal("want the vacuum's error")
	}
}
