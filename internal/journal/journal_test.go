package journal

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/systemd"
)

func parseAll(t *testing.T, in string) []Entry {
	t.Helper()
	var got []Entry
	if err := Parse(strings.NewReader(in), func(e Entry) { got = append(got, e) }); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestParse(t *testing.T) {
	in := `-- No entries --
{"__REALTIME_TIMESTAMP":"1766050145000000","PRIORITY":"6","MESSAGE":"time=\"2026-10-19 17:29:05\" level=warning msg=\"guard created — resource 9\""}
{"__REALTIME_TIMESTAMP":"1766050146000000","PRIORITY":"6","MESSAGE":"time=\"x\" level=error msg=plain"}
{"__REALTIME_TIMESTAMP":"1766050147000000","PRIORITY":"4","MESSAGE":"DAEMON DENIED  op=STAT  comm=python3  path=/home/a/\u001b[31mx"}
{"__REALTIME_TIMESTAMP":"1766050148000000","PRIORITY":"6","MESSAGE":"Started app-listener-daemon.service."}
{"__REALTIME_TIMESTAMP":"1766050149000000","PRIORITY":"3","MESSAGE":[104,105,255]}
{"__REALTIME_TIMESTAMP":"1766050150000000","PRIORITY":"6","MESSAGE":"<4>DAEMON DENIED-REPEAT  op=PTRACE  repeats=3"}
not json
`
	want := []struct {
		level log.Level
		text  string
	}{
		{log.WarnLevel, "guard created — resource 9"},
		{log.ErrorLevel, "plain"},
		{log.WarnLevel, "DAEMON DENIED  op=STAT  comm=python3  path=/home/a/?[31mx"},
		{log.InfoLevel, "Started app-listener-daemon.service."},
		{log.ErrorLevel, "hi?"},
		{log.WarnLevel, "DAEMON DENIED-REPEAT  op=PTRACE  repeats=3"},
	}
	got := parseAll(t, in)
	if len(got) != len(want) {
		t.Fatalf("got %d entries, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		if got[i].Level != w.level || got[i].Text != w.text {
			t.Errorf("entry %d: got %v %q, want %v %q", i, got[i].Level, got[i].Text, w.level, w.text)
		}
	}
	if !got[0].Time.Equal(time.UnixMicro(1766050145000000)) {
		t.Errorf("time: got %v", got[0].Time)
	}
}

func TestBlockedAndFilter(t *testing.T) {
	entries := []Entry{
		{Level: log.WarnLevel, Text: "DAEMON DENIED  op=OPEN  comm=cat"},
		{Level: log.WarnLevel, Text: "DAEMON DENIED-REPEAT  op=PTRACE  comm=gdb"},
		{Level: log.WarnLevel, Text: "daemon: ephemeral guard /run/x DENIED op=READ comm=cat pid=1"},
		{Level: log.InfoLevel, Text: "DAEMON ALLOWED  op=OPEN  comm=ssh"},
		{Level: log.ErrorLevel, Text: "reload failed"},
	}
	match := func(f Filter) []int {
		var idx []int
		for i := range entries {
			if f.Match(&entries[i]) {
				idx = append(idx, i)
			}
		}
		return idx
	}
	cases := []struct {
		f    Filter
		want []int
	}{
		{Filter{}, []int{0, 1, 2, 3, 4}},
		{Filter{BlockedOnly: true}, []int{0, 1, 2}},
		{Filter{Text: "COMM=CAT"}, []int{0, 2}},
		{Filter{Text: "cat", BlockedOnly: true}, []int{0, 2}},
		{Filter{Text: "ssh", BlockedOnly: true}, nil},
		{Filter{Text: "error"}, []int{4}},
	}
	for _, c := range cases {
		if got := match(c.f); !slices.Equal(got, c.want) {
			t.Errorf("%+v: got %v, want %v", c.f, got, c.want)
		}
	}
}

func TestFormat(t *testing.T) {
	at := time.Date(2026, 12, 18, 10, 4, 5, 0, time.Local)
	got := Format(&Entry{Time: at, Level: log.WarnLevel, Text: "DAEMON DENIED"})
	if got != "2026-12-18 10:04:05 WARNING DAEMON DENIED" {
		t.Errorf("got %q", got)
	}
}

func TestFollowArgs(t *testing.T) {
	base := []string{"-u", systemd.DaemonServiceName, "-o", "json", "--no-pager"}
	since := time.Unix(1766050145, 0)
	cases := []struct {
		o    Options
		want []string
	}{
		{Options{Lines: 200}, append(slices.Clone(base), "-n", "200")},
		{Options{Since: since, Follow: true}, append(slices.Clone(base), "--lines=all", "--since=@1766050145", "-f")},
	}
	for _, c := range cases {
		if got := followArgs(c.o); !slices.Equal(got, c.want) {
			t.Errorf("%+v: got %q, want %q", c.o, got, c.want)
		}
	}
}

// fakeJournalctl installs a script that records its argv in the returned file and prints out.
func fakeJournalctl(t *testing.T, out string, code int) string {
	t.Helper()
	dir := t.TempDir()
	argv := filepath.Join(dir, "argv")
	data := filepath.Join(dir, "out")
	if err := os.WriteFile(data, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\necho \"$@\" >> " + argv + "\ncat " + data + "\nexit " + string(rune('0'+code)) + "\n"
	bin := filepath.Join(dir, "journalctl")
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	prev := journalctl
	journalctl = bin
	t.Cleanup(func() { journalctl = prev })
	return argv
}

func TestFollowRunsJournalctl(t *testing.T) {
	argv := fakeJournalctl(t, `{"__REALTIME_TIMESTAMP":"1","PRIORITY":"6","MESSAGE":"hello"}`+"\n", 0)
	var got []string
	if err := Follow(context.Background(), Options{Lines: 5}, func(e Entry) { got = append(got, e.Text) }); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"hello"}) {
		t.Errorf("entries: %q", got)
	}
	b, _ := os.ReadFile(argv)
	if !strings.Contains(string(b), "-u "+systemd.DaemonServiceName+" -o json --no-pager -n 5") {
		t.Errorf("argv: %q", b)
	}
}

func TestFollowReportsFailure(t *testing.T) {
	fakeJournalctl(t, "", 1)
	if err := Follow(context.Background(), Options{}, func(Entry) {}); err == nil {
		t.Fatal("want an error from a failing journalctl")
	}
}

func TestVacuum(t *testing.T) {
	argv := fakeJournalctl(t, "Vacuuming done, freed 8.0M", 0)
	report, err := Vacuum()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(report, "freed 8.0M") {
		t.Errorf("report: %q", report)
	}
	b, _ := os.ReadFile(argv)
	if string(b) != "--rotate\n--vacuum-time=1s\n" {
		t.Errorf("argv: %q", b)
	}
}

func TestVacuumStopsOnRotateFailure(t *testing.T) {
	argv := fakeJournalctl(t, "Failed to rotate", 1)
	if _, err := Vacuum(); err == nil {
		t.Fatal("want an error")
	}
	b, _ := os.ReadFile(argv)
	if string(b) != "--rotate\n" {
		t.Errorf("vacuum ran after a failed rotate: %q", b)
	}
}
