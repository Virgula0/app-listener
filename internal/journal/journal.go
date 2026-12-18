// Package journal reads the daemon unit's systemd journal for `daemon logs` and the desktop GUI's
// Daemon page: parsing, the blocked-only and text filters, following, and clearing.
package journal

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/logging"
	"github.com/Virgula0/app-listener/internal/systemd"
)

// Entry is one journal line of the daemon unit.
type Entry struct {
	Time  time.Time
	Level log.Level
	Text  string
}

// Blocked reports a denial line: the headless DAEMON DENIED / DENIED-REPEAT events and the
// ephemeral guards' "… DENIED op=" warnings.
func (e *Entry) Blocked() bool {
	return strings.Contains(e.Text, "DAEMON DENIED") || strings.Contains(e.Text, " DENIED op=")
}

// Format is the entry as one text line (copy, export, `daemon logs`).
func Format(e *Entry) string {
	return fmt.Sprintf("%s %-7s %s", e.Time.Format(time.DateTime), strings.ToUpper(e.Level.String()), e.Text)
}

// Filter narrows entries: Text is a case-insensitive substring of the text or the level.
type Filter struct {
	Text        string
	BlockedOnly bool
}

// Match reports whether e passes f.
func (f Filter) Match(e *Entry) bool {
	if f.BlockedOnly && !e.Blocked() {
		return false
	}
	if f.Text == "" {
		return true
	}
	needle := strings.ToLower(f.Text)
	return strings.Contains(strings.ToLower(e.Text), needle) ||
		strings.Contains(e.Level.String(), needle)
}

// record is the part of a `journalctl -o json` line read here. MESSAGE is a string, or an array of
// bytes when it isn't valid UTF-8.
type record struct {
	Realtime string          `json:"__REALTIME_TIMESTAMP"`
	Priority string          `json:"PRIORITY"`
	Message  json.RawMessage `json:"MESSAGE"`
}

// Parse reads `journalctl -o json` output and emits each entry; lines that aren't JSON objects
// ("-- No entries --") are skipped.
func Parse(r io.Reader, emit func(Entry)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var rec record
		if err := json.Unmarshal(line, &rec); err != nil {
			continue
		}
		emit(entryOf(&rec))
	}
	return sc.Err()
}

func entryOf(rec *record) Entry {
	e := Entry{Level: priorityLevel(rec.Priority), Text: messageText(rec.Message)}
	// A unit without SyslogLevelPrefix keeps writeEvent's <N> marker in the text.
	if t := e.Text; len(t) >= 3 && t[0] == '<' && t[2] == '>' && t[1] >= '0' && t[1] <= '7' {
		e.Level, e.Text = priorityLevel(t[1:2]), t[3:]
	}
	if us, err := strconv.ParseInt(rec.Realtime, 10, 64); err == nil {
		e.Time = time.UnixMicro(us)
	}
	e.Level, e.Text = logrusLine(e.Level, e.Text)
	e.Text = logging.SanitizeText(e.Text)
	return e
}

func messageText(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var bs []uint8
	if json.Unmarshal(raw, &bs) != nil {
		return ""
	}
	return strings.ToValidUTF8(string(bs), "?")
}

// priorityLevel maps a syslog priority (0-7) to a logrus level; unknown is info.
func priorityLevel(p string) log.Level {
	n, err := strconv.Atoi(p)
	switch {
	case err != nil:
		return log.InfoLevel
	case n <= 3:
		return log.ErrorLevel
	case n == 4:
		return log.WarnLevel
	case n == 7:
		return log.DebugLevel
	}
	return log.InfoLevel
}

// logrusLine reads a logrus logfmt body (level=… msg="…"): its level and message win over the
// journal's priority. Other text keeps level.
func logrusLine(level log.Level, raw string) (lvl log.Level, text string) {
	_, rest, ok := strings.Cut(raw, "level=")
	if !ok {
		return level, raw
	}
	name, _, _ := strings.Cut(rest, " ")
	if parsed, err := log.ParseLevel(name); err == nil {
		level = parsed
	}
	text = raw
	if _, msg, ok := strings.Cut(rest, "msg="); ok {
		text = msg
		if q, err := strconv.QuotedPrefix(msg); err == nil {
			text, _ = strconv.Unquote(q)
		}
	}
	return level, text
}

// Options selects what Follow reads.
type Options struct {
	// Lines is the newest entries to read first (0 = all, within Since).
	Lines int
	// Since drops older entries (zero = none).
	Since time.Time
	// Follow keeps reading new entries until the context ends.
	Follow bool
}

// journalctl is the program run (a test seam).
var journalctl = "journalctl"

func followArgs(o Options) []string {
	args := []string{"-u", systemd.DaemonServiceName, "-o", "json", "--no-pager"}
	if o.Lines > 0 {
		args = append(args, "-n", strconv.Itoa(o.Lines))
	} else {
		args = append(args, "--lines=all")
	}
	if !o.Since.IsZero() {
		args = append(args, "--since=@"+strconv.FormatInt(o.Since.Unix(), 10))
	}
	if o.Follow {
		args = append(args, "-f")
	}
	return args
}

// Follow emits the daemon unit's entries o selects until they end or ctx does (a canceled ctx is
// not an error).
func Follow(ctx context.Context, o Options, emit func(Entry)) error {
	//nolint:gosec // fixed program; the arguments come from Options, never from a caller string
	cmd := exec.CommandContext(ctx, journalctl, followArgs(o)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if startErr := cmd.Start(); startErr != nil {
		return fmt.Errorf("running journalctl: %w", startErr)
	}
	parseErr := Parse(out, emit)
	waitErr := cmd.Wait()
	// A canceled ctx killed journalctl: that is how a follow ends, not a failure.
	if waitErr == nil || ctx.Err() != nil {
		return parseErr
	}
	return fmt.Errorf("journalctl: %w: %s", waitErr, strings.TrimSpace(stderr.String()))
}

// Vacuum deletes every archived journal file of this host after rotating the active ones: journald
// can't drop one unit's entries, so every service's history (the daemon's denials included) goes.
// Returns journalctl's report.
func Vacuum() (string, error) {
	var report strings.Builder
	for _, args := range [][]string{{"--rotate"}, {"--vacuum-time=1s"}} {
		out, err := exec.CommandContext(context.Background(), journalctl, args...).CombinedOutput()
		report.Write(out)
		if err != nil {
			return strings.TrimSpace(report.String()), fmt.Errorf("journalctl %s: %w: %s", args[0], err,
				strings.TrimSpace(string(out)))
		}
	}
	return strings.TrimSpace(report.String()), nil
}
