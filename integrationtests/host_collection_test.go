package integrationtests

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const (
	hostDaemonUnit = "app-listener-daemon.service"
	// Every line the daemon logs when a segment opens or closes (internal/forensics/collector).
	hostSegmentLines = `msg="forensics: (collecting dataset|sealed segment|dataset \S+: sealed|dataset \S+ stopped collecting)`
)

// skipIfHostCollects skips a test that replays attacks or trains on a baseline while this host's
// own daemon collects a dataset: each records the other's processes, so the test fails and the
// host's baseline learns the attack as normal. Call it before starting a container.
func (s *IntegrationSuite) skipIfHostCollects() {
	switch collecting, err := hostCollects(s.ctx); {
	case err != nil:
		s.T().Logf("can't tell whether this host collects a forensics dataset, assuming not: %v", err)
	case collecting:
		s.T().Skip("this host's daemon is collecting a forensics dataset: stop it first " +
			"(sudo app-listener forensics dataset stop)")
	}
}

func hostCollects(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "show", hostDaemonUnit, "-p", "InvocationID", "--value").Output()
	run := strings.TrimSpace(string(out))
	if errors.Is(err, exec.ErrNotFound) || (err == nil && run == "") {
		return false, nil // no systemd, or the unit never ran
	}
	if err != nil {
		return false, err
	}
	journal := func(args ...string) string {
		// Exits 1 when nothing matches.
		out, _ := exec.CommandContext(ctx, "journalctl", append([]string{"_SYSTEMD_INVOCATION_ID=" + run,
			"-o", "cat", "--no-pager", "-q", "-r", "-n", "1"}, args...)...).Output()
		return string(out)
	}
	if exec.CommandContext(ctx, "systemctl", "is-active", "-q", hostDaemonUnit).Run() != nil {
		return false, ctx.Err()
	}
	if journal() == "" {
		return false, errors.New("the daemon's journal is not readable (run as root, or in the systemd-journal group)")
	}
	last := journal("-g", hostSegmentLines)
	return segmentOpen(last), ctx.Err()
}

// segmentOpen reports whether line, the last hostSegmentLines match, leaves a segment open.
func segmentOpen(line string) bool {
	return strings.Contains(line, "forensics: collecting dataset") || strings.Contains(line, "now collecting")
}

func TestSegmentOpen(t *testing.T) {
	for line, want := range map[string]bool{
		"": false,
		`msg="forensics: collecting dataset 09 (baseline segment 29)"`:                                             true,
		`msg="forensics: dataset 09: sealed baseline segment 29 (5 rows), now collecting detection in segment 30"`: true,
		`msg="forensics: sealed segment 30 of dataset 09 (5 rows, 0 dropped, degraded: none)"`:                     false,
		`msg="forensics: dataset 09 stopped collecting: no segment to write to (resume it)"`:                       false,
		`msg="forensics: sealed segment 30 of dataset 09, left open by an interrupted run"`:                        false,
	} {
		if got := segmentOpen(line); got != want {
			t.Errorf("%q: open = %v, want %v", line, got, want)
		}
	}
}
