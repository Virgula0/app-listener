package forensics

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Virgula0/app-listener/cmd/functions/editprotected"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
	"github.com/Virgula0/app-listener/internal/logging"
	"github.com/Virgula0/app-listener/internal/protected"
	"github.com/Virgula0/app-listener/internal/tui"
)

const (
	flagName        = "name"
	flagRetention   = "retention"
	flagBaselineMax = "baseline-max"
	flagSince       = "since"
	flagSeverity    = "severity"
	flagDataset     = "dataset"
	flagFormat      = "format"
	flagOutput      = "output"
)

// session is one authenticated forensics connection (editprotected.ForensicsSession).
type session interface {
	editprotected.JobSession
	Do(req *wire.Request) (*wire.Response, error)
}

// environment is everything the commands touch outside the process; tests swap sys.
type environment struct {
	geteuid       func() int
	daemonRunning func() bool
	socketPresent func() bool
	// password reads the edit-protected password from the terminal: never argv or env.
	password func() (string, error)
	dial     func(password string) (session, error)
	now      func() time.Time
	// fetchConfig and putConfig are `edit-protected config`'s: the daemon writes only over base.
	fetchConfig func(password string) ([]byte, error)
	putConfig   func(password string, base, edited []byte) error
	confirm     func(question string) (bool, error)
}

var sys = environment{
	geteuid:       os.Geteuid,
	daemonRunning: protected.DaemonRunning,
	socketPresent: editprotected.LiveModeAvailable,
	password:      editprotected.PromptForensicsPassword,
	dial:          func(password string) (session, error) { return editprotected.DialForensics(password) },
	now:           time.Now,
	fetchConfig:   editprotected.FetchConfig,
	putConfig:     editprotected.PutConfig,
	confirm:       confirmOnTerminal,
}

// gate refuses before the password is asked when no daemon could answer.
func gate() error {
	if sys.geteuid() != 0 {
		return errors.New("forensics must be run as root (sudo app-listener forensics)")
	}
	// The socket is the precise signal: it also covers a daemon systemd doesn't supervise.
	if sys.socketPresent() {
		return nil
	}
	if !sys.daemonRunning() {
		return errors.New("the daemon is not running: datasets are collected and analyzed inside it " +
			"(sudo systemctl start app-listener-daemon)")
	}
	return fmt.Errorf("the daemon control socket %s is missing: forensics needs an edit-protected "+
		"password (sudo app-listener edit-protected password)", editprotected.ControlSocket)
}

// exchange sends req over one authenticated session and prints the daemon's notes to stderr.
func exchange(cmd *cobra.Command, req *wire.Request) (*wire.Response, error) {
	return exchangeWith(cmd, req, false)
}

// exchangeProgress is exchange for a long op: the daemon reports its stages, shown on stderr, and each
// report keeps the session inside its deadline.
func exchangeProgress(cmd *cobra.Command, req *wire.Request) (*wire.Response, error) {
	return exchangeWith(cmd, req, true)
}

func openSession() (session, error) {
	if err := gate(); err != nil {
		return nil, err
	}
	password, err := sys.password()
	if err != nil {
		return nil, err
	}
	return sys.dial(password)
}

func exchangeWith(cmd *cobra.Command, req *wire.Request, progress bool) (*wire.Response, error) {
	s, err := openSession()
	if err != nil {
		return nil, err
	}
	defer func() { _ = s.Close() }()
	var resp *wire.Response
	if progress {
		line := tui.NewProgressDisplay(cmd.ErrOrStderr())
		resp, err = s.DoProgress(req, line.Update)
		line.Finish()
	} else {
		resp, err = s.Do(req)
	}
	return noted(cmd, resp, err)
}

// doNoted sends req over s and prints the daemon's notes to stderr.
func doNoted(cmd *cobra.Command, s session, req *wire.Request) (*wire.Response, error) {
	resp, err := s.Do(req)
	return noted(cmd, resp, err)
}

func noted(cmd *cobra.Command, resp *wire.Response, err error) (*wire.Response, error) {
	if err != nil {
		return nil, err
	}
	for _, n := range resp.Notes {
		fmt.Fprintf(cmd.ErrOrStderr(), "note: %s\n", clean(n))
	}
	return resp, nil
}

// clean makes a daemon-sent value safe for a terminal row: the values are attacker-influenced
// (paths, comms, names), so control characters (escapes, tabs, line breaks) become '?'.
func clean(s string) string {
	if s == "" {
		return "-"
	}
	return logging.SanitizeText(s)
}

// parseSpan parses a Go duration or whole days ("90d"); it must be at least a second.
func parseSpan(s string) (time.Duration, error) {
	var d time.Duration
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.ParseInt(days, 10, 64)
		if err != nil || n <= 0 || n > int64(maxSpan/(24*time.Hour)) {
			return 0, fmt.Errorf("bad span %q: want a Go duration or whole days, e.g. 90d, 36h", s)
		}
		d = time.Duration(n) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return 0, fmt.Errorf("bad span %q: want a Go duration or whole days, e.g. 90d, 36h", s)
		}
	}
	if d < time.Second {
		return 0, fmt.Errorf("bad span %q: must be at least 1s", s)
	}
	return d, nil
}

// maxSpan keeps a days count inside time.Duration.
const maxSpan = 100 * 365 * 24 * time.Hour

func parseFindingID(s string) (int64, error) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("bad finding id %q: want a positive number", s)
	}
	return n, nil
}

// humanSize renders n bytes in IEC units.
func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return strconv.FormatInt(n, 10) + " B"
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit && exp < 5; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
