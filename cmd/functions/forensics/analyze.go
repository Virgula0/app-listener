package forensics

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/spf13/cobra"

	"github.com/Virgula0/app-listener/cmd/common"
	"github.com/Virgula0/app-listener/cmd/functions/editprotected"
	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/view"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
	"github.com/Virgula0/app-listener/internal/tui"
)

const (
	flagFinding = "finding"
	flagTLSCert = "tls-cert"
	flagTLSKey  = "tls-key"
)

func init() { register(newAnalyzeCmd) }

// ui runs the views; tests swap it.
var ui = struct {
	run   func(m tea.Model, quit <-chan struct{}) error
	serve func(quit <-chan struct{}, local, browser tea.Model, options tui.ServeOptions) error
	line  func(o *tui.LineOptions) (string, error)
	clear func() error
}{run: tui.RunForensics, serve: tui.ServeForensics, line: tui.ReadLine, clear: clearTerminal}

func newAnalyzeCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "analyze",
		Short: "Investigate findings interactively, optionally mirrored read-only to a browser",
		Long: `Open the findings in a terminal view: sort and filter the list, walk a finding's
lineage tree, pivot on a node, drill into an edge's raw events, read the timeline
and the explanation with its evidence, mark a verdict, export a report and review
the rule a finding suggests (a). The models page (m) reviews a baseline, trains a
model on it, and loads, unloads or removes stored ones.

It closes after 10 minutes without a key, unless a review or training runs.

--serve mirrors the view to a browser read-only: it can browse but never mark a
verdict, export, apply a rule or change a model. Outside loopback the mirror is
served over TLS only, with --tls-cert/--tls-key or a generated self-signed certificate whose SHA-256
fingerprint is printed. The --password for the browser must differ from the
edit-protected password.`,
		Example: `  sudo app-listener forensics analyze
  sudo app-listener forensics analyze --finding 12
  sudo app-listener forensics analyze --serve --user alice --password browser-only`,
		Args: cobra.NoArgs,
		RunE: runAnalyze,
	}
	c.Flags().String(flagDataset, "", "Only list findings of this dataset (its name or id)")
	c.Flags().Int64(flagFinding, 0, "Open this finding first")
	common.AddServeFlags(c)
	c.Flags().String(flagTLSCert, "", "PEM certificate for --serve (with --tls-key)")
	c.Flags().String(flagTLSKey, "", "PEM private key for --serve (with --tls-cert)")
	return c
}

type analyzeOptions struct {
	dataset         string
	finding         int64
	serve           common.ServeConfig
	tlsCert, tlsKey string
}

func parseAnalyzeFlags(cmd *cobra.Command) (analyzeOptions, error) {
	var o analyzeOptions
	o.dataset, _ = cmd.Flags().GetString(flagDataset)
	o.finding, _ = cmd.Flags().GetInt64(flagFinding)
	o.tlsCert, _ = cmd.Flags().GetString(flagTLSCert)
	o.tlsKey, _ = cmd.Flags().GetString(flagTLSKey)
	if cmd.Flags().Changed(flagFinding) && o.finding <= 0 {
		return o, fmt.Errorf("bad --finding %d: want a positive id", o.finding)
	}
	if (o.tlsCert == "") != (o.tlsKey == "") {
		return o, errors.New("--tls-cert and --tls-key go together")
	}
	serving := cmd.Flags().Changed("serve")
	if o.tlsCert != "" && !serving {
		return o, errors.New("--tls-cert and --tls-key require --serve")
	}
	var err error
	if o.serve, err = common.ParseServeFlags(cmd); err != nil {
		return o, err
	}
	return o, nil
}

// servePlan is how the mirror is served, checked before the daemon is dialed.
type servePlan struct {
	TLS    *tls.Config
	notice string
}

func (o *analyzeOptions) servePlan(daemonPassword string) (servePlan, error) {
	if err := tui.CheckServePassword(o.serve.Password, daemonPassword); err != nil {
		return servePlan{}, err
	}
	host, _, err := net.SplitHostPort(o.serve.Address)
	if err != nil {
		return servePlan{}, fmt.Errorf("invalid --serve address %q: %w", o.serve.Address, err)
	}
	var plan servePlan
	switch {
	case o.tlsCert != "":
		cert, err := tls.LoadX509KeyPair(o.tlsCert, o.tlsKey)
		if err != nil {
			return servePlan{}, fmt.Errorf("loading --tls-cert/--tls-key: %w", err)
		}
		plan.TLS = tui.ServeTLSConfig(&cert)
		plan.notice = fmt.Sprintf("mirror at https://%s, certificate SHA-256 %s", o.serve.Address,
			tui.Fingerprint(cert.Certificate[0]))
	case tui.CheckForensicsServe(o.serve.Address, false) == nil:
		plan.notice = "mirror at http://" + o.serve.Address
	default:
		cfg, fp, err := tui.SelfSignedServeTLS(host)
		if err != nil {
			return servePlan{}, fmt.Errorf("generating a self-signed certificate: %w", err)
		}
		plan.TLS = cfg
		plan.notice = fmt.Sprintf("mirror at https://%s, self-signed certificate SHA-256 %s", o.serve.Address, fp)
	}
	return plan, nil
}

// analyzeSessions are the local view's session and the mirror's: both share c (frames are
// serialized), the mirror's client refuses every op that writes. Only the local one gets run.
func analyzeSessions(c view.Client, run view.JobRunner) (local, mirror *view.Session) {
	return view.NewSession(c, false).WithJobs(run), view.NewSession(view.ReadOnlyClient(c), true)
}

// jobRunner opens a connection per review or training, so the password is asked once.
func jobRunner(password string) view.JobRunner {
	return func(ctx context.Context, req *wire.Request, onProgress func(forensics.Progress)) (*wire.Response, error) {
		return editprotected.RunForensicsJob(ctx, func() (editprotected.JobSession, error) { return sys.dial(password) },
			req, onProgress)
	}
}

func runAnalyze(cmd *cobra.Command, _ []string) error {
	o, err := parseAnalyzeFlags(cmd)
	if err != nil {
		return err
	}
	return analyze(cmd, &o)
}

func analyze(cmd *cobra.Command, o *analyzeOptions) error {
	if err := gate(); err != nil {
		return err
	}
	password, err := sys.password()
	if err != nil {
		return err
	}
	var plan servePlan
	if o.serve.Enabled {
		if plan, err = o.servePlan(password); err != nil {
			return err
		}
		fmt.Fprintln(cmd.ErrOrStderr(), plan.notice)
	}
	s, err := sys.dial(password)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	client := newActivityClient(s, sys.now)
	localSession, mirrorSession := analyzeSessions(client, jobRunner(password))
	defer func() {
		if j := localSession.Job(); j != nil {
			j.Cancel()
		}
	}()
	idle := view.NewIdle(sys.now)
	expired := make(chan struct{})
	ticker := time.NewTicker(pingCheck)
	defer ticker.Stop()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		if client.keepAlive(stop, ticker.C, idle, func() bool { return localSession.Job() != nil }) {
			close(expired)
		}
	}()

	local := tui.NewForensicsModel(localSession, tui.ForensicsOptions{Dataset: o.dataset, Finding: o.finding,
		OnKey: idle.Touch, Export: writeExport, Banner: plan.notice,
		Rule: func(edits []doc.RuleEdit) (string, func() error, error) { return prepareRule(password, edits) }})
	if !o.serve.Enabled {
		return idleResult(ui.run(local, expired), expired)
	}
	mirror := tui.NewForensicsModel(mirrorSession, tui.ForensicsOptions{Dataset: o.dataset, Finding: o.finding,
		OnKey: idle.Touch, Mirror: true})
	return idleResult(ui.serve(expired, local, mirror, tui.ServeOptions{Address: o.serve.Address, Username: o.serve.Username,
		Password: o.serve.Password, TLS: plan.TLS}), expired)
}

// writeExport writes an analyze export like `report -o`: root-owned 0600, no symlink anywhere.
func writeExport(out string, data []byte) error {
	path, err := reportPath(out)
	if err != nil {
		return err
	}
	return writeReport(path, data)
}
