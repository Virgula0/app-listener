// Package catalogfetch downloads catalog releases for the daemon, which holds the vault key and opens
// no connection itself: a jailed worker without privileges (sandbox.RoleFetch) does. What the worker
// returns is untrusted: catalog.Client checks the signature and the hash in the daemon.
package catalogfetch

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/Virgula0/app-listener/internal/catalog"
	"github.com/Virgula0/app-listener/internal/forensics/sandbox"
	"github.com/Virgula0/app-listener/internal/logging"
)

const (
	maxRequest = 4 << 10
	maxError   = 1 << 10
	// getTimeout outlasts the worker's own HTTP timeout, which names the cause.
	getTimeout = 90 * time.Second
)

// passedEnv is all the worker gets of the daemon's environment: how to reach the internet here.
var passedEnv = slices.Concat([]string{"HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR"}, testEnv)

type request struct {
	Path  string `json:"path"`
	Limit int64  `json:"limit"`
}

// The first byte of a reply: the file follows, or why there is none.
const (
	replyFile  = 0
	replyError = 1
)

// Get is catalog.Download in a worker.
func Get(ctx context.Context, path string, limit int64) ([]byte, error) {
	req, err := json.Marshal(request{Path: path, Limit: limit})
	if err != nil {
		return nil, err
	}
	var env []string
	for _, k := range passedEnv {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	w, err := sandbox.Start(sandbox.RoleFetch, env...)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = w.Stop() })
	defer stop()
	reply, err := exchange(w.In, w.Out, req, limit)
	stopErr := w.Stop()
	if err != nil {
		return nil, errors.Join(fmt.Errorf("downloading %s: %w", path, err), ctx.Err(), stopErr)
	}
	return reply, nil
}

func exchange(in io.Writer, out *os.File, req []byte, limit int64) ([]byte, error) {
	if err := sandbox.WriteFrame(in, req, maxRequest); err != nil {
		return nil, err
	}
	if err := out.SetReadDeadline(time.Now().Add(getTimeout)); err != nil {
		return nil, err
	}
	b, err := sandbox.ReadFrame(out, int(max(limit, maxError))+1)
	if err != nil {
		return nil, err
	}
	return decodeReply(b, limit)
}

func decodeReply(b []byte, limit int64) ([]byte, error) {
	switch {
	case len(b) == 0:
		return nil, errors.New("the download worker sent an empty reply")
	case b[0] == replyError:
		return nil, errors.New(logging.SanitizeText(string(b[1:min(len(b), maxError+1)])))
	case b[0] != replyFile || int64(len(b)-1) > limit:
		return nil, errors.New("the download worker sent a malformed reply")
	}
	return b[1:], nil
}

// RunWorker answers the one request of a process sandbox has jailed, and returns its exit status.
func RunWorker() int {
	in, out := sandbox.Pipes()
	b, err := sandbox.ReadFrame(in, maxRequest)
	if err != nil {
		return 1
	}
	var req request
	if err = json.Unmarshal(b, &req); err != nil {
		return 1
	}
	kind := []byte{replyFile}
	data, err := catalog.Download(context.Background(), req.Path, req.Limit)
	if err != nil {
		text := err.Error()
		kind, data = []byte{replyError}, []byte(text[:min(len(text), maxError)])
	}
	if err := sandbox.WriteFrame(out, slices.Concat(kind, data), int(max(req.Limit, maxError))+1); err != nil {
		return 1
	}
	return 0
}
