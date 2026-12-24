package editprotected

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

// forensicsTimeout bounds one forensics frame round trip: sealing a segment or rendering a report
// walks the whole dataset.
const forensicsTimeout = 5 * time.Minute

// ErrForensicsAuth: the daemon did not accept the password.
var ErrForensicsAuth = errors.New("authentication failed")

// ForensicsSession is an authenticated control connection in its forensics phase (wire frames).
// Safe for concurrent use: frames are serialized.
type ForensicsSession struct {
	mu sync.Mutex
	s  *liveSession
	// conn is s's: Abort closes it without mu.
	conn net.Conn
	// broken: a frame failed mid-way, so the stream can't be resynced and END is not sent.
	broken bool
}

// DialForensics connects to the daemon control socket and authenticates with password.
func DialForensics(password string) (*ForensicsSession, error) {
	s, err := dialLiveSession()
	if err != nil {
		return nil, err
	}
	return startForensics(s, password)
}

// NewForensicsSession authenticates with password over conn, a dialed control connection; it
// owns conn from here on.
func NewForensicsSession(conn net.Conn, password string) (*ForensicsSession, error) {
	return startForensics(&liveSession{conn: conn, r: bufio.NewReader(conn)}, password)
}

func startForensics(s *liveSession, password string) (*ForensicsSession, error) {
	// A line break would let the password smuggle protocol lines past AUTH.
	if strings.ContainsAny(password, "\r\n") {
		s.End()
		return nil, errors.New("the password contains a line break")
	}
	// The watch-path list AUTH returns is not needed here: discard it.
	if _, err := s.Authenticate(password); err != nil {
		s.End()
		return nil, fmt.Errorf("%w: %w", ErrForensicsAuth, err)
	}
	return newForensicsSession(s), nil
}

// newForensicsSession takes over s, authenticated already.
func newForensicsSession(s *liveSession) *ForensicsSession {
	return &ForensicsSession{s: s, conn: s.conn}
}

// Do sends one request and reads its answer. An ERR line comes back as *wire.RemoteError and
// leaves the session usable; any other error ends it.
func (f *ForensicsSession) Do(req *wire.Request) (*wire.Response, error) {
	return f.do(req, nil)
}

// DoProgress is Do with req.Progress set: onProgress sees each PROGRESS frame, and each one
// restarts forensicsTimeout (a long stop or start holds the session as long as it reports).
func (f *ForensicsSession) DoProgress(req *wire.Request, onProgress func(forensics.Progress)) (*wire.Response, error) {
	r := *req
	r.Progress = true
	return f.do(&r, func(p forensics.Progress) {
		_ = f.s.conn.SetDeadline(time.Now().Add(forensicsTimeout))
		if onProgress != nil {
			onProgress(p)
		}
	})
}

func (f *ForensicsSession) do(req *wire.Request, onProgress func(forensics.Progress)) (*wire.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.s.conn == nil || f.broken {
		return nil, errors.New("the forensics session is closed")
	}
	_ = f.s.conn.SetDeadline(time.Now().Add(forensicsTimeout))
	defer func() {
		if f.s.conn != nil {
			_ = f.s.conn.SetDeadline(time.Time{})
		}
	}()
	if err := wire.WriteRequest(f.s.conn, req); err != nil {
		f.broken = true
		return nil, fmt.Errorf("sending the forensics request: %w", err)
	}
	var resp *wire.Response
	var err error
	if req.Progress {
		resp, err = wire.ReadResponseProgress(f.s.r, onProgress)
	} else {
		resp, err = wire.ReadResponse(f.s.r)
	}
	if err != nil {
		if _, remote := errors.AsType[*wire.RemoteError](err); !remote {
			f.broken = true
		}
		return nil, err
	}
	return resp, nil
}

// Close sends END (unless a frame broke the stream) and closes the connection.
func (f *ForensicsSession) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.s.conn == nil {
		return nil
	}
	var err error
	if !f.broken {
		_ = f.s.conn.SetDeadline(time.Now().Add(controlIOTimeout))
		err = wire.WriteEnd(f.s.conn)
	}
	f.s.End()
	return err
}

// Abort drops the connection now, also while a request waits for its answer (Close would wait for it
// too): the request fails, and the daemon ends a review or training whose client is gone.
func (f *ForensicsSession) Abort() { _ = f.conn.Close() }

// JobSession is what RunForensicsJob needs of a ForensicsSession.
type JobSession interface {
	DoProgress(req *wire.Request, onProgress func(forensics.Progress)) (*wire.Response, error)
	Abort()
	Close() error
}

// RunForensicsJob runs one review or training over its own connection, which dial opens. Canceling ctx
// drops that connection; the error is then ctx's.
func RunForensicsJob(ctx context.Context, dial func() (JobSession, error), req *wire.Request,
	onProgress func(forensics.Progress)) (*wire.Response, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s, err := dial()
	if err != nil {
		return nil, err
	}
	defer func() { _ = s.Close() }()
	defer context.AfterFunc(ctx, s.Abort)()
	resp, err := s.DoProgress(req, onProgress)
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return resp, err
}

// PromptForensicsPassword asks for the edit-protected password on the terminal.
func PromptForensicsPassword() (string, error) {
	return promptPasswordWith("Edit-protected password", "Forensics data discloses protected paths")
}

// Ping refreshes the daemon's per-frame deadline on an idle session.
func (f *ForensicsSession) Ping() error {
	_, err := f.Do(&wire.Request{Op: wire.OpPing})
	return err
}
