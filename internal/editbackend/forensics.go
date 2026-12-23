package editbackend

import (
	"context"
	"errors"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

// Caller is what ForensicsClient sends through: a Client, or the GUI's link to one.
type Caller interface {
	Call(req *Request) (Message, error)
}

// ForensicsClient is a view.Client over a backend: each frame goes out as OpForensics.
type ForensicsClient struct{ C Caller }

// Do relays req and returns the daemon's frame.
func (f ForensicsClient) Do(req *wire.Request) (*wire.Response, error) {
	m, err := f.C.Call(&Request{Op: OpForensics, Forensics: req})
	return frameOf(&m, err)
}

func frameOf(m *Message, err error) (*wire.Response, error) {
	if err != nil {
		return nil, err
	}
	if m.Forensics == nil {
		return nil, errors.New("the edit-protected backend returned no forensics reply")
	}
	return m.Forensics, nil
}

// JobCaller is a backend that also streams a job's progress; nothing else reads its Events meanwhile.
type JobCaller interface {
	Caller
	Events() <-chan Message
}

const cancelRetry = 100 * time.Millisecond

// RunForensicsJob runs req as OpForensicsJob until its reply; canceling ctx has the backend stop it.
func RunForensicsJob(ctx context.Context, c JobCaller, req *wire.Request, onProgress func(forensics.Progress)) (*wire.Response, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var m Message
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		m, err = c.Call(&Request{Op: OpForensicsJob, Forensics: req})
	}()
	defer context.AfterFunc(ctx, func() { cancelJob(c, done) })()
	show := func(m *Message) {
		if m.ForensicsProgress != nil {
			onProgress(*m.ForensicsProgress)
		}
	}
	for running := true; running; {
		select {
		case ev := <-c.Events():
			show(&ev)
		case <-done:
			running = false
		}
	}
	// What came before the reply is this job's, not the next one's.
	for left := true; left; {
		select {
		case ev := <-c.Events():
			show(&ev)
		default:
			left = false
		}
	}
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return frameOf(&m, err)
}

// cancelJob repeats the cancel until the backend took it: the first may overtake the job's request.
func cancelJob(c Caller, done <-chan struct{}) {
	for {
		if _, err := c.Call(&Request{Op: OpForensicsCancel}); err == nil {
			return
		}
		select {
		case <-done:
			return
		case <-time.After(cancelRetry):
		}
	}
}
