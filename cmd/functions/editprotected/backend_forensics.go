package editprotected

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/Virgula0/app-listener/internal/editbackend"
	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

// guiForensicsOps are the frames the GUI page may relay: investigation and stored models. Collecting and
// removing datasets stays with the `forensics dataset` CLI.
var guiForensicsOps = []string{wire.OpFindingsLs, wire.OpFinding, wire.OpPivot, wire.OpRecords,
	wire.OpVerdict, wire.OpReport, wire.OpPing, wire.OpDatasetLs, wire.OpModelLs, wire.OpModelLoad,
	wire.OpModelUnload, wire.OpModelRm}

// guiForensicsJobs take minutes: they run beside the request loop, only as OpForensicsJob.
var guiForensicsJobs = []string{wire.OpModelReview, wire.OpModelTrain}

// forensics relays one frame on the AUTHed connection. The first turns it into a forensics session
// for good: no select, forward or config can follow on it (the daemon serves only frames after it).
func (b *backend) forensics(req *editbackend.Request) (*editbackend.Message, error) {
	if req.Forensics == nil {
		return nil, errors.New("no forensics request")
	}
	if !slices.Contains(guiForensicsOps, req.Forensics.Op) {
		return nil, notInWindow(req.Forensics.Op)
	}
	if b.fsess == nil {
		if b.session == nil {
			return nil, errors.New("no authenticated daemon connection")
		}
		b.fsess = newForensicsSession(b.session)
		b.session, b.state = nil, stForensics
	}
	resp, err := b.fsess.Do(req.Forensics)
	if err != nil {
		return nil, err
	}
	return &editbackend.Message{Forensics: resp}, nil
}

func notInWindow(op string) error {
	return fmt.Errorf("forensics op %q is not available in the window", op)
}

// backendJob is the review or training under way, or the last one.
type backendJob struct {
	cancel context.CancelFunc
	done   chan struct{}
}

func (j *backendJob) running() bool {
	if j == nil {
		return false
	}
	select {
	case <-j.done:
		return false
	default:
		return true
	}
}

// forensicsJob starts one review or training on a second connection, authenticated with the password
// this session proved. Its progress and its reply (under req's id) come while other requests are served.
func (b *backend) forensicsJob(req *editbackend.Request) (*editbackend.Message, error) {
	switch {
	case req.Forensics == nil:
		return nil, errors.New("no forensics request")
	case !slices.Contains(guiForensicsJobs, req.Forensics.Op):
		return nil, notInWindow(req.Forensics.Op)
	case b.job.running():
		return nil, errors.New("a review or a training is running already")
	}
	dial, password := b.dialForensics, b.password
	if dial == nil {
		dial = DialForensics
	}
	ctx, cancel := context.WithCancel(context.Background())
	job := &backendJob{cancel: cancel, done: make(chan struct{})}
	b.job = job
	go func() {
		defer cancel()
		resp, err := RunForensicsJob(ctx, func() (JobSession, error) { return dial(password) }, req.Forensics,
			func(p forensics.Progress) {
				b.send(&editbackend.Message{Kind: editbackend.KindProgress, ID: req.ID, ForensicsProgress: &p})
			})
		m := &editbackend.Message{Kind: editbackend.KindReply, ID: req.ID, Forensics: resp}
		if err != nil {
			m.Err = err.Error()
		}
		close(job.done) // before the reply: the window may start the next job on it
		b.send(m)
	}()
	return replyLater, nil
}

func (b *backend) forensicsCancel(*editbackend.Request) (*editbackend.Message, error) {
	if !b.job.running() {
		return nil, errors.New("nothing is running")
	}
	b.job.cancel()
	return nil, nil
}

func (b *backend) closeForensics() {
	if b.job != nil {
		b.job.cancel()
	}
	if b.fsess != nil {
		_ = b.fsess.Close()
		b.fsess = nil
	}
}
