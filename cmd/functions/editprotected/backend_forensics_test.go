package editprotected

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/Virgula0/app-listener/internal/editbackend"
	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

// investigationOps are every wire op the GUI page sends.
var investigationOps = []string{wire.OpFindingsLs, wire.OpFinding, wire.OpPivot, wire.OpRecords,
	wire.OpVerdict, wire.OpReport, wire.OpDatasetLs, wire.OpModelLs, wire.OpModelLoad, wire.OpModelUnload,
	wire.OpModelRm, wire.OpPing}

// datasetWrites change what is collected or stored.
var datasetWrites = []string{wire.OpDatasetStart, wire.OpDatasetStop, wire.OpDatasetResume, wire.OpDatasetRm,
	wire.OpDatasetBaselineStop, wire.OpDatasetBaselineRestart}

func forensicsCall(b *backend, op string) *editbackend.Message {
	return call(b, editbackend.Request{Op: editbackend.OpForensics, Forensics: &wire.Request{Op: op, Finding: 1}})
}

func TestBackend_ForensicsOpsRefusedBeforeAuth(t *testing.T) {
	b, _ := newTestBackend(t)
	b.live = true
	for _, op := range append(slices.Clone(investigationOps), wire.OpDatasetStart) {
		m := forensicsCall(b, op)
		require.Contains(t, m.Err, "not allowed at this point", "%s before auth", op)
		require.Nil(t, m.Forensics, op)
	}
	require.Equal(t, stNew, b.state)
	require.Nil(t, b.fsess, "nothing dialed before AUTH")
}

// authedBackend is a backend past AUTH on a fake daemon that answers every frame.
func authedBackend(t *testing.T) (*backend, <-chan []*wire.Request) {
	t.Helper()
	client, server := net.Pipe()
	got := fakeForensicsDaemon(t, server, "pw", func(req *wire.Request) (*wire.Response, string) {
		return &wire.Response{Notes: []string{"ok " + req.Op},
			Records: []forensics.Record{{ID: 1, Path: "/home/u/\xff\x1b[2Jname"}}}, ""
	})
	s := &liveSession{conn: client, r: bufio.NewReader(client)}
	resources, err := s.Authenticate("pw")
	require.NoError(t, err)
	b, _ := newTestBackend(t)
	b.live, b.session, b.password, b.resources, b.state = true, s, "pw", resources, stAuthed
	return b, got
}

func TestBackend_ForensicsStateConsumesSession(t *testing.T) {
	b, got := authedBackend(t)

	m := forensicsCall(b, wire.OpFindingsLs)
	require.Empty(t, m.Err)
	require.NotNil(t, m.Forensics)
	require.Equal(t, []string{"ok " + wire.OpFindingsLs}, m.Forensics.Notes)
	require.Equal(t, stForensics, b.state)
	require.Nil(t, b.session, "the forensics session owns the connection")
	var line bytes.Buffer
	require.NoError(t, editbackend.NewWriter(&line).Write(m), "an attacker-named, non-UTF-8 path still reaches the GUI")

	for _, req := range []editbackend.Request{
		{Op: editbackend.OpSelect, Resource: "/home/alice/.ssh"},
		{Op: editbackend.OpForward, Resources: []string{"/home/alice/.ssh"}, Binaries: []string{"/usr/bin/vim"}},
		{Op: editbackend.OpForwardCheck, Binaries: []string{"/usr/bin/vim"}},
		{Op: editbackend.OpConfigGet},
		{Op: editbackend.OpRecordStart, Resources: []string{"/home/alice/.ssh"}},
		{Op: editbackend.OpTrustInspect, Binaries: []string{"/usr/bin/vim"}},
		{Op: editbackend.OpAuth, Password: "pw"},
	} {
		r := call(b, req)
		require.Contains(t, r.Err, "not allowed at this point", "%s in the forensics state", req.Op)
	}
	// Collection stays with the CLI, and a job would block the request loop: refused here, never sent.
	for _, op := range append(slices.Clone(datasetWrites), wire.OpDatasetStats, wire.OpModelReview, wire.OpModelTrain, "nope") {
		r := forensicsCall(b, op)
		require.NotEmpty(t, r.Err, op)
		require.False(t, strings.Contains(r.Err, "daemon refused"), "%s reached the daemon", op)
	}
	require.Contains(t, call(b, editbackend.Request{Op: editbackend.OpForensics}).Err, "no forensics request")

	for _, op := range investigationOps {
		r := forensicsCall(b, op)
		require.Empty(t, r.Err, op)
		require.Equal(t, []string{"ok " + op}, r.Forensics.Notes)
	}

	end := b.end(9)
	require.Empty(t, end.Err)
	require.Equal(t, stDone, b.state)
	reqs := <-got
	ops := make([]string, 0, len(reqs))
	for _, r := range reqs {
		if r == nil {
			ops = append(ops, "END")
			continue
		}
		ops = append(ops, r.Op)
	}
	require.Equal(t, append(append([]string{wire.OpFindingsLs}, investigationOps...), "END"), ops)
	require.Contains(t, forensicsCall(b, wire.OpPing).Err, "not allowed at this point", "after end")
}

func jobRequest(id uint64, op string) *editbackend.Request {
	return &editbackend.Request{ID: id, Op: editbackend.OpForensicsJob,
		Forensics: &wire.Request{Op: op, Snapshot: "ds1", Name: "m"}}
}

func TestBackend_ModelOpsRefusedBeforeAuth(t *testing.T) {
	b, _ := newTestBackend(t)
	b.live = true
	b.dialForensics = func(string) (*ForensicsSession, error) {
		t.Error("dialed before AUTH")
		return nil, errors.New("no")
	}
	for _, op := range []string{wire.OpModelLs, wire.OpModelLoad, wire.OpModelUnload, wire.OpModelRm} {
		require.Contains(t, forensicsCall(b, op).Err, "not allowed at this point", op)
	}
	for _, op := range []string{wire.OpModelReview, wire.OpModelTrain} {
		require.Contains(t, b.handle(jobRequest(1, op)).Err, "not allowed at this point", op)
	}
	require.Contains(t, call(b, editbackend.Request{Op: editbackend.OpForensicsCancel}).Err, "not allowed at this point")

	// Nor between AUTH and the first forensics frame, or on another workflow's session.
	for _, st := range []backendState{stAuthed, stEditing, stForwarding, stConfig, stDone} {
		b.state = st
		require.Contains(t, b.handle(jobRequest(1, wire.OpModelTrain)).Err, "not allowed at this point", "state %d", st)
	}
}

// jobDaemon is a daemon whose fits report progress until release closes or the client hangs up.
type jobDaemon struct {
	release chan struct{}
	gone    chan struct{} // closed when the client hung up mid-fit
	mu      sync.Mutex
	got     []*wire.Request
	dials   int
}

func newJobDaemon() *jobDaemon {
	return &jobDaemon{release: make(chan struct{}), gone: make(chan struct{})}
}

func (d *jobDaemon) dial(password string) (*ForensicsSession, error) {
	client, server := net.Pipe()
	d.mu.Lock()
	d.dials++
	d.mu.Unlock()
	go d.serve(server)
	return NewForensicsSession(client, password)
}

func (d *jobDaemon) serve(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	_, _ = r.ReadString('\n')
	if pw, _ := r.ReadString('\n'); pw != "pw\n" {
		_ = wire.WriteError(conn, "authentication failed")
		return
	}
	_, _ = conn.Write([]byte("OK 0\n"))
	req, err := wire.ReadRequest(r)
	if err != nil {
		return
	}
	d.mu.Lock()
	d.got = append(d.got, req)
	d.mu.Unlock()
	for {
		if err := wire.WriteProgress(conn, forensics.Progress{Stage: "fitting", Done: 1, Total: 4}); err != nil {
			close(d.gone)
			return
		}
		select {
		case <-d.release:
			_ = wire.WriteResponse(conn, &wire.Response{Notes: []string{"trained"}})
			_, _ = r.ReadString('\n')
			return
		case <-time.After(5 * time.Millisecond):
		}
	}
}

// pipedBackend serves an AUTHed backend's request loop over pipes, like the window drives it.
type pipedBackend struct {
	b    *backend
	in   *io.PipeWriter
	w    *editbackend.Writer
	msgs chan editbackend.Message
	done chan error
	// early are replies read while waiting for another: a job's may overtake its cancel's.
	early map[uint64]editbackend.Message
}

func serveJobs(t *testing.T, d *jobDaemon) *pipedBackend {
	t.Helper()
	b, _ := authedBackend(t)
	b.dialForensics = d.dial
	reqR, reqW := io.Pipe()
	msgR, msgW := io.Pipe()
	b.out = editbackend.NewWriter(msgW)
	p := &pipedBackend{b: b, in: reqW, w: editbackend.NewWriter(reqW), msgs: make(chan editbackend.Message, 1024),
		done: make(chan error, 1), early: map[uint64]editbackend.Message{}}
	go func() {
		err := b.serve(editbackend.NewReader(reqR))
		b.cleanup()
		p.done <- err
		_ = msgW.Close()
	}()
	go func() {
		defer close(p.msgs)
		in := editbackend.NewReader(msgR)
		for {
			var m editbackend.Message
			if in.Read(&m) != nil {
				return
			}
			p.msgs <- m
		}
	}()
	t.Cleanup(func() { _ = reqW.Close() })
	p.send(t, &editbackend.Request{ID: 1, Op: editbackend.OpHello})
	p.reply(t, 1)
	p.send(t, &editbackend.Request{ID: 2, Op: editbackend.OpForensics, Forensics: &wire.Request{Op: wire.OpFindingsLs}})
	require.Empty(t, p.reply(t, 2).Err)
	return p
}

func (p *pipedBackend) send(t *testing.T, r *editbackend.Request) {
	t.Helper()
	require.NoError(t, p.w.Write(r))
}

// next is the next message match accepts; other replies are kept for reply, progress is dropped.
func (p *pipedBackend) next(t *testing.T, match func(*editbackend.Message) bool) editbackend.Message {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case m, ok := <-p.msgs:
			if !ok {
				t.Fatal("the backend closed its output")
			}
			if match(&m) {
				return m
			}
			if m.Kind == editbackend.KindReply {
				p.early[m.ID] = m
			}
		case <-timeout:
			t.Fatal("no such message from the backend")
		}
	}
}

func (p *pipedBackend) reply(t *testing.T, id uint64) editbackend.Message {
	t.Helper()
	if m, ok := p.early[id]; ok {
		return m
	}
	return p.next(t, func(m *editbackend.Message) bool { return m.Kind == editbackend.KindReply && m.ID == id })
}

func isJobProgress(m *editbackend.Message) bool {
	return m.Kind == editbackend.KindProgress && m.ForensicsProgress != nil
}

func waitClosed(t *testing.T, c <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(5 * time.Second):
		t.Fatal(what)
	}
}

func TestBackend_JobRunsBesideTheSession(t *testing.T) {
	d := newJobDaemon()
	p := serveJobs(t, d)
	p.send(t, jobRequest(3, wire.OpModelTrain))
	require.Equal(t, &forensics.Progress{Stage: "fitting", Done: 1, Total: 4}, p.next(t, isJobProgress).ForensicsProgress)

	p.send(t, &editbackend.Request{ID: 4, Op: editbackend.OpForensics, Forensics: &wire.Request{Op: wire.OpFinding}})
	require.Equal(t, []string{"ok " + wire.OpFinding}, p.reply(t, 4).Forensics.Notes, "a finding opens during a training")
	p.send(t, jobRequest(5, wire.OpModelReview))
	require.Contains(t, p.reply(t, 5).Err, "running", "two jobs at once")

	close(d.release)
	m := p.reply(t, 3)
	require.Empty(t, m.Err)
	require.Equal(t, []string{"trained"}, m.Forensics.Notes)
	require.Equal(t, []*wire.Request{{Op: wire.OpModelTrain, Snapshot: "ds1", Name: "m", Progress: true}}, d.got)

	// Only a review or a training is a job: nothing else reaches the daemon this way.
	for i, op := range append(slices.Clone(datasetWrites), wire.OpFindingsLs, wire.OpModelRm, "nope") {
		id := uint64(10 + i)
		p.send(t, jobRequest(id, op))
		require.Contains(t, p.reply(t, id).Err, "not available in the window", op)
	}
	p.send(t, &editbackend.Request{ID: 30, Op: editbackend.OpForensicsJob})
	require.Contains(t, p.reply(t, 30).Err, "no forensics request")
	require.Equal(t, 1, d.dials)
}

func TestBackend_JobCancelAndEOF(t *testing.T) {
	d := newJobDaemon()
	p := serveJobs(t, d)
	p.send(t, &editbackend.Request{ID: 3, Op: editbackend.OpForensicsCancel})
	require.Contains(t, p.reply(t, 3).Err, "nothing is running")
	p.send(t, jobRequest(4, wire.OpModelTrain))
	p.next(t, isJobProgress)
	p.send(t, &editbackend.Request{ID: 5, Op: editbackend.OpForensicsCancel})
	require.Empty(t, p.reply(t, 5).Err)
	require.NotEmpty(t, p.reply(t, 4).Err, "a canceled job answers with an error")
	waitClosed(t, d.gone, "the daemon still has its client after a cancel")

	// The session goes on, and the window going away (EOF) ends a second job too.
	d2 := newJobDaemon()
	p.b.mu.Lock()
	p.b.dialForensics = d2.dial
	p.b.mu.Unlock()
	p.send(t, jobRequest(6, wire.OpModelReview))
	p.next(t, isJobProgress)
	require.NoError(t, p.in.Close())
	require.NoError(t, <-p.done)
	waitClosed(t, d2.gone, "the daemon still has its client after EOF")
}

func TestBackend_DatasetWritesStillRefused(t *testing.T) {
	b, got := authedBackend(t)
	b.dialForensics = func(string) (*ForensicsSession, error) {
		t.Error("dialed for a dataset op")
		return nil, errors.New("no")
	}
	require.Empty(t, forensicsCall(b, wire.OpDatasetLs).Err)
	for _, op := range datasetWrites {
		require.Contains(t, forensicsCall(b, op).Err, "not available in the window", op)
		require.Contains(t, b.handle(jobRequest(1, op)).Err, "not available in the window", op)
	}
	b.end(9)
	require.Equal(t, []*wire.Request{{Op: wire.OpDatasetLs, Finding: 1}, nil}, <-got)
}
