package editprotected

import (
	"bufio"
	"context"
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

// fakeForensicsDaemon answers AUTH with a watch list, then serves frames with reply until END.
func fakeForensicsDaemon(t *testing.T, conn net.Conn, password string,
	reply func(*wire.Request) (*wire.Response, string),
) <-chan []*wire.Request {
	t.Helper()
	got := make(chan []*wire.Request, 1)
	go func() {
		defer conn.Close()
		r := bufio.NewReader(conn)
		var reqs []*wire.Request
		defer func() { got <- reqs }()
		auth, _ := r.ReadString('\n')
		pw, _ := r.ReadString('\n')
		if auth != "AUTH\n" || pw != password+"\n" {
			_ = wire.WriteError(conn, "authentication failed")
			return
		}
		_, _ = conn.Write([]byte("OK 2\n/home/alice/.ssh\n/home/alice/.gnupg\n"))
		for {
			req, err := wire.ReadRequest(r)
			if err != nil {
				if errors.Is(err, wire.ErrEnd) {
					reqs = append(reqs, nil) // marks END
				}
				return
			}
			reqs = append(reqs, req)
			resp, refusal := reply(req)
			if refusal != "" {
				_ = wire.WriteError(conn, refusal)
				continue
			}
			_ = wire.WriteResponse(conn, resp)
		}
	}()
	return got
}

func TestForensicsSession_AuthThenFramesThenEnd(t *testing.T) {
	client, server := net.Pipe()
	got := fakeForensicsDaemon(t, server, "pw", func(req *wire.Request) (*wire.Response, string) {
		if req.Op == wire.OpDatasetRm {
			return nil, "no such dataset"
		}
		return &wire.Response{Notes: []string{"ok " + req.Op}}, ""
	})

	s, err := NewForensicsSession(client, "pw")
	require.NoError(t, err)
	resp, err := s.Do(&wire.Request{Op: wire.OpDatasetLs})
	require.NoError(t, err)
	require.Equal(t, []string{"ok " + wire.OpDatasetLs}, resp.Notes)

	_, err = s.Do(&wire.Request{Op: wire.OpDatasetRm, Dataset: "x"})
	var remote *wire.RemoteError
	require.ErrorAs(t, err, &remote)
	require.Equal(t, "no such dataset", remote.Reason)

	resp, err = s.Do(&wire.Request{Op: wire.OpFindingsLs})
	require.NoError(t, err, "an ERR frame leaves the session usable")
	require.Equal(t, []string{"ok " + wire.OpFindingsLs}, resp.Notes)
	require.NoError(t, s.Close())

	reqs := <-got
	require.Equal(t, []*wire.Request{
		{Op: wire.OpDatasetLs}, {Op: wire.OpDatasetRm, Dataset: "x"}, {Op: wire.OpFindingsLs}, nil,
	}, reqs, "frames in order, then END")
}

func TestForensicsSession_AuthRefused(t *testing.T) {
	client, server := net.Pipe()
	got := fakeForensicsDaemon(t, server, "right", nil)
	_, err := NewForensicsSession(client, "wrong")
	require.ErrorContains(t, err, "authentication failed")
	require.Empty(t, <-got)
}

func TestForensicsSession_RefusesLineBreakInPassword(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	_, err := NewForensicsSession(client, "pw\nFORENSICS 2")
	require.ErrorContains(t, err, "line break")
}

func TestForensicsSession_PingSendsPingFrame(t *testing.T) {
	client, server := net.Pipe()
	got := fakeForensicsDaemon(t, server, "pw", func(*wire.Request) (*wire.Response, string) {
		return &wire.Response{}, ""
	})
	s, err := NewForensicsSession(client, "pw")
	require.NoError(t, err)
	require.NoError(t, s.Ping())
	require.NoError(t, s.Close())
	require.Equal(t, []*wire.Request{{Op: wire.OpPing}, nil}, <-got)
}

// A cancel must reach the daemon while a request waits: Close would wait for that request.
func TestRunForensicsJob_CancelDropsTheConnection(t *testing.T) {
	d := newJobDaemon()
	ctx, cancel := context.WithCancel(context.Background())
	dial := func() (JobSession, error) { return d.dial("pw") }
	_, err := RunForensicsJob(ctx, dial, &wire.Request{Op: wire.OpModelTrain}, func(forensics.Progress) { cancel() })
	require.ErrorIs(t, err, context.Canceled)
	waitClosed(t, d.gone, "the daemon still has its client")

	_, err = RunForensicsJob(ctx, func() (JobSession, error) {
		t.Error("dialed for a job canceled before it began")
		return nil, errors.New("no")
	}, &wire.Request{Op: wire.OpModelTrain}, nil)
	require.ErrorIs(t, err, context.Canceled)

	done := newJobDaemon()
	close(done.release)
	resp, err := RunForensicsJob(context.Background(), func() (JobSession, error) { return done.dial("pw") },
		&wire.Request{Op: wire.OpModelReview}, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"trained"}, resp.Notes)
}
