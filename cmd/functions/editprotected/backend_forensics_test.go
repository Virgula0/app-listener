package editprotected

import (
	"bufio"
	"bytes"
	"net"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Virgula0/app-listener/internal/editbackend"
	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

// investigationOps are every wire op the GUI page sends.
var investigationOps = []string{wire.OpFindingsLs, wire.OpFinding, wire.OpPivot, wire.OpRecords,
	wire.OpVerdict, wire.OpReport, wire.OpPing}

func forensicsCall(b *backend, op string) *editbackend.Message {
	return call(b, editbackend.Request{Op: editbackend.OpForensics, Forensics: &wire.Request{Op: op, Finding: 1}})
}

func TestBackend_ForensicsOpsRefusedBeforeAuth(t *testing.T) {
	b, _ := newTestBackend(t)
	b.live = true
	for _, op := range append(investigationOps, wire.OpDatasetLs, wire.OpDatasetStart) {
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
	// Collection stays with the CLI: refused here, never sent.
	for _, op := range []string{wire.OpDatasetStart, wire.OpDatasetStop, wire.OpDatasetRm, "nope"} {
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
