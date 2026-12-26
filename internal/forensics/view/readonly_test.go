package view

import (
	"errors"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

func TestReadOnlyClient_RefusesMutatingOps(t *testing.T) {
	c := &fakeClient{}
	ro := ReadOnlyClient(c)
	for _, op := range []string{wire.OpVerdict, wire.OpReport, wire.OpDatasetStart, wire.OpDatasetStop,
		wire.OpDatasetResume, wire.OpDatasetRm, wire.OpDatasetLs, "unknown"} {
		if _, err := ro.Do(&wire.Request{Op: op}); !errors.Is(err, ErrReadOnly) {
			t.Errorf("%s: %v, want ErrReadOnly", op, err)
		}
	}
	if len(c.reqs) != 0 {
		t.Fatalf("refused ops reached the client: %+v", c.reqs)
	}
	for _, op := range []string{wire.OpFindingsLs, wire.OpFinding, wire.OpPivot, wire.OpRecords, wire.OpPing} {
		if _, err := ro.Do(&wire.Request{Op: op}); err != nil {
			t.Errorf("%s: %v", op, err)
		}
	}
	if len(c.reqs) != 5 {
		t.Fatalf("read ops sent %d frames, want 5", len(c.reqs))
	}
}
