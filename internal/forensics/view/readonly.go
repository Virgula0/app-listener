package view

import (
	"fmt"

	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

// ReadOnlyClient forwards only the ops that read (list, finding, pivot, records, model list, ping) and
// refuses every other one, unknown ops included, before anything is sent: the served mirror's
// client, so no key it maps to a verdict or an export can reach the daemon.
func ReadOnlyClient(c Client) Client { return readOnlyClient{c} }

type readOnlyClient struct{ c Client }

func (r readOnlyClient) Do(req *wire.Request) (*wire.Response, error) {
	switch req.Op {
	case wire.OpFindingsLs, wire.OpFinding, wire.OpPivot, wire.OpRecords, wire.OpModelLs, wire.OpPing:
		return r.c.Do(req)
	}
	return nil, fmt.Errorf("%w (op %q)", ErrReadOnly, req.Op)
}
