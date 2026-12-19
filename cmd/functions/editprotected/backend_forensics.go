package editprotected

import (
	"errors"
	"fmt"
	"slices"

	"github.com/Virgula0/app-listener/internal/editbackend"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

// guiForensicsOps are the frames the GUI page may relay: investigation only. Dataset collection
// (start, stop, resume, rm) stays with the `forensics dataset` CLI.
var guiForensicsOps = []string{wire.OpFindingsLs, wire.OpFinding, wire.OpPivot, wire.OpRecords,
	wire.OpVerdict, wire.OpReport, wire.OpPing}

// forensics relays one frame on the AUTHed connection. The first turns it into a forensics session
// for good: no select, forward or config can follow on it (the daemon serves only frames after it).
func (b *backend) forensics(req *editbackend.Request) (*editbackend.Message, error) {
	if req.Forensics == nil {
		return nil, errors.New("no forensics request")
	}
	if !slices.Contains(guiForensicsOps, req.Forensics.Op) {
		return nil, fmt.Errorf("forensics op %q is not available in the window", req.Forensics.Op)
	}
	if b.fsess == nil {
		if b.session == nil {
			return nil, errors.New("no authenticated daemon connection")
		}
		b.fsess = &ForensicsSession{s: b.session}
		b.session, b.state = nil, stForensics
	}
	resp, err := b.fsess.Do(req.Forensics)
	if err != nil {
		return nil, err
	}
	return &editbackend.Message{Forensics: resp}, nil
}

func (b *backend) closeForensics() {
	if b.fsess != nil {
		_ = b.fsess.Close()
		b.fsess = nil
	}
}
