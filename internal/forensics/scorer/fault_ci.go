//go:build ci

package scorer

import "github.com/Virgula0/app-listener/internal/forensics/model"

// FaultCrash is the episode id that crashes the worker. Compiled only with -tags ci, which release
// builds never set: the integration suite shows a crash degrades scoring, not enforcement.
const FaultCrash = "test:crash"

func injectedFault(s *model.Sample) error {
	if s.Episode == FaultCrash {
		panic("injected scorer crash")
	}
	return nil
}
