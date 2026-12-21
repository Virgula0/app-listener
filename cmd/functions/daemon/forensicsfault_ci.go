//go:build ci

package daemon

import (
	"context"
	"fmt"
	"os"
	"strings"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/forensics/store"
)

// Compiled only with -tags ci, which release builds never set. forensicsFaultEnv lists probes
// ("monitor", "network") whose attach fails, so the integration suite can show a degraded segment
// next to a guard that still denies. forensicsStartEnv starts a dataset of that name at daemon
// start: the suite has no forensics client of its own (the socket admits only this binary).
const (
	forensicsFaultEnv = "APPLISTENER_TEST_FORENSICS_FAIL"
	forensicsStartEnv = "APPLISTENER_TEST_FORENSICS_START"
)

func injectedForensicsFault(probe string) error {
	for p := range strings.SplitSeq(os.Getenv(forensicsFaultEnv), ",") {
		if p == probe {
			return fmt.Errorf("injected %s attach failure", probe)
		}
	}
	return nil
}

func testForensicsAutostart(f *forensicsService) bool {
	name := os.Getenv(forensicsStartEnv)
	if name == "" {
		return false
	}
	if _, err := f.handler(); err != nil {
		log.Errorf("test: forensics autostart: %v", err)
		return true
	}
	ds, seg, err := f.coll.Start(context.Background(), store.DatasetConfig{Name: name})
	if err != nil {
		log.Errorf("test: forensics autostart: %v", err)
		return true
	}
	log.Warnf("test: forensics dataset %s collecting (segment %d)", ds.ID, seg.ID)
	return true
}
