//go:build ci

package daemon

import (
	"os"
	"time"

	log "github.com/sirupsen/logrus"
)

// Each names a file the daemon waits for at one point, so the integration suite can change the
// filesystem inside that window deterministically. Compiled only with -tags ci, which release builds
// never set.
const (
	reloadGateEnv = "APPLISTENER_TEST_RELOAD_GATE" // between config validation and guard build
	trustGateEnv  = "APPLISTENER_TEST_TRUST_GATE"  // between the guards' start and the trust apply
	startGateEnv  = "APPLISTENER_TEST_START_GATE"  // between a killed run's pins and this start's guards
	unlockGateEnv = "APPLISTENER_TEST_UNLOCK_GATE" // between the guards' attach and the vaults' unlock
)

func awaitReloadGate() { awaitGate(reloadGateEnv, "reload paused before guard build") }

func awaitTrustGate() { awaitGate(trustGateEnv, "trust apply paused") }

func awaitStartGate() { awaitGate(startGateEnv, "start paused") }

func awaitUnlockGate() { awaitGate(unlockGateEnv, "unlock paused") }

func awaitGate(env, what string) {
	gate := os.Getenv(env)
	if gate == "" {
		return
	}
	log.Warnf("test: %s", what)
	for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); {
		if _, err := os.Stat(gate); err == nil {
			_ = os.Remove(gate)
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}
