//go:build ci

package daemon

import (
	"os"
	"time"
)

// checkAfterEnv is how long after READY=1 the integration suite's daemon looks for a release. Compiled
// only with -tags ci, which release builds never set.
const checkAfterEnv = "APPLISTENER_TEST_CATALOG_CHECK_AFTER"

func catalogCheckTimes() checkTimes {
	t := defaultCheckTimes
	if d, err := time.ParseDuration(os.Getenv(checkAfterEnv)); err == nil {
		t.first, t.poll = d, time.Second
	}
	return t
}
