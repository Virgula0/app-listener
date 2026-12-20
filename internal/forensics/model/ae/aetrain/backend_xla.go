//go:build ml_xla

package aetrain

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/gomlx/compute"
	"github.com/gomlx/go-xla/compute/xla"
)

// pjrtPluginEnv names the PJRT plugin (.so) the user installed. We never ship or fetch one: the
// autoinstall package is not linked, and an absolute path skips the plugin search entirely.
const pjrtPluginEnv = "APPLISTENER_PJRT_PLUGIN"

// newBackend is XLA through the user's PJRT plugin (training only; scoring is always ae's own
// evaluator). XLA sizes its own thread pool, so workers is unused.
func newBackend(int) (compute.Backend, error) {
	plugin := os.Getenv(pjrtPluginEnv)
	if !filepath.IsAbs(plugin) {
		return nil, fmt.Errorf("ml_xla build: set %s to the absolute path of a PJRT plugin", pjrtPluginEnv)
	}
	xla.EnableAutoInstall(false)
	return xla.New(plugin)
}
