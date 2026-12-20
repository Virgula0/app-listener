//go:build !ml_xla

package aetrain

import (
	"strconv"

	"github.com/gomlx/compute"
	"github.com/gomlx/compute/gobackend"
)

// newBackend is the pure-Go backend. no_probe skips the DRAM probe (a 256-512 MiB buffer and a
// cache file write); intra_call_parallelism caps workers without "parallelism", which prints to
// stdout (the helper's pipe).
func newBackend(workers int) (compute.Backend, error) {
	return gobackend.New("no_probe,intra_call_parallelism=" + strconv.Itoa(workers))
}
