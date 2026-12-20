package guard

import (
	"fmt"
	"os"
	"path/filepath"
)

// TrustSnapshot reports a live whitelist row as Allowed and a blacklist row as Blocked, and drops
// both once their guard stops.
func (s *guardUnitTest) TestTrustSnapshotReadsRows() {
	if os.Getuid() != 0 {
		s.T().Skip("Skipping BPF test: requires root")
	}
	allowed := filepath.Join("/tmp", fmt.Sprintf("trust-allowed-%d", os.Getpid()))
	blocked := filepath.Join("/tmp", fmt.Sprintf("trust-blocked-%d", os.Getpid()))
	for _, p := range []string{allowed, blocked} {
		s.Require().NoError(copySelf(p))
		defer os.Remove(p)
	}
	aEntry, err := ComputeBinaryEntry(allowed)
	s.Require().NoError(err)
	bEntry, err := ComputeBinaryEntry(blocked)
	s.Require().NoError(err)
	aKey, bKey := keyOf(s.T(), allowed), keyOf(s.T(), blocked)

	wl := s.newGuardedTree(s.T().TempDir(), []BinaryEntry{aEntry}, nil)
	bl, err := NewGuard(s.T().TempDir(), ModeBlacklist, []BinaryEntry{bEntry}, true, 0, WithEagerPopulate())
	s.Require().NoError(err)
	s.Require().NoError(bl.Start())

	rows, err := TrustSnapshot()
	s.Require().NoError(err)
	s.Require().True(rows[aKey].Allowed, "whitelisted %s: %+v", allowed, rows[aKey])
	s.Require().False(rows[aKey].Blocked)
	s.Require().True(rows[bKey].Blocked, "blacklisted %s: %+v", blocked, rows[bKey])
	s.Require().False(rows[bKey].Allowed)

	bl.Stop()
	wl.Stop()
	rows, err = TrustSnapshot()
	s.Require().NoError(err)
	s.Require().False(rows[aKey].Allowed || rows[bKey].Blocked, "rows outlived their guards: %+v %+v",
		rows[aKey], rows[bKey])
}
