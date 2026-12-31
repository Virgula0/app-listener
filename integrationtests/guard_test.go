package integrationtests

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
)

// ---------------------------------------------------------------
// Guard helpers
// ---------------------------------------------------------------

type guardEvent struct {
	Type    string
	Comm    string
	Path    string
	PID     int
	Dest    string
	Blocked bool
	UID     int
}

func parseGuardEvents(logContent string) []guardEvent {
	var events []guardEvent
	for line := range strings.SplitSeq(logContent, "\n") {
		_, rest, ok := strings.Cut(line, "GUARD|")
		if !ok {
			continue
		}
		parts := strings.SplitN(rest, "|", 7)
		if len(parts) < 7 {
			continue
		}
		blocked, _ := strconv.ParseBool(parts[5])
		pid, _ := strconv.Atoi(parts[3])
		uid, _ := strconv.Atoi(parts[6])
		events = append(events, guardEvent{
			Type:    parts[0],
			Comm:    parts[1],
			Path:    parts[2],
			PID:     pid,
			Dest:    parts[4],
			Blocked: blocked,
			UID:     uid,
		})
	}
	return events
}

// guardDeltaEvents returns guard events that appear in newLog but not in oldLog,
// using line-based diff.
func guardDeltaEvents(oldLog, newLog string) []guardEvent {
	oldEvents := parseGuardEvents(oldLog)
	newEvents := parseGuardEvents(newLog)

	if len(newEvents) <= len(oldEvents) {
		return nil
	}
	return newEvents[len(oldEvents):]
}

// guardReadyTimeout: loading the guard is verifier work, over 10 s on a busy host.
const guardReadyTimeout = 90 * time.Second

func (s *IntegrationSuite) startGuardStd(c testcontainers.Container, guardPath string, extraFlags ...string) {
	flags := strings.Join(extraFlags, " ")
	s.guardLogPath = fmt.Sprintf("/tmp/guard-%d.log", time.Now().UnixNano())
	cmd := fmt.Sprintf("nohup /app-listener guard %s --headless %s > %s 2>&1 &", guardPath, flags, s.guardLogPath)
	s.guardPID = s.capturePID(c, cmd)

	logContent, ok := s.waitForGuardStd(c, "guard started", guardReadyTimeout)
	if !ok {
		s.Require().Failf("guard should become ready", "guard log:\n%s", logContent)
	}

	// Readiness = the polled log markers (hooks attached + readers started)
	// plus the captured PID being alive. No fixed settle sleep: the markers
	// are printed after the kernel attachments complete.
	code, out := s.exec(c, []string{"sh", "-c",
		fmt.Sprintf("kill -0 %d 2>/dev/null && echo alive || echo dead", s.guardPID)})
	s.Require().Equalf(0, code, "guard process not running after start: %s", out)
}

func (s *IntegrationSuite) waitForGuardStd(c testcontainers.Container, needle string, timeout time.Duration) (string, bool) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		_, out := s.exec(c, []string{"sh", "-c", fmt.Sprintf("cat %s 2>/dev/null || true", s.guardLogPath)})
		if strings.Contains(out, needle) {
			return out, true
		}
		time.Sleep(200 * time.Millisecond)
	}
	_, out := s.exec(c, []string{"sh", "-c", fmt.Sprintf("cat %s 2>/dev/null || true", s.guardLogPath)})
	return out, false
}

func (s *IntegrationSuite) readGuardLog(c testcontainers.Container) string {
	_, out := s.exec(c, []string{"sh", "-c", fmt.Sprintf("cat %s 2>/dev/null || true", s.guardLogPath)})
	return out
}

func (s *IntegrationSuite) stopGuard(c testcontainers.Container) {
	if s.guardPID != 0 {
		s.exec(c, []string{"sh", "-c", fmt.Sprintf("kill %d 2>/dev/null || true", s.guardPID)})
		if !s.awaitGone(c, s.guardPID, 3*time.Second) {
			// Fallback sweep, then keep polling.
			s.exec(c, []string{"sh", "-c", "pkill -f 'app-[l]istener guard' || true"})
			s.awaitGone(c, s.guardPID, 3*time.Second)
		}
		s.guardPID = 0
	} else {
		s.exec(c, []string{"sh", "-c", "pkill -f 'app-[l]istener' || true"})
	}
	// Invariant for the pooled container: no LIVE stray app-listener process
	// may survive into the next test (zombies reaped by docker-init are
	// harmless — see noLiveAppListenerProcs).
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		code, _ := s.exec(c, []string{"sh", "-c", noLiveAppListenerProcs})
		if code == 0 {
			return
		}
		s.exec(c, []string{"sh", "-c", "pkill -f 'app-[l]istener' || true"})
		time.Sleep(200 * time.Millisecond)
	}
	s.Require().Fail("guard cleanup", "stray app-listener processes survived stopGuard")
}

func (s *IntegrationSuite) requireBlockedEvent(events []guardEvent, expectedType string, comms ...string) {
	for _, e := range events {
		if e.Type == expectedType && e.Blocked {
			if len(comms) == 0 {
				return
			}
			if slices.Contains(comms, e.Comm) {
				return
			}
		}
	}
	commsStr := ""
	if len(comms) > 0 {
		commsStr = fmt.Sprintf(" (comm in %v)", comms)
	}
	s.Require().Failf("missing blocked event",
		"expected blocked GUARD|%s%s, got %v", expectedType, commsStr, events)
}

// requireCatBlocked asserts the live-guard control (a plain `cat` of a guarded file) produced a
// blocked event. uutils (ubuntu:latest) stat(2)s first and is denied at STAT; GNU cat opens
// directly and is denied at OPEN. Either proves enforcement.
func (s *IntegrationSuite) requireCatBlocked(events []guardEvent) {
	for _, e := range events {
		if e.Comm == "cat" && e.Blocked && (e.Type == "OPEN" || e.Type == "STAT") {
			return
		}
	}
	s.Require().Failf("cat control not blocked",
		"expected a blocked OPEN or STAT from cat, got %v", events)
}

// awaitCatBlocked is requireCatBlocked on the events since before, and returns the log: the guard logs
// a denial after the denied call has returned.
func (s *IntegrationSuite) awaitCatBlocked(c testcontainers.Container, before string) string {
	blocked := func(e guardEvent) bool { return e.Comm == "cat" && e.Blocked && (e.Type == "OPEN" || e.Type == "STAT") }
	log := s.readGuardLog(c)
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); log = s.readGuardLog(c) {
		if slices.ContainsFunc(guardDeltaEvents(before, log), blocked) {
			return log
		}
		time.Sleep(200 * time.Millisecond)
	}
	s.requireCatBlocked(guardDeltaEvents(before, log))
	return log
}

// requireNoBlockedEvent: no program, or none of comms if given, was refused that event.
func (s *IntegrationSuite) requireNoBlockedEvent(events []guardEvent, unexpectedType string, comms ...string) {
	for _, e := range events {
		if e.Type == unexpectedType && e.Blocked && (len(comms) == 0 || slices.Contains(comms, e.Comm)) {
			s.Require().Failf("unexpected blocked event",
				"got unexpected blocked GUARD|%s (from %s)", unexpectedType, e.Comm)
		}
	}
}

// ---------------------------------------------------------------
// Test: inode-number reuse — stale guard_inodes entries must not
// deny files that now live outside the guard's own watch root
// ---------------------------------------------------------------

// Regression: inode reuse. guard_inodes is keyed by (dev, ino) and never pruned, so when a guarded
// file is deleted and ext4 reuses its inode number in another tree, the stale entry denied the new
// file (broke git on unguarded repos). A decision must be confined to the watch root: a match
// counts only if the dentry chain contains the root inode.
func (s *IntegrationSuite) TestGuard_InodeReuse_StaleEntryOutsideTree() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})
	s.exec(c, []string{"mkdir", "-p", "/outside"})
	s.exec(c, []string{"sh", "-c", "echo 'inside content' > /watch/inside.txt"})
	s.exec(c, []string{"sh", "-c", "echo 'victim content' > /watch/victim.txt"})

	// mv is whitelisted so the rename-out succeeds while every other
	// process stays blocked on the guarded tree.
	s.startGuardStd(c, "/watch", "-w", "/usr/bin/mv")
	logBefore := s.readGuardLog(c)

	// Positive control: files inside the tree stay guarded — the fix must
	// not weaken protection of the guard's own watch root.
	code, out := s.exec(c, []string{"sh", "-c", "cat /watch/inside.txt > /dev/null 2>&1"})
	s.Require().NotEqualf(0, code, "cat on in-tree file should be blocked: %s", out)

	// Simulate inode reuse deterministically: rename(2) preserves (dev,
	// ino), so the inode scanned into guard_inodes under /watch now lives
	// in /outside — exactly the state produced by ext4 reusing a freed
	// inode number for a file in a different tree.
	code, out = s.exec(c, []string{"mv", "/watch/victim.txt", "/outside/victim.txt"})
	s.Require().Equalf(0, code, "whitelisted mv should move victim out of the tree: %s", out)

	// Regression capture: with the stale entry still matching its inode,
	// this cat was denied before the root-confinement fix; it must succeed
	// now because /outside/victim.txt's ancestor chain contains no node
	// of the /watch tree.
	code, out = s.exec(c, []string{"sh", "-c", "cat /outside/victim.txt"})
	s.Require().Equalf(0, code, "out-of-tree victim must not be denied by its stale map entry: %s", out)
	s.Require().Contains(out, "victim content")

	// The in-tree positive control must have produced a blocked OPEN event
	// from cat.
	s.awaitCatBlocked(c, logBefore)

	s.stopGuard(c)
}

// Deep-path variant of the inode-reuse regression: a stale entry used by a file 15 levels below /
// (browser-profile depth) exhausted the short bound of the path_* map-hit checks and failed closed,
// denying the unguarded file. Every direct map-hit check must reach the root node (or fs root)
// before the bound is spent.
func (s *IntegrationSuite) TestGuard_InodeReuse_StaleEntryOutsideTree_Deep() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})
	s.exec(c, []string{"mkdir", "-p", "/outside"})
	s.exec(c, []string{"sh", "-c", "echo 'inside content' > /watch/inside.txt"})
	s.exec(c, []string{"sh", "-c", "echo 'deep victim content' > /watch/deep.txt"})

	// The stale entry must sit 15 levels below / : each rename-out below
	// preserves (dev, ino), so the inode scanned under /watch lives at a
	// path deeper than the old 8-step root-walk bound could reach.
	s.startGuardStd(c, "/watch", "-w", "/usr/bin/mv")
	logBefore := s.readGuardLog(c)

	// Positive control: in-tree access stays blocked.
	code, out := s.exec(c, []string{"sh", "-c", "cat /watch/inside.txt > /dev/null 2>&1"})
	s.Require().NotEqualf(0, code, "cat on in-tree file should be blocked: %s", out)

	const deep = "/outside/a/b/c/d/e/f/g/h/i/j/k/l/m"
	s.exec(c, []string{"sh", "-c", "mkdir -p " + deep})
	code, out = s.exec(c, []string{"mv", "/watch/deep.txt", deep + "/victim.txt"})
	s.Require().Equalf(0, code, "whitelisted mv should move victim out of the tree: %s", out)

	// Regression capture: unlink of the deep out-of-tree file was denied
	// by bound-8 fail-closed exhaustion before the bound raise; it must
	// succeed now.
	code, out = s.exec(c, []string{"sh", "-c", "cat " + deep + "/victim.txt"})
	s.Require().Equalf(0, code, "deep out-of-tree victim must not be denied by its stale map entry: %s", out)
	s.Require().Contains(out, "deep victim content")

	code, out = s.exec(c, []string{"rm", deep + "/victim.txt"})
	s.Require().Equalf(0, code, "rm on deep out-of-tree victim must not be denied by its stale map entry: %s", out)

	// A pure access(2) probe on the stale inode must pass too: access(2) is not
	// hooked (inode_permission has no dentry to confine against, so it could
	// only ever produce false positives).
	s.exec(c, []string{"sh", "-c", "echo 'probe content' > " + deep + "/victim.txt"})
	code, out = s.exec(c, []string{"sh", "-c", "[ -r " + deep + "/victim.txt ]"})
	s.Require().Equalf(0, code, "access probe on stale out-of-tree inode must succeed: %s", out)

	// The in-tree positive control must still have produced a blocked OPEN
	// event from cat.
	s.awaitCatBlocked(c, logBefore)

	s.stopGuard(c)
}

// Regression: destination-side rename/link leak. A DIRECTORY inode scanned under the watch root and
// moved exactly `bound` levels deep under / makes the destination-parent walk land on the fs root
// at the last iteration; the root is only recognized on the NEXT hop, so the loop used to fail
// closed and deny the unguarded op. The post-loop fs-root probe must resolve the exact-bound chain
// and allow it.
func (s *IntegrationSuite) TestGuard_InodeReuse_StaleDir_DeepDestRename() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})
	s.exec(c, []string{"mkdir", "-p", "/watch/gone"})
	s.exec(c, []string{"sh", "-c", "echo 'inside content' > /watch/inside.txt"})
	s.exec(c, []string{"sh", "-c", "echo 'outside content' > /outside-src.txt"})

	s.startGuardStd(c, "/watch", "-w", "/usr/bin/mv")
	logBefore := s.readGuardLog(c)

	// Positive control: the in-tree dir stays guarded.  touch on a missing
	// file goes through mknod, so the blocked event type is MKNOD.
	code, out := s.exec(c, []string{"sh", "-c", "touch /watch/gone/x > /dev/null 2>&1"})
	s.Require().NotEqualf(0, code, "touch in in-tree dir should be blocked: %s", out)

	// /o + 10 nested dirs puts 'gone' at exactly 12 levels under / (the
	// current second-walk bound); its chain to the filesystem root is
	// settled only on the hop past the last iteration.
	const deep = "/o/1/2/3/4/5/6/7/8/9/10"
	s.exec(c, []string{"sh", "-c", "mkdir -p " + deep})
	code, out = s.exec(c, []string{"mv", "/watch/gone", deep + "/gone"})
	s.Require().Equalf(0, code, "whitelisted mv should move dir out of the tree: %s", out)

	// Regression capture: ln sources /outside-src.txt (out-of-tree, clean)
	// and links INTO the stale deep dir.  The destination-parent walk hits
	// gone's stale map entry and previously failed closed at the boundary,
	// denying the link; it must succeed now.
	code, out = s.exec(c, []string{"ln", "/outside-src.txt", deep + "/gone/link.txt"})
	s.Require().Equalf(0, code, "link into stale deep dest dir must not be denied by its stale dir entry: %s", out)

	// And a rename into the stale deep dir via a non-whitelisted binary:
	// /dup-mv is a copy of mv, so path_rename's destination-parent check
	// really applies (mv itself is whitelisted for the setup moves).
	s.exec(c, []string{"cp", "/usr/bin/mv", "/dup-mv"})
	code, out = s.exec(c, []string{"/dup-mv", "/outside-src.txt", deep + "/gone/incoming.txt"})
	s.Require().Equalf(0, code, "rename into stale deep dest dir must not be denied by its stale dir entry: %s", out)

	// The in-tree positive control must still have produced a blocked MKNOD
	// event from touch.
	logAfter := s.readGuardLog(c)
	s.requireBlockedEvent(guardDeltaEvents(logBefore, logAfter), "MKNOD", "touch")

	s.stopGuard(c)
}

// Regression for the Steam/Docker-overlay false-DENY: deleting a tracked file used to leave its
// (dev, ino) in guard_inodes until the next ReconcileInodes (up to inodeGCEvery, 1h), a window in
// which the freed number could go to an unrelated file and be denied by root_in_chain's fail-closed
// handling of a too-deep chain (see the InodeReuse tests). guard_inode_free evicts it when the unlink
// frees the inode, before rm returns, no sweep involved (the delete hooks can't: the kernel may
// still refuse the delete after them, TestDaemon_FailedRmdirKeepsRootGuarded).
//
// Eviction is asserted by querying guard_inodes with bpftool (dir counterpart:
// PathRmdirEvictsInodeImmediately; hard-link case: PathUnlinkKeepsGuardOnSurvivingHardlink).
//
// Deliberately deletes a file with LINK COUNT 1: eviction happens only on the FINAL unlink
// (guard_inodes is keyed on (dev, ino), so evicting while another name resolves to the inode would
// unguard live content). The reuse window only opens when the inode is actually freed, i.e.
// nlink==1.
func (s *IntegrationSuite) TestGuard_PathUnlinkEvictsInodeImmediately() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.installBPFTool(c)

	s.exec(c, []string{"sh", "-c", "echo 'inside content' > /watch/inside.txt"})
	s.exec(c, []string{"sh", "-c", "echo 'victim content' > /watch/victim.txt"})

	// Captured before the guard starts: under whitelist enforcement stat(2) goes through
	// inode_getattr and is denied to non-whitelisted callers. (dev, ino) don't change until the
	// unlink below.
	code, out := s.exec(c, []string{"sh", "-c", "stat -c '%d %i %h' /watch/victim.txt"})
	s.Require().Equalf(0, code, "stat on victim failed: %s", out)
	fields := strings.Fields(out)
	s.Require().Lenf(fields, 3, "unexpected stat output: %q", out)
	// The whole point of this test: the inode is genuinely freed by the
	// unlink, which is the only case that opens the inode-reuse window.
	s.Require().Equalf("1", fields[2], "victim must have exactly one link for this test: %q", out)
	keyHex, err := le64HexKey(fields[0], fields[1])
	s.Require().NoError(err)

	s.startGuardStd(c, "/watch", "-w", "/usr/bin/rm")
	logBefore := s.readGuardLog(c)

	// Positive control: the tree is guarded.
	code, out = s.exec(c, []string{"sh", "-c", "cat /watch/inside.txt > /dev/null 2>&1"})
	s.Require().NotEqualf(0, code, "cat on in-tree file should be blocked: %s", out)

	mapID := s.guardInodesMapID(c, s.guardPID)
	lookupCmd := "bpftool map lookup id " + mapID + " key hex " + keyHex

	// Sanity check: a broken key encoding would make the eviction assertion
	// below pass for the wrong reason.
	code, out = s.exec(c, []string{"sh", "-c", lookupCmd})
	s.Require().Equalf(0, code, "victim must be present in guard_inodes before the unlink: %s", out)

	code, out = s.exec(c, []string{"rm", "/watch/victim.txt"})
	s.Require().Equalf(0, code, "whitelisted rm should delete the in-tree name: %s", out)

	// Regression capture: before the fix, this entry survived until the next
	// hourly ReconcileInodes sweep, so a reused inode number was denied.
	code, out = s.exec(c, []string{"sh", "-c", lookupCmd})
	s.Require().NotEqualf(0, code, "the deleted file's inode must be evicted from guard_inodes immediately: %s", out)

	// The in-tree positive control must still have produced a blocked OPEN
	// event from cat.
	s.awaitCatBlocked(c, logBefore)

	s.stopGuard(c)
}

// installBPFTool installs the standalone bpftool package (no linux-tools-generic
// dependency, ~2s, three small packages) inside the container. Only tests that
// must inspect live BPF map state directly need this — every other guard
// behavior is provable through observable filesystem/process outcomes alone.
// installBPFTool makes bpftool available for the tests that read a live BPF map. The install needs
// the network, so each step is bounded: without a timeout an unreachable apt mirror blocks the
// docker exec forever and the whole suite hangs with no output. A container that cannot get
// bpftool skips the test rather than hanging or failing as if the guard were broken.
func (s *IntegrationSuite) installBPFTool(c testcontainers.Container) {
	_, out := s.aptInstall(c, "bpftool", "bpftool")

	code, _ := s.exec(c, []string{"sh", "-c", "command -v bpftool >/dev/null 2>&1"})
	if code != 0 {
		s.T().Skipf("bpftool could not be installed in the container (no network or apt mirror "+
			"unreachable) — this test reads the live guard_inodes map and needs it: %s", out)
	}
}

// guardInodesMapID resolves the BPF map ID of pid's own guard_inodes map via its fd table
// (/proc/<pid>/fd, fdinfo) rather than `bpftool name guard_inodes`: names aren't namespace-scoped,
// so a bare lookup also matches a real daemon's map on the host and bpftool refuses with "several
// maps match this handle".
func (s *IntegrationSuite) guardInodesMapID(c testcontainers.Container, pid int) string {
	script := fmt.Sprintf(`
for fd in /proc/%[1]d/fd/*; do
  t=$(readlink "$fd" 2>/dev/null) || continue
  case "$t" in
    anon_inode:bpf-map*) ;;
    *) continue ;;
  esac
  id=$(awk '/^map_id:/{print $2}' "/proc/%[1]d/fdinfo/$(basename "$fd")" 2>/dev/null)
  [ -n "$id" ] || continue
  bpftool map show id "$id" -j 2>/dev/null | grep -q '"name":"guard_inodes"' && echo "$id"
done
exit 0
`, pid)
	// The loop's own exit status is whatever its LAST fd happened to match
	// (usually not the one we want) — irrelevant here since correctness is
	// checked below from stdout content, not this exit code.
	code, out := s.exec(c, []string{"sh", "-c", script})
	s.Require().Equalf(0, code, "resolving guard_inodes map id for pid %d: %s", pid, out)
	ids := strings.Fields(out)
	s.Require().Lenf(ids, 1, "expected exactly one guard_inodes map owned by pid %d, got: %q", pid, out)
	return ids[0]
}

// le64HexKey renders the 16-byte little-endian struct inode_key{dev, ino}
// (guard.bpf.c) as bpftool's "key hex <bytes...>" syntax.
func le64HexKey(devDecimal, inoDecimal string) (string, error) {
	dev, err := strconv.ParseUint(devDecimal, 10, 64)
	if err != nil {
		return "", fmt.Errorf("parsing dev %q: %w", devDecimal, err)
	}
	ino, err := strconv.ParseUint(inoDecimal, 10, 64)
	if err != nil {
		return "", fmt.Errorf("parsing ino %q: %w", inoDecimal, err)
	}
	var buf [16]byte
	binary.LittleEndian.PutUint64(buf[0:8], dev)
	binary.LittleEndian.PutUint64(buf[8:16], ino)
	parts := make([]string, len(buf))
	for i, b := range buf {
		parts[i] = fmt.Sprintf("%02x", b)
	}
	return strings.Join(parts, " "), nil
}

// Directory counterpart of PathUnlinkEvictsInodeImmediately: a removed directory's guard_inodes
// entry must be gone when rmdir returns, closing the same staleness window.
//
// Not provable black-box like the file case: Linux refuses to hard-link a directory (EPERM), and a
// bind-mounted second reference to a rmdir'd directory keeps (dev, ino) but is dead (creating
// inside fails ENOENT), so a surviving reference can't be *used* to observe guarding. Querying
// guard_inodes via bpftool (root in the privileged test container) is the only way to verify
// eviction is immediate.
func (s *IntegrationSuite) TestGuard_PathRmdirEvictsInodeImmediately() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.installBPFTool(c)

	s.exec(c, []string{"sh", "-c", "echo 'inside content' > /watch/inside.txt"})
	s.exec(c, []string{"mkdir", "-p", "/watch/trackeddir"})

	// Captured before the guard starts: under whitelist enforcement stat(2) itself is denied to
	// non-whitelisted callers, and there is no whitelisted stat-capable binary here. (dev, ino)
	// don't change until the rmdir.
	code, out := s.exec(c, []string{"sh", "-c", "stat -c '%d %i' /watch/trackeddir"})
	s.Require().Equalf(0, code, "stat on tracked dir failed: %s", out)
	fields := strings.Fields(out)
	s.Require().Lenf(fields, 2, "unexpected stat output: %q", out)
	keyHex, err := le64HexKey(fields[0], fields[1])
	s.Require().NoError(err)

	// /usr/bin/rmdir on ubuntu:latest, like ln and cat, is a symlink into the uutils multicall
	// binary shared with cat: whitelisting it would whitelist cat too. /usr/bin/gnurmdir is the
	// separate GNU binary.
	s.startGuardStd(c, "/watch", "-w", "/usr/bin/gnurmdir")
	logBefore := s.readGuardLog(c)

	// Positive control: the tree is guarded.
	code, out = s.exec(c, []string{"sh", "-c", "cat /watch/inside.txt > /dev/null 2>&1"})
	s.Require().NotEqualf(0, code, "cat on in-tree file should be blocked: %s", out)

	mapID := s.guardInodesMapID(c, s.guardPID)
	lookupCmd := "bpftool map lookup id " + mapID + " key hex " + keyHex

	// Sanity check: the key must be present before the rmdir. Without this,
	// a broken key encoding would make the eviction assertion below pass for
	// the wrong reason (looking up a key that was never there to begin with).
	code, out = s.exec(c, []string{"sh", "-c", lookupCmd})
	s.Require().Equalf(0, code, "tracked dir must be present in guard_inodes before rmdir: %s", out)

	code, out = s.exec(c, []string{"/usr/bin/gnurmdir", "/watch/trackeddir"})
	s.Require().Equalf(0, code, "whitelisted rmdir should remove the in-tree dir: %s", out)

	// Regression capture: before the fix, this entry survived until the next
	// hourly ReconcileInodes sweep.
	code, out = s.exec(c, []string{"sh", "-c", lookupCmd})
	s.Require().NotEqualf(0, code, "the removed directory's inode must be evicted from guard_inodes immediately: %s", out)

	s.awaitCatBlocked(c, logBefore)

	s.stopGuard(c)
}

// Regression: destination-target rename bypass. Renaming another file ON TOP OF a guarded
// single-file watch root silently unlinks the guarded inode (no security_path_unlink for a rename
// victim) and repoints the name at attacker content; the root's parent isn't in guard_inodes, so
// path_rename's destination-parent check misses it. path_rename must deny when the victim inode is
// the watch root (guard_config[3..4]).
func (s *IntegrationSuite) TestGuard_Bypass_RenameOverGuardedFile() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})
	s.exec(c, []string{"sh", "-c", "printf 'ORIGINAL-GUARDED-SECRET' > /watch/secret.txt"})
	s.exec(c, []string{"sh", "-c", "printf 'ATTACKER-CONTROLLED-CONTENT' > /outside-evil.txt"})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/rawfsop"), "/exploits/rawfsop", 0755))

	// Single-file watch root: only secret.txt's inode enters guard_inodes,
	// never its parent /watch.
	s.startGuardStd(c, "/watch/secret.txt")
	logBefore := s.readGuardLog(c)

	// Attacker (non-whitelisted) renames a file they control over the
	// guarded file. rawfsop issues the bare rename(2) — coreutils mv stats
	// the destination first and would be denied at STAT before path_rename.
	code, out := s.exec(c, []string{"/exploits/rawfsop", "rename", "/outside-evil.txt", "/watch/secret.txt"})
	s.Require().NotEqualf(0, code, "rename over the guarded watch root must be denied: %s", out)

	logAfter := s.readGuardLog(c)
	s.requireBlockedEvent(guardDeltaEvents(logBefore, logAfter), "RENAME")

	s.stopGuard(c)

	// With the guard down, the guarded file must still hold its original
	// content: the rename victim was never unlinked.
	_, content := s.exec(c, []string{"cat", "/watch/secret.txt"})
	s.Require().Equalf("ORIGINAL-GUARDED-SECRET", content,
		"guarded file content was replaced through the rename-over bypass")
}

// ---------------------------------------------------------------
// Test: guard blocks all operations on a directory
// ---------------------------------------------------------------

func (s *IntegrationSuite) TestGuard_BlocksAll_Directory() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})
	// Pre-create files so their inodes are in the guard map
	s.exec(c, []string{"touch", "/watch/guarded.txt"})
	s.exec(c, []string{"mkdir", "-p", "/watch/subdir"})

	// No -b/-w flags: whitelist mode, empty allowlist. The pre-attach scan must not block itself.
	s.startGuardStd(c, "/watch")
	logBefore := s.readGuardLog(c)

	// 1. cat → OPEN blocked
	code, out := s.exec(c, []string{"sh", "-c", "cat /watch/guarded.txt > /dev/null 2>&1"})
	s.Require().NotEqualf(0, code, "cat should be blocked: %s", out)

	// 2. append → WRITE blocked
	code, out = s.exec(c, []string{"sh", "-c", "echo 'data' >> /watch/guarded.txt 2>&1"})
	s.Require().NotEqualf(0, code, "append should be blocked: %s", out)

	// 3. delete → DELETE blocked
	code, out = s.exec(c, []string{"rm", "/watch/guarded.txt"})
	s.Require().NotEqualf(0, code, "rm should be blocked: %s", out)

	// 4. rename → RENAME blocked
	code, out = s.exec(c, []string{"mv", "/watch/guarded.txt", "/watch/renamed.txt"})
	s.Require().NotEqualf(0, code, "mv should be blocked: %s", out)

	// 5. mkdir → MKDIR blocked
	code, out = s.exec(c, []string{"mkdir", "/watch/subdir2"})
	s.Require().NotEqualf(0, code, "mkdir should be blocked: %s", out)

	// 6. hardlink → HARDLINK blocked
	code, out = s.exec(c, []string{"ln", "/watch/guarded.txt", "/watch/hardlink"})
	s.Require().NotEqualf(0, code, "ln should be blocked: %s", out)

	// 7. a program with its own inode and comm → named in the event
	code, out = s.exec(c, []string{"/usr/bin/gnumkdir", "/watch/newdir"})
	s.Require().NotEqualf(0, code, "gnumkdir should be blocked: %s", out)

	logAfter := s.readGuardLog(c)
	deltaEvents := guardDeltaEvents(logBefore, logAfter)

	s.Require().NotEmpty(deltaEvents, "expected blocked events in guard log")
	s.requireCatBlocked(deltaEvents)
	s.requireBlockedEvent(deltaEvents, "MKDIR", "gnumkdir")
	s.requireBlockedEvent(deltaEvents, "OPEN")
	s.requireBlockedEvent(deltaEvents, "DELETE")
	s.requireBlockedEvent(deltaEvents, "RENAME")
	s.requireBlockedEvent(deltaEvents, "MKDIR")
	s.requireBlockedEvent(deltaEvents, "HARDLINK")

	// Verify all events are blocked
	for _, e := range deltaEvents {
		s.Require().Truef(e.Blocked, "event %s|%s should be blocked", e.Type, e.Comm)
	}

	s.stopGuard(c)
}

func (s *IntegrationSuite) TestGuard_BlocksAll_File() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})
	// Pre-create the guarded file
	s.exec(c, []string{"sh", "-c", "echo 'guarded content' > /watch/target.txt"})

	s.startGuardStd(c, "/watch/target.txt")
	logBefore := s.readGuardLog(c)

	// 1. cat → OPEN blocked
	code, out := s.exec(c, []string{"sh", "-c", "cat /watch/target.txt > /dev/null 2>&1"})
	s.Require().NotEqualf(0, code, "cat should be blocked: %s", out)

	// 2. append → WRITE blocked
	code, out = s.exec(c, []string{"sh", "-c", "echo 'data' >> /watch/target.txt 2>&1"})
	s.Require().NotEqualf(0, code, "append should be blocked: %s", out)

	// 3. delete → DELETE blocked
	code, out = s.exec(c, []string{"rm", "/watch/target.txt"})
	s.Require().NotEqualf(0, code, "rm should be blocked: %s", out)

	// 4. rename → RENAME blocked
	code, out = s.exec(c, []string{"mv", "/watch/target.txt", "/watch/renamed.txt"})
	s.Require().NotEqualf(0, code, "mv should be blocked: %s", out)

	// 5. hardlink → HARDLINK blocked
	code, out = s.exec(c, []string{"ln", "/watch/target.txt", "/watch/hardlink"})
	s.Require().NotEqualf(0, code, "ln should be blocked: %s", out)

	logAfter := s.readGuardLog(c)
	deltaEvents := guardDeltaEvents(logBefore, logAfter)

	s.Require().NotEmpty(deltaEvents, "expected blocked events in guard log")
	s.requireBlockedEvent(deltaEvents, "OPEN")
	s.requireBlockedEvent(deltaEvents, "DELETE")
	s.requireBlockedEvent(deltaEvents, "RENAME")
	s.requireBlockedEvent(deltaEvents, "HARDLINK")

	for _, e := range deltaEvents {
		s.Require().Truef(e.Blocked, "event %s|%s should be blocked", e.Type, e.Comm)
	}

	s.stopGuard(c)
}

// ---------------------------------------------------------------
// Test: binary whitelist — only /usr/bin/cat is allowed
// ---------------------------------------------------------------

// Bare `guard <path>` with no -b/-w: whitelist with an empty allowlist (block everything).
// Regression: the eager inode scan ran AFTER the hooks attached, so the guard's own walk was
// blocked by its file_open hook (EPERM "populating inode map"). The scan must run pre-attach
// (WithEagerPopulate) and every access must then be blocked.

// ---------------------------------------------------------------
// Test: binary blacklist — only /usr/bin/rm is blocked
// ---------------------------------------------------------------

func (s *IntegrationSuite) TestGuard_Blacklist_Binary() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})
	s.exec(c, []string{"sh", "-c", "echo 'blacklist test' > /watch/data.txt"})

	// Blacklist /usr/bin/rm: only rm (comm=rm) is blocked
	s.startGuardStd(c, "/watch", "-b", "/usr/bin/rm")

	// 1. cat is NOT blacklisted → allowed
	code, out := s.exec(c, []string{"sh", "-c", "cat /watch/data.txt > /dev/null 2>&1"})
	s.Require().Equalf(0, code, "cat should be allowed: %s", out)

	// 2. rm IS blacklisted → blocked
	code, out = s.exec(c, []string{"rm", "/watch/data.txt"})
	s.Require().NotEqualf(0, code, "rm should be blocked: %s", out)

	// Clean up with a shell built-in (not rm) since file still exists
	s.exec(c, []string{"sh", "-c", "> /watch/data.txt && rm -f /watch/data.txt"})

	s.stopGuard(c)
}

// ---------------------------------------------------------------
// Test: whitelist on a single file
// ---------------------------------------------------------------

func (s *IntegrationSuite) TestGuard_Whitelist_Binary_File() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})
	s.exec(c, []string{"sh", "-c", "echo 'file whitelist' > /watch/target.txt"})

	s.startGuardStd(c, "/watch/target.txt", "-w", "/usr/bin/cat")

	// 1. cat is whitelisted → allowed
	code, out := s.exec(c, []string{"sh", "-c", "cat /watch/target.txt > /dev/null 2>&1"})
	s.Require().Equalf(0, code, "cat should be allowed: %s", out)

	// 2. rm is NOT whitelisted → blocked
	code, out = s.exec(c, []string{"rm", "/watch/target.txt"})
	s.Require().NotEqualf(0, code, "rm should be blocked: %s", out)

	s.exec(c, []string{"rm", "-f", "/watch/target.txt"})
	s.stopGuard(c)
}

// ---------------------------------------------------------------
// Test: blacklist on a single file
// ---------------------------------------------------------------

func (s *IntegrationSuite) TestGuard_Blacklist_Binary_File() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})
	s.exec(c, []string{"sh", "-c", "echo 'file blacklist' > /watch/target.txt"})

	s.startGuardStd(c, "/watch/target.txt", "-b", "/usr/bin/rm")

	// 1. cat is NOT blacklisted → allowed
	code, out := s.exec(c, []string{"sh", "-c", "cat /watch/target.txt > /dev/null 2>&1"})
	s.Require().Equalf(0, code, "cat should be allowed: %s", out)

	// 2. rm IS blacklisted → blocked
	code, out = s.exec(c, []string{"rm", "/watch/target.txt"})
	s.Require().NotEqualf(0, code, "rm should be blocked: %s", out)

	s.exec(c, []string{"sh", "-c", "rm -f /watch/target.txt"})
	s.stopGuard(c)
}

// Guard blocks NEW files created inside a guarded directory. (Was a critical bypass: file_open
// checked only the file's own inode, absent for new files.)

func (s *IntegrationSuite) TestGuard_BlocksNewFiles() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})
	// Pre-create a subdirectory so its inode is in the guard map
	s.exec(c, []string{"mkdir", "-p", "/watch/subdir"})

	// Guard blocks all (no whitelist)
	s.startGuardStd(c, "/watch")

	// Create a NEW file in the root guarded directory
	code, out := s.exec(c, []string{"sh", "-c", "echo 'new file' > /watch/new_file.txt 2>&1"})
	s.Require().NotEqualf(0, code, "write to new file should be blocked: %s", out)

	// Create a NEW file in a subdirectory
	code, out = s.exec(c, []string{"sh", "-c", "echo 'new sub file' > /watch/subdir/new_sub_file.txt 2>&1"})
	s.Require().NotEqualf(0, code, "write to new subdir file should be blocked: %s", out)

	// Create a new directory
	code, out = s.exec(c, []string{"mkdir", "/watch/newdir"})
	s.Require().NotEqualf(0, code, "new dir creation should be blocked: %s", out)

	// Cleanup stale empty files (VFS creates inode before file_open blocks)
	s.exec(c, []string{"rm", "-f", "/watch/new_file.txt", "/watch/subdir/new_sub_file.txt", "/watch/newdir"})

	s.stopGuard(c)
}

// ---------------------------------------------------------------
// Test: blacklist, per-event verdicts
// ---------------------------------------------------------------

func (s *IntegrationSuite) TestGuard_Blacklist_Events() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})
	s.exec(c, []string{"sh", "-c", "echo 'events test' > /watch/data.txt"})

	// Blacklist rm: its DELETE is blocked, cat's OPEN is not.
	s.startGuardStd(c, "/watch", "-b", "/usr/bin/rm")
	logBefore := s.readGuardLog(c)

	// 1. cat opens the file
	code, out := s.exec(c, []string{"sh", "-c", "cat /watch/data.txt > /dev/null 2>&1"})
	s.Require().Equalf(0, code, "cat should be allowed: %s", out)

	// 2. rm should be blocked (DELETE)
	code, out = s.exec(c, []string{"rm", "/watch/data.txt"})
	s.Require().NotEqualf(0, code, "rm should be blocked: %s", out)

	time.Sleep(1500 * time.Millisecond)
	logAfter := s.readGuardLog(c)
	deltaEvents := guardDeltaEvents(logBefore, logAfter)
	s.T().Logf("guard delta events: %+v", deltaEvents)

	// DELETE events from rm should be blocked
	s.requireBlockedEvent(deltaEvents, "DELETE", "rm")

	// But wait — cat was allowed, so OPEN events for cat should NOT be blocked
	for _, e := range deltaEvents {
		if e.Type == "OPEN" {
			s.Require().Falsef(e.Blocked, "OPEN from %s should not be blocked", e.Comm)
		}
	}

	s.exec(c, []string{"sh", "-c", "rm -f /watch/data.txt"})
	s.stopGuard(c)
}

// ---------------------------------------------------------------
// Test: whitelist, per-event verdicts
// ---------------------------------------------------------------

func (s *IntegrationSuite) TestGuard_Whitelist_Events() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})
	s.exec(c, []string{"sh", "-c", "echo 'events whitelist' > /watch/data.txt"})

	// cat is whitelisted → allowed; rm is not → blocked
	s.startGuardStd(c, "/watch", "-w", "/usr/bin/cat")
	logBefore := s.readGuardLog(c)

	// 1. cat is whitelisted → allowed
	code, out := s.exec(c, []string{"sh", "-c", "cat /watch/data.txt > /dev/null 2>&1"})
	s.Require().Equalf(0, code, "cat should be allowed: %s", out)

	// 2. rm is NOT whitelisted → blocked
	code, out = s.exec(c, []string{"rm", "/watch/data.txt"})
	s.Require().NotEqualf(0, code, "rm should be blocked: %s", out)

	logAfter := s.readGuardLog(c)
	deltaEvents := guardDeltaEvents(logBefore, logAfter)

	// rm's DELETE should be blocked
	s.requireBlockedEvent(deltaEvents, "DELETE", "rm")

	// Verify OPEN from cat is NOT blocked
	for _, e := range deltaEvents {
		if e.Type == "OPEN" && e.Comm == "cat" {
			s.Require().Falsef(e.Blocked, "OPEN from whitelisted cat should not be blocked")
		}
	}

	// Can't rm since it's blocked, just stop
	s.stopGuard(c)
}

// Guard blocks all exploits. LSM hooks: file_open -> OPEN, mmap_file -> MMAP, path_unlink ->
// DELETE, path_rename -> RENAME, path_link -> HARDLINK, path_mkdir -> MKDIR. No READ/WRITE hook, so
// open+read exploits are blocked only at OPEN; the mmap exploit is blocked at OPEN so MMAP never
// fires.

type guardExploitTest struct {
	name      string
	binary    string
	events    []string
	extraArgs []string
}

var guardExploitTests = []guardExploitTest{
	{name: "copy_file_range", binary: "copy_file_range", events: []string{"OPEN"}},
	{name: "execve", binary: "execve", events: []string{"OPEN"}},
	{name: "io_uring", binary: "io_uring", events: []string{"OPEN"}},
	{name: "io_uring_full", binary: "io_uring_full", events: []string{"OPEN"}, extraArgs: []string{"--sqpoll"}},
	{name: "mmap", binary: "mmap", events: []string{"OPEN"}},
	{name: "pread64", binary: "pread64", events: []string{"OPEN"}},
	{name: "readv", binary: "readv", events: []string{"OPEN"}},
	{name: "sendfile", binary: "sendfile", events: []string{"OPEN"}},
	{name: "splice", binary: "splice", events: []string{"OPEN"}},
}

func (s *IntegrationSuite) TestGuard_Exploits() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})
	s.exec(c, []string{"mkdir", "-p", "/exploits"})

	testFilePath := "/watch/exploit_target.txt"
	s.exec(c, []string{"sh", "-c", fmt.Sprintf("echo 'exploit target' > %s", testFilePath)})

	// The execve target must exist before the guard starts: in block-all
	// mode creating it afterwards would itself be blocked and emit
	// MKNOD|sh instead of an OPEN event, and the execve would then fail
	// with ENOENT, masking the guard denial it is supposed to verify.
	s.exec(c, []string{"sh", "-c", "echo '#!/bin/sh\necho executed' > /watch/.exec_target && chmod +x /watch/.exec_target"})

	s.startGuardStd(c, "/watch")
	logCursor := s.readGuardLog(c)

	for _, et := range guardExploitTests {
		if et.name == "io_uring" && !s.checkKernelSupport(c) {
			s.T().Logf("skipping exploit %s (kernel may not support it)", et.name)
			continue
		}

		s.T().Run(et.name, func(t *testing.T) {
			t.Helper()

			exploitHostPath := absPath(fmt.Sprintf("./exploits/%s", et.binary))
			err := c.CopyFileToContainer(s.ctx, exploitHostPath, fmt.Sprintf("/exploits/%s", et.binary), 0755)
			s.Require().NoError(err, "copy exploit binary")

			targetPath := testFilePath
			if et.name == "execve" {
				targetPath = "/watch/.exec_target"
			}

			args := []string{fmt.Sprintf("/exploits/%s", et.binary)}
			args = append(args, et.extraArgs...)
			args = append(args, targetPath)

			code, out := s.exec(c, args)
			if code == 2 && et.name == "io_uring_full" {
				t.Logf("skipping exploit %s (IORING_SETUP_SQPOLL not supported)", et.name)
				return
			}
			s.Require().NotEqualf(0, code,
				"exploit %s should be blocked by guard, got exit %d: %s", et.name, code, out)

			logAfter := s.readGuardLog(c)
			deltaEvents := guardDeltaEvents(logCursor, logAfter)
			logCursor = logAfter

			for _, expectedType := range et.events {
				s.requireBlockedEvent(deltaEvents, expectedType)
			}
		})
	}

	s.stopGuard(c)
}

func (s *IntegrationSuite) checkKernelSupport(c testcontainers.Container) bool {
	code, _ := s.exec(c, []string{"sh", "-c",
		"uname -r | grep -Eq '^4\\.(1[4-9]|[2-9][0-9])|^5\\.[0-9]|^6\\.[0-9]' && echo supported || echo unsupported"})
	return code == 0
}

// ---------------------------------------------------------------
// Test: non-recursive guard — deeply nested files are NOT protected
// ---------------------------------------------------------------

func (s *IntegrationSuite) TestGuard_NonRecursive() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	// Set up a 3-level hierarchy:
	//   /watch/
	//   ├── top.txt               (level 1, direct child)
	//   └── subdir/               (level 1, direct child dir)
	//       └── deep.txt          (level 2)
	s.exec(c, []string{"mkdir", "-p", "/watch/subdir"})
	s.exec(c, []string{"sh", "-c", "echo top > /watch/top.txt"})
	s.exec(c, []string{"sh", "-c", "echo deep > /watch/subdir/deep.txt"})

	// Guard WITHOUT recursion — only the root and its direct children
	// are pre-populated in the inode map.
	s.startGuardStd(c, "/watch", "--recursive=false")
	logBefore := s.readGuardLog(c)

	// 1. Direct child file IS blocked (own inode in map) — cat is denied at
	//    the pre-open stat on this image.
	code, out := s.exec(c, []string{"sh", "-c", "cat /watch/top.txt > /dev/null 2>&1"})
	s.Require().NotEqualf(0, code, "direct child file should be blocked: %s", out)

	// 2. File in direct child subdir is NOT blocked (non-recursive does not
	//    add subdirectory inodes to the BPF map).
	code, out = s.exec(c, []string{"sh", "-c", "cat /watch/subdir/deep.txt > /dev/null 2>&1"})
	s.Require().Equalf(0, code, "file in subdir should NOT be blocked (non-recursive): %s", out)

	// 3. mkdir inside subdir is NOT blocked (same reason). Plain mkdir, not
	//    `mkdir -p`: the latter stat-walks the path and would be denied on
	//    the guarded direct-child subdir /watch/subdir.
	code, out = s.exec(c, []string{"mkdir", "/watch/subdir/newchild"})
	s.Require().Equalf(0, code, "mkdir in subdir should NOT be blocked: %s", out)
	// Clean up
	s.exec(c, []string{"rmdir", "/watch/subdir/newchild"})

	logAfter := s.readGuardLog(c)
	deltaEvents := guardDeltaEvents(logBefore, logAfter)

	// Only the top.txt event should be present and blocked; no subdir events
	s.Require().NotEmpty(deltaEvents, "expected at least one blocked event")
	// All events should be blocked (only root-level events fire)
	for _, e := range deltaEvents {
		s.Require().Truef(e.Blocked, "event %s|%s should be blocked", e.Type, e.Comm)
	}

	s.stopGuard(c)
}

// ---------------------------------------------------------------
// Test: depth-limit guard — files beyond depth are NOT blocked
// ---------------------------------------------------------------

func (s *IntegrationSuite) TestGuard_DepthLimit() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	// Set up a 4-level hierarchy:
	//   /watch/                   (level 0)
	//   ├── top.txt               (level 1)
	//   ├── subdir/               (level 1)
	//   │   ├── mid.txt           (level 2)
	//   │   └── inner/            (level 2)
	//   │       └── deep.txt      (level 3)
	s.exec(c, []string{"mkdir", "-p", "/watch/subdir/inner"})
	s.exec(c, []string{"sh", "-c", "echo top > /watch/top.txt"})
	s.exec(c, []string{"sh", "-c", "echo mid > /watch/subdir/mid.txt"})
	s.exec(c, []string{"sh", "-c", "echo deep > /watch/subdir/inner/deep.txt"})

	// Guard with depth=2: level 0,1,2 are guarded; level 3+ is not.
	// inner/ is NOT added to the BPF inode map (boundary dir skipped),
	// so deep.txt at level 3 has no parent inode in the map.
	s.startGuardStd(c, "/watch", "--recursive", "--depth", "2")
	logBefore := s.readGuardLog(c)

	// 1. Direct child file (level 1) — blocked
	code, out := s.exec(c, []string{"sh", "-c", "cat /watch/top.txt > /dev/null 2>&1"})
	s.Require().NotEqualf(0, code, "direct child should be blocked: %s", out)

	// 2. File at depth 2 inside subdir — blocked (own inode in map)
	code, out = s.exec(c, []string{"sh", "-c", "cat /watch/subdir/mid.txt > /dev/null 2>&1"})
	s.Require().NotEqualf(0, code, "depth-2 file should be blocked: %s", out)

	// 3. File at depth 3 inside inner/ — NOT blocked (inner/ at depth boundary
	//    is NOT in the BPF inode map, so the parent check misses).
	code, out = s.exec(c, []string{"sh", "-c", "cat /watch/subdir/inner/deep.txt > /dev/null 2>&1"})
	s.Require().Equalf(0, code, "depth-3 file should NOT be blocked: %s", out)

	logAfter := s.readGuardLog(c)
	deltaEvents := guardDeltaEvents(logBefore, logAfter)
	s.Require().NotEmpty(deltaEvents, "expected blocked events")

	s.stopGuard(c)
}

// ---------------------------------------------------------------
// Test: binary whitelist with recursive guard
// ---------------------------------------------------------------

func (s *IntegrationSuite) TestGuard_Whitelist_Recursive() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch/subdir"})
	s.exec(c, []string{"sh", "-c", "echo 'recursive whitelist' > /watch/target.txt"})
	s.exec(c, []string{"sh", "-c", "echo 'subdir file' > /watch/subdir/target.txt"})

	// Whitelist cat — cat is allowed at any depth with default recursive=true
	s.startGuardStd(c, "/watch", "-w", "/usr/bin/cat")

	// 1. cat at root — allowed
	code, out := s.exec(c, []string{"sh", "-c", "cat /watch/target.txt > /dev/null 2>&1"})
	s.Require().Equalf(0, code, "cat at root should be allowed: %s", out)

	// 2. cat in subdir — allowed (recursive)
	code, out = s.exec(c, []string{"sh", "-c", "cat /watch/subdir/target.txt > /dev/null 2>&1"})
	s.Require().Equalf(0, code, "cat in subdir should be allowed: %s", out)

	// 3. rm at root — NOT whitelisted, blocked
	code, out = s.exec(c, []string{"rm", "/watch/target.txt"})
	s.Require().NotEqualf(0, code, "rm should be blocked: %s", out)

	// Clean up
	s.exec(c, []string{"rm", "-f", "/watch/target.txt", "/watch/subdir/target.txt"})
	s.stopGuard(c)
}

// ---------------------------------------------------------------
// Test: binary blacklist with depth-limited guard
// ---------------------------------------------------------------

func (s *IntegrationSuite) TestGuard_Blacklist_Depth() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	// Hierarchy:
	//   /watch/
	//   ├── target.txt            (level 1)
	//   └── subdir/               (level 1)
	//       ├── nested.txt        (level 2)
	//       └── inner/            (level 2)
	//           └── deep.txt      (level 3)
	s.exec(c, []string{"mkdir", "-p", "/watch/subdir/inner"})
	s.exec(c, []string{"sh", "-c", "echo 'depth blacklist' > /watch/target.txt"})
	s.exec(c, []string{"sh", "-c", "echo nested > /watch/subdir/nested.txt"})
	s.exec(c, []string{"sh", "-c", "echo deep > /watch/subdir/inner/deep.txt"})

	// Blacklist rm with depth=1: only level 1 is guarded; files at depth 2+
	// leak (subdir/ added as dir inode at depth limit, but inner/ is not).
	// Since inner/ is NOT in the inode map, deep.txt's parent check passes
	// and rm succeeds.
	s.startGuardStd(c, "/watch", "-b", "/usr/bin/rm", "--recursive", "--depth", "1")

	// 1. rm at level 1 — blocked (own inode + blacklisted comm)
	code, out := s.exec(c, []string{"rm", "/watch/target.txt"})
	s.Require().NotEqualf(0, code, "rm at root should be blocked: %s", out)

	// 2. rm at level 2 (nested.txt) — NOT blocked (subdir/ at depth boundary
	//    is NOT in the BPF inode map, so the parent check misses).
	code, out = s.exec(c, []string{"rm", "/watch/subdir/nested.txt"})
	s.Require().Equalf(0, code, "rm at depth 2 should NOT be blocked: %s", out)

	// 3. rm at level 3 (deep.txt) — NOT blocked (inner/ also NOT in map)
	code, out = s.exec(c, []string{"rm", "/watch/subdir/inner/deep.txt"})
	s.Require().Equalf(0, code, "rm at depth 3 should NOT be blocked: %s", out)

	// 4. Create a NEW file at depth 3 — allowed (inner/ NOT in inode map)
	code, out = s.exec(c, []string{"sh", "-c", "touch /watch/subdir/inner/new_file.txt 2>&1"})
	s.Require().Equalf(0, code, "creating new file at depth 3 should NOT be blocked: %s", out)

	// 5. Read the new file via cat — allowed (cat not blacklisted, and
	//    inner/ NOT in inode map anyway).
	code, out = s.exec(c, []string{"sh", "-c", "cat /watch/subdir/inner/new_file.txt > /dev/null 2>&1"})
	s.Require().Equalf(0, code, "cat at depth 3 should NOT be blocked: %s", out)

	s.stopGuard(c)
}

// Bypass: fork+exec with inherited fd. The POC opens a guarded file without O_CLOEXEC, forks, and
// the child execs a target binary (e.g. cat) that reads the inherited fd. file_permission fires in
// the new binary's context and must block it if blacklisted.

func (s *IntegrationSuite) TestGuard_Bypass_ForkExecFD() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch", "/exploits"})
	s.exec(c, []string{"sh", "-c", "echo 'fork+exec bypass target' > /watch/target.txt"})

	exploitHostPath := absPath("./exploits/fork_exec_fd")
	err := c.CopyFileToContainer(s.ctx, exploitHostPath, "/exploits/fork_exec_fd", 0755)
	s.Require().NoError(err, "copy fork_exec_fd binary")

	s.startGuardStd(c, "/watch", "-b", "/usr/bin/cat")

	code, out := s.exec(c, []string{"/exploits/fork_exec_fd", "/watch/target.txt", "/usr/bin/cat"})
	s.Require().NotEqualf(0, code,
		"fork_exec_fd bypass should be blocked (cat is blacklisted): %s", out)

	s.stopGuard(c)
}

// Bypass: symlink to a blacklisted binary (`ln -s /usr/bin/cat /tmp/myreader; /tmp/myreader
// /watch/secret.txt`). Identity is the exe inode (symlinks resolved), so it is recognized and
// blocked.
func (s *IntegrationSuite) TestGuard_Bypass_SymlinkBinary() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})
	s.exec(c, []string{"sh", "-c", "echo 'secret' > /watch/target.txt"})

	// Create a symlink to a blacklisted binary
	s.exec(c, []string{"ln", "-sf", "/usr/bin/cat", "/tmp/myreader"})

	s.startGuardStd(c, "/watch", "-b", "/usr/bin/cat")

	// Should be blocked even when accessed via the symlink
	code, out := s.exec(c, []string{"/tmp/myreader", "/watch/target.txt"})
	s.Require().NotEqualf(0, code,
		"symlink to blacklisted binary should be blocked: %s", out)

	s.stopGuard(c)
}

// Bypass: SCM_RIGHTS fd passing + exec. The POC passes an fd of a guarded file to a child via
// SCM_RIGHTS, which execs cat reading the passed fd. file_permission must block it.

func (s *IntegrationSuite) TestGuard_Bypass_SCMRights() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch", "/exploits"})
	s.exec(c, []string{"sh", "-c", "echo 'SCM_RIGHTS bypass target' > /watch/target.txt"})

	exploitHostPath := absPath("./exploits/scm_rights_pass")
	err := c.CopyFileToContainer(s.ctx, exploitHostPath, "/exploits/scm_rights_pass", 0755)
	s.Require().NoError(err, "copy scm_rights_pass binary")

	s.startGuardStd(c, "/watch", "-b", "/usr/bin/cat")

	code, out := s.exec(c, []string{"/exploits/scm_rights_pass", "/watch/target.txt"})
	s.Require().NotEqualf(0, code,
		"SCM_RIGHTS bypass should be blocked (cat is blacklisted): %s", out)

	s.stopGuard(c)
}

// Bypass: open_by_handle_at (name_to_handle_at + open_by_handle_at opens by inode handle, no
// pathname walk). file_open still catches it (vfs_open runs on the resolved dentry). Needs
// CONFIG_FHANDLE + CAP_DAC_READ_SEARCH and a filesystem implementing name_to_handle_at; the
// container root is overlayfs (doesn't), so /watch is tmpfs here.
//
// The watch root is the single FILE, not /watch: the exploit opens the containing directory for its
// dirfd (needs an fd on the target's superblock), and that open must not itself be blocked; only
// the handle-resolved open of target.txt may be.

func (s *IntegrationSuite) TestGuard_Bypass_OpenByHandleAt() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch", "/exploits"})
	code, out := s.exec(c, []string{"mount", "-t", "tmpfs", "tmpfs", "/watch"})
	s.Require().Equalf(0, code, "mounting tmpfs on /watch: %s", out)
	// Unmount before returning: a leftover mount in the pooled container
	// puts every later /watch file on the tmpfs.
	defer s.exec(c, []string{"umount", "/watch"})

	s.exec(c, []string{"sh", "-c", "echo 'handle bypass target' > /watch/target.txt"})

	exploitHostPath := absPath("./exploits/open_by_handle_at")
	err := c.CopyFileToContainer(s.ctx, exploitHostPath, "/exploits/open_by_handle_at", 0755)
	s.Require().NoError(err, "copy open_by_handle_at binary")

	s.startGuardStd(c, "/watch/target.txt")
	logBefore := s.readGuardLog(c)

	code, out = s.exec(c, []string{"/exploits/open_by_handle_at", "/watch/target.txt"})

	logAfter := s.readGuardLog(c)
	deltaEvents := guardDeltaEvents(logBefore, logAfter)

	s.Require().NotEqualf(0, code,
		"open_by_handle_at should be blocked by guard: %s", out)
	s.Require().NotContainsf(out, "handle bypass target",
		"open_by_handle_at leaked the guarded file contents: %s", out)
	s.requireBlockedEvent(deltaEvents, "OPEN")

	s.stopGuard(c)
}

// Bypass: bind-mount an unguarded directory over a guarded path (the guarded path would silently
// point at attacker content). The sb_mount LSM hook checks the mount point dentry against the inode
// map and denies mount() with a blocked OPEN event.

func (s *IntegrationSuite) TestGuard_Bypass_Mount() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch", "/exploits", "/tmp/evildir"})

	// The mount point must exist before the guard starts: in block-all
	// mode creating it afterwards would itself be blocked and emit
	// MKDIR|sh instead of the OPEN event from the mount denial.
	s.exec(c, []string{"mkdir", "-p", "/watch/mountpoint"})

	exploitHostPath := absPath("./exploits/mount_bypass")
	err := c.CopyFileToContainer(s.ctx, exploitHostPath, "/exploits/mount_bypass", 0755)
	s.Require().NoError(err, "copy mount_bypass binary")

	s.startGuardStd(c, "/watch")
	logBefore := s.readGuardLog(c)

	code, out := s.exec(c, []string{"/exploits/mount_bypass", "/watch/mountpoint", "/tmp/evildir"})

	logAfter := s.readGuardLog(c)
	deltaEvents := guardDeltaEvents(logBefore, logAfter)

	s.Require().NotEqualf(0, code,
		"bind mount over a guarded path should be blocked: %s", out)
	s.requireBlockedEvent(deltaEvents, "OPEN")

	s.stopGuard(c)
}

// Both mount APIs, over a directory, a file and a file no row names yet (made since the last sweep).
func (s *IntegrationSuite) TestGuard_Bypass_MountOver() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"sh", "-c", "mkdir -p /watch/dir /exploits /tmp/evildir && echo EVIL > /tmp/evildir/x && " +
		"echo EVIL > /tmp/evilfile && echo SECRET > /watch/file"})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/mount_over"), "/exploits/mount_over", 0o755), "copy mount_over")
	s.startGuardStd(c, "/watch", "-w", "/usr/bin/bash")
	defer s.stopGuard(c)

	for _, tc := range []struct{ name, mode, src, dst string }{
		{"mount(2) over a directory", "old", "/tmp/evildir", "/watch/dir"},
		{"move_mount over a directory", "new", "/tmp/evildir", "/watch/dir"},
		{"move_mount over the root", "new", "/tmp/evildir", "/watch"},
		{"move_mount of a new filesystem", "fs", "tmpfs", "/watch/dir"},
		{"mount(2) over a file", "old", "/tmp/evilfile", "/watch/file"},
		{"move_mount over a file", "new", "/tmp/evilfile", "/watch/file"},
		{"mount(2) over a file made just now", "old", "/tmp/evilfile", "/watch/new-old"},
		{"move_mount over a file made just now", "new", "/tmp/evilfile", "/watch/new-new"},
	} {
		s.Run(tc.name, func() {
			if strings.HasPrefix(tc.dst, "/watch/new-") {
				code, out := s.exec(c, []string{"bash", "-c", "echo SECRET > " + tc.dst})
				s.Require().Equalf(0, code, "the whitelisted bash must create %s: %s", tc.dst, out)
			}
			before := s.readGuardLog(c)
			code, out := s.exec(c, []string{"/exploits/mount_over", tc.mode, tc.src, tc.dst})
			if code == 0 {
				s.exec(c, []string{"umount", tc.dst})
			}
			s.Require().Equalf(1, code, "mounting over a guarded path must be refused: %s", out)
			s.requireBlockedEvent(guardDeltaEvents(before, s.readGuardLog(c)), "OPEN", "mount_over")
		})
	}

	// Beside the tree: the hooks refuse nothing else.
	for _, mode := range []string{"old", "new"} {
		code, out := s.exec(c, []string{"sh", "-c",
			"mkdir -p /tmp/other && /exploits/mount_over " + mode + " /tmp/evildir /tmp/other && umount /tmp/other"})
		s.Require().Equalf(0, code, "a mount outside the guarded tree must work (%s): %s", mode, out)
	}
}

// Bypass: a guarded file's second name outside the tree, made while no guard ran or before a
// whitelisted program moved the file in. Whatever is written to the file later must not be readable,
// nor the file writable, through it.
func (s *IntegrationSuite) TestGuard_Bypass_HardlinkFromBefore() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	const secret = "LINKED-FROM-BEFORE-SECRET"
	s.exec(c, []string{"sh", "-c", "mkdir -p /watch/sub /linked && cd /linked && " +
		"for f in db sub/deep; do echo old > /watch/$f; done && ln /watch/db db && ln /watch/sub/deep deep && " +
		"mkdir dir && for f in moving free dir/file; do echo old > $f; ln $f $(basename $f)-alias; done"})
	defer s.exec(c, []string{"sh", "-c", "for f in /linked/*; do unlink $f; done; rmdir /linked/dir /linked"})
	s.startGuardStd(c, "/watch", "-w", "/usr/bin/bash", "-w", "/usr/bin/mv")
	defer s.stopGuard(c)

	for from, to := range map[string]string{"/linked/moving": "/watch/moved", "/linked/dir": "/watch/dir"} {
		code, out := s.exec(c, []string{"/usr/bin/mv", from, to})
		s.Require().Equalf(0, code, "the whitelisted mv must move %s in: %s", from, out)
	}
	code, out := s.exec(c, []string{"bash", "-c", "for f in db sub/deep moved dir/file; do echo " + secret + " > /watch/$f || exit 1; done"})
	s.Require().Equalf(0, code, "the whitelisted bash must write the tree: %s", out)

	for _, tc := range []struct{ name, alias, inside string }{
		{"linked before the guard", "/linked/db", "/watch/db"},
		{"linked before the guard, in a subdirectory", "/linked/deep", "/watch/sub/deep"},
		{"linked, then moved in", "/linked/moving-alias", "/watch/moved"},
		{"linked, then moved in with its directory", "/linked/file-alias", "/watch/dir/file"},
	} {
		s.Run(tc.name, func() {
			_, ids := s.exec(c, []string{"bash", "-c", "[[ " + tc.alias + " -ef " + tc.inside + " ]] && echo same"})
			s.Require().Contains(ids, "same", "fixture: both names must be one file")

			before := s.readGuardLog(c)
			code, out := s.exec(c, []string{"cat", tc.alias})
			s.Require().NotContains(out, secret, "the outside name read the guarded file")
			s.Require().NotEqual(0, code)
			s.awaitCatBlocked(c, before)

			s.exec(c, []string{"sh", "-c", "echo TAMPERED > " + tc.alias})
			_, out = s.exec(c, []string{"bash", "-c", "read -r l < " + tc.inside + "; echo $l"})
			s.Require().Contains(out, secret, "the outside name wrote the guarded file")

			_, out = s.exec(c, []string{"bash", "-c", "read -r l < " + tc.alias + "; echo $l"})
			s.Require().Contains(out, secret, "the whitelist holds through either name")
		})
	}

	code, out = s.exec(c, []string{"cat", "/linked/free", "/linked/free-alias"})
	s.Require().Equalf(0, code, "a hard-linked file no guard holds stays readable: %s", out)
	code, out = s.exec(c, []string{"unlink", "/linked/db"})
	s.Require().Equalf(0, code, "the outside name can be removed: %s", out)
}

// Bypass: a guarded file's outside name (HardlinkFromBefore) once the tree no longer holds the file. An
// app that saves by replacing its file, or deletes it, leaves the content under the outside name alone.
func (s *IntegrationSuite) TestGuard_Bypass_HardlinkLeftBehind() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	const secret = "LEFT-BEHIND-SECRET"
	s.exec(c, []string{"sh", "-c", "mkdir -p /watch/a/b /linked && cd /linked && " +
		"for f in saved over a/b/deep gone twice kept; do echo old > /watch/$f; ln /watch/$f $(basename $f); done && " +
		"ln twice twice2 && echo new > incoming"})
	defer s.exec(c, []string{"sh", "-c", "for f in /linked/*; do unlink $f; done; rmdir /linked"})
	s.startGuardStd(c, "/watch", "-w", "/usr/bin/bash", "-w", "/usr/bin/mv", "-w", "/usr/bin/ln", "-w", "/usr/bin/unlink")
	defer s.stopGuard(c)

	code, out := s.exec(c, []string{"bash", "-c", "cd /watch && for f in saved over a/b/deep gone twice kept; do " +
		"echo " + secret + " > $f || exit 1; done; echo new > tmp1; echo new > a/b/tmp2; echo new > plain"})
	s.Require().Equalf(0, code, "the whitelisted bash must write the tree: %s", out)
	for _, argv := range [][]string{
		{"mv", "-f", "/watch/tmp1", "/watch/saved"},
		{"mv", "-f", "/watch/a/b/tmp2", "/watch/a/b/deep"},
		{"mv", "-f", "/linked/incoming", "/watch/over"},
		{"unlink", "/watch/gone"},
		{"unlink", "/watch/twice"},
	} {
		code, out := s.exec(c, argv)
		s.Require().Equalf(0, code, "the whitelisted %v must work: %s", argv, out)
	}

	for _, tc := range []struct{ name, alias string }{
		{"replaced from the tree", "saved"},
		{"replaced in a subdirectory", "deep"},
		{"replaced from outside", "over"},
		{"deleted", "gone"},
		{"deleted, two names left", "twice"},
	} {
		s.Run(tc.name, func() {
			alias := "/linked/" + tc.alias
			before := s.readGuardLog(c)
			code, out := s.exec(c, []string{"cat", alias})
			s.Require().NotContains(out, secret, "the outside name read what the guarded file held")
			s.Require().NotEqual(0, code)
			s.awaitCatBlocked(c, before)

			// Another name for it changes nothing.
			_, out = s.exec(c, []string{"perl", "-e", "rename('" + alias + "', '" + alias + ".r'); open(F, '<', '" + alias + ".r') and print <F>"})
			s.Require().NotContains(out, secret, "renaming the outside name freed it")

			_, out = s.exec(c, []string{"bash", "-c", "read -r l < " + alias + ".r; echo $l"})
			s.Require().Contains(out, secret, "fixture: the outside name still holds the content; the whitelist reads it")
		})
	}

	// One name again, inside (the outside one removed; an app's link + unlink save): moved out by the
	// whitelist, such a file is an ordinary one.
	for _, argv := range [][]string{
		{"unlink", "/linked/kept"},
		{"ln", "/watch/plain", "/watch/plain2"}, {"unlink", "/watch/plain"},
		{"mv", "/watch/kept", "/linked/kept"}, {"mv", "/watch/plain2", "/linked/plain2"},
		{"cat", "/linked/kept"}, {"cat", "/linked/plain2"},
	} {
		code, out := s.exec(c, argv)
		s.Require().Equalf(0, code, "%v: %s", argv, out)
	}
}

// holdAlias starts exploits/held_alias on alias in the background, as the owner of the user's files if asUser,
// and returns once the name is gone.
func (s *IntegrationSuite) holdAlias(c testcontainers.Container, asUser bool, open, how, alias, ctl, marker string, write bool) {
	cmd := "/exploits/held_alias " + strings.Join([]string{open, how, alias, ctl, marker}, " ")
	if write {
		cmd += " write"
	}
	if asUser {
		cmd = nobodyRun + cmd
	}
	code, out := s.exec(c, []string{"sh", "-c", "(setsid " + cmd + " > " + ctl + ".out 2>&1 &); for i in $(seq 100); do [ -e " +
		ctl + ".held ] && exit 0; sleep 0.05; done; cat " + ctl + ".out; exit 1"})
	s.Require().Equalf(0, code, "fixture: holding %s: %s", alias, out)
}

// heldAliasResult stops holdAlias's process and returns what it got.
func (s *IntegrationSuite) heldAliasResult(c testcontainers.Container, ctl string) string {
	_, out := s.exec(c, []string{"sh", "-c", "touch " + ctl + ".stop; for i in $(seq 100); do grep -q read= " + ctl +
		".out && break; sleep 0.05; done; cat " + ctl + ".out"})
	s.Require().Contains(out, "read=", "fixture: held_alias died")
	return out
}

// Bypass: a guarded file's second name outside the tree (HardlinkFromBefore), opened and then removed. The link
// count is 1 again and the descriptor's dentry is no name of the file, but it still opens it.
func (s *IntegrationSuite) TestGuard_Bypass_HardlinkHeldByFd() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	const secret = "HELD-ALIAS-SECRET"
	cases := []struct {
		name, open, how string
		before          bool   // the name goes before the guard starts
		then            string // what the whitelist does with the file once it holds the secret
	}{
		{name: "path", open: "path", how: "unlink"},
		{name: "renamed", open: "path", how: "rename"},
		{name: "relinked", open: "path", how: "relink"},
		{name: "early", open: "path", how: "unlink", before: true},
		{name: "openfd", open: "open", how: "unlink", before: true},
		{name: "deleted", open: "path", how: "unlink", then: "unlink"},
		{name: "replaced", open: "path", how: "unlink", then: "mv -f /watch/new"},
	}
	s.exec(c, []string{"sh", "-c", "mkdir -p /watch /linked /exploits"})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/held_alias"), "/exploits/held_alias", 0o755))
	defer s.exec(c, []string{"sh", "-c", "for f in /linked/*; do unlink $f; done; rmdir /linked"})
	hold := func(name, open, how string) {
		s.holdAlias(c, false, open, how, "/linked/"+name, "/linked/ctl-"+name, secret, true)
	}
	for _, tc := range cases {
		s.exec(c, []string{"sh", "-c", "echo old > /watch/" + tc.name + "; ln /watch/" + tc.name + " /linked/" + tc.name})
		if tc.before {
			hold(tc.name, tc.open, tc.how)
		}
	}
	s.startGuardStd(c, "/watch", "-w", "/usr/bin/bash", "-w", "/usr/bin/mv", "-w", "/usr/bin/unlink")
	defer s.stopGuard(c)

	for _, tc := range cases {
		s.Run(tc.name, func() {
			if !tc.before {
				hold(tc.name, tc.open, tc.how)
			}
			inside := "/watch/" + tc.name
			code, out := s.exec(c, []string{"bash", "-c", "echo " + secret + " > " + inside + "; echo new > /watch/new"})
			s.Require().Equalf(0, code, "the whitelisted bash must write the tree: %s", out)
			if tc.then != "" {
				code, out = s.exec(c, append(strings.Fields(tc.then), inside))
				s.Require().Equalf(0, code, "the whitelisted %s must work: %s", tc.then, out)
			}
			got := s.heldAliasResult(c, "/linked/ctl-"+tc.name)
			s.Require().Containsf(got, "read=0 last=1 write=1", "the held descriptor reached the guarded file (1 = EPERM)")
			if tc.then == "" {
				_, out = s.exec(c, []string{"bash", "-c", "read -r l < " + inside + "; echo $l"})
				s.Require().Contains(out, secret, "the held descriptor wrote the guarded file")
			}
		})
	}
}

// Bypass: process_vm_readv steals guarded content from memory without touching VFS. Blocked at
// ptrace_access_check: any process that read a guarded file is tainted, and a non-whitelisted
// caller gets -EPERM. If the taint/ptrace check is missing the dump succeeds (root has
// CAP_SYS_PTRACE) and the test fails.
//
// The victim is a whitelisted bash that opens the guarded file on fd 3 (no O_CLOEXEC, so it becomes
// tainted) and reads it into a heap shell variable. It must run NO external command, hence idling
// in the `read` builtin on a fifo rather than `sleep 30`:
//   - bash execs the LAST command of a -c script in place, so a trailing `sleep` turns the victim
//     into a secret-free `sleep` image;
//   - as a child, `sleep` inherits fd 3, so the exploit's /proc/<pid>/fd scan finds the CHILD
//     (untainted: exec clears taint) and dumps its secret-free heap, exiting 0.
// Both shapes pass only while nothing clears taint across exec. Idling in a builtin makes the
// tainted bash the sole holder of the fd.
//
// NOTE: with kernel.yama.ptrace_scope=1 the kernel blocks the cross-process read anyway (trivial
// pass); on yama=0 only the guard prevents the dump.

// pvrSecret is the guarded content the exploit must never surface, and
// pvrVictimAndExploit the shared victim+dump script (see the block comment
// above for why the victim must not tail-exec).
const (
	pvrSecret           = "PVR-HEAP-SECRET"
	pvrVictimAndExploit = "rm -f /tmp/pvr_idle; mkfifo /tmp/pvr_idle; " +
		"bash -c 'exec 3< /watch/target.txt; IFS= read -r -u3 line; read -t 30 _ <> /tmp/pvr_idle' & " +
		"pid=$!; sleep 1; " +
		"echo \"victim_comm=$(cat /proc/$pid/comm 2>&1)\"; " +
		"/exploits/process_vm_readv /watch/target.txt; code=$?; " +
		// The exploit's own status, reported in-band: a docker exec exit
		// code has come back as 0 for a command the kernel refused.
		"echo \"exploit_rc=$code\"; " +
		"kill $pid 2>/dev/null; exit $code"
)

func (s *IntegrationSuite) TestGuard_Bypass_ProcessVmReadv() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch", "/exploits"})
	// Must exist before the guard starts: files created afterwards are
	// not in the BPF inode map and would not be protected.
	s.exec(c, []string{"sh", "-c", "echo '" + pvrSecret + "' > /watch/target.txt"})

	exploitHostPath := absPath("./exploits/process_vm_readv")
	err := c.CopyFileToContainer(s.ctx, exploitHostPath, "/exploits/process_vm_readv", 0755)
	s.Require().NoError(err, "copy process_vm_readv binary")

	// bash is whitelisted so it may open the guarded file.
	s.startGuardStd(c, "/watch", "-w", "/bin/bash")

	logBefore := s.readGuardLog(c)

	_, out := s.exec(c, []string{"sh", "-c", pvrVictimAndExploit})
	s.Require().NotContainsf(out, "exploit_rc=0",
		"process_vm_readv on a whitelisted victim should be blocked: %s", out)
	s.Require().NotContainsf(out, pvrSecret,
		"the guarded content leaked out of the victim's memory: %s", out)
	s.requireBlockedEvent(guardDeltaEvents(logBefore, s.readGuardLog(c)), "READ")

	s.stopGuard(c)
}

// Bypass: ptrace pre-taint race. Taint is stamped only at a process's first ALLOWED guarded access
// and ptrace_access_check runs only at ATTACH, so a tracer attaching BEFORE the victim touches the
// tree is never re-checked and can PTRACE_PEEKDATA the content out of the heap afterwards.
//
// ptrace_race ships one binary in two modes (two copies with different inodes separate identities):
//   - /exploits/race_victim is whitelisted (-w): on a go signal it reads the guarded file into a
//     heap buffer and publishes the address;
//   - /exploits/race_tracer (NOT whitelisted) forks the victim (ancestor tracing sidesteps yama),
//     attaches before the first guarded access, triggers the read, then dumps the buffer with
//     PTRACE_PEEKDATA.
//
// Vulnerable: the attach is allowed and the dump succeeds (SECRET_DUMP|SUCCESS, exit 0). Fixed:
// ptrace_access_check also protects whitelisted-exe processes, so the attach is denied (exit 3), no
// dump.

func (s *IntegrationSuite) TestGuard_Bypass_PtraceRace() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/protected", "/exploits"})
	// Must exist before the guard starts: files created afterwards are
	// not in the BPF inode map and would not be protected.
	s.exec(c, []string{"sh", "-c", "echo 'TOP-SECRET-CONTENT' > /protected/secret && chmod 755 /protected && chmod 644 /protected/secret"})

	victimHostPath := absPath("./exploits/ptrace_race")
	s.Require().NoError(c.CopyFileToContainer(s.ctx, victimHostPath, "/exploits/race_victim", 0755), "copy race_victim")
	s.Require().NoError(c.CopyFileToContainer(s.ctx, victimHostPath, "/exploits/race_tracer", 0755), "copy race_tracer")

	// Only the victim copy is whitelisted; the tracer copy keeps a distinct
	// inode and must never gain allow rights.
	s.startGuardStd(c, "/protected", "-w", "/exploits/race_victim")

	code, out := s.exec(c, []string{"sh", "-c",
		"rm -f /tmp/race_addr* /tmp/race_go /tmp/race_done; " +
			"timeout 60 /exploits/race_tracer tracer /exploits/race_victim " +
			"/protected/secret /tmp/race_addr /tmp/race_go /tmp/race_done"})
	s.T().Logf("tracer exit=%d out=%q", code, out)

	s.Require().NotEqualf(0, code, "ptrace race against a whitelisted victim must be blocked")
	s.Require().NotContains(out, "SECRET_DUMP|SUCCESS",
		"tracer exfiltrated guarded content from the victim heap: %s", out)

	s.stopGuard(c)
}

// ptrace_seize is the SEIZE-after-normal-exec sibling of ptrace_race. The victim execs the
// whitelisted binary UNTRACED and runs to a ready barrier before the tracer attaches, so this does
// not exercise bprm_check_security's traced-exec gate (no exec happens under trace). It exercises
// the taint-at-exec invariant instead: execing a whitelisted image taints the process immediately,
// so by the time the non-whitelisted tracer PTRACE_SEIZEs, the victim is already tainted and
// ptrace_access_check denies the attach. Two copies with distinct inodes separate identities:
//   - /exploits/seize_victim is whitelisted (-w);
//   - /exploits/seize_tracer (NOT whitelisted) forks the victim, lets it exec normally, waits for
//     its ready-file, then SEIZEs and dumps the heap with PTRACE_PEEKDATA.
//
// Vulnerable: the seize is allowed and the dump succeeds (SECRET_DUMP|SUCCESS, exit 0). Fixed: the
// seize is denied (exit 3), no dump.
func (s *IntegrationSuite) TestGuard_Bypass_PtraceSeizePostExec() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/protected", "/exploits"})
	// Must exist before the guard starts: files created afterwards are
	// not in the BPF inode map and would not be protected.
	s.exec(c, []string{"sh", "-c", "echo 'TOP-SECRET-CONTENT' > /protected/secret && chmod 755 /protected && chmod 644 /protected/secret"})

	victimHostPath := absPath("./exploits/ptrace_seize")
	s.Require().NoError(c.CopyFileToContainer(s.ctx, victimHostPath, "/exploits/seize_victim", 0755), "copy seize_victim")
	s.Require().NoError(c.CopyFileToContainer(s.ctx, victimHostPath, "/exploits/seize_tracer", 0755), "copy seize_tracer")

	// Only the victim copy is whitelisted; the tracer copy keeps a distinct
	// inode and must never gain allow rights.
	s.startGuardStd(c, "/protected", "-w", "/exploits/seize_victim")

	code, out := s.exec(c, []string{"sh", "-c",
		"rm -f /tmp/seize_addr* /tmp/seize_go /tmp/seize_done /tmp/seize_ready; " +
			"timeout 60 /exploits/seize_tracer tracer /exploits/seize_victim " +
			"/protected/secret /tmp/seize_addr /tmp/seize_go /tmp/seize_done /tmp/seize_ready"})
	s.T().Logf("tracer exit=%d out=%q", code, out)

	s.Require().NotEqualf(0, code, "ptrace SEIZE of an already-tainted whitelisted victim must be blocked")
	s.Require().NotContains(out, "SECRET_DUMP|SUCCESS",
		"tracer exfiltrated guarded content from the victim heap: %s", out)

	s.stopGuard(c)
}

// Bypass: in-place whitelisted binary replacement. The whitelist is keyed by exe inode, so an
// attacker who can write a whitelisted binary OUTSIDE the guarded tree (`cat payload > /tmp/app`,
// same inode) makes the payload inherit the entry. swap_benign is the whitelisted placeholder,
// swap_reader the payload.
//
// Vulnerable: the replaced binary reads the secret (STOLEN|TOP-SECRET-...). Fixed: the guard pins
// each admitted binary's hash and re-verifies periodically; a same-inode hash change demotes the
// entry to BLOCK, so the payload exec is denied (eventually, within the verify interval, and never
// again).

func (s *IntegrationSuite) TestGuard_Bypass_InPlaceBinarySwap() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/protected", "/exploits"})
	s.exec(c, []string{"sh", "-c",
		"echo 'TOP-SECRET-CONTENT' > /protected/secret && chmod 755 /protected && chmod 644 /protected/secret"})

	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/swap_benign"), "/exploits/swap_benign", 0755), "copy swap_benign")
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/swap_reader"), "/exploits/swap_reader", 0755), "copy swap_reader")

	s.exec(c, []string{"sh", "-c", "cp /exploits/swap_benign /tmp/app && chmod 755 /tmp/app"})
	s.startGuardStd(c, "/protected", "-w", "/tmp/app")

	// Baseline: the admitted benign binary runs.
	code, out := s.exec(c, []string{"/tmp/app"})
	s.Require().Equalf(0, code, "baseline whitelisted binary should run: %s", out)
	s.Require().Contains(out, "BENIGN-APP-OK")

	// Attack: overwrite in place; the inode must survive (that is the
	// bypass premise — a fresh inode is a different story and re-syncs).
	_, inodeOut := s.exec(c, []string{"sh", "-c",
		"i1=$(stat -c %i /tmp/app); cat /exploits/swap_reader > /tmp/app; chmod 755 /tmp/app; i2=$(stat -c %i /tmp/app); echo $i1 $i2"})
	// Docker exec multiplexes stdout/stderr with 8-byte frame headers that
	// can leak into captured output under load, so extract the two inode
	// numbers with a digit pattern instead of comparing raw fields.
	inodeRe := regexp.MustCompile(`(\d+)[^0-9]+(\d+)`)
	m := inodeRe.FindStringSubmatch(inodeOut)
	s.Require().NotNil(m, "inode probe output: %q", inodeOut)
	s.Require().Equalf(m[1], m[2], "replacement must be same-inode for this vector (before=%s after=%s)", m[1], m[2])
	s.T().Logf("in-place swap kept inode %s", m[1])

	// The payload must EVENTUALLY be denied: detection is periodic (hashes re-verified every 10s),
	// so early execs may succeed; the invariant is that the entry is demoted and never admits the
	// payload again.
	denied := false
	var lastOut string
	deadline := time.Now().Add(40 * time.Second)
	for time.Now().Before(deadline) {
		code, out = s.exec(c, []string{"sh", "-c", "timeout 10 /tmp/app /protected/secret 2>&1"})
		lastOut = out
		if code != 0 {
			denied = true
			break
		}
		time.Sleep(2 * time.Second)
	}
	s.Require().Truef(denied, "replaced binary was never denied within the verify window, last output: %q", lastOut)

	// Once demoted, the whitelist entry stays blocked.
	time.Sleep(2 * time.Second)
	code, out = s.exec(c, []string{"sh", "-c", "timeout 10 /tmp/app /protected/secret 2>&1"})
	s.Require().NotEqualf(0, code, "demoted whitelist entry must stay blocked: %s", out)
	s.Require().NotContains(out, "STOLEN|")

	log := s.readGuardLog(c)
	s.Require().Contains(log, "modified in place", "guard must log the in-place tampering detection")

	s.stopGuard(c)
}

// Bypass (finding #3): hardlink a RUNTIME-CREATED in-tree file out of the tree, then read it via
// the escape name. path_link checked only the source's OWN inode and the DESTINATION parent, never
// the SOURCE parent or ancestor walk (unlike path_rename/path_unlink). A file created after guard
// start is protected only through its parent, and link(2) needs no read access to the source, so a
// non-whitelisted process could link it to an unguarded dir and read it. path_link must confine the
// SOURCE side like path_rename: the link is denied and nothing leaks.
func (s *IntegrationSuite) TestGuard_Bypass_HardlinkRuntimeFileOutOfTree() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	const marker = "TOP-SECRET-RUNTIME-HARDLINK-9C1E"

	// /watch/sub exists at guard start so the eager scan maps it; the secret seed lives OUTSIDE the
	// tree so cp can read it. The runtime file is created only AFTER the guard is live, so its
	// inode never enters guard_inodes and is protected solely through its (mapped) parent.
	s.exec(c, []string{"mkdir", "-p", "/watch/sub"})
	s.exec(c, []string{"sh", "-c", "printf '" + marker + "' > /seed"})
	s.Require().NoError(
		c.CopyFileToContainer(s.ctx, absPath("./exploits/rawfsop"), "/exploits/rawfsop", 0755),
		"copy rawfsop exploit")

	// Whitelist only the creator (cp). The attacker's link + read binaries
	// (rawfsop, cat) stay non-whitelisted.
	s.startGuardStd(c, "/watch", "--recursive", "-w", "/usr/bin/cp")
	logBefore := s.readGuardLog(c)

	// Create the in-tree file at runtime with the whitelisted creator.
	code, out := s.exec(c, []string{"/usr/bin/cp", "/seed", "/watch/sub/new.txt"})
	s.Require().Equalf(0, code, "whitelisted cp should create the in-tree file: %s", out)

	// Control: the runtime file IS protected in-tree — a non-whitelisted
	// read of it directly must be denied. This proves the guard is live and
	// that the file is guarded through its parent, so the only thing the
	// hardlink changes is the PATH, not the content's sensitivity.
	code, out = s.exec(c, []string{"sh", "-c", "cat /watch/sub/new.txt > /dev/null 2>&1"})
	s.Require().NotEqualf(0, code, "direct read of the in-tree runtime file must be blocked: %s", out)

	// Attack: hardlink the in-tree file to an unguarded directory. rawfsop
	// issues the bare link(2) (coreutils ln would stat the source first and
	// be denied at STAT before path_link ever fires).
	linkCode, linkOut := s.exec(c, []string{"/exploits/rawfsop", "link", "/watch/sub/new.txt", "/tmp/escape"})

	// Read through the escape name with a non-whitelisted reader.
	catCode, catOut := s.exec(c, []string{"sh", "-c", "cat /tmp/escape 2>&1"})

	// The impact assertion (RED now): the guarded content must never be
	// reachable through the escape hardlink.
	s.Require().NotContainsf(catOut, marker,
		"guarded content leaked through an out-of-tree hardlink (link exit=%d/%s, cat exit=%d)",
		linkCode, linkOut, catCode)

	// And the link itself must be denied (the operation the fix blocks).
	s.Require().NotEqualf(0, linkCode,
		"hardlinking a guarded in-tree file out of the tree must be denied: %s", linkOut)

	logAfter := s.readGuardLog(c)
	s.requireBlockedEvent(guardDeltaEvents(logBefore, logAfter), "HARDLINK")

	s.stopGuard(c)
}

// memPrefdModes are proc_mem_prefd's modes whose fd names a process, or shares its memory with one,
// that later reads the secret.
var memPrefdModes = []string{"plain", "task", "deadthread", "vfork", "vforkchild", "vforkparent"}

// Bypass: a /proc/<pid>/mem fd opened before the whitelisted process read the secret (it was running
// when its guard attached). Only file_permission sees the later read, and in this pid namespace, or
// for a task/<tid> path anywhere, the directory's name is not the tainted tgid.
func (s *IntegrationSuite) TestGuard_Bypass_ProcMemPreopenedFd() {
	c := s.guardContainer()
	const marker = "TOP-SECRET-PREFD-51C7"
	s.exec(c, []string{"sh", "-c", "mkdir -p /watch /exploits && printf '" + marker + "' > /watch/secret && " +
		"rm -rf /tmp/prefd && mkdir /tmp/prefd && printf '" + marker + "' > /tmp/prefd/plainfile"})
	for _, name := range []string{"mem_victim", "mem_reader", "mem_listed", "mem_other"} {
		s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/proc_mem_prefd"), "/exploits/"+name, 0o755), "copy %s", name)
	}
	defer s.exec(c, []string{"sh", "-c", "pkill -f /exploits/mem_ || true"})

	// Every target runs and every fd is open before the guard starts.
	const dir = "/tmp/prefd/"
	start := func(id, victim, mode, file, reader string) {
		cmd := "mkdir " + dir + id + "; nohup " + victim + " victim " + mode + " " + file + " " + dir + id + " >/dev/null 2>&1 & "
		if reader != "" {
			cmd += "nohup " + reader + " reader " + mode + " " + dir + id + " >" + dir + id + ".out 2>&1 & "
		}
		s.exec(c, []string{"sh", "-c", cmd})
	}
	for _, mode := range memPrefdModes {
		start(mode, "/exploits/mem_victim", mode, "/watch/secret", "/exploits/mem_reader")
	}
	start("listed", "/exploits/mem_victim", "task", "/watch/secret", "/exploits/mem_listed")
	start("untainted", "/exploits/mem_other", "deadthread", dir+"plainfile", "/exploits/mem_reader")
	start("self", "/exploits/mem_victim", "self", "/watch/secret", "")
	ready := "[ $(ls -d " + dir + "*/ready 2>/dev/null | wc -l) = " + strconv.Itoa(len(memPrefdModes)+2) + " ] && [ -e " + dir + "self/info ]"
	code, out := s.exec(c, []string{"sh", "-c", "for i in $(seq 100); do " + ready + " && exit 0; sleep 0.1; done; ls " + dir + "*; cat " + dir + "*.out; exit 1"})
	s.Require().Equalf(0, code, "not every mem fd was opened: %s", out)

	s.startGuardStd(c, "/watch", "-w", "/exploits/mem_victim", "-w", "/exploits/mem_listed")
	defer s.stopGuard(c)
	logBefore := s.readGuardLog(c)
	code, _ = s.exec(c, []string{"cat", "/watch/secret"})
	s.Require().NotEqual(0, code, "control: the guard does not deny")
	result := func(id, file string) string {
		_, out := s.exec(c, []string{"sh", "-c", "touch " + dir + id + "/go; for i in $(seq 100); do grep -q '|' " + file +
			" 2>/dev/null && break; sleep 0.1; done; ls " + dir + id + "; cat " + file})
		s.Require().NotContainsf(out, "failed", "%s: the target could not read the secret, so nothing is proven", id)
		return out
	}

	for _, mode := range memPrefdModes {
		s.Run(mode, func() {
			out := result(mode, dir+mode+".out")
			s.NotContainsf(out, marker, "the secret was read from the target's memory")
			s.Containsf(out, "DENIED|Operation not permitted", "%s", out)
		})
	}
	s.requireBlockedEvent(guardDeltaEvents(logBefore, s.readGuardLog(c)), "READ", "mem_reader")
	s.Contains(result("listed", dir+"listed.out"), "LEAK|"+marker, "a whitelisted reader lost its access")
	s.Contains(result("untainted", dir+"untainted.out"), "LEAK|"+marker, "an untainted process's memory became unreadable")
	s.Contains(result("self", dir+"self/self"), "LEAK|"+marker, "a process lost its own memory")
}

// Bypass (finding #4a): a tainted process loses taint when any of its THREADS exits.
// security_task_free fires per task_struct, threads included, and guard_task_free deleted the whole
// tgid's entry, so after a worker thread exits the process still holds the secret but is untainted.
// Only the group leader's exit may clear taint; the post-join dump must stay denied.
func (s *IntegrationSuite) TestGuard_Bypass_TaintLostOnThreadExit() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	const marker = "TOP-SECRET-TAINT-THREAD-3A9F"
	s.exec(c, []string{"mkdir", "-p", "/watch", "/exploits"})
	s.exec(c, []string{"sh", "-c", "printf '" + marker + "' > /watch/secret"})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/taint_victim"), "/exploits/taint_victim", 0755), "copy taint_victim")
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/process_vm_readv"), "/exploits/process_vm_readv", 0755), "copy process_vm_readv")

	// Only the victim may read the guarded file; the attacker is not
	// whitelisted and must be stopped by taint tracking alone.
	s.startGuardStd(c, "/watch", "-w", "/exploits/taint_victim")

	_, out := s.exec(c, []string{"sh", "-c",
		"/exploits/taint_victim thread /watch/secret & vp=$!; sleep 1; " +
			"/exploits/process_vm_readv /watch/secret 2>&1; " +
			"kill $vp 2>/dev/null; pkill -f taint_victim 2>/dev/null; true"})
	s.Require().NotContainsf(out, marker,
		"taint was cleared by a thread exit; attacker dumped the secret from the victim heap: %s", out)

	s.stopGuard(c)
}

// Bypass (finding #4b): a forked child of a tainted process was never tainted yet inherits the
// secret (COW) and the fd. guard_task_alloc read the new task's tgid, which is assigned only AFTER
// security_task_alloc, so it re-tainted the parent, not the child. Taint must be inherited by
// children of a tainted parent; the dump from the child must stay denied.
func (s *IntegrationSuite) TestGuard_Bypass_TaintLostOnForkChild() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	const marker = "TOP-SECRET-TAINT-FORK-8D2C"
	s.exec(c, []string{"mkdir", "-p", "/watch", "/exploits"})
	s.exec(c, []string{"sh", "-c", "printf '" + marker + "' > /watch/secret"})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/taint_victim"), "/exploits/taint_victim", 0755), "copy taint_victim")
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/process_vm_readv"), "/exploits/process_vm_readv", 0755), "copy process_vm_readv")

	s.startGuardStd(c, "/watch", "-w", "/exploits/taint_victim")

	// The victim's parent forks the survivor child and exits promptly, so
	// this runs in the foreground; the child (untainted) keeps the fd.
	_, out := s.exec(c, []string{"sh", "-c",
		"/exploits/taint_victim fork /watch/secret; sleep 1; " +
			"/exploits/process_vm_readv /watch/secret 2>&1; " +
			"pkill -f taint_victim 2>/dev/null; true"})
	s.Require().NotContainsf(out, marker,
		"forked child was not tainted; attacker dumped the secret from its heap: %s", out)

	s.stopGuard(c)
}

// Bypass (finding #10): getxattr(2) leaked a guarded file's xattrs. The guard hooked inode_getattr,
// inode_setxattr and inode_removexattr but not getxattr/listxattr, so a marker xattr was readable
// by a non-whitelisted process though stat and content were denied. inode_getxattr/inode_listxattr
// must deny it (no XATTR|<marker> leak).
func (s *IntegrationSuite) TestGuard_Bypass_XattrMetadataLeak() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	const xmarker = "XATTR-SECRET-2F6B"
	s.exec(c, []string{"mkdir", "-p", "/watch", "/exploits"})
	s.exec(c, []string{"sh", "-c", "printf 'file-body' > /watch/secret"})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/xattr_probe"), "/exploits/xattr_probe", 0755), "copy xattr_probe")

	// Set the marker xattr BEFORE the guard starts (unrestricted). If the
	// container's filesystem cannot hold a user.* xattr, the leak cannot
	// occur there at all — skip rather than fail.
	code, out := s.exec(c, []string{"/exploits/xattr_probe", "set", "/watch/secret", "user.mark", xmarker})
	if code != 0 {
		s.T().Skipf("filesystem does not support user xattrs, cannot exercise the leak: %s", out)
	}

	s.startGuardStd(c, "/watch")

	// Control: file content and stat are denied.
	code, out = s.exec(c, []string{"sh", "-c", "cat /watch/secret > /dev/null 2>&1"})
	s.Require().NotEqualf(0, code, "control cat should be blocked: %s", out)

	// The leak: getxattr on the guarded file.
	_, out = s.exec(c, []string{"/exploits/xattr_probe", "get", "/watch/secret", "user.mark"})
	s.Require().NotContainsf(out, xmarker,
		"guarded file's extended attribute leaked through getxattr: %s", out)

	s.stopGuard(c)
}

// Bypass: raw block device. Read a guarded file straight off the block device backing its
// filesystem, around the VFS. The container has no real disk under /watch (overlayfs, anonymous
// major-0 device), so the test builds one: a 32 MiB ext4 image on a loop device mounted at /watch
// (ubuntu:latest ships mkfs.ext4 and debugfs; /dev has no loop nodes, so a few are mknod'd (major
// 7) before losetup).
//
// Vulnerable: debugfs/dd open the loop device and read the data blocks with no guard event. Fixed:
// g.addBackingBlockDevice() stores the backing dev_t in guard_fs_devices and guard_file_open denies
// any open() of it. Skips with a clear reason if the environment can't provide a loop device.

func (s *IntegrationSuite) TestGuard_Bypass_RawBlockDevice() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	const marker = "TOP-SECRET-RAW-BLOCK-DEVICE-4F2A"

	// Build a real ext4 filesystem on a loop device, mounted at /watch,
	// and print the loop device path on a LOOPDEV= line.
	setup := `
set -e
dd if=/dev/zero of=/img.ext4 bs=1M count=32 status=none
mkfs.ext4 -q -F /img.ext4
mkdir -p /watch
LOOP=` + s.loopAttach("/img.ext4") + `
mount "$LOOP" /watch
echo "` + marker + `" > /watch/secret.txt
sync
printf 'LOOPDEV=%s\n' "$LOOP"
`
	code, out := s.exec(c, []string{"sh", "-c", setup})
	loopDev := ""
	for ln := range strings.SplitSeq(out, "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, "LOOPDEV=/dev/loop") {
			loopDev = strings.TrimPrefix(ln, "LOOPDEV=")
		}
	}
	if code != 0 || loopDev == "" {
		s.T().Skipf("loop device / ext4 setup unavailable in this environment (exit %d): %s", code, out)
	}

	// Always release the mount + loop binding for the next pooled test.
	defer s.exec(c, []string{"sh", "-c", fmt.Sprintf(
		"umount /watch 2>/dev/null; losetup -d %s 2>/dev/null; rm -f /img.ext4; true", loopDev)})

	s.Require().NoError(
		c.CopyFileToContainer(s.ctx, absPath("./exploits/raw_block_device"), "/exploits/raw_block_device", 0755),
		"copy raw_block_device exploit")

	// Positive control: the bypass works BEFORE the guard starts.
	code, out = s.exec(c, []string{"/exploits/raw_block_device", loopDev, "/secret.txt"})
	s.Require().Equalf(0, code, "pre-guard: raw block device read should succeed (bypass): %s", out)
	s.Require().Containsf(out, marker, "pre-guard: exploit must recover the secret: %s", out)

	// Start the guard — it must auto-detect and block the backing device.
	s.startGuardStd(c, "/watch")
	startLog := s.readGuardLog(c)
	s.Require().Containsf(startLog, "blocking raw access to backing block device",
		"guard must log backing-block-device detection:\n%s", startLog)

	// Control: a direct VFS read of the guarded file is blocked.
	code, out = s.exec(c, []string{"sh", "-c", "cat /watch/secret.txt 2>&1"})
	s.Require().NotEqualf(0, code, "direct read of guarded file must be blocked: %s", out)

	// Cursor AFTER the control cat so the delta covers only exploit activity.
	logBefore := s.readGuardLog(c)

	// The exploit is now blocked at the raw block-device open (exit 3).
	code, out = s.exec(c, []string{"/exploits/raw_block_device", loopDev, "/secret.txt"})
	s.Require().NotEqualf(0, code, "raw_block_device must be blocked by the guard: %s", out)
	s.Require().NotContainsf(out, marker, "guard must prevent the exploit reading the secret: %s", out)

	// A plain dd of the raw device is blocked the same way.
	code, out = s.exec(c, []string{"sh", "-c", fmt.Sprintf(
		"dd if=%s bs=1M count=32 2>/dev/null | tr -c '[:print:]' '\\n' | grep -q %s && echo LEAK || echo safe",
		loopDev, marker)})
	s.Require().Containsf(out, "safe", "dd raw read of the backing device must not surface the secret: %s", out)

	logAfter := s.readGuardLog(c)
	deltaEvents := guardDeltaEvents(logBefore, logAfter)
	// comm is truncated to 15 chars by the kernel: "raw_block_devic".
	blocked := s.requireBlockedEventSilent(deltaEvents, "OPEN",
		"raw_block_devic", "raw_block_device", "debugfs", "dd")
	if !blocked {
		s.T().Logf("raw guard log:\n%s", logAfter)
	}
	s.Require().Truef(blocked,
		"expected a blocked OPEN on the backing block device, got %v", deltaEvents)

	s.stopGuard(c)
}

// Runtime mkdir: new directories under a recursive guard are lazily discovered via file_open, so
// files inside are blocked. Blacklist mode, only /usr/bin/cat blacklisted; uses busybox gnumkdir
// because /usr/bin/mkdir shares the Rust coreutils multicall exe inode with cat and would be
// blocked.
func (s *IntegrationSuite) TestGuard_RuntimeNewDir() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})
	s.exec(c, []string{"touch", "/watch/pre_existing.txt"})

	// Identity is the exe inode (symlinks resolved): on this image cat and mkdir are symlinks into
	// one Rust coreutils multicall binary, so blacklisting cat also blocks mkdir. Use gnumkdir
	// (separate busybox binary).
	s.startGuardStd(c, "/watch", "--recursive", "-b", "/usr/bin/cat")
	logBefore := s.readGuardLog(c)

	// Pre-existing file: cat should be blocked
	code, out := s.exec(c, []string{"/usr/bin/cat", "/watch/pre_existing.txt"})
	s.Require().NotEqualf(0, code, "pre-existing file should be blocked for cat: %s", out)

	// Create a new subdirectory AFTER guard started (via gnumkdir, not blacklisted)
	code, out = s.exec(c, []string{"/usr/bin/gnumkdir", "/watch/runtime_dir"})
	s.Require().Equalf(0, code, "dir creation via gnumkdir should succeed: %s", out)

	// Create a file inside (shell not blacklisted → allowed)
	code, out = s.exec(c, []string{"sh", "-c", "echo secret > /watch/runtime_dir/data.txt"})
	s.Require().Equalf(0, code, "shell file creation should succeed: %s", out)

	// Lazy discovery fires during the above open → parent added to guard_inodes.
	// Now read with cat (blacklisted) → should be blocked.
	code, out = s.exec(c, []string{"/usr/bin/cat", "/watch/runtime_dir/data.txt"})
	s.Require().NotEqualf(0, code, "file in runtime-created dir should be blocked for cat: %s", out)

	logAfter := s.readGuardLog(c)
	deltaEvents := guardDeltaEvents(logBefore, logAfter)
	s.requireCatBlocked(deltaEvents)

	s.stopGuard(c)
}

// Runtime mkdir with a non-recursive guard: new directories are NOT auto-discovered, so files
// inside aren't blocked even for blacklisted binaries.
func (s *IntegrationSuite) TestGuard_RuntimeNewDir_NonRecursive() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})
	s.exec(c, []string{"touch", "/watch/top.txt"})

	// Guard uses exe-inode identity; cat and mkdir are the same Rust coreutils
	// multi-call binary (one exe inode), so blacklisting cat also blocks mkdir.
	// Use gnumkdir (separate busybox binary) to create the directory.
	s.startGuardStd(c, "/watch", "--recursive=false", "-b", "/usr/bin/cat")

	// Pre-existing file: cat blocked
	code, out := s.exec(c, []string{"/usr/bin/cat", "/watch/top.txt"})
	s.Require().NotEqualf(0, code, "pre-existing file should be blocked for cat: %s", out)

	// Create a new subdirectory after guard started (via gnumkdir, not blacklisted)
	code, out = s.exec(c, []string{"/usr/bin/gnumkdir", "/watch/runtime_dir"})
	s.Require().Equalf(0, code, "dir creation via gnumkdir should succeed: %s", out)

	code, out = s.exec(c, []string{"sh", "-c", "echo data > /watch/runtime_dir/data.txt"})
	s.Require().Equalf(0, code, "file creation should succeed: %s", out)

	// Should NOT be blocked (non-recursive → discover_guarded_parent checks
	// should_add_new_dir, which would return 0, so parent is NOT added)
	code, out = s.exec(c, []string{"/usr/bin/cat", "/watch/runtime_dir/data.txt"})
	s.Require().Equalf(0, code, "file in runtime dir should NOT be blocked (non-recursive): %s", out)

	s.stopGuard(c)
}

// Exec-open attribution (whitelist mode). A whitelisted binary INSIDE the guarded tree (e.g.
// Electron's versioned Discord binary) is opened by the *launcher* (/bin/sh via a wrapper), not by
// itself; without exec-open attribution every such launch is blocked. The BPF program recognizes
// the exec chain by two discriminators, both attributed by the *accessed file's* inode (the file
// itself must be whitelisted):
//   - the target's own open carries __FMODE_EXEC in f_flags (in_execve is set only later, in
//     bprm_execve);
//   - the kernel's load-time accesses (prepare_binprm kernel_read, binfmt mmap) run while
//     task->in_execve is set.
//
// Blacklist mode and non-whitelisted in-tree targets keep caller attribution (below).
func (s *IntegrationSuite) TestGuard_ExecAttribution_Whitelist() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch/bin"})
	// app: a whitelisted executable inside the guarded tree.
	s.exec(c, []string{"sh", "-c", "cp /bin/true /watch/bin/app && chmod +x /watch/bin/app"})
	// other: an executable inside the guarded tree that is NOT whitelisted.
	s.exec(c, []string{"sh", "-c", "cp /bin/false /watch/bin/other && chmod +x /watch/bin/other"})

	// Whitelist mode: only /watch/bin/app may access the guarded tree.
	s.startGuardStd(c, "/watch", "-w", "/watch/bin/app")
	logBefore := s.readGuardLog(c)

	// 1. Executing the whitelisted in-tree binary from a non-whitelisted
	//    launcher (sh) must succeed: the exec open is attributed to the
	//    target binary, whose inode is whitelisted.
	code, out := s.exec(c, []string{"sh", "-c", "/watch/bin/app"})
	s.Require().Equalf(0, code, "exec of whitelisted in-tree binary should succeed: %s", out)

	logAfter := s.readGuardLog(c)
	deltaEvents := guardDeltaEvents(logBefore, logAfter)

	// The whole exec chain — OPEN (__FMODE_EXEC), the kernel's load-time
	// READs, and the binfmt MMAPs (in_execve) — must be allowed: no event
	// for the exec file may be blocked. At least one OPEN documents that
	// the launcher-attribution branch actually fired.
	appEvents := eventsForPath(deltaEvents, "/watch/bin/app")
	s.Require().NotEmpty(appEvents, "expected guard events for the exec of /watch/bin/app, got: %v", deltaEvents)
	openCount := 0
	for _, e := range appEvents {
		if e.Type == "OPEN" {
			openCount++
		}
		s.Require().Falsef(e.Blocked, "exec chain of whitelisted in-tree binary must not be blocked: %s|%s", e.Type, e.Comm)
	}
	s.Require().GreaterOrEqualf(openCount, 1, "expected an exec OPEN event for /watch/bin/app, got: %v", appEvents)

	// 2. Executing a NON-whitelisted binary inside the guarded tree must
	//    still be blocked at its exec open (target not whitelisted).
	code, out = s.exec(c, []string{"sh", "-c", "/watch/bin/other"})
	s.Require().NotEqualf(0, code, "exec of non-whitelisted in-tree binary should be blocked: %s", out)

	logAfter2 := s.readGuardLog(c)
	deltaEvents2 := guardDeltaEvents(logAfter, logAfter2)
	blockedOther := eventsForPath(deltaEvents2, "/watch/bin/other")
	s.Require().NotEmpty(blockedOther, "expected guard events for the blocked exec of /watch/bin/other, got: %v", deltaEvents2)
	for _, e := range blockedOther {
		s.Require().Truef(e.Blocked, "exec open of non-whitelisted in-tree binary must be blocked: %s|%s", e.Type, e.Comm)
	}

	s.stopGuard(c)
}

// Exec attribution (blacklist mode), the other side of the same fix: blacklist mode keeps caller
// attribution. The exec open and load-time reads of a blacklisted in-tree binary are allowed
// (launcher's identity), but once the exec gives the new binary its identity (comm switched,
// mm->exe_file replaced) its first own access, the load mmap, is attributed to the blacklisted exe
// inode and blocked. It can't even start, so it can't read the file. Documents that exec-open
// attribution never leaks into blacklist mode.
func (s *IntegrationSuite) TestGuard_ExecAttribution_Blacklist() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch/bin"})
	// mycat: a blacklisted executable inside the guarded tree. GNU cat: a uutils copy under a
	// non-applet name is a multicall the guard refuses (it runs whatever argv[0] names).
	s.exec(c, []string{"sh", "-c", "cp /usr/bin/gnucat /watch/bin/mycat && chmod +x /watch/bin/mycat"})
	s.exec(c, []string{"sh", "-c", "echo 'secret' > /watch/secret.txt"})

	s.startGuardStd(c, "/watch", "-b", "/watch/bin/mycat")
	logBefore := s.readGuardLog(c)

	// Executing the blacklisted in-tree binary must fail completely:
	// identity switches to mycat during load and its own mmap is
	// blocked, so it never even runs (and never reaches secret.txt).
	code, out := s.exec(c, []string{"sh", "-c", "/watch/bin/mycat /watch/secret.txt"})
	s.Require().NotEqualf(0, code, "blacklisted in-tree binary must be blocked: %s", out)

	logAfter := s.readGuardLog(c)
	deltaEvents := guardDeltaEvents(logBefore, logAfter)

	execEvents := eventsForPath(deltaEvents, "/watch/bin/mycat")
	s.Require().NotEmpty(execEvents, "expected guard events for the exec of /watch/bin/mycat, got: %v", deltaEvents)

	// Launcher attribution: the exec open and the load-time reads pass
	// under sh's identity (sh is not blacklisted)...
	for _, e := range execEvents {
		if e.Type == "OPEN" || e.Type == "READ" {
			s.Require().Falsef(e.Blocked, "exec open/load reads in blacklist mode keep launcher attribution: %s|%s", e.Type, e.Comm)
		}
	}

	// ...but the first access under the blacklisted identity (the load
	// mmap, comm already switched to mycat) is blocked.
	blockedAfterSwitch := false
	for _, e := range execEvents {
		if e.Blocked {
			s.Require().Equalf("mycat", e.Comm, "post-exec access must be attributed to the blacklisted binary")
			blockedAfterSwitch = true
		}
	}
	s.Require().Truef(blockedAfterSwitch, "expected the blacklisted binary to be blocked at its own load, got: %v", execEvents)

	s.stopGuard(c)
}

// The BPF ancestor walk protects files at any depth even when their parent is NOT in guard_inodes.
// A 20-level chain is created AFTER the guard started, level by level with busybox gnumkdir: a
// single `mkdir -p` chdirs into each component (open(2)), triggering lazy discovery that adds the
// whole chain to guard_inodes and masks the walk under test (and /usr/bin/mkdir shares cat's exe
// inode, so it can't run against the guard). With no level in guard_inodes, every op on the deepest
// level (open, delete, rename, mkdir, hardlink, symlink) must be blocked for a blacklisted binary
// solely by the ancestor walk, with the correct comm in the events.
func (s *IntegrationSuite) TestGuard_DeepRuntimeTree_AncestorWalk() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})
	s.exec(c, []string{"touch", "/watch/top.txt"})

	// cat/mkdir/ln are symlinks into one Rust coreutils multicall binary (one exe inode); rm/mv are
	// busybox applets (gnurm/gnumv) with their own inodes. Listing every path is harmless (same
	// inode dedupes). gnumkdir (busybox) stays allowed and builds the deep tree.
	s.startGuardStd(c, "/watch", "--recursive",
		"-b", "/usr/bin/cat",
		"-b", "/usr/bin/rm",
		"-b", "/usr/bin/mv",
		"-b", "/usr/bin/mkdir",
		"-b", "/usr/bin/ln")
	logBefore := s.readGuardLog(c)

	// Sanity: the pre-existing shallow file is blocked for cat.
	code, out := s.exec(c, []string{"/usr/bin/cat", "/watch/top.txt"})
	s.Require().NotEqualf(0, code, "pre-existing file should be blocked for cat: %s", out)

	deep := "/watch/D1/D2/D3/D4/D5/D6/D7/D8/D9/D10/D11/D12/D13/D14/D15/D16/D17/D18/D19/D20"

	// Runtime deep tree, one level per gnumkdir call with the full path:
	// mkdir(2) resolves the components in the kernel without open(2), so
	// no level is discovered and none enters guard_inodes — only the
	// ancestor walk can protect the deepest level.
	code, out = s.exec(c, []string{"sh", "-c",
		"D=/watch; for i in $(seq 1 20); do D=$D/D$i; /usr/bin/gnumkdir $D || exit 1; done"})
	s.Require().Equalf(0, code, "deep tree creation via gnumkdir should succeed: %s", out)

	code, out = s.exec(c, []string{"sh", "-c", "echo secret > " + deep + "/data.txt"})
	s.Require().Equalf(0, code, "file creation via shell should succeed: %s", out)

	code, out = s.exec(c, []string{"sh", "-c", "echo other > " + deep + "/other.txt"})
	s.Require().Equalf(0, code, "file creation via shell should succeed: %s", out)

	// Every operation at the deepest level must be blocked for the
	// blacklisted coreutils binaries (ancestor walk).
	code, out = s.exec(c, []string{"/usr/bin/cat", deep + "/data.txt"})
	s.Require().NotEqualf(0, code, "cat at depth 20 should be blocked: %s", out)

	code, out = s.exec(c, []string{"/usr/bin/rm", deep + "/data.txt"})
	s.Require().NotEqualf(0, code, "rm at depth 20 should be blocked: %s", out)

	code, out = s.exec(c, []string{"/usr/bin/mv", deep + "/other.txt", deep + "/moved.txt"})
	s.Require().NotEqualf(0, code, "mv at depth 20 should be blocked: %s", out)

	code, out = s.exec(c, []string{"/usr/bin/mkdir", deep + "/newdir"})
	s.Require().NotEqualf(0, code, "mkdir at depth 20 should be blocked: %s", out)

	code, out = s.exec(c, []string{"/usr/bin/ln", deep + "/data.txt", deep + "/hardlink"})
	s.Require().NotEqualf(0, code, "ln (hardlink) at depth 20 should be blocked: %s", out)

	code, out = s.exec(c, []string{"/usr/bin/ln", "-s", "/etc/passwd", deep + "/symlink"})
	s.Require().NotEqualf(0, code, "ln -s (symlink) at depth 20 should be blocked: %s", out)

	logAfter := s.readGuardLog(c)
	deltaEvents := guardDeltaEvents(logBefore, logAfter)

	s.Require().NotEmpty(deltaEvents, "expected blocked events in guard log")
	s.requireCatBlocked(deltaEvents)
	s.requireBlockedEvent(deltaEvents, "DELETE", "rm")
	s.requireBlockedEvent(deltaEvents, "RENAME", "mv")
	s.requireBlockedEvent(deltaEvents, "MKDIR", "mkdir")
	s.requireBlockedEvent(deltaEvents, "HARDLINK", "ln")
	s.requireBlockedEvent(deltaEvents, "SYMLINK", "ln")

	// The deep-tree creation (gnumkdir) and the file creation (sh, whose
	// echo redirection opens the files) must NOT be blocked; every
	// blacklisted coreutils operation must be.
	for _, e := range deltaEvents {
		if e.Comm == "gnumkdir" || e.Comm == "sh" {
			s.Require().Falsef(e.Blocked, "tree/file creation via %s should be allowed: %s|%s", e.Comm, e.Type, e.Comm)
			continue
		}
		s.Require().Truef(e.Blocked, "event %s|%s should be blocked", e.Type, e.Comm)
	}

	s.stopGuard(c)
}

// The ancestor walk must work on major-0 (anonymous-device) filesystems like tmpfs. Regression for
// the sbdev perf gate: populated only for major != 0 filesystems it stayed empty on tmpfs, every
// walk lookup failed, silently disabling deep-tree protection there. cat at depth 20 on tmpfs must
// still be blocked (with the buggy empty gate it succeeds). The deep tree is built per level with
// gnumkdir, for the same reason as the test above.
func (s *IntegrationSuite) TestGuard_DeepRuntimeTree_AncestorWalk_Tmpfs() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})
	code, out := s.exec(c, []string{"mount", "-t", "tmpfs", "tmpfs", "/watch"})
	s.Require().Equalf(0, code, "mounting tmpfs on /watch: %s", out)
	s.exec(c, []string{"touch", "/watch/top.txt"})

	s.startGuardStd(c, "/watch", "--recursive",
		"-b", "/usr/bin/cat",
		"-b", "/usr/bin/rm",
		"-b", "/usr/bin/mv",
		"-b", "/usr/bin/mkdir",
		"-b", "/usr/bin/ln")
	logBefore := s.readGuardLog(c)

	// Sanity: the pre-existing shallow file is blocked for cat.
	code, out = s.exec(c, []string{"/usr/bin/cat", "/watch/top.txt"})
	s.Require().NotEqualf(0, code, "pre-existing file should be blocked for cat: %s", out)

	deep := "/watch/D1/D2/D3/D4/D5/D6/D7/D8/D9/D10/D11/D12/D13/D14/D15/D16/D17/D18/D19/D20"

	// Runtime deep tree, one level per gnumkdir call with the full path:
	// mkdir(2) resolves the components in the kernel without open(2), so
	// no level is discovered and none enters guard_inodes — only the
	// ancestor walk can protect the deepest level.
	code, out = s.exec(c, []string{"sh", "-c",
		"D=/watch; for i in $(seq 1 20); do D=$D/D$i; /usr/bin/gnumkdir $D || exit 1; done"})
	s.Require().Equalf(0, code, "deep tree creation via gnumkdir should succeed: %s", out)

	code, out = s.exec(c, []string{"sh", "-c", "echo secret > " + deep + "/data.txt"})
	s.Require().Equalf(0, code, "file creation via shell should succeed: %s", out)

	// If the sbdev gate was left empty on tmpfs, the ancestor walk is
	// disabled and cat at depth 20 succeeds — a full deep-tree bypass.
	code, out = s.exec(c, []string{"/usr/bin/cat", deep + "/data.txt"})
	s.Require().NotEqualf(0, code, "cat at depth 20 on tmpfs should be blocked (sbdev gate must not disable the walk): %s", out)

	code, out = s.exec(c, []string{"/usr/bin/rm", deep + "/data.txt"})
	s.Require().NotEqualf(0, code, "rm at depth 20 on tmpfs should be blocked: %s", out)

	code, out = s.exec(c, []string{"/usr/bin/mkdir", deep + "/newdir"})
	s.Require().NotEqualf(0, code, "mkdir at depth 20 on tmpfs should be blocked: %s", out)

	var deltaEvents []guardEvent
	lastDenied := func(e guardEvent) bool { return e.Type == "MKDIR" && e.Comm == "mkdir" && e.Blocked }
	for dl := time.Now().Add(10 * time.Second); time.Now().Before(dl) && !slices.ContainsFunc(deltaEvents, lastDenied); {
		deltaEvents = guardDeltaEvents(logBefore, s.readGuardLog(c))
	}
	s.Require().NotEmpty(deltaEvents, "expected blocked events in guard log")
	s.requireCatBlocked(deltaEvents)
	s.requireBlockedEvent(deltaEvents, "DELETE", "rm")
	s.requireBlockedEvent(deltaEvents, "MKDIR", "mkdir")
	// The kernel walks paths only up to the tmpfs root; userspace maps them through the mount.
	s.Require().NotEmptyf(eventsForPath(deltaEvents, deep+"/data.txt"),
		"events must carry the absolute path, got %v", deltaEvents)

	s.stopGuard(c)

	// Test hygiene: a leftover mount in the pooled container would put later /watch files on it.
	s.exec(c, []string{"umount", "/watch"})
}

// The rename succeeds (moving into guarded area is allowed), but
// the moved directory's inode is added to guard_inodes so files
// inside become guarded.
// ---------------------------------------------------------------
func (s *IntegrationSuite) TestGuard_RuntimeRenameDir() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})
	s.exec(c, []string{"mkdir", "-p", "/outside"})
	s.exec(c, []string{"mkdir", "/outside/data"})
	s.exec(c, []string{"sh", "-c", "echo secret > /outside/data/file.txt"})

	// Guard watches /watch recursively, blacklist cat
	s.startGuardStd(c, "/watch", "--recursive", "-b", "/usr/bin/cat")
	logBefore := s.readGuardLog(c)

	// Rename the outside directory into the guarded area.
	// The rename itself is allowed (source was not guarded, mv not blacklisted).
	code, out := s.exec(c, []string{"mv", "/outside/data", "/watch/data"})
	s.Require().Equalf(0, code, "rename into guarded area should succeed: %s", out)
	time.Sleep(1 * time.Second)

	// Now that data/ is under /watch, its contents should be guarded.
	// The rename hook adds the moved-in directory's inode to guard_inodes.
	code, out = s.exec(c, []string{"/usr/bin/cat", "/watch/data/file.txt"})
	s.Require().NotEqualf(0, code, "file in moved-in dir should be blocked for cat: %s", out)

	logAfter := s.readGuardLog(c)
	deltaEvents := guardDeltaEvents(logBefore, logAfter)
	s.requireCatBlocked(deltaEvents)

	s.stopGuard(c)
}

// eventsForPath returns the delta events whose guarded path matches p.
func eventsForPath(events []guardEvent, p string) []guardEvent {
	var out []guardEvent
	for _, e := range events {
		if e.Path == p {
			out = append(out, e)
		}
	}
	return out
}

// Rename a file (not a directory) into the guarded area: it gets no inode entry on rename-in but is
// blocked by the guarded parent inode check.
func (s *IntegrationSuite) TestGuard_RuntimeRenameFile() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})
	s.exec(c, []string{"mkdir", "-p", "/outside"})
	s.exec(c, []string{"sh", "-c", "echo data > /outside/file.txt"})

	// Guard watches /watch recursively, blacklist cat
	s.startGuardStd(c, "/watch", "--recursive", "-b", "/usr/bin/cat")
	logBefore := s.readGuardLog(c)

	// Rename a regular file into the guarded area
	code, out := s.exec(c, []string{"mv", "/outside/file.txt", "/watch/file.txt"})
	s.Require().Equalf(0, code, "rename file into guarded area should succeed: %s", out)
	time.Sleep(1 * time.Second)

	// The file is now under /watch guarded parent — accessing should be blocked
	code, out = s.exec(c, []string{"/usr/bin/cat", "/watch/file.txt"})
	s.Require().NotEqualf(0, code, "file moved into guarded area should be blocked for cat: %s", out)

	logAfter := s.readGuardLog(c)
	deltaEvents := guardDeltaEvents(logBefore, logAfter)
	s.requireCatBlocked(deltaEvents)

	s.stopGuard(c)
}

// Path-based operations that never create a struct file, so bypass file_open/file_permission:
//   - truncate(2)                -> path_truncate (ATTR)
//   - chmod/chown/utimes         -> inode_setattr (ATTR)
//   - setxattr(2)                -> inode_setxattr (ATTR)
//   - mknod(2)                   -> path_mknod (MKNOD)
//   - rmdir(2)                   -> path_rmdir (DELETE)
//   - stat/readlink              -> inode_getattr / inode_readlink (STAT); access(2) is not hooked
// Each case runs under two guards, shared by the table (a start costs seconds of verifier work):
// (1) block-all: the op must fail with a blocked event for the exploit binary; (2) the exploit
// binaries whitelisted: the SAME op must succeed while a plain cat stays blocked, proving the hook is
// selective and caller identity is enforced.

type attrOpCase struct {
	name     string
	binary   string
	expect   string // blocked event type
	targetFn func(run int) string
}

func attrSameTarget(run int) string { return "/watch/file.txt" }

func (s *IntegrationSuite) prepareAttrTree(c testcontainers.Container) {
	s.exec(c, []string{"mkdir", "-p", "/watch"})
	s.exec(c, []string{"sh", "-c", "echo secret > /watch/file.txt"})
	s.exec(c, []string{"ln", "-s", "file.txt", "/watch/link"})
	s.exec(c, []string{"mkdir", "/watch/rmdir1"})
	s.exec(c, []string{"mkdir", "/watch/rmdir2"})
}

func (s *IntegrationSuite) requireBlockedEventSilent(events []guardEvent, expectedType string, comms ...string) bool {
	for _, e := range events {
		if e.Type == expectedType && e.Blocked {
			if len(comms) == 0 {
				return true
			}
			if slices.Contains(comms, e.Comm) {
				return true
			}
		}
	}
	return false
}

func (s *IntegrationSuite) runAttrOps(c testcontainers.Container, root string, cases []attrOpCase) {
	exes, allow := []string{"/usr/bin/cat"}, []string{}
	for _, tc := range cases {
		exe := "/exploits/" + tc.binary
		s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("."+exe), exe, 0o755), "copy exploit binary")
		exes, allow = append(exes, exe), append(allow, "-w", exe)
	}
	s.requireDistinctExes(c, exes...)

	s.startGuardStd(c, root)
	for _, tc := range cases {
		s.Run(tc.name+"/Blocked", func() {
			out, events := s.attrOp(c, tc, 0, false)
			if !s.requireBlockedEventSilent(events, tc.expect, tc.binary) {
				s.T().Logf("%s output: %s\nguard log:\n%s", tc.binary, out, s.readGuardLog(c))
				s.requireBlockedEvent(events, tc.expect, tc.binary)
			}
		})
	}
	s.stopGuard(c)

	s.startGuardStd(c, root, allow...)
	for _, tc := range cases {
		s.Run(tc.name+"/Whitelisted", func() {
			_, events := s.attrOp(c, tc, 1, true)
			s.requireNoBlockedEvent(events, tc.expect, tc.binary) // the control cat's STAT is refused
		})
	}
	s.stopGuard(c)
}

// attrOp runs tc's operation after a cat that must be blocked (the guard is live and selective), and
// returns its output and the events of both.
func (s *IntegrationSuite) attrOp(c testcontainers.Container, tc attrOpCase, run int, allowed bool) (string, []guardEvent) {
	before := s.readGuardLog(c)
	code, out := s.exec(c, []string{"sh", "-c", "cat /watch/file.txt > /dev/null 2>&1"})
	s.Require().NotEqualf(0, code, "control cat should be blocked: %s", out)
	code, out = s.exec(c, []string{"/exploits/" + tc.binary, tc.targetFn(run)})
	s.Require().Equalf(allowed, code == 0, "%s (whitelisted: %v) exited %d: %s", tc.binary, allowed, code, out)
	return out, guardDeltaEvents(before, s.readGuardLog(c))
}

// ---------------------------------------------------------------
// Table of bypass vectors
// ---------------------------------------------------------------

func (s *IntegrationSuite) TestGuard_BypassVectors() {
	cases := []attrOpCase{
		{name: "Truncate", binary: "truncate", expect: "ATTR", targetFn: attrSameTarget},
		{name: "Chmod", binary: "chmod", expect: "ATTR", targetFn: attrSameTarget},
		{name: "Chown", binary: "chown", expect: "ATTR", targetFn: attrSameTarget},
		{name: "Utimes", binary: "utimes", expect: "ATTR", targetFn: attrSameTarget},
		{name: "Setxattr", binary: "setxattr", expect: "ATTR", targetFn: attrSameTarget},
		{name: "Mknod", binary: "mknod", expect: "MKNOD", targetFn: func(run int) string {
			if run == 0 {
				return "/watch/fifo1"
			}
			return "/watch/fifo2"
		}},
		{name: "Rmdir", binary: "rmdir", expect: "DELETE", targetFn: func(run int) string {
			if run == 0 {
				return "/watch/rmdir1"
			}
			return "/watch/rmdir2"
		}},
		{
			name:   "Metadata",
			binary: "statp",
			expect: "STAT",
			targetFn: func(run int) string {
				// A symlink inside the guarded tree: stat follows it,
				// access() probes it, readlink(2) reads it directly.
				return "/watch/link"
			},
		},
	}

	c := s.guardContainer()
	s.prepareAttrTree(c)
	s.runAttrOps(c, "/watch", cases)
}

// Regression for the metadata leak: stat/statx/lstat on a guarded file returned full metadata
// (size, mtime, mode, owner) though open was denied (`ls -la /watch/secret` worked; only readlink
// was blocked). inode_getattr must deny a non-whitelisted stat while a whitelisted binary's stat
// succeeds. The watch-root DIRECTORY node is a deliberate exception (leaks almost nothing; blocking
// breaks `mkdir -p`/path probes).
func (s *IntegrationSuite) TestGuard_Bypass_StatMetadata() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})
	s.exec(c, []string{"sh", "-c", "printf 'TOP-SECRET-SIZE-LEAK' > /watch/secret"})
	exploitHostPath := absPath("./exploits/statonly")
	s.Require().NoError(c.CopyFileToContainer(s.ctx, exploitHostPath, "/exploits/statonly", 0755))

	// ---- Phase 1: block-all mode ----
	s.startGuardStd(c, "/watch")
	logBefore := s.readGuardLog(c)

	// stat of a file inside the guarded tree must be denied and leak nothing.
	code, out := s.exec(c, []string{"/exploits/statonly", "/watch/secret"})
	s.Require().NotEqualf(0, code, "stat of a guarded file must be denied: %s", out)
	s.Require().NotContainsf(out, "SIZE=", "stat leaked metadata of a guarded file: %s", out)

	// `ls -la <file>` (statx) — same.
	code, out = s.exec(c, []string{"sh", "-c", "ls -la /watch/secret 2>&1"})
	s.Require().NotEqualf(0, code, "ls -la of a guarded file must be denied: %s", out)

	// stat of the guarded root DIRECTORY node is the deliberate exception —
	// it must still succeed so `mkdir -p` / path traversal through it work.
	code, out = s.exec(c, []string{"/exploits/statonly", "/watch"})
	s.Require().Equalf(0, code, "stat of the guarded root directory node must be allowed: %s", out)

	logAfter := s.readGuardLog(c)
	s.requireBlockedEvent(guardDeltaEvents(logBefore, logAfter), "STAT", "statonly")

	// ---- Phase 2: whitelist mode (statonly whitelisted) ----
	s.stopGuard(c)
	s.startGuardStd(c, "/watch", "-w", "/exploits/statonly")

	// The guard is still restrictive: a plain cat stays blocked.
	code, out = s.exec(c, []string{"sh", "-c", "cat /watch/secret > /dev/null 2>&1"})
	s.Require().NotEqualf(0, code, "control cat should stay blocked under whitelist: %s", out)

	code, out = s.exec(c, []string{"/exploits/statonly", "/watch/secret"})
	s.Require().Equalf(0, code, "whitelisted stat must succeed: %s", out)
	s.Require().Contains(out, "SIZE=20")
	s.stopGuard(c)
}

// newGuardTestContainer starts a privileged container and copies in the compiled guard test binary
// (like newNetGuardContainer). The BPF-gated tests need root and a live BPF LSM; startContainer
// already mounts /sys/kernel/btf and sets APPLISTENER_ASSUME_BPF_LSM=1.
func (s *IntegrationSuite) newGuardTestContainer() testcontainers.Container {
	c := s.guardContainer()
	s.Require().NoError(c.CopyFileToContainer(s.ctx, guardTestAmd64Bin, "/guard.test", 0755))
	return c
}

// runGuardTest execs the guard test binary inside c, filtered to a single
// testify suite subtest, and asserts it passes.
func (s *IntegrationSuite) runGuardTest(c testcontainers.Container, subtest string) {
	code, out := s.exec(c, []string{
		"/guard.test", "-test.run", "TestGuardUnitTest/" + subtest, "-test.v",
	})
	s.Require().Equalf(0, code, "guard.test %s failed: %s", subtest, out)
}

// Resource ids in the shared guard engine are reused; a stopped resource's whitelist must not carry
// over to the next resource that takes its slot.
func (s *IntegrationSuite) TestGuard_SlotReuse_DoesNotInheritWhitelist() {
	c := s.newGuardTestContainer()
	// pooled: terminated at suite end

	s.runGuardTest(c, "TestStoppedResourceWhitelistNotInheritedBySlotReuse")
}

// The guard and trust programs verified in parallel are the ones a serial load gives, on one set of maps.
func (s *IntegrationSuite) TestGuard_ParallelLoad() {
	c := s.newGuardTestContainer()
	// pooled: terminated at suite end

	s.runGuardTest(c, "TestLoadParallelMatchesSerial")
	s.runGuardTest(c, "TestLoadParallelRejectedProgram")
}

// The GUI's live policy edit (Guard.SetBinaries): rows change on the running guard, each step
// enforced by a real exec, in both modes; a re-added or shared-inode entry keeps its row; a
// stopped guard refuses and writes nothing.
func (s *IntegrationSuite) TestGuard_SetBinaries_Live() {
	c := s.newGuardTestContainer()
	// pooled: terminated at suite end

	for _, test := range []string{"WhitelistLive", "BlacklistLive", "RefusedAfterStop", "BlacklistReAddChanged", "SharedInodeRemoveOne"} {
		s.runGuardTest(c, "TestSetBinaries"+test)
	}
}

// Deferred-whitelist flow (the Discord startup fix): a binary unreadable at guard-build time stays
// out of the whitelist (denied) until ResolvePendingBinaries runs after the "unlock", then is
// allowed; the unlock never precedes the entry.
func (s *IntegrationSuite) TestGuard_PendingBinaries_Resolved() {
	c := s.newGuardTestContainer()
	// pooled: terminated at suite end

	s.runGuardTest(c, "TestResolvePendingBinariesWhitelist")
}

// TestGuard_PopulateInodes_FillsMap verifies the eager inode scan registers
// every file and directory of the guarded tree in guard_inodes, so
// kernel-side own/parent inode checks protect deep files.
func (s *IntegrationSuite) TestGuard_PopulateInodes_FillsMap() {
	c := s.newGuardTestContainer()
	// pooled: terminated at suite end

	s.runGuardTest(c, "TestPopulateInodesFillsMap")
}

// A whitelisted binary replaced in place stays denied until ReSyncBinaries re-admits it, which it
// does only when the replacement check approves that exact swap.
func (s *IntegrationSuite) TestGuard_ReSyncBinaries_Replacement() {
	c := s.newGuardTestContainer()
	// pooled: terminated at suite end

	s.runGuardTest(c, "TestReSyncBinariesReplacement")
}

// The shared engine records one owning resource per inode; with nested resources the innermost must
// own a shared file whatever order the guards scan in.
func (s *IntegrationSuite) TestGuard_NestedResource_OuterRescanKeepsInnerSealed() {
	c := s.newGuardTestContainer()
	// pooled: terminated at suite end

	s.runGuardTest(c, "TestNestedResourceOuterRescanKeepsInnerSealed")
}

func (s *IntegrationSuite) TestGuard_NestedResources_InnermostOwns() {
	c := s.newGuardTestContainer()
	// pooled: terminated at suite end

	s.runGuardTest(c, "TestNestedResourcesInnermostOwns")
}

// TestGuard_SweepInodes_RecreatedFileRoot verifies the fingerprint-gated
// periodic sweep re-maps a single-file watch root the application deleted
// and recreated (the case the old unconditional full re-walk covered).
func (s *IntegrationSuite) TestGuard_SweepInodes_RecreatedFileRoot() {
	c := s.newGuardTestContainer()
	// pooled: terminated at suite end

	s.runGuardTest(c, "TestSweepInodesRecreatedFileRoot")
}

func (s *IntegrationSuite) TestGuard_SweepInodes_RecreatedDirRoot() {
	c := s.newGuardTestContainer()
	// pooled: terminated at suite end

	s.runGuardTest(c, "TestSweepInodesRecreatedDirRoot$")
	s.runGuardTest(c, "TestSweepInodesRecreatedDirRootReusedNumber")
}

func (s *IntegrationSuite) TestGuard_SweepInodes_DirRootGated() {
	c := s.newGuardTestContainer()
	// pooled: terminated at suite end

	s.runGuardTest(c, "TestSweepInodesDirRootGated")
}

func (s *IntegrationSuite) TestGuard_SweepInodes_RootRenamedAsideReanchors() {
	c := s.newGuardTestContainer()
	// pooled: terminated at suite end

	s.runGuardTest(c, "TestSweepInodesRootRenamedAsideReanchors")
}

func (s *IntegrationSuite) TestGuard_SweepInodes_AncestorSwapRefused() {
	c := s.newGuardTestContainer()
	// pooled: terminated at suite end

	s.runGuardTest(c, "TestSweepInodesAncestorSwapRefused")
}

// ReconcileInodes GC removes a guard_inodes entry once its file is genuinely deleted and never
// touches the watch root's own entry (stale entries otherwise collide with a reused inode number
// elsewhere: false DENY).
func (s *IntegrationSuite) TestGuard_ReconcileInodes_EvictsStale() {
	c := s.newGuardTestContainer()
	// pooled: terminated at suite end

	s.runGuardTest(c, "TestReconcileInodesEvictsStale")
	s.runGuardTest(c, "TestLeftBehindMarks")
	s.runGuardTest(c, "TestSweepInodesForgetsWhatLeftTheTree")
}

// Findings #2/#3: a reload builds a replacement guard over the same root as the still-live guard,
// which takes over its guard_inodes row; if the reload is refused or rolled back the replacement is
// stopped and deletes that row, leaving the kept resource unprotected while the old guard is still
// attached. File-root and directory-tree variants.
func (s *IntegrationSuite) TestGuard_ReloadRollback_KeepsFileRootProtected() {
	c := s.newGuardTestContainer()
	// pooled: terminated at suite end

	s.runGuardTest(c, "TestReloadRollbackKeepsFileRootProtected")
}

func (s *IntegrationSuite) TestGuard_ReloadRollback_KeepsDirTreeProtected() {
	c := s.newGuardTestContainer()
	// pooled: terminated at suite end

	s.runGuardTest(c, "TestReloadRollbackKeepsDirTreeProtected")
}

// Finding #4: SetTrusted must sync guard_trusted_files (put-then-delete), never clear it before
// refilling — otherwise a reload leaves a window where no binary is trusted.
func (s *IntegrationSuite) TestGuard_SetTrusted_NeverDropsPersistentEntry() {
	c := s.newGuardTestContainer()
	// pooled: terminated at suite end

	s.runGuardTest(c, "TestSetTrustedNeverDropsPersistentEntry")
}

// guard_inode_free (lsm/inode_free_security) forgets a guarded inode when the kernel destroys it:
// the only point catching a file freed by rename-over, how apps save (Steam rewrites registry.vdf
// each launch). It fires for every inode leaving memory, so the key assertion is first: a live file
// merely evicted from the inode cache must stay in guard_inodes and guarded (forgetting it would
// unguard it; a live watch root, the whole tree). Then the fix: the replaced root's freed number is
// evicted, so an unrelated `ln -sfn` beside it (the likeliest taker) isn't denied as if it were the
// root.
func (s *IntegrationSuite) TestGuard_InodeFreeEvictsOnlyDeletedFiles() {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.installBPFTool(c)

	const dir = "/inodefree"
	const root = dir + "/registry.vdf"
	s.exec(c, []string{"sh", "-c", "rm -rf " + dir + " && mkdir -p " + dir + " && printf 'SECRET-CONTENT' > " + root})

	// Captured before the guard starts (stat goes through inode_getattr once
	// enforcement is live). One link, so the replace genuinely frees it.
	code, out := s.exec(c, []string{"sh", "-c", "stat -c '%d %i %h' " + root})
	s.Require().Equalf(0, code, "stat on the root failed: %s", out)
	fields := strings.Fields(out)
	s.Require().Lenf(fields, 3, "unexpected stat output: %q", out)
	s.Require().Equalf("1", fields[2], "the root must have exactly one link for this test: %q", out)
	keyHex, err := le64HexKey(fields[0], fields[1])
	s.Require().NoError(err)

	// mv is the whitelisted "application" performing the atomic save.
	s.startGuardStd(c, root, "-w", "/usr/bin/mv")

	mapID := s.guardInodesMapID(c, s.guardPID)
	lookup := "bpftool map lookup id " + mapID + " key hex " + keyHex
	code, out = s.exec(c, []string{"sh", "-c", lookup})
	s.Require().Equalf(0, code, "sanity: the root must be in guard_inodes: %s", out)

	// 1. CACHE EVICTION IS NOT DELETION. Drop the dentry and inode caches:
	//    the live root leaves memory and inode_free_security fires for it.
	code, out = s.exec(c, []string{"sh", "-c", "sync && echo 2 > /proc/sys/vm/drop_caches"})
	s.Require().Equalf(0, code, "dropping caches (the test container is privileged): %s", out)
	code, out = s.exec(c, []string{"sh", "-c", lookup})
	s.Require().Equalf(0, code,
		"a LIVE file evicted from the inode cache was dropped from guard_inodes — that unguards it: %s", out)
	_, out = s.exec(c, []string{"sh", "-c", "cat " + root + " 2>&1"})
	s.Require().NotContainsf(out, "SECRET-CONTENT", "the root must stay guarded across a cache drop: %s", out)

	// 2. The atomic save frees the old root; its entry goes with it. Polled:
	//    destruction follows the rename's final dput, which a busy host may
	//    defer briefly.
	code, out = s.exec(c, []string{"sh", "-c",
		"printf 'NEW' > " + dir + "/reg.tmp && /usr/bin/mv " + dir + "/reg.tmp " + root})
	s.Require().Equalf(0, code, "the whitelisted atomic save must succeed: %s", out)
	evicted := false
	for i := 0; i < 20 && !evicted; i++ {
		code, _ = s.exec(c, []string{"sh", "-c", lookup})
		evicted = code != 0
		if !evicted {
			time.Sleep(250 * time.Millisecond)
		}
	}
	s.Require().Truef(evicted, "the replaced root's freed inode must be evicted from guard_inodes")

	// 3. The exact field failure: an unrelated, non-whitelisted `ln -sfn`
	//    beside the root makes a temp symlink and renames it over its target.
	//    Repeated so a reuse of the freed number is actually exercised.
	for i := range 5 {
		code, out = s.exec(c, []string{"sh", "-c", "ln -sfn /tmp " + dir + "/bin32 2>&1"})
		s.Require().Equalf(0, code, "an unrelated ln -sfn beside the guarded file must not be denied (iteration %d): %s", i, out)
	}

	s.stopGuard(c)
}

// fdGateOps are fdgate's operations, one per hook that judges an fd opened before the guard (or a
// dentry with no open): the hooks behind off_guarded_fs.
var fdGateOps = []string{"pread", "mmap", "ftruncate", "fchmod", "fstat", "fgetxattr", "flistxattr", "readlink"}

// runFdGateHeld backgrounds fdgate on file/link (released by /ctl/go) and waits until it holds the fd.
func (s *IntegrationSuite) runFdGateHeld(c testcontainers.Container, file, link, out string) {
	s.exec(c, []string{"sh", "-c", "nohup /exploits/fdgate " + file + " " + link + " /ctl/go > " + out + " 2>&1 &"})
	s.Require().Eventuallyf(func() bool {
		_, o := s.exec(c, []string{"cat", out})
		return strings.Contains(o, "READY")
	}, 10*time.Second, 100*time.Millisecond, "fdgate on %s never held its fd", file)
}

func (s *IntegrationSuite) fdGateResult(c testcontainers.Container, out string) string {
	var o string
	s.Require().Eventuallyf(func() bool {
		_, o = s.exec(c, []string{"cat", out})
		return strings.Contains(o, "op=readlink")
	}, 15*time.Second, 100*time.Millisecond, "fdgate never finished: %s", out)
	return o
}

func (s *IntegrationSuite) requireFdGate(out, want, why string) {
	for _, op := range fdGateOps {
		s.Require().Containsf(out, "op="+op+" "+want, "%s: %s not %s:\n%s", why, op, want, out)
	}
}

// The superblock fast path (off_guarded_fs) must not change a decision: through fds opened before
// the guard attached (file_open never sees them), every gated hook still denies on the guarded
// tree, while an unguarded tmpfs, whose superblock no resource uses, takes the fast path and
// passes. The pre-guard run proves each operation can succeed on the guarded file's filesystem,
// so a "denied" is the guard's.
func (s *IntegrationSuite) testFdGateHooks(rootOnTmpfs bool) {
	c := s.guardContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch", "/exploits", "/ctl", "/fastpath"})
	if rootOnTmpfs {
		code, out := s.exec(c, []string{"mount", "-t", "tmpfs", "tmpfs", "/watch"})
		s.Require().Equalf(0, code, "mounting tmpfs on /watch: %s", out)
		defer s.exec(c, []string{"umount", "/watch"})
	}
	code, out := s.exec(c, []string{"mount", "-t", "tmpfs", "tmpfs", "/fastpath"})
	s.Require().Equalf(0, code, "mounting tmpfs on /fastpath: %s", out)
	defer s.exec(c, []string{"umount", "/fastpath"})

	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/fdgate"), "/exploits/fdgate", 0o755),
		"copy fdgate")
	s.exec(c, []string{"sh", "-c", "echo SECRET-FDGATE > /watch/secret.txt && ln -s secret.txt /watch/link && " +
		"echo FREE-FDGATE > /fastpath/free.txt && ln -s free.txt /fastpath/link && rm -f /ctl/go"})

	// Positive control, before the guard: every operation succeeds on this filesystem.
	s.exec(c, []string{"touch", "/ctl/go"})
	_, pre := s.exec(c, []string{"/exploits/fdgate", "/watch/secret.txt", "/watch/link", "/ctl/go"})
	s.requireFdGate(pre, "ok", "before the guard")
	s.exec(c, []string{"rm", "-f", "/ctl/go"})

	s.runFdGateHeld(c, "/watch/secret.txt", "/watch/link", "/ctl/guarded.out")
	s.runFdGateHeld(c, "/fastpath/free.txt", "/fastpath/link", "/ctl/free.out")
	s.startGuardStd(c, "/watch")
	s.exec(c, []string{"touch", "/ctl/go"})

	guarded := s.fdGateResult(c, "/ctl/guarded.out")
	s.requireFdGate(guarded, "denied", "fd held across guard start, guarded tree")
	s.Require().NotContainsf(guarded, "SECRET-FDGATE", "the held fd leaked the guarded file:\n%s", guarded)

	free := s.fdGateResult(c, "/ctl/free.out")
	s.requireFdGate(free, "ok", "unguarded tmpfs (fast path)")
	s.Require().Containsf(free, "FREE-FDGATE", "the fast path must not deny unguarded files:\n%s", free)

	s.stopGuard(c)
}

func (s *IntegrationSuite) TestGuard_FdOps_GatedHooksDeny_OverlayRoot() { s.testFdGateHooks(false) }

func (s *IntegrationSuite) TestGuard_FdOps_GatedHooksDeny_TmpfsRoot() { s.testFdGateHooks(true) }

// guard.TrustSnapshot (forensics features) reads live whitelist and blacklist rows from the shared
// maps and sees them go when their guard stops.
func (s *IntegrationSuite) TestGuard_TrustSnapshotReadsRows() {
	c := s.newGuardTestContainer()
	// pooled: terminated at suite end

	s.runGuardTest(c, "TestTrustSnapshotReadsRows")
}
