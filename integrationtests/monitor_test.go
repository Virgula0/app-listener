package integrationtests

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/testcontainers/testcontainers-go"
)

// ---------------------------------------------------------------
// Comprehensive event coverage test
// ---------------------------------------------------------------

func (s *IntegrationSuite) TestMonitorAllEvents() {
	c := s.monitorContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})

	// Copy mmap exploit binary for MMAP event
	mmapHostPath := absPath("./exploits/mmap")
	err := c.CopyFileToContainer(s.ctx, mmapHostPath, "/mmap_exploit", 0755)
	s.Require().NoError(err, "copy mmap exploit")

	// Start monitor and save initial log (contains startup events)
	s.startMonitorStd(c, "/watch")
	logBefore := s.readMonitorLog(c)

	// 1. OPEN + WRITE: create file
	s.exec(c, []string{"sh", "-c", "echo 'test data' > /watch/data.txt"})
	logAfter := s.waitForEventType(c, logBefore, "OPEN", 5*time.Second)
	if !slices.Contains(newEventTypes(logBefore, logAfter), "WRITE") {
		logAfter = s.waitForEventType(c, logAfter, "WRITE", 5*time.Second)
	}
	logBefore = s.readMonitorLog(c)

	// 2. READ: cat the file
	s.exec(c, []string{"sh", "-c", "cat /watch/data.txt > /dev/null"})
	logAfter = s.waitForEventType(c, logBefore, "READ", 5*time.Second)
	logBefore = logAfter

	// 3. RENAME: rename file
	s.exec(c, []string{"mv", "/watch/data.txt", "/watch/renamed.txt"})
	logAfter = s.waitForEventType(c, logBefore, "RENAME", 5*time.Second)
	logBefore = logAfter

	// 4. SYMLINK: create symlink
	s.exec(c, []string{"ln", "-s", "/watch/renamed.txt", "/watch/link"})
	logAfter = s.waitForEventType(c, logBefore, "SYMLINK", 5*time.Second)
	logBefore = logAfter

	// 5. HARDLINK: create hardlink
	s.exec(c, []string{"ln", "/watch/renamed.txt", "/watch/hardlink"})
	logAfter = s.waitForEventType(c, logBefore, "HARDLINK", 5*time.Second)
	logBefore = logAfter

	// 6. MKDIR: create directory
	s.exec(c, []string{"mkdir", "/watch/subdir"})
	logAfter = s.waitForEventType(c, logBefore, "MKDIR", 5*time.Second)
	logBefore = logAfter

	// 7. DELETE: remove file
	s.exec(c, []string{"rm", "/watch/renamed.txt"})
	logAfter = s.waitForEventType(c, logBefore, "DELETE", 5*time.Second)
	logBefore = logAfter

	// 8. MMAP + OPEN: run mmap exploit on hardlink (still exists after rm)
	s.exec(c, []string{"/mmap_exploit", "/watch/hardlink"})
	logAfter = s.waitForEventType(c, logBefore, "MMAP", 5*time.Second)
	if !slices.Contains(newEventTypes(logBefore, logAfter), "OPEN") {
		s.waitForEventType(c, logAfter, "OPEN", 5*time.Second)
	}

	s.stopMonitor(c)
}

// Metadata-operation coverage: path-based ops with no struct file (no vfs_open) must still be
// observable by monitor:
//   - truncate/chmod/chown/utimes/setxattr/removexattr -> ATTR (notify_change / vfs_setxattr /
//     vfs_removexattr)
//   - mknod(2)                     -> MKNOD (vfs_mknod)
//   - stat/access/readlink         -> STAT (security_inode_getattr, do_faccessat, vfs_readlink);
//     statonly is lstat(2) alone: statp's access and readlink would hide a missed stat
func (s *IntegrationSuite) TestMonitor_MetadataEvents() {
	c := s.monitorContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})
	s.exec(c, []string{"sh", "-c", "echo secret > /watch/file.txt"})
	s.exec(c, []string{"ln", "-s", "/watch/file.txt", "/watch/link"})

	for _, bin := range []string{"truncate", "chmod", "chown", "utimes", "setxattr", "mknod", "statp", "statonly"} {
		hostPath := absPath(fmt.Sprintf("./exploits/%s", bin))
		err := c.CopyFileToContainer(s.ctx, hostPath, fmt.Sprintf("/exploits/%s", bin), 0755)
		s.Require().NoError(err, "copy exploit binary %s", bin)
	}

	s.startMonitorStd(c, "/watch")
	logBefore := s.readMonitorLog(c)

	ops := []struct {
		binary string
		arg    string
		expect string
	}{
		{binary: "truncate", arg: "/watch/file.txt", expect: "ATTR"},
		{binary: "chmod", arg: "/watch/file.txt", expect: "ATTR"},
		{binary: "chown", arg: "/watch/file.txt", expect: "ATTR"},
		{binary: "utimes", arg: "/watch/file.txt", expect: "ATTR"},
		{binary: "setxattr", arg: "/watch/file.txt", expect: "ATTR"},
		{binary: "mknod", arg: "/watch/fifo1", expect: "MKNOD"},
		{binary: "statonly", arg: "/watch/file.txt", expect: "STAT"},
		{binary: "statp", arg: "/watch/link", expect: "STAT"},
	}

	for _, op := range ops {
		code, out := s.exec(c, []string{fmt.Sprintf("/exploits/%s", op.binary), op.arg})
		s.Require().Equalf(0, code, "%s must succeed: %s", op.binary, out)
		if op.binary == "statonly" {
			needle := "EVENT|STAT|statonly|" + op.arg + "|"
			log, ok := s.waitForMonitorStd(c, needle, 5*time.Second)
			s.Require().Truef(ok, "lstat(2) alone must emit %s:\n%s", needle, tailLast(log, 20))
			logBefore = s.readMonitorLog(c)
			continue
		}
		logAfter := s.waitForEventType(c, logBefore, op.expect, 5*time.Second)
		logBefore = logAfter
	}

	s.stopMonitor(c)
}

func (s *IntegrationSuite) TestMonitorSingleFile() {
	c := s.monitorContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})

	// Create watched file before starting monitor (must exist for inode resolution)
	s.exec(c, []string{"sh", "-c", "echo 'initial data' > /watch/target.txt"})

	// Copy mmap exploit binary for MMAP event
	mmapHostPath := absPath("./exploits/mmap")
	err := c.CopyFileToContainer(s.ctx, mmapHostPath, "/mmap_exploit", 0755)
	s.Require().NoError(err, "copy mmap exploit")

	// Start monitor watching the specific file (not a directory)
	s.startMonitorStd(c, "/watch/target.txt")
	logBefore := s.readMonitorLog(c)

	// 1. OPEN + READ: cat the file
	s.exec(c, []string{"sh", "-c", "cat /watch/target.txt > /dev/null"})
	logAfter := s.waitForEventType(c, logBefore, "OPEN", 5*time.Second)
	if !slices.Contains(newEventTypes(logBefore, logAfter), "READ") {
		s.waitForEventType(c, logAfter, "READ", 5*time.Second)
	}
	logBefore = s.readMonitorLog(c)

	// 2. WRITE: append to the file
	s.exec(c, []string{"sh", "-c", "echo 'more data' >> /watch/target.txt"})
	logAfter = s.waitForEventType(c, logBefore, "WRITE", 5*time.Second)
	logBefore = logAfter

	// 3. HARDLINK: create hardlink to watched file (event path matches target)
	s.exec(c, []string{"ln", "/watch/target.txt", "/watch/hardlink"})
	logAfter = s.waitForEventType(c, logBefore, "HARDLINK", 5*time.Second)
	logBefore = logAfter

	// SYMLINK skipped for single-file watch: the event's path is the new symlink
	// location (e.g., /watch/link), not the watched file. In Docker overlay2, the
	// dentry resolves to an inaccessible overlay path that matchTarget rejects.
	// SYMLINK is covered by TestMonitorAllEvents (directory watch).

	// 5. RENAME: rename the watched file away (event path matches target)
	s.exec(c, []string{"mv", "/watch/target.txt", "/watch/renamed.txt"})
	logAfter = s.waitForEventType(c, logBefore, "RENAME", 5*time.Second)
	logBefore = logAfter

	// 6. MMAP: re-create the file at the watched path, then run mmap exploit
	s.exec(c, []string{"sh", "-c", "echo 'mmap data' > /watch/target.txt"})
	s.waitForEventType(c, logBefore, "OPEN", 5*time.Second)
	logBefore = s.readMonitorLog(c)

	s.exec(c, []string{"/mmap_exploit", "/watch/target.txt"})
	logAfter = s.waitForEventType(c, logBefore, "MMAP", 5*time.Second)
	if !slices.Contains(newEventTypes(logBefore, logAfter), "OPEN") {
		s.waitForEventType(c, logAfter, "OPEN", 5*time.Second)
	}
	logBefore = logAfter

	// 7. DELETE: remove the re-created file (path matches target)
	s.exec(c, []string{"rm", "/watch/target.txt"})
	s.waitForEventType(c, logBefore, "DELETE", 5*time.Second)

	s.stopMonitor(c)
}

// ---------------------------------------------------------------
// Event filter tests (-e option)
// ---------------------------------------------------------------

func (s *IntegrationSuite) TestMonitorEventFilter_Selective() {
	c := s.monitorContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})

	// Start monitor with a filter that excludes OPEN, WRITE, SYMLINK, MKDIR, MMAP
	s.startMonitorStd(c, "/watch", "-e", "READ,HARDLINK,DELETE")
	logBefore := s.readMonitorLog(c)

	// 1. Create file → generates OPEN+WRITE (both filtered → no events)
	s.exec(c, []string{"sh", "-c", "echo 'filter data' > /watch/filter.txt"})
	time.Sleep(1500 * time.Millisecond)
	logAfter := s.readMonitorLog(c)
	events := newEventTypes(logBefore, logAfter)
	s.Require().Emptyf(events, "OPEN+WRITE should be filtered out, got %v", events)
	logBefore = logAfter

	// 2. Read file → generates OPEN+READ (OPEN filtered, READ allowed)
	s.exec(c, []string{"sh", "-c", "cat /watch/filter.txt > /dev/null"})
	logAfter = s.waitForEventType(c, logBefore, "READ", 5*time.Second)
	s.requireNoNewEventType(logBefore, logAfter, "OPEN")
	logBefore = logAfter

	// 3. Create hardlink → generates HARDLINK (allowed)
	s.exec(c, []string{"ln", "/watch/filter.txt", "/watch/filter-hl"})
	logAfter = s.waitForEventType(c, logBefore, "HARDLINK", 5*time.Second)
	logBefore = logAfter

	// 4. Delete → generates DELETE (allowed)
	s.exec(c, []string{"rm", "/watch/filter.txt"})
	logAfter = s.waitForEventType(c, logBefore, "DELETE", 5*time.Second)
	// DELETE consumes the file, so hardlink is orphaned — clean up
	s.exec(c, []string{"rm", "-f", "/watch/filter-hl"})

	s.stopMonitor(c)
}

func (s *IntegrationSuite) TestMonitorEventFilter_SingleType() {
	c := s.monitorContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})

	// Start monitor watching only DELETE events
	s.startMonitorStd(c, "/watch", "-e", "DELETE")
	logBefore := s.readMonitorLog(c)

	// 1. Create file → OPEN+WRITE both filtered → no events
	s.exec(c, []string{"sh", "-c", "echo 'delete test' > /watch/todelete.txt"})
	time.Sleep(1500 * time.Millisecond)
	logAfter := s.readMonitorLog(c)
	events := newEventTypes(logBefore, logAfter)
	s.Require().Emptyf(events, "OPEN+WRITE should be filtered out, got %v", events)
	logBefore = logAfter

	// 2. Read file → OPEN+READ both filtered → no events
	s.exec(c, []string{"sh", "-c", "cat /watch/todelete.txt > /dev/null"})
	time.Sleep(1500 * time.Millisecond)
	logAfter = s.readMonitorLog(c)
	events = newEventTypes(logBefore, logAfter)
	s.Require().Emptyf(events, "OPEN+READ should be filtered out, got %v", events)
	logBefore = logAfter

	// 3. Delete → DELETE allowed → should appear
	s.exec(c, []string{"rm", "/watch/todelete.txt"})
	s.waitForEventType(c, logBefore, "DELETE", 5*time.Second)

	s.stopMonitor(c)
}

// ---------------------------------------------------------------
// Event filter tests: single-file watch
// ---------------------------------------------------------------

func (s *IntegrationSuite) TestMonitorEventFilter_Selective_FileWatch() {
	c := s.monitorContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})
	// Watched file must exist before starting the monitor (inode resolution)
	s.exec(c, []string{"sh", "-c", "echo 'filter data' > /watch/target.txt"})

	// Watch a single file with filter that excludes OPEN, WRITE, SYMLINK, MMAP
	s.startMonitorStd(c, "/watch/target.txt", "-e", "READ,HARDLINK,DELETE")
	logBefore := s.readMonitorLog(c)

	// 1. Read file → OPEN+READ (OPEN filtered, READ allowed)
	s.exec(c, []string{"sh", "-c", "cat /watch/target.txt > /dev/null"})
	logAfter := s.waitForEventType(c, logBefore, "READ", 5*time.Second)
	s.requireNoNewEventType(logBefore, logAfter, "OPEN")
	logBefore = logAfter

	// 2. Create hardlink → HARDLINK allowed (catch via inode)
	s.exec(c, []string{"ln", "/watch/target.txt", "/watch/filter-hl"})
	logAfter = s.waitForEventType(c, logBefore, "HARDLINK", 5*time.Second)
	logBefore = logAfter

	// 3. Delete → DELETE allowed
	s.exec(c, []string{"rm", "/watch/target.txt"})
	s.waitForEventType(c, logBefore, "DELETE", 5*time.Second)
	s.exec(c, []string{"rm", "-f", "/watch/filter-hl"})

	s.stopMonitor(c)
}

func (s *IntegrationSuite) TestMonitorEventFilter_SingleType_FileWatch() {
	c := s.monitorContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch"})
	// Watched file must exist before starting the monitor (inode resolution)
	s.exec(c, []string{"sh", "-c", "echo 'delete target' > /watch/target.txt"})

	// Watch a single file, only DELETE events
	s.startMonitorStd(c, "/watch/target.txt", "-e", "DELETE")
	logBefore := s.readMonitorLog(c)

	// 1. Read file → OPEN+READ both filtered → no events
	s.exec(c, []string{"sh", "-c", "cat /watch/target.txt > /dev/null"})
	time.Sleep(1500 * time.Millisecond)
	logAfter := s.readMonitorLog(c)
	events := newEventTypes(logBefore, logAfter)
	s.Require().Emptyf(events, "OPEN+READ should be filtered out, got %v", events)
	logBefore = logAfter

	// 2. Delete → DELETE allowed → should appear
	s.exec(c, []string{"rm", "/watch/target.txt"})
	s.waitForEventType(c, logBefore, "DELETE", 5*time.Second)

	s.stopMonitor(c)
}

// ---------------------------------------------------------------
// Non-recursive monitoring: events only for direct children
// ---------------------------------------------------------------

func (s *IntegrationSuite) TestMonitor_NonRecursive() {
	c := s.monitorContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch/subdir"})
	s.exec(c, []string{"sh", "-c", "echo top > /watch/top.txt"})
	s.exec(c, []string{"sh", "-c", "echo deep > /watch/subdir/deep.txt"})

	// Non-recursive monitor (default)
	s.startMonitorStd(c, "/watch")
	logBefore := s.readMonitorLog(c)

	// 1. Direct child file — events detected
	s.exec(c, []string{"sh", "-c", "cat /watch/top.txt > /dev/null"})
	logAfter := s.waitForEventType(c, logBefore, "OPEN", 5*time.Second)
	if !slices.Contains(newEventTypes(logBefore, logAfter), "READ") {
		s.waitForEventType(c, logAfter, "READ", 3*time.Second)
	}

	// 2. File in subdir — events NOT detected (non-recursive)
	logBefore = s.readMonitorLog(c)
	s.exec(c, []string{"sh", "-c", "cat /watch/subdir/deep.txt > /dev/null"})
	time.Sleep(2 * time.Second)
	events := newEventTypes(logBefore, s.readMonitorLog(c))
	s.Require().Emptyf(events, "events in subdir should NOT be detected (non-recursive), got %v", events)

	s.stopMonitor(c)
}

// ---------------------------------------------------------------
// Depth-limited monitoring: events only up to specified depth
// ---------------------------------------------------------------

func (s *IntegrationSuite) TestMonitor_DepthLimit() {
	c := s.monitorContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch/subdir/inner"})
	s.exec(c, []string{"sh", "-c", "echo top > /watch/top.txt"})
	s.exec(c, []string{"sh", "-c", "echo mid > /watch/subdir/mid.txt"})
	s.exec(c, []string{"sh", "-c", "echo deep > /watch/subdir/inner/deep.txt"})

	// Monitor with depth=2: levels 0,1,2 are monitored; level 3+ is not
	s.startMonitorStd(c, "/watch", "--recursive", "--depth", "2")
	logBefore := s.readMonitorLog(c)

	// 1. Direct child (level 1) — detected
	s.exec(c, []string{"sh", "-c", "cat /watch/top.txt > /dev/null"})
	s.waitForEventType(c, logBefore, "OPEN", 5*time.Second)

	// 2. File at depth 2 inside subdir — detected
	logBefore = s.readMonitorLog(c)
	s.exec(c, []string{"sh", "-c", "cat /watch/subdir/mid.txt > /dev/null"})
	s.waitForEventType(c, logBefore, "OPEN", 5*time.Second)

	// 3. File at depth 3 inside inner/ — NOT detected
	logBefore = s.readMonitorLog(c)
	s.exec(c, []string{"sh", "-c", "cat /watch/subdir/inner/deep.txt > /dev/null"})
	time.Sleep(2 * time.Second)
	events := newEventTypes(logBefore, s.readMonitorLog(c))
	s.Require().Emptyf(events, "events at depth 3 should NOT be detected (depth=2), got %v", events)

	// 4. Create a NEW file at depth 2 — detected even after startup
	logBefore = s.readMonitorLog(c)
	s.exec(c, []string{"sh", "-c", "echo new > /watch/subdir/newfile.txt"})
	s.waitForEventType(c, logBefore, "OPEN", 5*time.Second)

	// 5. Create a NEW file at depth 3 — NOT detected
	logBefore = s.readMonitorLog(c)
	s.exec(c, []string{"sh", "-c", "echo newdeep > /watch/subdir/inner/newdeep.txt"})
	time.Sleep(2 * time.Second)
	events = newEventTypes(logBefore, s.readMonitorLog(c))
	s.Require().Emptyf(events, "events at depth 3 should NOT be detected (depth=2), got %v", events)

	s.stopMonitor(c)
}

// ---------------------------------------------------------------
// Recursive monitoring: events detected at all depths
// ---------------------------------------------------------------

func (s *IntegrationSuite) TestMonitor_Recursive() {
	c := s.monitorContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch/subdir"})
	s.exec(c, []string{"sh", "-c", "echo top > /watch/top.txt"})
	s.exec(c, []string{"sh", "-c", "echo nested > /watch/subdir/nested.txt"})

	// Recursive monitor (unlimited depth)
	s.startMonitorStd(c, "/watch", "--recursive")
	logBefore := s.readMonitorLog(c)

	// 1. Direct child — detected
	s.exec(c, []string{"sh", "-c", "cat /watch/top.txt > /dev/null"})
	logAfter := s.waitForEventType(c, logBefore, "OPEN", 5*time.Second)
	if !slices.Contains(newEventTypes(logBefore, logAfter), "READ") {
		s.waitForEventType(c, logAfter, "READ", 3*time.Second)
	}

	// 2. Nested file in subdir — detected (recursive)
	logBefore = s.readMonitorLog(c)
	s.exec(c, []string{"sh", "-c", "cat /watch/subdir/nested.txt > /dev/null"})
	s.waitForEventType(c, logBefore, "OPEN", 5*time.Second)

	// 3. NEW file in subdir — detected even after startup
	logBefore = s.readMonitorLog(c)
	s.exec(c, []string{"sh", "-c", "echo newnested > /watch/subdir/new_file.txt"})
	s.waitForEventType(c, logBefore, "OPEN", 5*time.Second)

	s.stopMonitor(c)
}

// The BPF dentry walk stops at a superblock root: a watch on its own mount (tmpfs, a bind mount)
// must still see events, reported under the watched path rather than the mount-relative one.
func (s *IntegrationSuite) TestMonitor_SeparateMounts() {
	c := s.monitorContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"sh", "-c", "mkdir -p /tmpfswatch /bindsrc /bindwatch && " +
		"mount -t tmpfs tmpfs /tmpfswatch && mount --bind /bindsrc /bindwatch"})
	defer s.exec(c, []string{"sh", "-c", "umount /tmpfswatch /bindwatch; rm -rf /tmpfswatch /bindsrc /bindwatch"})
	s.exec(c, []string{"sh", "-c", "echo bound > /bindsrc/b.txt"})

	for _, tc := range []struct{ watch, file, cmd string }{
		{watch: "/tmpfswatch", file: "/tmpfswatch/data.txt",
			cmd: "echo x > /tmpfswatch/data.txt && cat /tmpfswatch/data.txt > /dev/null"},
		{watch: "/bindwatch", file: "/bindwatch/b.txt", cmd: "cat /bindwatch/b.txt > /dev/null"},
	} {
		s.startMonitorStd(c, tc.watch)
		logBefore := s.readMonitorLog(c)
		s.exec(c, []string{"sh", "-c", tc.cmd})
		logAfter := s.waitForEventType(c, logBefore, "OPEN", 5*time.Second)
		if !slices.Contains(newEventTypes(logBefore, logAfter), "READ") {
			logAfter = s.waitForEventType(c, logAfter, "READ", 5*time.Second)
		}
		s.Require().Containsf(logAfter, "|"+tc.file+"|", "events must carry the watched path %s", tc.file)
		s.stopMonitor(c)
	}
}

// ---------------------------------------------------------------
// Monitor helpers (used by both event tests and exploit tests)
// ---------------------------------------------------------------

func (s *IntegrationSuite) waitForMonitorStd(c testcontainers.Container, needle string, timeout time.Duration) (string, bool) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		_, out := s.exec(c, []string{"sh", "-c", "cat " + monitorLogPath + " 2>/dev/null || true"})
		if strings.Contains(out, needle) {
			return out, true
		}
		time.Sleep(500 * time.Millisecond)
	}
	_, out := s.exec(c, []string{"sh", "-c", "cat " + monitorLogPath + " 2>/dev/null || true"})
	return out, false
}

// Monitor-process state for the pooled container (see guard helpers for the
// PID-scoped lifecycle rationale).
var (
	monitorPID     int
	monitorLogPath string
)

func (s *IntegrationSuite) startMonitorStd(c testcontainers.Container, watchDir string, extraFlags ...string) {
	flags := strings.Join(extraFlags, " ")
	monitorLogPath = fmt.Sprintf("/tmp/monitor-%d.log", time.Now().UnixNano())
	cmd := fmt.Sprintf("nohup /app-listener monitor %s --headless %s > %s 2>&1 &", watchDir, flags, monitorLogPath)
	monitorPID = s.capturePID(c, cmd)

	_, ok := s.waitForMonitorStd(c, "monitor started", 15*time.Second)
	s.Require().True(ok, "monitor should become ready (waiting for 'monitor started')")

	// Readiness = the polled "monitor started" marker + the captured PID
	// being alive; probes attach before the marker is printed.
	code, out := s.exec(c, []string{"sh", "-c",
		fmt.Sprintf("kill -0 %d 2>/dev/null && echo alive || echo dead", monitorPID)})
	s.Require().Equalf(0, code, "monitor process not running after start: %s", out)
}

func (s *IntegrationSuite) stopMonitor(c testcontainers.Container) {
	if monitorPID != 0 {
		s.exec(c, []string{"sh", "-c", fmt.Sprintf("kill %d 2>/dev/null || true", monitorPID)})
		if !s.awaitGone(c, monitorPID, 3*time.Second) {
			s.exec(c, []string{"sh", "-c", "pkill -f 'app-[l]istener monitor' || true"})
			s.awaitGone(c, monitorPID, 3*time.Second)
		}
		monitorPID = 0
	} else {
		s.exec(c, []string{"sh", "-c", "pkill -f 'app-[l]istener' || true"})
	}
	// Pooled-container invariant: no LIVE stray app-listener may survive.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		code, _ := s.exec(c, []string{"sh", "-c", noLiveAppListenerProcs})
		if code == 0 {
			return
		}
		s.exec(c, []string{"sh", "-c", "pkill -f 'app-[l]istener' || true"})
		time.Sleep(200 * time.Millisecond)
	}
	s.Require().Fail("monitor cleanup", "stray app-listener processes survived stopMonitor")
}

// ---------------------------------------------------------------
// Exploit tests — verify that the monitor captures events from
// various syscall-based I/O paths (splice, sendfile, mmap, ...)
// ---------------------------------------------------------------

type exploitTest struct {
	name           string
	binary         string
	args           []string
	requiresRoot   bool
	kernelOptional bool
	events         []string
	setupFile      bool
}

var exploitTests = []exploitTest{
	{
		name:   "pread64",
		binary: "pread64",
		events: []string{"OPEN", "READ"},
	},
	{
		name:   "readv",
		binary: "readv",
		events: []string{"OPEN", "READ"},
	},
	{
		name:   "sendfile",
		binary: "sendfile",
		events: []string{"OPEN", "READ"},
	},
	{
		name:           "splice",
		binary:         "splice",
		events:         []string{"OPEN", "READ"},
		kernelOptional: true,
	},
	{
		name:   "copy_file_range",
		binary: "copy_file_range",
		events: []string{"OPEN", "READ"},
	},
	{
		name:   "mmap",
		binary: "mmap",
		events: []string{"OPEN", "MMAP"},
	},
	{
		name:      "execve",
		binary:    "execve",
		events:    []string{"OPEN"},
		setupFile: true,
	},
	{
		name:           "io_uring",
		binary:         "io_uring",
		events:         []string{"OPEN", "READ"},
		kernelOptional: true,
	},
	{
		name:         "open_by_handle_at",
		binary:       "open_by_handle_at",
		events:       []string{"OPEN", "READ"},
		requiresRoot: true,
	},
}

func (s *IntegrationSuite) runExploitExpect(c testcontainers.Container, et exploitTest, testFilePath string, oldLog string) ([]string, bool) {
	exploitHostPath := absPath(fmt.Sprintf("./exploits/%s", et.binary))
	err := c.CopyFileToContainer(s.ctx, exploitHostPath, fmt.Sprintf("/exploits/%s", et.binary), 0755)
	if !s.NoError(err, "copy exploit binary") {
		return nil, false
	}

	args := []string{fmt.Sprintf("/exploits/%s", et.binary)}
	if et.name == "execve" {
		s.exec(c, []string{"sh", "-c", "echo '#!/bin/sh\necho executed' > /watch/.exec_target && chmod +x /watch/.exec_target"})
		args = append(args, "/watch/.exec_target")
	} else {
		args = append(args, testFilePath)
	}

	code, out := s.exec(c, args)
	if et.requiresRoot {
		if code != 0 {
			s.T().Logf("exploit %s exited with %d (may require root): %s", et.name, code, out)
			return nil, false
		}
	} else {
		s.Require().Equalf(0, code, "exploit %s should succeed:\n%s", et.name, out)
	}

	time.Sleep(2 * time.Second)

	newLog := s.readMonitorLog(c)
	deltaEvents := newEventTypes(oldLog, newLog)

	eventSet := make(map[string]bool, len(deltaEvents))
	for _, e := range deltaEvents {
		eventSet[e] = true
	}
	var found []string
	for _, evt := range et.events {
		if eventSet[evt] {
			found = append(found, evt)
		}
	}

	s.T().Logf("exploit %s: expected %v, found %v (delta events: %v)", et.name, et.events, found, deltaEvents)
	return found, len(found) == len(et.events)
}

func (s *IntegrationSuite) exploitSingle(name string) {
	var et *exploitTest
	for i := range exploitTests {
		if exploitTests[i].name == name {
			et = &exploitTests[i]
			break
		}
	}
	s.Require().NotNil(et, "unknown exploit %s", name)

	c := s.monitorContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch", "/exploits"})
	testFilePath := "/watch/test_file.txt"
	s.exec(c, []string{"sh", "-c", fmt.Sprintf("echo 'test data' > %s", testFilePath)})

	s.startMonitorStd(c, "/watch")
	logBefore := s.readMonitorLog(c)
	found, allOk := s.runExploitExpect(c, *et, testFilePath, logBefore)
	if !allOk && et.kernelOptional {
		s.T().Skipf("%s: kernel may not support this probe: expected %v, got %v", name, et.events, found)
	}
	s.Require().True(len(found) == len(et.events),
		"%s: expected events %v, got %v", name, et.events, found)
	s.stopMonitor(c)
}

func (s *IntegrationSuite) TestExploit_pread64()         { s.exploitSingle("pread64") }
func (s *IntegrationSuite) TestExploit_readv()           { s.exploitSingle("readv") }
func (s *IntegrationSuite) TestExploit_sendfile()        { s.exploitSingle("sendfile") }
func (s *IntegrationSuite) TestExploit_splice()          { s.exploitSingle("splice") }
func (s *IntegrationSuite) TestExploit_mmap()            { s.exploitSingle("mmap") }
func (s *IntegrationSuite) TestExploit_copy_file_range() { s.exploitSingle("copy_file_range") }

func (s *IntegrationSuite) TestExploit_execve() {
	et := exploitTests[6]

	c := s.monitorContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch", "/exploits"})
	s.exec(c, []string{"sh", "-c", "echo '#!/bin/sh\necho executed' > /watch/.exec_target"})
	s.exec(c, []string{"chmod", "+x", "/watch/.exec_target"})

	s.startMonitorStd(c, "/watch")
	logBefore := s.readMonitorLog(c)
	found, _ := s.runExploitExpect(c, et, "/watch/.exec_target", logBefore)
	s.Require().True(len(found) == len(et.events),
		"execve: expected events %v, got %v", et.events, found)
	s.stopMonitor(c)
}

// The monitor must see an io_uring READV, not just the preceding open(). io_uring's path (io_read
// -> call_read_iter -> f_op->read_iter) skips vfs_read/vfs_readv/vfs_iter_read, so before the
// io_read/io_write kprobes the READ was invisible and this could only skip. Still skips where
// io_uring is unavailable (io_uring_setup fails, so not even OPEN lands).
func (s *IntegrationSuite) TestExploit_io_uring() {
	et := exploitTests[7]

	c := s.monitorContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch", "/exploits"})
	testFilePath := "/watch/test_file.txt"
	s.exec(c, []string{"sh", "-c", fmt.Sprintf("echo 'test data' > %s", testFilePath)})

	s.startMonitorStd(c, "/watch")
	logBefore := s.readMonitorLog(c)

	exploitHostPath := absPath("./exploits/" + et.binary)
	s.Require().NoError(
		c.CopyFileToContainer(s.ctx, exploitHostPath, "/exploits/"+et.binary, 0755),
		"copy io_uring exploit binary")

	code, out := s.exec(c, []string{"/exploits/" + et.binary, testFilePath})

	time.Sleep(2 * time.Second)
	deltaEvents := newEventTypes(logBefore, s.readMonitorLog(c))
	eventSet := make(map[string]bool, len(deltaEvents))
	for _, e := range deltaEvents {
		eventSet[e] = true
	}

	if code != 0 && !eventSet["OPEN"] {
		s.T().Skipf("io_uring unavailable on this kernel (setup failed, exit %d): %s", code, out)
	}
	s.Require().Equalf(0, code, "io_uring exploit should succeed:\n%s", out)

	for _, evt := range et.events {
		s.Require().Truef(eventSet[evt],
			"io_uring: expected %v, got %v (delta %v)", et.events, evt, deltaEvents)
	}
	s.stopMonitor(c)
}

// The monitor must see an open (and read) via open_by_handle_at(2). /watch is tmpfs: the
// container's overlayfs root lacks name_to_handle_at, and the exploit needs CAP_DAC_READ_SEARCH
// (privileged root has it). The monitor watches the single file, not the dir: a fresh mount ends
// the kprobe dentry walk at the mount root, so events carry the mount-relative path
// (/test_file.txt), caught only by the single-file suffix match.
func (s *IntegrationSuite) TestExploit_open_by_handle_at() {
	et := exploitTests[8]

	c := s.monitorContainer()
	// pooled: terminated at suite end

	s.exec(c, []string{"mkdir", "-p", "/watch", "/exploits"})
	code, out := s.exec(c, []string{"mount", "-t", "tmpfs", "tmpfs", "/watch"})
	s.Require().Equalf(0, code, "mounting tmpfs on /watch: %s", out)
	defer s.exec(c, []string{"umount", "/watch"})

	testFilePath := "/watch/test_file.txt"
	s.exec(c, []string{"sh", "-c", fmt.Sprintf("echo 'test data' > %s", testFilePath)})

	s.startMonitorStd(c, testFilePath)
	logBefore := s.readMonitorLog(c)

	exploitHostPath := absPath("./exploits/" + et.binary)
	s.Require().NoError(
		c.CopyFileToContainer(s.ctx, exploitHostPath, "/exploits/"+et.binary, 0755),
		"copy open_by_handle_at exploit binary")

	code, out = s.exec(c, []string{"/exploits/" + et.binary, testFilePath})
	s.Require().Equalf(0, code, "open_by_handle_at exploit should succeed:\n%s", out)

	time.Sleep(2 * time.Second)
	deltaEvents := newEventTypes(logBefore, s.readMonitorLog(c))
	eventSet := make(map[string]bool, len(deltaEvents))
	for _, e := range deltaEvents {
		eventSet[e] = true
	}
	for _, evt := range et.events {
		s.Require().Truef(eventSet[evt],
			"open_by_handle_at: expected %v, got %v (delta %v)", et.events, evt, deltaEvents)
	}
	s.stopMonitor(c)
}

// runMonitorHarness runs one subtest of internal/monitor/harness_test.go (monitorTestAmd64Bin);
// skippable lets it report SKIP (a kernel facility the container lacks) instead of PASS.
func (s *IntegrationSuite) runMonitorHarness(subtest string, skippable bool) {
	c := s.monitorContainer()
	// pooled: terminated at suite end
	s.Require().NoError(c.CopyFileToContainer(s.ctx, monitorTestAmd64Bin, "/monitor.test", 0o755))
	for _, probe := range []string{"io_uring", "sendfile_fdswap", "forensics_renameover"} {
		s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/"+probe), "/exploits/"+probe, 0o755))
	}
	code, out := s.exec(c, []string{"sh", "-c",
		"APPLISTENER_MONITOR_HARNESS=1 APPLISTENER_MONITOR_IOURING=/exploits/io_uring " +
			"APPLISTENER_MONITOR_SENDFILE_FDSWAP=/exploits/sendfile_fdswap " +
			"APPLISTENER_MONITOR_RENAMEOVER=/exploits/forensics_renameover /monitor.test -test.v -test.run " +
			shQuote("^TestMonitorHarness/"+subtest+"$")})
	s.Require().Equalf(0, code, "monitor.test %s failed: %s", subtest, out)
	if skippable && strings.Contains(out, "--- SKIP: TestMonitorHarness/"+subtest) {
		return
	}
	s.Require().Containsf(out, "--- PASS: TestMonitorHarness/"+subtest, "monitor.test %s did not run: %s", subtest, out)
}

// Read/write-class events carry the call's return value: the byte count, or -errno when it failed.
func (s *IntegrationSuite) TestMonitor_ReadEventCarriesBytes() {
	s.runMonitorHarness("TestReadEventCarriesBytes", false)
	s.runMonitorHarness("TestIoUringReadCarriesBytes", true)
}

// sendfile into a full pipe, in_fd dup2()'d over mid-call: the READ still names the file copied.
func (s *IntegrationSuite) TestMonitor_SendfileFdSwapStillReported() {
	s.runMonitorHarness("TestSendfileFdSwapStillReported", false)
}

// open_by_handle_at's opens carry the syscall's name and a failed open's errno, under forensics' option.
func (s *IntegrationSuite) TestMonitor_HandleOpensNamed() {
	s.runMonitorHarness("TestHandleOpensNamed", false)
}

// Opt-in lineage: FORK/EXEC/EXIT records with parent, start times, exe inode and exit status.
func (s *IntegrationSuite) TestLineage_ForkExecExitRecorded() {
	s.runMonitorHarness("TestLineageForkExecExitRecorded", false)
}

// A full ring buffer's losses are counted in the kernel, never silent.
func (s *IntegrationSuite) TestMonitor_RingbufDropsCounted() {
	s.runMonitorHarness("TestRingbufDropsCounted", false)
}

// The monitor's own I/O is skipped in the kernel, inside a pid namespace too; a child's is not.
func (s *IntegrationSuite) TestMonitor_OwnEventsSkippedInKernel() {
	s.runMonitorHarness("TestOwnEventsSkippedInKernel", false)
}

// The monitor learns its own pid as the kernel reports it, inside a pid namespace too.
func (s *IntegrationSuite) TestMonitor_OwnPIDIsTheKernels() {
	s.runMonitorHarness("TestOwnPIDIsTheKernels", false)
}

// A rename over the renaming process's own exe is reported as that inode's removal.
func (s *IntegrationSuite) TestMonitor_RenameOverOwnExeReported() {
	s.runMonitorHarness("TestRenameOverOwnExeReported", false)
}
