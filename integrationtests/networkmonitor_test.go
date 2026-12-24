package integrationtests

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"golang.org/x/sys/unix"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

type netMonitorEvent struct {
	Type     string
	Comm     string
	Protocol string
	SrcAddr  string
	DstAddr  string
	Size     uint64
	PID      uint64
	// Exe/StartTime/KTime are the appended fields 11-14; zero on a line without them.
	ExeDev, ExeIno   uint64
	StartTime, KTime uint64
	// Query is field 15: a DNS event's query name, "" on a line without it.
	Query string
}

func netEventUint(parts []string, i int) uint64 {
	if i >= len(parts) {
		return 0
	}
	v, _ := strconv.ParseUint(strings.TrimSpace(parts[i]), 10, 64)
	return v
}

func parseNetMonitorEvents(logContent string) []netMonitorEvent {
	var events []netMonitorEvent
	for line := range strings.SplitSeq(logContent, "\n") {
		_, rest, ok := strings.Cut(line, "NETEVENT|")
		if !ok {
			continue
		}
		parts := strings.Split(rest, "|")
		if len(parts) < 10 {
			continue
		}
		events = append(events, netMonitorEvent{
			Type:      strings.TrimSpace(parts[0]),
			Comm:      strings.TrimSpace(parts[1]),
			Protocol:  strings.TrimSpace(parts[2]),
			SrcAddr:   strings.TrimSpace(parts[3]),
			DstAddr:   strings.TrimSpace(parts[4]),
			Size:      netEventUint(parts, 5),
			PID:       netEventUint(parts, 6),
			ExeDev:    netEventUint(parts, 10),
			ExeIno:    netEventUint(parts, 11),
			StartTime: netEventUint(parts, 12),
			KTime:     netEventUint(parts, 13),
		})
		if len(parts) > 14 {
			events[len(events)-1].Query = strings.TrimSpace(parts[14])
		}
	}
	return events
}

func netMonitorDeltaEvents(logBefore, logAfter string) []netMonitorEvent {
	evBefore := parseNetMonitorEvents(logBefore)
	evAfter := parseNetMonitorEvents(logAfter)
	if len(evAfter) > len(evBefore) {
		return evAfter[len(evBefore):]
	}
	return nil
}

func fmtEvents(events []netMonitorEvent) string {
	types := make([]string, 0, len(events))
	for _, e := range events {
		types = append(types, e.Type)
	}
	return strings.Join(types, ",")
}

func netMonitorHasTypes(events []netMonitorEvent, needed []string) bool {
	seen := map[string]bool{}
	for _, e := range events {
		seen[e.Type] = true
	}
	for _, t := range needed {
		if !seen[t] {
			return false
		}
	}
	return true
}

// requireNetMonitorTypes fails unless at least one event of each expected type
// was emitted.
func (s *IntegrationSuite) requireNetMonitorTypes(events []netMonitorEvent, expected ...string) {
	required := make(map[string]bool, len(expected))
	for _, t := range expected {
		required[t] = true
	}
	seen := make(map[string]bool)
	for _, e := range events {
		seen[e.Type] = true
	}
	for t := range required {
		s.Require().Truef(seen[t], "expected event %s not captured; captured: %s", t, fmtEvents(events))
	}
}

// requireOnlyNetMonitorTypes asserts that no event type outside the given set
// was emitted (catches unexpected/bypassing events).
func (s *IntegrationSuite) requireOnlyNetMonitorTypes(events []netMonitorEvent, allowed ...string) {
	allowedSet := make(map[string]bool, len(allowed))
	for _, t := range allowed {
		allowedSet[t] = true
	}
	for _, e := range events {
		s.Require().Truef(allowedSet[e.Type],
			"unexpected event type %s captured (allowed: %v): %v", e.Type, allowed, fmtEvents(events))
	}
}

// waitForNetMonitorTypes polls the monitor log until all expected types appear
// (as delta from logBefore), returning the delta events.
func (s *IntegrationSuite) waitForNetMonitorTypes(c testcontainers.Container, logBefore string, needed []string, timeout time.Duration) []netMonitorEvent {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		events := netMonitorDeltaEvents(logBefore, s.readNetMonitorLog(c))
		if netMonitorHasTypes(events, needed) {
			return events
		}
		time.Sleep(250 * time.Millisecond)
	}
	events := netMonitorDeltaEvents(logBefore, s.readNetMonitorLog(c))
	s.T().Fatalf("timed out waiting for event types %v; captured: %v", needed, fmtEvents(events))
	return nil
}

// Network-monitor state for the pooled container (see the guard helpers for
// the PID-scoped lifecycle rationale).
var (
	netMonPID     int
	netMonLogPath string
)

func (s *IntegrationSuite) startNetworkMonitorStd(c testcontainers.Container, binaries string, extraFlags ...string) {
	// Tracepoints require tracefs to be mounted inside the container.
	_, _ = s.exec(c, []string{"sh", "-c", "mkdir -p /sys/kernel/tracing && mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null; true"})

	flags := strings.Join(extraFlags, " ")
	netMonLogPath = fmt.Sprintf("/tmp/netmon-%d.log", time.Now().UnixNano())
	cmd := fmt.Sprintf("nohup /app-listener network monitor %s --headless %s > %s 2>&1 &", binaries, flags, netMonLogPath)
	netMonPID = s.capturePID(c, cmd)

	codeCheck, outCheck := s.exec(c, []string{"sh", "-c",
		fmt.Sprintf("kill -0 %d 2>/dev/null && echo alive || echo dead", netMonPID)})
	s.Require().Equalf(0, codeCheck, "network-monitor process not running after start: %s", outCheck)

	// All 11 probes/tracepoints must attach (the kretprobe attaches even without
	// tracefs, so a lower count means tracepoints were silently skipped).
	// Attachment is the readiness condition: poll for the marker instead of
	// sleeping a fixed 3s.
	startup, _ := s.waitForNetMonLog(c, "11/11 probes/tracepoints attached", 15*time.Second)
	s.Require().Containsf(startup, "11/11 probes/tracepoints attached",
		"not all network-monitor probes attached:\n%s", startup)
}

func (s *IntegrationSuite) waitForNetMonLog(c testcontainers.Container, needle string, timeout time.Duration) (string, bool) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		_, out := s.exec(c, []string{"sh", "-c", fmt.Sprintf("cat %s 2>/dev/null || true", netMonLogPath)})
		if strings.Contains(out, needle) {
			return out, true
		}
		time.Sleep(200 * time.Millisecond)
	}
	_, out := s.exec(c, []string{"sh", "-c", fmt.Sprintf("cat %s 2>/dev/null || true", netMonLogPath)})
	return out, false
}

func (s *IntegrationSuite) readNetMonitorLog(c testcontainers.Container) string {
	_, out := s.exec(c, []string{"sh", "-c", fmt.Sprintf("cat %s 2>/dev/null || true", netMonLogPath)})
	return out
}

func (s *IntegrationSuite) stopNetMonitor(c testcontainers.Container) {
	if netMonPID != 0 {
		s.exec(c, []string{"sh", "-c", fmt.Sprintf("kill %d 2>/dev/null || true", netMonPID)})
		if !s.awaitGone(c, netMonPID, 3*time.Second) {
			s.exec(c, []string{"sh", "-c", "pkill -f 'app-[l]istener network monitor' || true"})
			s.awaitGone(c, netMonPID, 3*time.Second)
		}
		netMonPID = 0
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
	s.Require().Fail("netmon cleanup", "stray app-listener processes survived stopNetMonitor")
}

// newNetMonitorContainer starts a privileged container with the monitor
// binary, copies net_tester into it and starts the monitor watching it.
func (s *IntegrationSuite) newNetMonitorContainer(extraBinaries []string, extraFlags ...string) (testcontainers.Container, string) {
	c := s.netmonContainer()
	s.Require().NoError(c.CopyFileToContainer(s.ctx, netTesterAmd64Bin, "/net_tester", 0755))
	for _, b := range extraBinaries {
		s.Require().NoError(c.CopyFileToContainer(s.ctx, netTesterAmd64Bin, b, 0755))
	}
	s.startNetworkMonitorStd(c, "/net_tester", extraFlags...)
	return c, s.readNetMonitorLog(c)
}

func (s *IntegrationSuite) TestNetworkMonitor_BindListen_TCP() {
	c, logBefore := s.newNetMonitorContainer(nil)
	// pooled: terminated at suite end
	defer s.stopNetMonitor(c)

	s.exec(c, []string{"sh", "-c", "/net_tester tcp-server 8080 > /tmp/server.log 2>&1 &"})
	s.awaitNetTesterServer(c, 8080, "tcp")

	events := s.waitForNetMonitorTypes(c, logBefore, []string{"BIND", "LISTEN"}, 8*time.Second)
	s.requireNetMonitorTypes(events, "BIND", "LISTEN")
}

func (s *IntegrationSuite) TestNetworkMonitor_Accept_TCP() {
	c, logBefore := s.newNetMonitorContainer(nil)
	// pooled: terminated at suite end
	defer s.stopNetMonitor(c)

	s.exec(c, []string{"sh", "-c", "/net_tester tcp-server 8080 > /tmp/server.log 2>&1 &"})
	s.awaitNetTesterServer(c, 8080, "tcp")
	s.exec(c, []string{"sh", "-c", "/net_tester tcp-client 127.0.0.1 8080"})

	events := s.waitForNetMonitorTypes(c, logBefore, []string{"ACCEPT"}, 8*time.Second)
	s.requireNetMonitorTypes(events, "ACCEPT")
}

func (s *IntegrationSuite) TestNetworkMonitor_Connect_TCP() {
	c, logBefore := s.newNetMonitorContainer(nil)
	// pooled: terminated at suite end
	defer s.stopNetMonitor(c)

	// Connect to a closed port: connect(2) still fires the tracepoint.
	s.exec(c, []string{"sh", "-c", "/net_tester tcp-client 127.0.0.1 9999; true"})

	events := s.waitForNetMonitorTypes(c, logBefore, []string{"CONNECT"}, 8*time.Second)
	s.requireNetMonitorTypes(events, "CONNECT")
}

func (s *IntegrationSuite) TestNetworkMonitor_SendRecv_TCP() {
	c, logBefore := s.newNetMonitorContainer(nil)
	// pooled: terminated at suite end
	defer s.stopNetMonitor(c)

	s.exec(c, []string{"sh", "-c", "/net_tester tcp-server 8080 > /tmp/server.log 2>&1 &"})
	s.awaitNetTesterServer(c, 8080, "tcp")
	s.exec(c, []string{"sh", "-c", "/net_tester tcp-client 127.0.0.1 8080"})

	events := s.waitForNetMonitorTypes(c, logBefore, []string{"SEND", "RECV"}, 8*time.Second)
	s.requireNetMonitorTypes(events, "SEND", "RECV")
}

func (s *IntegrationSuite) TestNetworkMonitor_Close_TCP() {
	c, logBefore := s.newNetMonitorContainer(nil)
	// pooled: terminated at suite end
	defer s.stopNetMonitor(c)

	s.exec(c, []string{"sh", "-c", "/net_tester tcp-server 8080 > /tmp/server.log 2>&1 &"})
	s.awaitNetTesterServer(c, 8080, "tcp")
	s.exec(c, []string{"sh", "-c", "/net_tester tcp-client 127.0.0.1 8080"})

	events := s.waitForNetMonitorTypes(c, logBefore, []string{"CLOSE"}, 8*time.Second)
	s.requireNetMonitorTypes(events, "CLOSE")
}

func (s *IntegrationSuite) TestNetworkMonitor_Bind_UDP() {
	c, logBefore := s.newNetMonitorContainer(nil)
	// pooled: terminated at suite end
	defer s.stopNetMonitor(c)

	s.exec(c, []string{"sh", "-c", "/net_tester udp-server 8081 > /tmp/server.log 2>&1 &"})
	s.awaitNetTesterServer(c, 8081, "udp")

	events := s.waitForNetMonitorTypes(c, logBefore, []string{"BIND"}, 8*time.Second)
	s.requireNetMonitorTypes(events, "BIND")
}

func (s *IntegrationSuite) TestNetworkMonitor_Connect_UDP() {
	c, logBefore := s.newNetMonitorContainer(nil)
	// pooled: terminated at suite end
	defer s.stopNetMonitor(c)

	// UDP connect(2) always succeeds, even without a listener.
	s.exec(c, []string{"sh", "-c", "/net_tester udp-client 127.0.0.1 9999; true"})

	events := s.waitForNetMonitorTypes(c, logBefore, []string{"CONNECT"}, 8*time.Second)
	s.requireNetMonitorTypes(events, "CONNECT")
}

func (s *IntegrationSuite) TestNetworkMonitor_SendRecv_UDP() {
	c, logBefore := s.newNetMonitorContainer(nil)
	// pooled: terminated at suite end
	defer s.stopNetMonitor(c)

	s.exec(c, []string{"sh", "-c", "/net_tester udp-server 8081 > /tmp/server.log 2>&1 &"})
	s.awaitNetTesterServer(c, 8081, "udp")
	s.exec(c, []string{"sh", "-c", "/net_tester udp-client 127.0.0.1 8081"})

	events := s.waitForNetMonitorTypes(c, logBefore, []string{"SEND", "RECV"}, 8*time.Second)
	s.requireNetMonitorTypes(events, "SEND", "RECV")
}

func (s *IntegrationSuite) TestNetworkMonitor_Close_UDP() {
	c, logBefore := s.newNetMonitorContainer(nil)
	// pooled: terminated at suite end
	defer s.stopNetMonitor(c)

	s.exec(c, []string{"sh", "-c", "/net_tester udp-server 8081 > /tmp/server.log 2>&1 &"})
	s.awaitNetTesterServer(c, 8081, "udp")
	s.exec(c, []string{"sh", "-c", "/net_tester udp-client 127.0.0.1 8081"})

	events := s.waitForNetMonitorTypes(c, logBefore, []string{"CLOSE"}, 8*time.Second)
	s.requireNetMonitorTypes(events, "CLOSE")
}

func (s *IntegrationSuite) TestNetworkMonitor_DNS() {
	c, logBefore := s.newNetMonitorContainer(nil)
	// pooled: terminated at suite end
	defer s.stopNetMonitor(c)

	s.exec(c, []string{"sh", "-c", "/net_tester dns example.com; true"})

	events := s.waitForNetMonitorTypes(c, logBefore, []string{"DNS"}, 8*time.Second)
	s.requireNetMonitorTypes(events, "DNS")
}

func (s *IntegrationSuite) TestNetworkMonitor_EventFilter() {
	c, logBefore := s.newNetMonitorContainer(nil, "-e", "CONNECT,SEND")
	// pooled: terminated at suite end
	defer s.stopNetMonitor(c)

	s.exec(c, []string{"sh", "-c", "/net_tester tcp-server 8082 > /tmp/server.log 2>&1 &"})
	s.awaitNetTesterServer(c, 8082, "tcp")
	s.exec(c, []string{"sh", "-c", "/net_tester tcp-client 127.0.0.1 8082"})

	events := s.waitForNetMonitorTypes(c, logBefore, []string{"CONNECT", "SEND"}, 8*time.Second)
	s.requireNetMonitorTypes(events, "CONNECT", "SEND")
	s.requireOnlyNetMonitorTypes(events, "CONNECT", "SEND", "DNS")
}

func (s *IntegrationSuite) TestNetworkMonitor_Identity() {
	c, logBefore := s.newNetMonitorContainer([]string{"/other_tester"})
	// pooled: terminated at suite end
	defer s.stopNetMonitor(c)

	// Watch only /net_tester: a different binary must not produce events.
	s.exec(c, []string{"sh", "-c", "/other_tester tcp-server 8083 > /tmp/server.log 2>&1 &"})
	s.awaitNetTesterServer(c, 8083, "tcp")
	s.exec(c, []string{"sh", "-c", "/other_tester tcp-client 127.0.0.1 8083"})
	time.Sleep(2 * time.Second)

	delta := netMonitorDeltaEvents(logBefore, s.readNetMonitorLog(c))
	s.Require().Empty(delta, "non-watched binary must not produce events, got: %v", fmtEvents(delta))
}

func (s *IntegrationSuite) TestNetworkMonitor_InvalidEventType() {
	c := s.netmonContainer()
	// pooled: terminated at suite end

	s.Require().NoError(c.CopyFileToContainer(s.ctx, netTesterAmd64Bin, "/net_tester", 0755))

	// An unknown event type must be rejected before anything attaches.
	code, out := s.exec(c, []string{"sh", "-c", "timeout 10 /app-listener network monitor /net_tester -e BOGUS --headless 2>&1"})
	s.Require().NotEqualf(0, code, "invalid event type should make network-monitor fail, got: %s", out)
	s.Require().Contains(out, "unknown network event type")
}

// statKernelInode is path's dev:ino in the container, dev encoded like a guard key (KernelDev).
func (s *IntegrationSuite) statKernelInode(c testcontainers.Container, path string) (dev, ino uint64) {
	code, out := s.exec(c, []string{"stat", "-L", "-c", "%d %i", path})
	s.Require().Equalf(0, code, "stat %s: %s", path, out)
	f := strings.Fields(out)
	s.Require().Lenf(f, 2, "stat %s: %q", path, out)
	udev, err := strconv.ParseUint(f[0], 10, 64)
	s.Require().NoError(err)
	ino, err = strconv.ParseUint(f[1], 10, 64)
	s.Require().NoError(err)
	return ebpf.KernelDev(unix.Major(udev), unix.Minor(udev)), ino
}

// connectEvents runs bin tcp-client against a closed port and returns its CONNECT events.
func (s *IntegrationSuite) connectEvents(c testcontainers.Container, bin string) []netMonitorEvent {
	logBefore := s.readNetMonitorLog(c)
	s.exec(c, []string{"sh", "-c", bin + " tcp-client 127.0.0.1 9999; true"})
	var out []netMonitorEvent
	for _, e := range s.waitForNetMonitorTypes(c, logBefore, []string{"CONNECT"}, 8*time.Second) {
		if e.Type == "CONNECT" {
			out = append(out, e)
		}
	}
	return out
}

// TestNetMonitor_EventCarriesExeInode: an event's identity is the acting exe's kernel inode, so a
// rename or a comm-spoofing hardlink of the watched binary keeps both its reports and its key, and
// a same-comm copy (another inode) reports nothing.
func (s *IntegrationSuite) TestNetMonitor_EventCarriesExeInode() {
	const dir, copyDir = "/opt/nmid", "/tmp/nmid-copy"
	c := s.netmonContainer()
	s.exec(c, []string{"sh", "-c", "rm -rf " + dir + " " + copyDir + " && mkdir -p " + dir + " " + copyDir})
	defer s.exec(c, []string{"sh", "-c", "pkill -f '" + dir + "/[c]url' ; rm -rf " + dir + " " + copyDir})
	s.Require().NoError(c.CopyFileToContainer(s.ctx, netTesterAmd64Bin, dir+"/net_tester", 0o755))
	s.exec(c, []string{"cp", dir + "/net_tester", copyDir + "/net_tester"})
	wantDev, wantIno := s.statKernelInode(c, dir+"/net_tester")

	s.startNetworkMonitorStd(c, dir+"/net_tester")
	defer s.stopNetMonitor(c)

	requireExe := func(events []netMonitorEvent, comm string) {
		s.Require().NotEmpty(events)
		for _, e := range events {
			s.Equalf(comm, e.Comm, "comm (display only) of %+v", e)
			s.Equalf(wantDev, e.ExeDev, "exe dev of %+v", e)
			s.Equalf(wantIno, e.ExeIno, "exe ino of %+v", e)
			s.NotZerof(e.StartTime, "start time of %+v", e)
			s.GreaterOrEqualf(e.KTime, e.StartTime, "ktime precedes the process start: %+v", e)
		}
	}
	requireExe(s.connectEvents(c, dir+"/net_tester"), "net_tester")

	s.exec(c, []string{"mv", dir + "/net_tester", dir + "/renamed"})
	requireExe(s.connectEvents(c, dir+"/renamed"), "renamed")

	s.exec(c, []string{"ln", dir + "/renamed", dir + "/curl"})
	requireExe(s.connectEvents(c, dir+"/curl"), "curl")

	logBefore := s.readNetMonitorLog(c)
	s.exec(c, []string{"sh", "-c", copyDir + "/net_tester tcp-client 127.0.0.1 9999; true"})
	time.Sleep(2 * time.Second)
	delta := netMonitorDeltaEvents(logBefore, s.readNetMonitorLog(c))
	s.Require().Emptyf(delta, "a same-comm copy (another inode) must not be reported: %+v", delta)

	// StartTime is the process's (group leader's) start_boottime: /proc/<pid>/stat field 22 is
	// the same value in clock ticks. Event PIDs are the init namespace's: find it by name here.
	logBefore = s.readNetMonitorLog(c)
	s.exec(c, []string{"sh", "-c", dir + "/curl tcp-server 8090 > /tmp/server.log 2>&1 &"})
	s.awaitNetTesterServer(c, 8090, "tcp")
	events := s.waitForNetMonitorTypes(c, logBefore, []string{"LISTEN"}, 8*time.Second)
	var listen netMonitorEvent
	for _, e := range events {
		if e.Type == "LISTEN" {
			listen = e
		}
	}
	requireExe([]netMonitorEvent{listen}, "curl")
	code, out := s.exec(c, []string{"sh", "-c", "p=$(pgrep -o -f '" + dir + "/[c]url tcp-server') && " +
		"echo $(getconf CLK_TCK) $(sed 's/.*) //' /proc/$p/stat | awk '{print $20}')"})
	s.Require().Equalf(0, code, "proc stat: %s", out)
	f := strings.Fields(out)
	s.Require().Lenf(f, 2, "proc stat: %q", out)
	hz, err := strconv.ParseUint(f[0], 10, 64)
	s.Require().NoError(err)
	ticks, err := strconv.ParseUint(f[1], 10, 64)
	s.Require().NoError(err)
	s.Equalf(ticks, listen.StartTime/(1_000_000_000/hz), "start time %d ns vs %d ticks at %d Hz",
		listen.StartTime, ticks, hz)
}

// TestNetMonitor_DNSNameCarried: a DNS event carries its query's name, however the query is sent
// (an address in sendto/sendmsg, or a connected socket's send/sendmmsg as glibc's resolver does),
// lowercased, and with every byte a name may not show raw escaped as \DDD: the name is the
// sender's, so it never breaks the line format.
func (s *IntegrationSuite) TestNetMonitor_DNSNameCarried() {
	c := s.netmonContainer()
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/dns_query"), "/dns_query", 0o755))
	s.startNetworkMonitorStd(c, "/dns_query")
	defer s.stopNetMonitor(c)

	for _, tc := range []struct{ mode, name, want string }{
		{"sendto", "exfil1.example.com", "exfil1.example.com"},
		{"sendmsg", "exfil2.example.com", "exfil2.example.com"},
		{"send", "EXFIL3.Example.COM", "exfil3.example.com"},
		{"sendmmsg", "exfil4.example.com", "exfil4.example.com"},
		{"write", "exfil5.example.com", "exfil5.example.com"},
		{"sendto", "@hostile", `a\001\124\010.b`},
	} {
		logBefore := s.readNetMonitorLog(c)
		code, out := s.exec(c, []string{"/dns_query", tc.mode, tc.name})
		s.Require().Equalf(0, code, "dns_query %s %s: %s", tc.mode, tc.name, out)
		var got []string
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			got = got[:0]
			for _, e := range netMonitorDeltaEvents(logBefore, s.readNetMonitorLog(c)) {
				if e.Type == "DNS" && e.Query != "" {
					got = append(got, e.Query)
					s.Equalf("127.0.0.1:53", e.DstAddr, "%s: the resolver, from the socket when the call names none", tc.mode)
				}
			}
			if len(got) > 0 {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
		s.Require().NotEmptyf(got, "%s %s: no DNS event with a query name:\n%s", tc.mode, tc.name,
			s.readNetMonitorLog(c))
		for _, q := range got {
			s.Require().Equalf(tc.want, q, "%s %s", tc.mode, tc.name)
		}
	}
}

// TestNetMonitor_EverySendSeen: a SEND is one send the socket took, with its bytes and peer, whichever
// call made it; a unix socket's or a refused one is none.
func (s *IntegrationSuite) TestNetMonitor_EverySendSeen() {
	c := s.netmonContainer()
	s.Require().NoError(c.CopyFileToContainer(s.ctx, absPath("./exploits/net_send_ways"), "/net_send_ways", 0o755))
	s.startNetworkMonitorStd(c, "/net_send_ways")
	defer s.stopNetMonitor(c)

	logBefore := s.readNetMonitorLog(c)
	code, out := s.exec(c, []string{"/net_send_ways"})
	s.Require().Equalf(0, code, "net_send_ways: %s", out)
	time.Sleep(2 * time.Second)
	seen := map[uint64]int{}
	for _, e := range netMonitorDeltaEvents(logBefore, s.readNetMonitorLog(c)) {
		if e.Type == "SEND" {
			seen[e.Size]++
			s.Truef(strings.HasPrefix(e.DstAddr, "127.0.0.1:") || strings.HasPrefix(e.DstAddr, "[::1]:"), "peer of %+v", e)
		}
	}
	ways := 0
	for line := range strings.Lines(out) {
		f := strings.Fields(line)
		if len(f) != 3 {
			continue // SKIP
		}
		size, err := strconv.ParseUint(f[2], 10, 64)
		s.Require().NoErrorf(err, "%q", line)
		want := 0
		if f[0] == "SENT" {
			want, ways = 1, ways+1
		}
		s.Equalf(want, seen[size], "SENDs of %s (%d bytes)", f[1], size)
		delete(seen, size)
	}
	s.GreaterOrEqual(ways, 11)
	s.Emptyf(seen, "SENDs of no call the program made (size: count)")
	s.T().Logf("%s", out)
}
