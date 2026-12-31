package integrationtests

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/stretchr/testify/suite"
	"github.com/testcontainers/testcontainers-go"
	tcexec "github.com/testcontainers/testcontainers-go/exec"
	"github.com/testcontainers/testcontainers-go/wait"
)

var (
	amd64Bin             string
	netTesterAmd64Bin    string
	guardTestAmd64Bin    string
	fscryptTestAmd64Bin  string
	tuiTestAmd64Bin      string
	netguardTestAmd64Bin string
	recorderTestAmd64Bin string
	secretProbeAmd64Bin  string
	fakeSystemdAmd64Bin  string
	monitorTestAmd64Bin  string
	sandboxTestAmd64Bin  string
	installTestAmd64Bin  string
)

// hostInfraBindPaths are host binaries the LSM network guard blocks in whitelist mode because its
// programs attach globally (host processes too). Bind-mounting them into the container at a private
// path lets the guard allowlist them by real dev/ino, keeping docker and the host resolver working.
var hostInfraBindPaths = []string{
	"/usr/bin/dockerd",
	"/usr/bin/containerd",
	"/usr/bin/containerd-shim-runc-v2",
	"/usr/bin/docker-proxy",
	"/usr/bin/docker",
	"/usr/lib/systemd/systemd-resolved",
}

// infraContainerPaths returns the container-side path for each bind-mounted
// host infra binary, used to build the network guard allowlist/blocklist flag.
func infraContainerPaths() []string {
	out := make([]string, 0, len(hostInfraBindPaths))
	for _, p := range hostInfraBindPaths {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		out = append(out, "/host-infra/"+path.Base(p))
	}
	return out
}

// guardBinaryFlag builds a comma-separated -b/-w value covering the main
// net_tester plus the mounted host infra binaries.
func guardBinaryFlag(mainPath string) string {
	parts := append([]string{mainPath}, infraContainerPaths()...)
	return strings.Join(parts, ",")
}

func TestMain(m *testing.M) {
	if err := os.MkdirAll("../build/test", 0755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir build/test: %v\n", err)
		os.Exit(1)
	}

	amd64Bin = absPath("../build/test/app-listener-amd64")
	netTesterAmd64Bin = absPath("../build/test/net_tester-amd64")
	guardTestAmd64Bin = absPath("../build/test/guard-amd64")
	fscryptTestAmd64Bin = absPath("../build/test/fscrypt-amd64")
	tuiTestAmd64Bin = absPath("../build/test/tui-amd64")
	netguardTestAmd64Bin = absPath("../build/test/networkguard-amd64")
	recorderTestAmd64Bin = absPath("../build/test/recorder-amd64")
	secretProbeAmd64Bin = absPath("../build/test/secret_probe-amd64")
	fakeSystemdAmd64Bin = absPath("../build/test/fake_systemd-amd64")
	monitorTestAmd64Bin = absPath("../build/test/monitor-amd64")
	sandboxTestAmd64Bin = absPath("../build/test/sandbox-amd64")
	installTestAmd64Bin = absPath("../build/test/install-amd64")

	if err := buildBinaries(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := setParallel(); err != nil {
		fmt.Fprintf(os.Stderr, "APPLISTENER_TEST_PARALLEL: %v\n", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// buildBinaries builds the binary under test, its helpers and the root-only harnesses of other packages
// (tests that need root and a live BPF LSM, or real kernel fscrypt: only the privileged containers have
// them). Everything is static: the containers' glibc is older than the host's. What links google/fscrypt,
// sqlite or jail.c needs cgo; osusergo+netgo avoid glibc NSS.
func buildBinaries() error {
	const tags, static = "ci,osusergo,netgo", "-linkmode external -extldflags -static"
	builds := []struct {
		cgo  bool
		args []string
	}{
		{true, []string{"build", "-tags", tags, "-ldflags", static, "-o", amd64Bin, ".."}},
		{false, []string{"build", "-tags", "ci", "-o", netTesterAmd64Bin, "./net_tester"}},
		{false, []string{"build", "-o", secretProbeAmd64Bin, "./secret_probe"}},
		{false, []string{"build", "-o", fakeSystemdAmd64Bin, "./fake_systemd"}},
		{false, []string{"test", "-tags", "ci", "-c", "-o", guardTestAmd64Bin, "../internal/guard/"}},
		{true, []string{"test", "-tags", tags, "-c", "-ldflags", static, "-o", tuiTestAmd64Bin, "../internal/tui/"}},
		{false, []string{"test", "-tags", "ci", "-c", "-o", netguardTestAmd64Bin, "../internal/networkguard/"}},
		{false, []string{"test", "-tags", "ci", "-c", "-o", monitorTestAmd64Bin, "../internal/monitor/"}},
		{true, []string{"test", "-tags", "ci", "-c", "-ldflags", static, "-o", fscryptTestAmd64Bin, "../internal/fscrypt/"}},
		{true, []string{"test", "-tags", "ci", "-c", "-ldflags", static, "-o", recorderTestAmd64Bin, "../internal/recorder/"}},
		{true, []string{"test", "-tags", tags, "-c", "-ldflags", static, "-o", sandboxTestAmd64Bin, "../internal/forensics/sandbox/"}},
		{true, []string{"test", "-tags", tags, "-c", "-ldflags", static, "-o", installTestAmd64Bin, "../cmd/functions/install/"}},
	}
	for _, b := range builds {
		cmd := exec.Command("go", b.args...)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64")
		if b.cgo {
			cmd.Env = append(cmd.Env, "CGO_ENABLED=1")
		}
		// Static linking warns even when it works: shown only on failure.
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("go %s: %w\n%s", strings.Join(b.args, " "), err, out)
		}
	}
	return nil
}

// IntegrationSuite is one test's: runSuite makes one per test.
type IntegrationSuite struct {
	suite.Suite
	ctx  context.Context
	held map[string]*pooledContainer // the pooled containers this test uses, by domain
	loop int                         // its loop device's minor (loopAttach)

	// The one process of each engine this test runs in a pooled container, and its log: a file per
	// start, so a delta never holds a previous test's events.
	guardPID, monitorPID, netGuardPID, netMonPID                 int
	guardLogPath, monitorLogPath, netGuardLogPath, netMonLogPath string
}

func TestIntegrationSuite(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("Docker not available, skipping integration tests")
	}
	runSuite(t)
}

func (s *IntegrationSuite) startContainer(
	image string,
	platform string,
	privileged bool,
	binaryPath string,
	opts ...func(*testcontainers.ContainerRequest),
) testcontainers.Container {
	req := testcontainers.ContainerRequest{
		Image:         image,
		ImagePlatform: platform,
		Cmd:           []string{"sleep", "3600"},
		WaitingFor:    wait.ForLog("").WithPollInterval(100 * time.Millisecond).WithStartupTimeout(60 * time.Second),
	}

	// Containers have no securityfs mount, so /sys/kernel/security/lsm is
	// unreadable inside them. The binary's BPF LSM preflight would therefore
	// (correctly) hard-fail; the host kernel has already been verified by the
	// suite's own environment before containers start.
	req.Env = map[string]string{"APPLISTENER_ASSUME_BPF_LSM": "1"}

	if binaryPath != "" {
		req.Files = []testcontainers.ContainerFile{
			{
				HostFilePath:      binaryPath,
				ContainerFilePath: "/app-listener",
				FileMode:          0755,
			},
		}
	}

	if privileged {
		req.HostConfigModifier = func(hc *container.HostConfig) {
			hc.Privileged = true
			hc.CapAdd = []string{"BPF", "SYS_ADMIN"}
			// docker-init (tini) reaps adopted orphans: backgrounded
			// guards/monitors killed between pooled tests would otherwise
			// stay as <defunct> children of the container init (a plain
			// `sleep` never wait()s), breaking liveness checks.
			init := true
			hc.Init = &init
		}
		req.Mounts = testcontainers.ContainerMounts{
			{
				Source: testcontainers.GenericBindMountSource{HostPath: "/sys/kernel/btf"},
				Target: "/sys/kernel/btf",
			},
		}
		for _, hp := range hostInfraBindPaths {
			if _, err := os.Stat(hp); err != nil {
				continue
			}
			req.Mounts = append(req.Mounts, testcontainers.ContainerMount{
				Source: testcontainers.GenericBindMountSource{HostPath: hp},
				Target: testcontainers.ContainerMountTarget("/host-infra/" + path.Base(hp)),
			})
		}
	}

	for _, opt := range opts {
		opt(&req)
	}
	s.cacheApt(&req, image, platform)

	var c testcontainers.Container
	var err error
	for range setupTries {
		c, err = testcontainers.GenericContainer(s.ctx, testcontainers.GenericContainerRequest{
			ContainerRequest: req,
			Started:          true,
		})
		if err == nil || !strings.Contains(err.Error(), "operation not permitted") {
			break
		}
		s.hostRefused(err.Error())
	}
	s.Require().NoError(err, "start container %s/%s", image, platform)
	return c
}

// cacheApt keeps apt's package lists and downloaded .debs across containers and runs, per apt image and
// platform, under build/test/_apt-cache: the image's docker-clean would delete the .debs after every
// install. Two apt runs can't share them: install with aptInstall. The leading
// "_" keeps `./...` (go list, golangci-lint) out of apt's root-only partial/ dirs.
func (s *IntegrationSuite) cacheApt(req *testcontainers.ContainerRequest, image, platform string) {
	if !strings.HasPrefix(image, "ubuntu:") && !strings.HasPrefix(image, "debian:") {
		return
	}
	key := strings.NewReplacer("/", "_", ":", "_").Replace(image + "-" + platform)
	for target, dir := range map[string]string{"/var/cache/apt/archives": "archives", "/var/lib/apt/lists": "lists"} {
		host := absPath(filepath.Join("../build/test/_apt-cache", key, dir))
		s.Require().NoError(os.MkdirAll(filepath.Join(host, "partial"), 0o755))
		req.Mounts = append(req.Mounts, testcontainers.ContainerMount{
			Source: testcontainers.GenericBindMountSource{HostPath: host},
			Target: testcontainers.ContainerMountTarget(target),
		})
	}
	req.Files = append(req.Files, testcontainers.ContainerFile{
		Reader:            strings.NewReader("// integration tests keep downloaded packages (cacheApt)\n"),
		ContainerFilePath: "/etc/apt/apt.conf.d/docker-clean",
		FileMode:          0o644,
	})
}

// setupTries bounds the retries of what Docker itself was refused: nothing of the test ran yet.
const setupTries = 4

// hostRefused logs that Docker was refused a file of its own (the guards under test judge the whole
// host's accesses, dockerd's and runc's too) and waits that out.
func (s *IntegrationSuite) hostRefused(what string) {
	s.T().Logf("DOCKER REFUSED: %s", what)
	time.Sleep(2 * time.Second)
}

func (s *IntegrationSuite) exec(c testcontainers.Container, cmd []string) (int, string) {
	for range setupTries - 1 {
		code, out := s.execOnce(c, cmd)
		// runc failed before it ran cmd. Not every "exec failed": a refused cmd is one too.
		if code == 0 || !strings.Contains(out, "OCI runtime exec failed") || !strings.Contains(out, "error starting setns process") {
			return code, out
		}
		s.hostRefused(out)
	}
	return s.execOnce(c, cmd)
}

func (s *IntegrationSuite) execOnce(c testcontainers.Container, cmd []string) (int, string) {
	// Multiplexed() demuxes docker's raw stdcopy stream into a memory
	// buffer before Exec returns: without it the reader is the raw
	// hijacked stream, whose frame headers leak into the captured text and
	// which can deliver empty reads under load (the transport races the
	// exec-inspect polling loop). The buffer makes output deterministic.
	exitCode, reader, err := c.Exec(s.ctx, cmd, tcexec.Multiplexed())
	s.Require().NoError(err, "exec: %v", cmd)

	b, err := io.ReadAll(reader)
	s.Require().NoError(err, "read exec output: %v", cmd)

	return exitCode, strings.TrimSpace(string(b))
}

// requireDistinctExes fails unless every path is its own dev:ino. Policy keys on the exe inode, so
// multicall coreutils (uutils, busybox: cat, head, mkdir... are one inode) make a "whitelisted"
// and a "not whitelisted" fixture the same key, and the test passes or fails for the wrong reason.
func (s *IntegrationSuite) requireDistinctExes(c testcontainers.Container, paths ...string) {
	code, out := s.exec(c, append([]string{"stat", "-Lc", "%d:%i %n"}, paths...))
	s.Require().Equalf(0, code, "stat %v: %s", paths, out)
	owner := make(map[string]string, len(paths))
	for line := range strings.SplitSeq(out, "\n") {
		id, name, _ := strings.Cut(strings.TrimSpace(line), " ")
		if prev, dup := owner[id]; dup {
			s.Require().Failf("fixture binaries share an inode",
				"%s and %s are both %s (a multicall binary?): pick binaries with their own inode", prev, name, id)
		}
		owner[id] = name
	}
	s.Require().Lenf(owner, len(paths), "stat output: %s", out)
}

func absPath(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		panic(err)
	}
	return abs
}

// readMonitorLog returns the raw content of the monitor log file.
func (s *IntegrationSuite) readMonitorLog(c testcontainers.Container) string {
	_, out := s.exec(c, []string{"sh", "-c", fmt.Sprintf("cat %s 2>/dev/null || true", s.monitorLogPath)})
	return out
}

// newEventTypes extracts unique event type names (OPEN, READ, …) from EVENT|
// lines that appear in newLog but were not yet present in oldLog.
func newEventTypes(oldLog, newLog string) []string {
	if newLog == "" {
		return nil
	}

	// areLinesDelta is true when newLog and oldLog share a common prefix.
	areLinesDelta := oldLog != "" && len(newLog) > len(oldLog)/2

	var tail string
	if areLinesDelta {
		oldLines := strings.Split(oldLog, "\n")
		newLines := strings.Split(newLog, "\n")
		if len(newLines) > len(oldLines) {
			tail = strings.Join(newLines[len(oldLines):], "\n")
		}
	} else {
		tail = newLog
	}

	if tail == "" {
		return nil
	}

	seen := make(map[string]bool)
	var result []string
	for line := range strings.SplitSeq(tail, "\n") {
		if _, rest, ok := strings.Cut(line, "EVENT|"); ok {
			parts := strings.SplitN(rest, "|", 2)
			if len(parts) >= 1 && parts[0] != "" && !seen[parts[0]] {
				seen[parts[0]] = true
				result = append(result, parts[0])
			}
		}
	}
	return result
}

func (s *IntegrationSuite) requireNoNewEventType(oldLog, newLog, unexpected string) {
	events := newEventTypes(oldLog, newLog)
	s.Require().False(slices.Contains(events, unexpected),
		"unexpected EVENT|%s found in new log lines (got %v)", unexpected, events)
}

// waitForEventType polls the monitor log until expected event type appears or timeout.
// Returns the updated log content. Fails the test if timeout reached.
func (s *IntegrationSuite) waitForEventType(c testcontainers.Container, oldLog string, expected string, timeout time.Duration) string {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		newLog := s.readMonitorLog(c)
		events := newEventTypes(oldLog, newLog)
		if slices.Contains(events, expected) {
			return newLog
		}
		time.Sleep(200 * time.Millisecond)
	}
	newLog := s.readMonitorLog(c)
	s.Require().Failf("timeout waiting for event",
		"expected EVENT|%s within %v, got events: %v\nraw log tail:\n%s", expected, timeout, newEventTypes(oldLog, newLog), tailLast(newLog, 20))
	return newLog
}

// tailLast returns the last n lines of s for failure diagnostics.
func tailLast(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
