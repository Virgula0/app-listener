package integrationtests

import (
	"flag"
	"fmt"
	"os"
	"reflect"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/testcontainers/testcontainers-go"
)

// exclusiveTests run alone, before the parallel ones: what they do or measure is the whole host's, not
// their container's. A trailing * matches a prefix. A new test runs in parallel unless listed here.
var exclusiveTests = []string{
	// The network guard attaches globally (its whitelist mode refuses every other process on the host)
	// and the network monitor reports every process.
	"TestNetworkGuard_*", "TestNetworkMonitor_*", "TestNetMonitor_*",
	// The monitor names a file by its path within its filesystem: every container's /watch is one to it.
	"TestMonitor*", "TestExploit_*", "TestLineage_*", "TestRecord_*",
	// The collector records every process on the host: other tests' attacks would enter its baseline.
	"TestCollector_*", "TestScorer_*", "TestTrain_*", "TestForensics_*", "TestSelfGuard_*",
	"TestDaemon_LoadedModelEmitsFinding",
	// They share the host's pid namespace, and forks anywhere postpone the admission they wait for.
	"TestDaemon_CatalogUpdate_RulesBeforeAccess", "TestDaemon_Bypass_LateBinaryEarlierLaunch",
	"TestDaemon_Bypass_UpgradedBinaryEarlierLaunch",
	// Measures a delay, which other tests' load changes.
	"TestDaemon_CatalogRefresh_DirectoryFloodDoesNotStall",
}

func isExclusive(name string) bool {
	for _, p := range exclusiveTests {
		if prefix, ok := strings.CutSuffix(p, "*"); ok && strings.HasPrefix(name, prefix) || p == name {
			return true
		}
	}
	return false
}

// maxParallel bounds the default: BPF-LSM links are global, and the kernel takes 38 per attach point
// (BPF_MAX_TRAMP_LINKS), this host's own daemon included.
const maxParallel = 6

// setParallel applies APPLISTENER_TEST_PARALLEL (1: one test at a time) or the default, unless
// -parallel was given.
func setParallel() error {
	flag.Parse()
	given := false
	flag.Visit(func(f *flag.Flag) { given = given || f.Name == "test.parallel" })
	if given {
		return nil
	}
	n := strconv.Itoa(max(1, min(maxParallel, runtime.NumCPU()/2)))
	if v := os.Getenv("APPLISTENER_TEST_PARALLEL"); v != "" {
		n = v
	}
	return flag.Set("test.parallel", n)
}

// runSuite is testify's suite.Run with an IntegrationSuite per test: suite.Run shares one T, so its
// tests can't be parallel.
func runSuite(t *testing.T) {
	t.Cleanup(removeBrowserImage) // after the pools
	t.Cleanup(teardownPools)
	var parallel []reflect.Method
	run := func(m reflect.Method, exclusive bool) {
		t.Run(m.Name, func(t *testing.T) {
			if !exclusive {
				t.Parallel()
			}
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("test panicked: %v\n%s", r, debug.Stack())
				}
			}()
			s := &IntegrationSuite{ctx: t.Context(), held: map[string]*pooledContainer{}}
			s.SetT(t)
			s.SetS(s)
			t.Cleanup(s.releasePools)
			m.Func.Call([]reflect.Value{reflect.ValueOf(s)})
		})
	}
	for m := range reflect.TypeFor[*IntegrationSuite]().Methods() {
		switch {
		case !strings.HasPrefix(m.Name, "Test"):
		case m.Type.NumIn() != 1 || m.Type.NumOut() != 0:
			t.Errorf("%s must take and return nothing", m.Name)
		case isExclusive(m.Name):
			run(m, true)
		default:
			parallel = append(parallel, m)
		}
	}
	for _, m := range parallel {
		run(m, false)
	}
}

func TestExclusiveTestsExist(t *testing.T) {
	for _, p := range exclusiveTests {
		found := false
		for m := range reflect.TypeFor[*IntegrationSuite]().Methods() {
			prefix, ok := strings.CutSuffix(p, "*")
			found = found || m.Name == p || ok && strings.HasPrefix(m.Name, prefix)
		}
		if !found {
			t.Errorf("exclusiveTests names %q, which matches no test", p)
		}
	}
}

// aptMu: the containers share one apt cache (cacheApt), and apt refuses a locked one.
var aptMu sync.Mutex

// aptInstall installs pkgs unless the command have exists. It tries the cached package lists first: they
// only need an update when they are missing or name a .deb the mirror dropped.
func (s *IntegrationSuite) aptInstall(c testcontainers.Container, have string, pkgs ...string) (int, string) {
	aptMu.Lock()
	defer aptMu.Unlock()
	install := "DEBIAN_FRONTEND=noninteractive timeout 300 apt-get install -y -qq --no-install-recommends " +
		strings.Join(pkgs, " ") + " >/dev/null"
	return s.exec(c, []string{"sh", "-c", "command -v " + have + " >/dev/null 2>&1 || " + install + " 2>&1 || " +
		"{ timeout 120 apt-get update -qq && " + install + "; } 2>&1"})
}

// loops are the loop minors tests lease, above those a host uses itself. Loop devices are the host's, and
// so is the guard's raw-device gate: a device one test guards is refused to every container, so
// `losetup -f` in another fails.
var loops = func() chan int {
	c := make(chan int, 32)
	for n := range cap(c) {
		c <- 64 + n
	}
	return c
}()

// loopAttach is the shell command that attaches img to the test's loop device and prints its name, for
// LOOP=. The test keeps the device until it ends, its guards gone with it.
func (s *IntegrationSuite) loopAttach(img string) string {
	for range cap(loops) {
		if s.loop != 0 {
			break
		}
		n := <-loops
		s.T().Cleanup(func() { loops <- n })
		if _, err := os.Stat(fmt.Sprintf("/sys/block/loop%d/loop/backing_file", n)); err != nil {
			s.loop = n
		}
	}
	s.Require().NotZero(s.loop, "every loop device the tests use is attached")
	return fmt.Sprintf("$([ -e /dev/loop%[1]d ] || mknod /dev/loop%[1]d b 7 %[1]d; losetup /dev/loop%[1]d %[2]s && echo /dev/loop%[1]d)",
		s.loop, img)
}

// loopDetach detaches the test's loop device. Never losetup -D: it takes every other test's, and the
// user's own.
func (s *IntegrationSuite) loopDetach() string {
	return fmt.Sprintf("losetup -d /dev/loop%d 2>/dev/null", s.loop)
}
