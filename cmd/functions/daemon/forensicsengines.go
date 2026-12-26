package daemon

import (
	"os"
	"path/filepath"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/collector"
	"github.com/Virgula0/app-listener/internal/guard"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
	"github.com/Virgula0/app-listener/internal/monitor"
	"github.com/Virgula0/app-listener/internal/networkmonitor"
)

// daemonEngines attaches the monitor (file + lineage) and network monitor for a collecting
// segment. Observation only: neither engine has a deny path.
type daemonEngines struct{}

type monitorSource struct{ *monitor.Monitor }

func (m monitorSource) Files() <-chan ebpf.FileEvent { return m.Events() }

func (m monitorSource) Reader() collector.ReaderStats {
	s := m.Stats()
	return collector.ReaderStats{Read: s.Read, Own: s.Own, Passed: s.Passed, Busy: s.Busy, Blocked: s.Blocked}
}

func (daemonEngines) Monitor(targets []string) (collector.FileSource, error) {
	if err := injectedForensicsFault(collector.ProbeMonitor); err != nil {
		return nil, err
	}
	ts := make([]ebpf.Target, 0, len(targets))
	for _, p := range targets {
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			ts = append(ts, ebpf.Target{Path: p, Dir: p, IsDir: true})
		} else {
			ts = append(ts, ebpf.Target{Path: p, Dir: filepath.Dir(p), File: p})
		}
	}
	m, err := monitor.NewMonitor(ts, true, 0, monitor.WithLineage(), monitor.WithExeUnlinks(),
		monitor.WithTaintedWrites(), monitor.WithHandleOpens())
	if err != nil {
		return nil, err
	}
	if err := m.Start(); err != nil {
		return nil, err
	}
	return monitorSource{m}, nil
}

// probeTaint is the netmon's lookup of the guard's taint: without it, a reader's first connect can
// beat the watch userspace adds for its exe.
const probeTaint = "guard taint"

// faultNetWatch (-tags ci) makes Watch a no-op, so only the guard's taint reports a reader.
const faultNetWatch = "netwatch"

type netSource struct {
	*networkmonitor.NetworkMonitor
	degraded []string
}

func (n netSource) Watch(exe forensics.InodeKey) error {
	if injectedForensicsFault(faultNetWatch) != nil {
		return nil //nolint:nilerr // the ci fault skips the watch; it isn't an error
	}
	return n.WatchExe(exe.Dev, exe.Ino)
}

func (n netSource) Degraded() []string { return append(n.NetworkMonitor.Degraded(), n.degraded...) }

func (daemonEngines) Network() (collector.NetSource, error) {
	if err := injectedForensicsFault(collector.ProbeNetwork); err != nil {
		return nil, err
	}
	opts := []networkmonitor.Option{networkmonitor.WithWatchCapacity(collector.NetWatchCapacity)}
	var degraded []string
	tainted, err := guard.TaintedPIDsMap()
	if err != nil {
		degraded = append(degraded, probeTaint)
	} else {
		defer func() { _ = tainted.Close() }() // the probes hold their own reference
		opts = append(opts, networkmonitor.WithTaintedPIDs(tainted))
	}
	m, err := networkmonitor.NewNetworkMonitor(nil, opts...)
	if err != nil {
		return nil, err
	}
	if err := m.Start(); err != nil {
		return nil, err
	}
	return netSource{m, degraded}, nil
}
