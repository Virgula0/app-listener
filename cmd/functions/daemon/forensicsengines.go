package daemon

import (
	"os"
	"path/filepath"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/collector"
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
		monitor.WithTaintedWrites())
	if err != nil {
		return nil, err
	}
	if err := m.Start(); err != nil {
		return nil, err
	}
	return monitorSource{m}, nil
}

type netSource struct{ *networkmonitor.NetworkMonitor }

func (n netSource) Watch(exe forensics.InodeKey) error { return n.WatchExe(exe.Dev, exe.Ino) }

func (daemonEngines) Network() (collector.NetSource, error) {
	if err := injectedForensicsFault(collector.ProbeNetwork); err != nil {
		return nil, err
	}
	m, err := networkmonitor.NewNetworkMonitor(nil, networkmonitor.WithWatchCapacity(collector.NetWatchCapacity))
	if err != nil {
		return nil, err
	}
	if err := m.Start(); err != nil {
		return nil, err
	}
	return netSource{m}, nil
}
