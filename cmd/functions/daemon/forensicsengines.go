package daemon

import (
	"os"
	"path/filepath"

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
	m, err := monitor.NewMonitor(ts, true, 0, monitor.WithLineage())
	if err != nil {
		return nil, err
	}
	if err := m.Start(); err != nil {
		return nil, err
	}
	return monitorSource{m}, nil
}

func (daemonEngines) Network(exes []string) (collector.NetSource, error) {
	if err := injectedForensicsFault(collector.ProbeNetwork); err != nil {
		return nil, err
	}
	bins := make([]ebpf.BinaryEntry, len(exes))
	for i, p := range exes {
		bins[i] = ebpf.BinaryEntry{Path: p}
	}
	m, err := networkmonitor.NewNetworkMonitor(bins)
	if err != nil {
		return nil, err
	}
	if err := m.Start(); err != nil {
		return nil, err
	}
	return m, nil
}
