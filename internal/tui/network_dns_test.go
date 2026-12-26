package tui

import (
	"strings"
	"testing"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// A DNS row shows the query name, control characters replaced (the sender chose it).
func TestNetModel_DNSRowShowsQuery(t *testing.T) {
	m := NewNetModel(make(chan ebpf.NetEvent), nil).(*netModel)
	m.addNetEvent(&ebpf.NetEvent{Type: ebpf.NetDNS, Protocol: 17, PID: 7, DstAddr: "127.0.0.53:53",
		DNSQuery: "evil\x1b[2J.example.com"})
	line := m.lines[len(m.lines)-1].line
	if !strings.Contains(line, "evil?[2J.example.com") || strings.Contains(line, "\x1b[2J") {
		t.Fatalf("line %q: want the sanitized query name", line)
	}
}
