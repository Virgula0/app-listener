package features

import (
	"net/netip"

	"github.com/Virgula0/app-listener/internal/forensics"
)

// standardPorts are the ports a contact on is not counted as non-standard.
var standardPorts = map[uint16]bool{22: true, 53: true, 80: true, 443: true, 853: true}

type exeEndpoint struct {
	exe      forensics.InodeKey
	endpoint string
}

// contacts is what the episode reached: its endpoints, each with the exes that reached it, and its
// DNS names.
type contacts struct {
	endpoints map[string]bool
	pairs     map[exeEndpoint]bool
	domains   map[string]bool
}

func (e *episodeView) network(raw []float64) {
	c := contacts{endpoints: map[string]bool{}, pairs: map[exeEndpoint]bool{}, domains: map[string]bool{}}
	for i := range e.recs {
		e.netRecord(raw, &c, &e.recs[i])
	}
	raw[netEndpoints] = float64(len(c.endpoints))
	if raw[bytesRecv] > 0 {
		raw[hasSendRecvRatio], raw[sendRecvRatio] = 1, raw[bytesSent]/raw[bytesRecv]
	}
	for ep := range c.endpoints {
		if ap, err := netip.ParseAddrPort(ep); err == nil && !standardPorts[ap.Port()] {
			raw[nonstdPorts]++
		}
	}
	e.newContacts(raw, &c)
}

func (e *episodeView) netRecord(raw []float64, c *contacts, r *forensics.Record) {
	switch {
	case r.Kind == forensics.KindGuard && r.Op == opConnect:
		raw[agentConnects] += weight(r)
	case r.Kind != forensics.KindNet:
	case r.Op == "DNS":
		raw[dnsLookups] += weight(r)
		if r.Domain != "" {
			c.domains[r.Domain] = true
		}
	case r.Op == "RECV":
		raw[bytesRecv] += float64(r.Bytes)
	}
	if !isContact(r) {
		return
	}
	if r.Op == opConnect {
		raw[netConnects] += weight(r)
	} else {
		raw[bytesSent] += float64(r.Bytes)
	}
	c.endpoints[r.Endpoint] = true
	c.pairs[exeEndpoint{e.exe(r.Proc), r.Endpoint}] = true
}

// newContacts: what the baseline never saw, per exe and for any exe. No baseline, nothing is new.
func (e *episodeView) newContacts(raw []float64, c *contacts) {
	b := e.in.Baseline
	if b == nil {
		return
	}
	for ep := range c.endpoints {
		if !b.SeenEndpointAny(ep) {
			raw[newEndpointsGlobal]++
		}
	}
	for p := range c.pairs {
		if !p.exe.IsZero() && !b.SeenEndpoint(p.exe, p.endpoint) {
			raw[newEndpointsExe]++
		}
	}
	for d := range c.domains {
		if !b.SeenDomain(d) {
			raw[newDomains]++
		}
	}
}
