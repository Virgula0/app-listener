package features

import (
	"math"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
)

var categoryColumns = map[Category]int{
	CategoryShell: childShell, CategoryInterpreter: childInterpreter, CategoryDownloader: childDownloader,
	CategoryArchiver: childArchiver, CategoryEncoder: childEncoder,
}

var detectorColumns = map[string]int{
	rules.DetectorSecretThenNewEndpoint: readThenNewEndpoint, rules.DetectorStagingWrite: stagingMatch,
	rules.DetectorSelfDelete: selfDelete,
}

// causal relates what follows a secret read to it: the shortest read-to-contact interval, what was
// sent within the rules' window after a read, what was exec'd after the first read, and which
// deterministic rules the episode meets (whether or not a finding was saved for it).
func (e *episodeView) causal(raw []float64) {
	var last *forensics.Record
	for i := range e.recs {
		r := &e.recs[i]
		switch {
		case graph.IsSecretRead(r, e.in.Classify):
			last = r
		case last == nil:
		case r.Kind == forensics.KindLineage && r.Op == opExec:
			raw[childrenAfterRead] += weight(r)
			if col, ok := categoryColumns[e.info(r.Exe).Category]; ok {
				raw[col] = 1
			}
		case isContact(r):
			contactAfterRead(raw, last, r)
		}
	}
	if raw[hasSecretBytes] == 1 && raw[secretBytesRead] > 0 {
		raw[hasSentReadRatio], raw[sentReadRatio] = 1, raw[bytesSentAfterRead]/raw[secretBytesRead]
	}
	e.unusualContacts(raw)
	hits := rules.EvaluateEvidence(e.recs, rules.Options{History: e.history(), Classify: e.in.Classify})
	for i := range hits {
		if col, ok := detectorColumns[hits[i].Detector]; ok {
			raw[col] = 1
		}
	}
}

// contactAfterRead: r's interval from the latest secret read before it, and its bytes when it is a
// send within the rules' window.
func contactAfterRead(raw []float64, read, r *forensics.Record) {
	d, exact := rules.Interval(read, r)
	if d < 0 {
		return
	}
	if ms := float64(d.Milliseconds()); raw[hasReadToSend] == 0 || ms < raw[readToSendMillis] {
		raw[hasReadToSend], raw[readToSendMillis], raw[readToSendExact] = 1, ms, boolf(exact)
	}
	if r.Op == opSend && d <= rules.DefaultNewEndpointWithin {
		raw[bytesSentAfterRead] += float64(r.Bytes)
	}
}

// minSizes is the fewest sends to one server that say what is usual there; else the program's to any.
const minSizes = 20

// unusualContacts: how rarely, in the baseline, the program contacted that server after reading what
// it had just read, and sent about that much there. Both are the episode's rarest, smoothed.
func (e *episodeView) unusualContacts(raw []float64) {
	b := e.in.Baseline
	if b == nil {
		return
	}
	reads := rules.NewRecentReads()
	for i := range e.recs {
		r := &e.recs[i]
		reads.Note(r)
		exe, after := e.exe(r.Proc), reads.Before(r)
		if exe.IsZero() || len(after) == 0 {
			continue
		}
		for _, res := range after {
			pair, all, endpoints := b.ReadThenContact(exe, res, r.Endpoint)
			raw[hasReadContact] = 1
			raw[readContactRarity] = max(raw[readContactRarity], -math.Log(float64(pair+1)/float64(all+endpoints+1)))
		}
		if r.Op != opSend || r.Bytes <= 0 {
			continue
		}
		like, all := b.SentLike(exe, r.Endpoint, r.Bytes)
		if all < minSizes {
			like, all = b.SentLike(exe, "", r.Bytes)
		}
		if all > 0 {
			raw[hasSentSize] = 1
			raw[sentSizeRarity] = max(raw[sentSizeRarity], -math.Log(float64(like+1)/float64(all+1)))
		}
	}
}
