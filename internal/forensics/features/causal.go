package features

import (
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
	if r.Op == "SEND" && d <= rules.DefaultNewEndpointWithin {
		raw[bytesSentAfterRead] += float64(r.Bytes)
	}
}
