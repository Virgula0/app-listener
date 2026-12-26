package view

import (
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/wire"
)

const (
	t0 = int64(1_800_000_000_000_000_000)
	ms = int64(time.Millisecond)
)

var (
	procNpm  = forensics.ProcKey{BootID: "b", PID: 10, StartTime: 1}
	procSh   = forensics.ProcKey{BootID: "b", PID: 11, StartTime: 2}
	procNode = forensics.ProcKey{BootID: "b", PID: 12, StartTime: 3}
	exeNode  = forensics.InodeKey{Dev: 259, Ino: 1838}
	keyFile  = forensics.InodeKey{Dev: 259, Ino: 77}
)

type fakeClient struct {
	reqs  []*wire.Request
	reply func(*wire.Request) (*wire.Response, error)
}

func (c *fakeClient) Do(req *wire.Request) (*wire.Response, error) {
	c.reqs = append(c.reqs, req)
	if c.reply == nil {
		return &wire.Response{}, nil
	}
	return c.reply(req)
}

// stealerRecords: npm forks sh forks node; node reads the key, is denied an open, then sends.
func stealerRecords() []forensics.Record {
	lin := func(id int64, op string, ms0 int64, p, parent forensics.ProcKey, exe forensics.InodeKey, path string) forensics.Record {
		return forensics.Record{ID: id, Kind: forensics.KindLineage, Op: op, Wall: t0 + ms0*ms, Proc: p,
			Parent: parent, Exe: exe, ExePath: path, Comm: path[len(path)-4:], Outcome: forensics.OutcomeAllowed}
	}
	npmExe, shExe := forensics.InodeKey{Dev: 259, Ino: 9}, forensics.InodeKey{Dev: 259, Ino: 8}
	recs := []forensics.Record{
		lin(1, "EXEC", 0, procNpm, forensics.ProcKey{}, npmExe, "/usr/bin/npm"),
		lin(2, "FORK", 10, procSh, procNpm, npmExe, "/usr/bin/npm"),
		lin(3, "EXEC", 11, procSh, forensics.ProcKey{}, shExe, "/usr/bin/sh"),
		lin(4, "FORK", 20, procNode, procSh, shExe, "/usr/bin/sh"),
		lin(5, "EXEC", 21, procNode, forensics.ProcKey{}, exeNode, "/usr/bin/node"),
	}
	read := forensics.Record{ID: 6, Kind: forensics.KindGuard, Op: "READ", Wall: t0 + 120*ms, Proc: procNode,
		Exe: exeNode, ExePath: "/usr/bin/node", File: keyFile, Path: "/home/u/.ssh/id_ed25519", Resource: "ssh",
		Bytes: 411, Outcome: forensics.OutcomeAllowed}
	denied := read
	denied.ID, denied.Op, denied.Wall, denied.Bytes, denied.Outcome, denied.Hook =
		7, "OPEN", t0+150*ms, 0, forensics.OutcomeDenied, "open_by_handle_at"
	send := forensics.Record{ID: 8, Kind: forensics.KindNet, Op: "SEND", Wall: t0 + 402*ms, Proc: procNode,
		Exe: exeNode, ExePath: "/usr/bin/node", Endpoint: "1.2.3.4:443", Proto: 6, Bytes: 4100,
		Outcome: forensics.OutcomeAllowed}
	return append(recs, read, denied, send)
}

func stealerFinding() *doc.Finding {
	recs := stealerRecords()
	f := &doc.Finding{
		Schema: doc.SchemaVersion, ID: 4821, Dataset: "ds1", Severity: doc.SeverityHigh,
		Sources: []doc.Source{doc.SourceRule}, Title: "node: read 411 B of /home/u/.ssh/id_ed25519",
		Episode: graph.Episode{ID: "ep-1", Root: procNpm, Start: t0, End: t0 + 402*ms},
		Lineage: []string{"npm", "sh", "node"},
		Facts: []doc.Fact{
			{Text: "pid 12: read 411 B of /home/u/.ssh/id_ed25519", Outcome: forensics.OutcomeAllowed, Wall: recs[5].Wall, Evidence: []int64{6}},
			{Text: "pid 12: attempted OPEN of /home/u/.ssh/id_ed25519: denied (hook open_by_handle_at)", Outcome: forensics.OutcomeDenied, Wall: recs[6].Wall, Evidence: []int64{7}},
		},
		Reasons: []doc.Reason{{Source: doc.SourceRule, Detector: "secret-then-new-endpoint",
			Text: "never contacted 1.2.3.4:443 before", Window: doc.Window{From: t0 - 41*24*int64(time.Hour), To: t0}, Evidence: []int64{6, 8}}},
		Inferences: []doc.Inference{{Text: "Inference: likely credential exfiltration", Unverifiable: "payload content (TLS)", Evidence: []int64{6, 8}}},
		Graph:      *graph.Build(recs, nil),
	}
	for i := range recs {
		f.Episode.Records = append(f.Episode.Records, recs[i].ID)
		f.Timeline = append(f.Timeline, doc.TimelineEntry{Record: recs[i]})
	}
	return f
}
