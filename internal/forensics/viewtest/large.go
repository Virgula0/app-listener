// Package viewtest is test data for the surfaces that render findings: one the size real build tools
// and browsers make, which small fixtures don't stand in for.
package viewtest

import (
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
)

const (
	LargeProcs   = 20
	LargeTargets = 600
	opRead       = "READ"
	// SharedPath is read by every process, SecretPath read once and denied once.
	SharedPath = "/usr/lib/locale/C.utf8/LC_CTYPE"
	SecretPath = "/home/alice/.claude/rm-guard/5b54714d81195640d768e27882bf9df7f8a1c2d3/credentials.json" //nolint:gosec // a path, test data
)

// LargeFinding is a build tool's episode: LargeProcs processes, up to 5 deep, over LargeTargets files
// and endpoints with long paths. It rests on a read of SecretPath, the denied open of it and a send.
func LargeFinding() *doc.Finding {
	b := &largeBuilder{t0: time.Date(2026, 12, 18, 12, 28, 12, 0, time.Local).UnixNano()}
	for i := range LargeProcs {
		b.process(i)
	}
	actor := LargeProcs - 1
	secret := forensics.InodeKey{Dev: 259, Ino: 77}
	read := b.add(actor, forensics.Record{Kind: forensics.KindGuard, Op: opRead, File: secret, Path: SecretPath,
		Resource: "claude", Bytes: 411, Hook: "file_permission"})
	denied := b.add(actor, forensics.Record{Kind: forensics.KindGuard, Op: "OPEN", File: secret, Path: SecretPath,
		Resource: "claude", Outcome: forensics.OutcomeDenied, Hook: "open_by_handle_at", Reason: "HANDLE"})
	send := b.add(actor, forensics.Record{Kind: forensics.KindNet, Op: "SEND", Endpoint: "203.0.113.7:443", Proto: 6, Bytes: 1048640})
	name := path.Base(b.exe(actor))
	f := &doc.Finding{
		Schema: doc.SchemaVersion, ID: 407, Dataset: "f8c92562e88dc176c8f7fb0dfb1d3e01", Severity: doc.SeverityMedium,
		Sources: []doc.Source{doc.SourceRule}, Tags: []string{"credential-access", "collection"},
		Title: name + ": read of " + SecretPath + " (size not reported), then sent 1048640 B to 203.0.113.7:443",
		Episode: graph.Episode{ID: "ep-407", Root: b.proc(0), Start: b.t0, End: b.recs[len(b.recs)-1].Wall,
			Closed: "exit"},
		Lineage: []string{"go", name},
		Facts: []doc.Fact{
			{Text: "pid 5019: read 411 B of " + SecretPath, Outcome: forensics.OutcomeAllowed, Wall: read.Wall, Evidence: []int64{read.ID}},
			{Text: "pid 5019: attempted OPEN of " + SecretPath + ": denied (hook open_by_handle_at)",
				Outcome: forensics.OutcomeDenied, Wall: denied.Wall, Evidence: []int64{denied.ID}},
			{Text: "pid 5019: sent 1048640 B to 203.0.113.7:443", Outcome: forensics.OutcomeAllowed, Wall: send.Wall, Evidence: []int64{send.ID}},
		},
		Reasons: []doc.Reason{{Source: doc.SourceRule, Detector: "secret-then-new-endpoint",
			Text:   name + " (259:1019) never contacted 203.0.113.7:443 before",
			Window: doc.Window{From: b.t0 - 7*24*int64(time.Hour), To: b.t0}, Evidence: []int64{read.ID, send.ID}}},
		Inferences: []doc.Inference{{Text: "Inference: likely credential exfiltration", Unverifiable: "payload content (TLS)",
			Evidence: []int64{read.ID, send.ID}}},
		Graph: *graph.Build(b.recs, nil),
	}
	for i := range b.recs {
		f.Episode.Records = append(f.Episode.Records, b.recs[i].ID)
		f.Timeline = append(f.Timeline, doc.TimelineEntry{Record: b.recs[i]})
	}
	return f
}

type largeBuilder struct {
	t0   int64
	recs []forensics.Record
}

func (b *largeBuilder) proc(i int) forensics.ProcKey {
	return forensics.ProcKey{BootID: "b", PID: uint32(5000 + i), StartTime: uint64(i + 1)} //nolint:gosec // small index
}

func (b *largeBuilder) exe(i int) string {
	if i == 0 {
		return "/usr/lib/go/bin/go"
	}
	return fmt.Sprintf("/tmp/go-build2054290528/b%03d/%s.test", i, []string{"guard", "install", "store", "view"}[i%4])
}

func (b *largeBuilder) add(i int, r forensics.Record) forensics.Record { //nolint:gocritic // test data
	r.ID = int64(len(b.recs) + 1)
	r.Wall = b.t0 + r.ID*int64(time.Millisecond)
	r.Proc, r.ExePath = b.proc(i), b.exe(i)
	r.Exe = forensics.InodeKey{Dev: 259, Ino: uint64(1000 + i)} //nolint:gosec // small index
	r.Comm = path.Base(r.ExePath)
	if r.Outcome == forensics.OutcomeUnknown {
		r.Outcome = forensics.OutcomeAllowed
	}
	b.recs = append(b.recs, r)
	return r
}

// process starts process i (each has up to two children) and has it touch its share of the targets.
func (b *largeBuilder) process(i int) {
	if i > 0 {
		b.add(i, forensics.Record{Kind: forensics.KindLineage, Op: "FORK", Parent: b.proc((i - 1) / 2)})
	}
	b.add(i, forensics.Record{Kind: forensics.KindLineage, Op: "EXEC"})
	b.add(i, forensics.Record{Kind: forensics.KindFile, Op: opRead, Bytes: 832, Path: SharedPath,
		File: forensics.InodeKey{Dev: 259, Ino: 50}})
	for j := range LargeTargets / LargeProcs {
		n := i*LargeTargets/LargeProcs + j
		if j%10 == 9 {
			b.add(i, forensics.Record{Kind: forensics.KindNet, Op: "CONNECT", Endpoint: fmt.Sprintf("198.51.%d.%d:443", n/250, n%250), Proto: 6})
			continue
		}
		file := forensics.Record{Kind: forensics.KindFile, File: forensics.InodeKey{Dev: 259, Ino: uint64(100_000 + n)}, //nolint:gosec // small index
			Path: fmt.Sprintf("/home/alice/go/pkg/mod/golang.org/x/tools@v0.41.0/%sfile_%04d.go", strings.Repeat("internal/", 1+j%6), n)}
		for _, op := range []string{"OPEN", opRead, opRead} {
			file.Op = op
			b.add(i, file)
		}
	}
}
