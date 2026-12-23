package explain

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/doc"
	"github.com/Virgula0/app-listener/internal/forensics/episode"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
	"github.com/Virgula0/app-listener/internal/forensics/rules"
)

const (
	knownEndpoint    = "9.9.9.9:443"
	attackerEndpoint = "5.6.7.8:443"
)

var curl = forensics.ProcKey{BootID: "b1", PID: 12, StartTime: 300}

func at(id int64, kind forensics.Kind, op string, ms int64, p forensics.ProcKey) forensics.Record {
	return forensics.Record{ID: id, Kind: kind, Op: op, Wall: t0 + ms*int64(time.Millisecond),
		KTime: uint64(1_000_000_000 + ms*int64(time.Millisecond)), Proc: p, Exe: nodeExe,
		ExePath: "/usr/bin/node", Outcome: forensics.OutcomeAllowed}
}

// treeWithRead: npm execs, forks node, node execs and reads the key (record 4).
func treeWithRead() []forensics.Record {
	execNpm := at(1, forensics.KindLineage, "EXEC", 0, npm)
	execNpm.Exe, execNpm.ExePath = forensics.InodeKey{Dev: 259, Ino: 9}, "/usr/bin/npm"
	fork := at(2, forensics.KindLineage, "FORK", 10, node)
	fork.Parent = npm
	read := at(4, forensics.KindGuard, "READ", 120, node)
	read.File, read.Path, read.Resource, read.Bytes = forensics.InodeKey{Dev: 259, Ino: 77}, keyPath, "ssh", 411
	return []forensics.Record{execNpm, fork, at(3, forensics.KindLineage, "EXEC", 20, node), read}
}

func contact(id int64, op string, ms int64, p forensics.ProcKey, endpoint string) forensics.Record {
	r := at(id, forensics.KindNet, op, ms, p)
	r.Endpoint, r.Proto, r.Bytes = endpoint, 6, 4100
	return r
}

// knownHistory: node contacted knownEndpoint a day before the window's end.
func knownHistory() rules.History {
	past := contact(100, "SEND", 0, node, knownEndpoint)
	past.Wall = t0 - day
	return rules.NewHistory([]forensics.Record{past}, doc.Window{From: t0 - 41*day, To: t0})
}

type episodeHit struct {
	hit rules.Hit
	f   doc.Finding
}

// hitsThroughBuild runs the real pipeline: episode.Build, then rules.Evaluate and explain.Build
// per episode.
func hitsThroughBuild(recs []forensics.Record, history rules.History, eo episode.Options, detector string) []episodeHit {
	var out []episodeHit
	for _, ep := range episode.Build(recs, eo) {
		hits := rules.Evaluate(&ep, recs, rules.Options{History: history})
		for _, h := range hits {
			if h.Detector == detector {
				out = append(out, episodeHit{hit: h, f: Build(&ep, recs, hits, Options{FindingID: 1, Dataset: "ds1"})})
			}
		}
	}
	return out
}

func requireHit(t *testing.T, got []episodeHit, evidence ...int64) doc.Finding {
	t.Helper()
	for _, g := range got {
		if slices.Equal(g.hit.Evidence, evidence) {
			return g.f
		}
	}
	t.Fatalf("hits %+v: want one with evidence %v", got, evidence)
	return doc.Finding{}
}

func TestEpisodeRules_SecretReadThenKnownThenNewEndpoint(t *testing.T) {
	for _, first := range []forensics.Record{
		contact(5, "SEND", 200, node, knownEndpoint),
		func() forensics.Record {
			r := contact(5, "DNS", 200, node, "127.0.0.53:53")
			r.Domain = "attacker.example"
			return r
		}(),
	} {
		t.Run(first.Op, func(t *testing.T) {
			recs := append(treeWithRead(), first, contact(6, "CONNECT", 400, node, attackerEndpoint))
			f := requireHit(t, hitsThroughBuild(recs, knownHistory(), episode.Options{}, rules.DetectorSecretThenNewEndpoint), 4, 6)
			fact := factCiting(f, 4, 6)
			if fact == nil || !slices.Contains(f.Episode.Records, 4) {
				t.Fatalf("finding %+v: want a fact citing the read and the contact, read in the episode", f)
			}
			if want := "280ms after the read of " + keyPath; !strings.Contains(fact.Text, want) {
				t.Fatalf("fact %q: want the exact interval %q", fact.Text, want)
			}
		})
	}
}

// The implicit case: node's exec predates the records, so curl's exec roots a tree of its own.
func TestEpisodeRules_SecretReadThenExecCurlConnects(t *testing.T) {
	for name, tree := range map[string][]forensics.Record{
		"exec-rooted": treeWithRead(),
		"implicit":    treeWithRead()[3:],
	} {
		t.Run(name, func(t *testing.T) {
			curlExe := forensics.InodeKey{Dev: 259, Ino: 4242}
			fork := at(5, forensics.KindLineage, "FORK", 150, curl)
			fork.Parent = node
			exec := at(6, forensics.KindLineage, "EXEC", 160, curl)
			exec.Exe, exec.ExePath = curlExe, "/usr/bin/curl"
			conn := contact(7, "CONNECT", 300, curl, attackerEndpoint)
			conn.Exe, conn.ExePath = curlExe, "/usr/bin/curl"
			recs := append(slices.Clone(tree), fork, exec, conn)
			f := requireHit(t, hitsThroughBuild(recs, history(), episode.Options{}, rules.DetectorSecretThenNewEndpoint), 4, 7)
			if factCiting(f, 4, 7) == nil {
				t.Fatalf("facts %+v: want one citing the read and curl's connect", f.Facts)
			}
		})
	}
}

func TestEpisodeRules_SecretReadCarriesAcrossWindowClose(t *testing.T) {
	recs := append(treeWithRead(), contact(5, "CONNECT", 400, node, attackerEndpoint))
	got := hitsThroughBuild(recs, history(), episode.Options{MaxWindow: 300 * time.Millisecond},
		rules.DetectorSecretThenNewEndpoint)
	requireHit(t, got, 4, 5)
}

func TestEpisodeRules_SelfDeleteAndStagingAfterTriggerClose(t *testing.T) {
	del := at(6, forensics.KindFile, "DELETE", 300, node)
	del.File, del.Path = nodeExe, "/usr/bin/node"
	stage := at(7, forensics.KindFile, "WRITE", 310, node)
	stage.File, stage.Path, stage.Bytes = forensics.InodeKey{Dev: 259, Ino: 555}, "/tmp/.x", 548
	recs := append(treeWithRead(), contact(5, "SEND", 200, node, knownEndpoint), del, stage)
	requireHit(t, hitsThroughBuild(recs, knownHistory(), episode.Options{}, rules.DetectorSelfDelete), 4, 6)
	requireHit(t, hitsThroughBuild(recs, knownHistory(), episode.Options{}, rules.DetectorStagingWrite), 4, 7)
}

// The title and the reason never credit the acting program with another one's read.
func TestExplain_AnotherProgramsReadIsNamed(t *testing.T) {
	b64 := forensics.InodeKey{Dev: 259, Ino: 4242}
	write := at(6, forensics.KindFile, "WRITE", 300, curl)
	write.Exe, write.ExePath, write.Bytes = b64, "/usr/bin/base64", 548
	write.File, write.Path = forensics.InodeKey{Dev: 259, Ino: 555}, "/tmp/.x"
	recs := append(treeWithRead(), write)
	ep := graph.Episode{ID: "ep", Root: node}
	for i := range recs {
		ep.Records = append(ep.Records, recs[i].ID)
	}
	f := Build(&ep, recs, rules.Evaluate(&ep, recs, rules.Options{}), Options{})
	if want := "base64: wrote 548 B to /tmp/.x, after node read 411 B of " + keyPath; f.Title != want {
		t.Errorf("title %q, want %q", f.Title, want)
	}
	if want := "wrote 548 B to /tmp/.x outside the protected resources after another process read 411 B of secrets"; len(f.Reasons) != 1 ||
		f.Reasons[0].Text != want {
		t.Errorf("reasons %+v, want %q", f.Reasons, want)
	}
}
