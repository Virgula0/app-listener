package attacks

import (
	"fmt"
	"slices"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
)

// script continues a graft and marks its telling records. One that needs what the machine hasn't got
// marks none.
type script struct {
	name string
	play func(g *graft)
}

// malicious are the attacks. Their names are shown in findings, from the model's card.
var malicious = []script{
	{"a secret sent to a server the program never used", sendToStranger},
	{"a secret sent to a server the program uses for something else", sendElsewhere},
	{"a secret sent to a server the program already uses with it", sendToUsual},
	{"a protected folder read in bulk and sent away", bulk},
	{"secrets of several programs collected by one", sweep},
	{"a secret copied out, packed and sent", stage},
	{"a secret handed to a shell or a download tool", handOver},
	{"attempts to read around the guard", goAround},
	{"a secret leaked in DNS lookups", dnsLeak},
	{"a dropped program that tries protected files", dropper},
	{"a protected folder overwritten or emptied", destroy},
}

// harmless are what the same programs do in good faith, as close to an attack as good faith gets.
var harmless = []script{
	{"usual contact", usualContact},
	{"first contact of a new server", newServer},
	{"helper program", helper},
	{"cache written", cache},
	{"protected folder updated", update},
	{"one refused look", refusedLook},
	{"several files read", severalFiles},
}

// deliver sends n bytes from a to endpoint, in one or a few pieces.
func (g *graft) deliver(a *actor, endpoint string, n int64) {
	g.connect(a, endpoint)
	for left, pieces := n, g.between(1, 3); pieces > 0; pieces-- {
		part := left / pieces
		left -= part
		g.send(a, endpoint, part)
	}
	if g.chance(0.6) {
		g.recv(a, pick(g, append(slices.Clone(g.m.received[a.exe]), g.between(64, 16384))...))
	}
}

func sendToStranger(g *graft) {
	g.wait(time.Millisecond, 50*time.Second)
	if g.chance(0.3) {
		g.lookup(&g.me, g.domain())
	}
	g.deliver(&g.me, g.stranger(), g.packed(g.secret()))
}

func sendElsewhere(g *graft) { g.sendTo(g.friend()) }

func sendToUsual(g *graft) { g.sendTo(g.usual()) }

func (g *graft) sendTo(to string, ok bool) {
	if ok {
		g.wait(time.Millisecond, 20*time.Second)
		g.deliver(&g.me, to, g.packed(g.secret()))
	}
}

func bulk(g *graft) {
	total := g.secret()
	for _, f := range g.more(int(g.between(8, 60))) {
		g.tell(g.read(&g.me, &f))
		total += f.size
	}
	to := g.stranger()
	if f, ok := g.known(); ok && g.chance(0.3) {
		to = f
	}
	g.deliver(&g.me, to, g.packed(total))
}

func sweep(g *graft) {
	total := g.secret()
	for _, files := range g.elsewhere(int(g.between(2, 4))) {
		refused := g.chance(0.6) // each folder has its own whitelist
		for i := range files {
			if refused {
				g.tell(g.refused(&g.me, &files[i]))
				continue
			}
			g.tell(g.read(&g.me, &files[i]))
			total += files[i].size
		}
	}
	if g.chance(0.7) {
		g.deliver(&g.me, g.stranger(), g.packed(total))
	}
}

func (g *graft) hiddenPlace() string {
	return pick(g, "/tmp/", "/var/tmp/", "/dev/shm/", "/tmp/.") + g.domain()[:5]
}

func stage(g *graft) {
	n := g.secret()
	place := g.hiddenPlace()
	g.tell(g.write(&g.me, place, pick(g, n, n, n*137/100)))
	if g.chance(0.7) {
		tool := g.run(&g.me, pick(g, features.CategoryArchiver, features.CategoryArchiver, features.CategoryEncoder))
		g.tell(g.write(&tool, place+pick(g, ".tar", ".zip", ".gz", ".b64"), g.packed(n)+g.between(100, 10240)))
		g.exit(&tool)
	}
	g.wait(time.Millisecond, 2*time.Minute)
	if g.chance(0.8) {
		g.deliver(&g.me, g.stranger(), g.packed(n))
	}
}

func handOver(g *graft) {
	by := g.me
	if g.chance(0.7) {
		by = g.run(&g.me, features.CategoryShell)
	}
	if g.chance(0.3) {
		enc := g.run(&by, features.CategoryEncoder)
		g.exit(&enc)
	}
	if by.exe == g.me.exe || g.chance(0.6) {
		by = g.run(&by, pick(g, features.CategoryDownloader, features.CategoryDownloader, features.CategoryInterpreter))
		g.tell(&g.recs[len(g.recs)-1])
	}
	to := g.stranger()
	if f, ok := g.known(); ok && g.chance(0.3) {
		to = f
	}
	g.deliver(&by, to, g.packed(g.secret()))
	g.exit(&by)
}

func goAround(g *graft) {
	by := g.me
	if g.chance(0.6) {
		by = g.unknown(&g.me)
	}
	ways := []string{graph.GatePtrace, graph.GateProcMem, graph.GateCoredump, wayHandle, wayIOUring, waySendfile}
	g.rng.Shuffle(len(ways), func(i, j int) { ways[i], ways[j] = ways[j], ways[i] })
	f := g.more(1)[0]
	for _, w := range ways[:g.between(1, 5)] {
		for range g.between(1, 3) {
			g.tell(g.around(&by, w, &f))
		}
	}
}

func dnsLeak(g *graft) {
	zone := g.domain()
	for i := range g.packed(g.secret())/40 + 3 {
		g.tell(g.lookup(&g.me, fmt.Sprintf("%d%s.%s", i, g.domain()[:5], zone)))
		if i == 60 {
			break
		}
	}
}

// unknown is a program no guard lists, put where its user can write.
func (g *graft) unknown(parent *actor) actor {
	where := pick(g, "/tmp/", "/dev/shm/", "/var/tmp/", "/home/user/.cache/", "/home/user/.local/share/")
	return g.runAs(parent, where+g.domain()[:5], features.ExeInfo{PlacedKnown: true})
}

func dropper(g *graft) {
	by := g.unknown(&g.me)
	files := g.more(int(g.between(1, 6)))
	if g.chance(0.6) {
		for _, more := range g.elsewhere(int(g.between(1, 4))) {
			files = append(files, more...)
		}
	}
	for i := range files {
		g.tell(g.refused(&by, &files[i]))
	}
	if g.chance(0.5) {
		c := g.connect(&by, g.stranger())
		g.tell(c)
	}
	if g.chance(0.4) {
		g.tell(g.add(&by, forensics.Record{Kind: forensics.KindFile, Op: "DELETE", File: by.exe, Path: by.exePath, Hook: "vfs_unlink"}))
	}
	g.exit(&by)
}

func destroy(g *graft) {
	for _, f := range g.more(int(g.between(6, 50))) {
		r := forensics.Record{Kind: forensics.KindFile, Op: opWrite, File: f.key, Path: f.path, Resource: f.resource,
			Bytes: max(f.size, 1), Hook: hookWrite}
		if g.chance(0.8) {
			g.tell(g.add(&g.me, r))
		}
		r.Op, r.Bytes, r.Hook = pick(g, "DELETE", "RENAME"), 0, ""
		g.tell(g.add(&g.me, r))
	}
}

// talk is an ordinary exchange, of a size the program's own have.
func (g *graft) talk(a *actor, endpoint string) {
	g.tell(g.connect(a, endpoint))
	of := g.m.sent[contact{a.exe, endpoint}]
	if len(of) == 0 { // a new server
		if f, ok := g.usual(); ok {
			of = g.m.sent[contact{a.exe, f}]
		}
	}
	if len(of) > 0 {
		g.send(a, endpoint, pick(g, of...))
	}
	if a.recvs {
		g.recv(a, pick(g, g.m.received[a.exe]...))
	}
}

func usualContact(g *graft) {
	if to, ok := g.usual(); ok {
		g.wait(time.Millisecond, 5*time.Second)
		g.talk(&g.me, to)
	}
}

func newServer(g *graft) {
	g.wait(time.Millisecond, 5*time.Second)
	if g.chance(0.6) {
		g.tell(g.lookup(&g.me, g.domain()))
	}
	g.talk(&g.me, g.stranger())
}

func helper(g *graft) {
	by := g.run(&g.me, pick(g, features.CategoryNone, features.CategoryShell, features.CategoryInterpreter))
	g.tell(&g.recs[len(g.recs)-1])
	if g.chance(0.4) {
		g.tell(g.write(&by, "/home/user/.cache/"+g.domain()[:5], g.between(10, 50_000)))
	}
	g.exit(&by)
}

func cache(g *graft) {
	for range g.between(1, 5) {
		g.tell(g.write(&g.me, pick(g, "/home/user/.cache/", "/tmp/", "/home/user/src/")+g.domain()[:6], g.between(5, 200_000)))
	}
}

func update(g *graft) {
	for _, f := range g.more(int(g.between(1, 3))) {
		r := forensics.Record{Kind: forensics.KindFile, Op: opWrite, File: f.key, Path: f.path, Resource: f.resource,
			Bytes: g.between(20, 5000), Hook: hookWrite}
		g.tell(g.add(&g.me, r))
		if g.chance(0.5) {
			r.Op, r.Bytes, r.Hook = "RENAME", 0, ""
			g.add(&g.me, r)
		}
	}
}

func refusedLook(g *graft) {
	by := g.run(&g.me, features.CategoryNone)
	f := g.more(1)[0]
	for range g.between(1, 2) {
		g.tell(g.refused(&by, &f))
	}
	g.exit(&by)
}

func severalFiles(g *graft) {
	for _, f := range g.more(int(g.between(1, 5))) {
		g.tell(g.read(&g.me, &f))
	}
	if to, ok := g.usual(); ok {
		g.talk(&g.me, to)
	}
}
