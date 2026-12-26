package attacks

import (
	"bytes"
	"context"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/integrity"
	"github.com/Virgula0/app-listener/internal/forensics/model"
)

const day = int64(24 * time.Hour)

// tool is a program of the made-up machine: what it reads, where it connects, how much it says there.
type tool struct {
	name, resource string
	files          int
	servers        int // it meets them over time
	send, recv     [2]int64
	perDay         int
	helper         string // a program it runs after its read, now and then
	writes         bool   // updates its own folder
}

var tools = []tool{
	{name: "/usr/bin/ssh", resource: "/home/u/.ssh", files: 3, servers: 12, send: [2]int64{900, 9000}, recv: [2]int64{2000, 90_000}, perDay: 40, writes: true},
	{name: "/usr/bin/git", resource: "/home/u/.config/gh", files: 2, servers: 3, send: [2]int64{300, 60_000}, recv: [2]int64{900, 900_000}, perDay: 60, helper: "/usr/bin/bash"},
	{name: "/usr/bin/node", resource: "/home/u/.claude", files: 25, servers: 6, send: [2]int64{2000, 200_000}, recv: [2]int64{2000, 400_000}, perDay: 120, helper: "/usr/bin/bash", writes: true},
	{name: "/usr/lib/firefox/firefox", resource: "/home/u/.mozilla", files: 50, servers: 300, send: [2]int64{300, 40_000}, recv: [2]int64{2000, 5_000_000}, perDay: 50, writes: true},
	{name: "/usr/bin/gpg", resource: "/home/u/.gnupg", files: 5, perDay: 15, writes: true},
	// The same programs at another job, with servers of its own.
	{name: "/usr/bin/node", resource: "/home/u/.npm", files: 2, servers: 3, send: [2]int64{300, 9000}, recv: [2]int64{2000, 900_000}, perDay: 40},
	{name: "/usr/bin/git", resource: "/home/u/.ssh", files: 3, servers: 4, send: [2]int64{900, 60_000}, recv: [2]int64{900, 900_000}, perDay: 30},
	{name: "/usr/bin/aws", resource: "/home/u/.aws", files: 2, servers: 8, send: [2]int64{600, 6000}, recv: [2]int64{500, 60_000}, perDay: 10},
}

type machine struct {
	rng   *rand.Rand
	recs  []forensics.Record
	infos fixedContext
	pid   uint32
}

type fixedContext map[forensics.InodeKey]features.ExeInfo

func (c fixedContext) Exe(k forensics.InodeKey, _ string) features.ExeInfo { return c[k] }

func exeKey(name string) forensics.InodeKey {
	k := forensics.InodeKey{Dev: 8, Ino: 14695981039346656037}
	for _, b := range []byte(name) {
		k.Ino = (k.Ino ^ uint64(b)) * 1099511628211
	}
	k.Ino >>= 20
	return k
}

func (m *machine) in(r [2]int64) int64 { return r[0] + m.rng.Int64N(r[1]-r[0]+1) }

// session is one run of t from a shell at wall time at.
func (m *machine) session(t *tool, at int64, age float64) {
	m.pid += 2
	shell := forensics.ProcKey{BootID: "b", PID: 1000, StartTime: 1}
	me := forensics.ProcKey{BootID: "b", PID: m.pid, StartTime: uint64(at)}
	exe, bash := exeKey(t.name), exeKey("/usr/bin/bash")
	now, runs := at, map[string]int{}
	add := func(r forensics.Record) {
		now += 1000 + m.rng.Int64N(int64(40*time.Millisecond))
		r.Wall, r.KTime, r.UID, r.Outcome = now, uint64(now), 1000, max(r.Outcome, forensics.OutcomeAllowed)
		if r.Proc.PID == 0 {
			r.Proc = me
		}
		if r.Exe.IsZero() {
			r.Exe = exe
		}
		if r.Bytes > 0 && r.Kind == forensics.KindNet { // the collector merges them
			k := r.Op + r.Endpoint
			if i, ok := runs[k]; ok && now-m.recs[i].Wall < mergeWithin {
				m.recs[i].Bytes += r.Bytes
				m.recs[i].Count = max(m.recs[i].Count, 1) + 1
				return
			}
			runs[k] = len(m.recs)
		}
		m.recs = append(m.recs, r)
	}
	add(forensics.Record{Kind: forensics.KindLineage, Op: "FORK", Parent: shell, Exe: bash})
	add(forensics.Record{Kind: forensics.KindLineage, Op: "EXEC", Parent: shell, ExePath: t.name})
	files := 1 + m.rng.IntN(min(t.files, 6))
	for range files {
		n := m.rng.IntN(t.files)
		add(forensics.Record{Kind: forensics.KindFile, Op: "READ", ExePath: t.name, Resource: t.resource, Hook: "vfs_read",
			File: forensics.InodeKey{Dev: 9, Ino: exeKey(t.resource).Ino + uint64(n)}, Path: fmt.Sprintf("%s/f%d", t.resource, n),
			Bytes: 200 + int64(n*937%7000)})
	}
	if t.helper != "" && m.rng.IntN(3) == 0 {
		kid := forensics.ProcKey{BootID: "b", PID: m.pid + 1, StartTime: uint64(now)}
		add(forensics.Record{Kind: forensics.KindLineage, Op: "FORK", Proc: kid, Parent: me})
		add(forensics.Record{Kind: forensics.KindLineage, Op: "EXEC", Proc: kid, Parent: me, Exe: exeKey(t.helper), ExePath: t.helper})
		add(forensics.Record{Kind: forensics.KindLineage, Op: "EXIT", Proc: kid, Parent: me, Exe: exeKey(t.helper)})
	}
	if t.writes && m.rng.IntN(3) == 0 {
		add(forensics.Record{Kind: forensics.KindFile, Op: "WRITE", ExePath: t.name, Resource: t.resource, Hook: "vfs_write",
			File: forensics.InodeKey{Dev: 9, Ino: exeKey(t.resource).Ino}, Path: t.resource + "/f0", Bytes: m.in([2]int64{50, 4000})})
	}
	if t.servers > 0 {
		of := t
		if m.rng.IntN(30) == 0 { // now and then both jobs in one
			for i := range tools {
				if tools[i].name == t.name {
					of = &tools[i]
				}
			}
		}
		s := m.rng.IntN(1 + int(age*float64(of.servers-1)))
		ep := fmt.Sprintf("10.%d.%d.7:443", exeKey(of.name+of.resource).Ino%200, s)
		add(forensics.Record{Kind: forensics.KindNet, Op: "CONNECT", Endpoint: ep, Proto: 6})
		for range 1 + m.rng.IntN(4) {
			add(forensics.Record{Kind: forensics.KindNet, Op: "SEND", Endpoint: ep, Proto: 6, Bytes: m.in(t.send)})
			add(forensics.Record{Kind: forensics.KindNet, Op: "RECV", Proto: 6, Bytes: m.in(t.recv)})
		}
	}
	add(forensics.Record{Kind: forensics.KindLineage, Op: "EXIT", Parent: shell})
}

// baseline is days of a user's work.
func baseline(days int, seed uint64) *machine { return baselineOf(tools, days, seed) }

func baselineOf(tools []tool, days int, seed uint64) *machine {
	m := &machine{rng: rand.New(rand.NewPCG(seed, 5)), infos: fixedContext{}, pid: 5000}
	for i := range tools {
		m.infos[exeKey(tools[i].name)] = features.ExeInfo{Trust: features.TrustAllowed, PlacedKnown: true, RootPlaced: true}
	}
	m.infos[exeKey("/usr/bin/bash")] = features.ExeInfo{Category: features.CategoryShell, PlacedKnown: true, RootPlaced: true}
	perDay := 0
	for i := range tools {
		perDay += tools[i].perDay
	}
	step := day / int64(perDay)
	for i := range int64(days * perDay) {
		pick := m.rng.IntN(perDay)
		t := &tools[0]
		for k := range tools {
			if pick -= tools[k].perDay; pick < 0 {
				t = &tools[k]
				break
			}
		}
		m.session(t, day+i*step, float64(i)/float64(days*perDay))
	}
	for i := range m.recs {
		m.recs[i].ID = int64(i + 1)
	}
	return m
}

// span is when m's baseline starts to be grafted on and when its newest fifth begins.
func (m *machine) span() (from, split int64) {
	last := m.recs[len(m.recs)-1].Wall
	return day + (last-day)/10, day + (last-day)*4/5
}

// learn streams m's baseline as a training does: its episodes, and the examples made from them.
func (m *machine) learn(t testing.TB, from, to int64, seed uint64) (normal, examples []model.Sample) {
	t.Helper()
	mk := New(from, to, seed, func(s *model.Sample) error { examples = append(examples, *s); return nil })
	st := model.NewStream(hasher(t), m.infos, nil, func(_ model.Ref, s *model.Sample) error {
		normal = append(normal, *s)
		return nil
	})
	st.Observe = mk.Offer
	if err := st.Add(context.Background(), m.recs); err != nil {
		t.Fatal(err)
	}
	if err := st.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	return normal, examples
}

func hasher(t testing.TB) *model.Hasher {
	t.Helper()
	key, err := integrity.Load(bytes.NewReader(bytes.Repeat([]byte{7}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return model.NewHasher(key)
}
