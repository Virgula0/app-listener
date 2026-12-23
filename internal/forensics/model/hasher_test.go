package model

import (
	"encoding/binary"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics/episode"
	"github.com/Virgula0/app-listener/internal/forensics/graph"
)

func TestHasher_IDsDependOnTheKey(t *testing.T) {
	a, again, b := NewHasher(testKey(t, 1)), NewHasher(testKey(t, 1)), NewHasher(testKey(t, 2))
	const tag = "dns:github.com"
	if a.ID(tag) != again.ID(tag) {
		t.Error("the same key gave two ids: a stored model would never match")
	}
	if a.ID(tag) == b.ID(tag) {
		t.Error("two installs share an id: collisions can be searched offline")
	}
	if a.ID(tag) == a.ID("dns:github.com.") {
		t.Error("two tags share an id")
	}
}

// The trainer's jail gets the hash key: it must not be the key that seals models and segments.
func TestHasher_KeyIsNotTheSealKey(t *testing.T) {
	k := testKey(t, 1)
	const tag = "exe:1:100"
	if NewHasher(k).ID(tag) == binary.BigEndian.Uint64(k.MAC([]byte(tag))) {
		t.Fatal("ids are MACs under the seal key")
	}
}

func TestSample_IDsAreKeyed(t *testing.T) {
	var f fixture
	f.tree(10*sec, 100, "1.2.3.4:443")
	ids := func(fill byte) map[uint64]string {
		b := NewBuilder(graph.ResolveProcs(f.recs), nil, nil)
		eps := episode.Build(f.recs, episode.Options{})
		s := b.Sample(&eps[0], NewHasher(testKey(t, fill)))
		if len(s.Names) == 0 {
			t.Fatal("no named sample")
		}
		return s.Names
	}
	other := ids(2)
	for id, name := range ids(1) {
		if _, ok := other[id]; ok {
			t.Errorf("%s has the same id under both keys", name)
		}
	}
}
