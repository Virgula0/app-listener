package model

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"slices"
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/forensics/integrity"
)

func testKey(t *testing.T, fill byte) *integrity.Key {
	t.Helper()
	k, err := integrity.Load(bytes.NewReader(bytes.Repeat([]byte{fill}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func goodContainer() *Container {
	return &Container{
		Header: Header{Schema: features.SchemaVersion, SchemaHash: features.SchemaHash(),
			SampleVersion: SampleVersion, Card: []byte(`{"name":"m1"}`)},
		Sections: []Section{
			{Kind: KindAE, Name: "l1.w", DType: F32, Shape: []int{2, 3}, F32: []float32{1, 2, 3, 4, 5, 6}},
			{Kind: KindRarity, Name: "keys", DType: U64, Shape: []int{2}, U64: []uint64{7, 9}},
			{Kind: KindIForest, Name: "feature", DType: I32, Shape: []int{1}, I32: []int32{-1}},
			{Kind: KindFusion, Name: "threshold", DType: F64, Shape: []int{1}, F64: []float64{0.99}},
		},
	}
}

func encode(t *testing.T, c *Container) []byte {
	t.Helper()
	b, err := Encode(c)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestModelFile_RoundTrip(t *testing.T) {
	want := goodContainer()
	got, err := Decode(encode(t, want))
	if err != nil {
		t.Fatal(err)
	}
	if got.Header.Schema != want.Header.Schema || got.Header.SchemaHash != want.Header.SchemaHash ||
		got.Header.SampleVersion != SampleVersion || !bytes.Equal(got.Header.Card, want.Header.Card) {
		t.Fatalf("header = %+v, want %+v", got.Header, want.Header)
	}
	if len(got.Sections) != len(want.Sections) {
		t.Fatalf("%d sections, want %d", len(got.Sections), len(want.Sections))
	}
	for i := range want.Sections {
		g, w := &got.Sections[i], &want.Sections[i]
		if g.Kind != w.Kind || g.Name != w.Name || g.DType != w.DType || !slices.Equal(g.Shape, w.Shape) ||
			!slices.Equal(g.F32, w.F32) || !slices.Equal(g.F64, w.F64) || !slices.Equal(g.I32, w.I32) ||
			!slices.Equal(g.U64, w.U64) {
			t.Errorf("section %d = %+v, want %+v", i, *g, *w)
		}
	}
}

// oversized is a well-formed header plus one F32 section whose shape claims dims elements but
// carries only data floats.
func oversized(dims []uint32, data int) []byte {
	var b bytes.Buffer
	w := func(v any) { _ = binary.Write(&b, binary.LittleEndian, v) }
	b.Write(magic[:])
	w(uint16(containerVersion))
	w(uint32(features.SchemaVersion))
	w(uint16(SampleVersion))
	h := features.SchemaHash()
	w(uint8(len(h)))
	b.WriteString(h)
	w(uint32(0))
	w(uint16(1))
	w(uint8(KindAE))
	w(uint8(F32))
	w(uint8(1))
	b.WriteString("w")
	w(uint8(len(dims)))
	for _, d := range dims {
		w(d)
	}
	w(make([]float32, data))
	return b.Bytes()
}

func TestModelFile_RejectsOversizedTensor(t *testing.T) {
	cases := map[string][]byte{
		// 4G elements claimed, 4 bytes present: must refuse before allocating.
		"claims more than it holds": oversized([]uint32{65536, 65536}, 1),
		"product overflows":         oversized([]uint32{1 << 31, 1 << 31, 1 << 31, 1 << 31}, 1),
		"rank above max":            oversized([]uint32{1, 1, 1, 1, 1}, 1),
		"zero dimension":            oversized([]uint32{0}, 0),
		"trailing bytes":            append(oversized([]uint32{1}, 1), 0),
		"truncated":                 oversized([]uint32{4}, 3),
	}
	for name, blob := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Decode(blob); !errors.Is(err, ErrBounds) {
				t.Fatalf("Decode = %v, want ErrBounds", err)
			}
		})
	}
	if _, err := Decode(oversized([]uint32{2, 2}, 4)); err != nil {
		t.Fatalf("well-formed control: %v", err)
	}
}

func TestModelFile_RejectsNonFinite(t *testing.T) {
	c := goodContainer()
	c.Sections[3].F64[0] = math.NaN()
	if _, err := Decode(encode(t, c)); !errors.Is(err, ErrBounds) {
		t.Fatalf("Decode = %v, want ErrBounds for a NaN threshold", err)
	}
}

func TestModelLoad_RefusesBadHMAC(t *testing.T) {
	key := testKey(t, 1)
	blob := encode(t, goodContainer())
	mac := Seal(key, blob)
	if _, err := Open(key, blob, mac); err != nil {
		t.Fatalf("control: %v", err)
	}
	tampered := slices.Clone(blob)
	tampered[len(tampered)-1] ^= 1
	if _, err := Open(key, tampered, mac); !errors.Is(err, ErrMAC) {
		t.Errorf("tampered blob: %v, want ErrMAC", err)
	}
	if _, err := Open(testKey(t, 2), blob, mac); !errors.Is(err, ErrMAC) {
		t.Errorf("other key: %v, want ErrMAC", err)
	}
	if _, err := Open(key, blob, nil); !errors.Is(err, ErrMAC) {
		t.Errorf("no mac: %v, want ErrMAC", err)
	}
	// A segment MAC over the same bytes is not a model MAC.
	if _, err := Open(key, blob, key.MAC(blob)); !errors.Is(err, ErrMAC) {
		t.Errorf("undomained mac: %v, want ErrMAC", err)
	}
}

func TestModelLoad_RefusesSchemaMismatch(t *testing.T) {
	key := testKey(t, 1)
	for name, mutate := range map[string]func(h *Header){
		"schema version": func(h *Header) { h.Schema++ },
		"schema hash":    func(h *Header) { h.SchemaHash = "0000" },
		"sample version": func(h *Header) { h.SampleVersion++ },
	} {
		t.Run(name, func(t *testing.T) {
			c := goodContainer()
			mutate(&c.Header)
			blob := encode(t, c)
			if _, err := Open(key, blob, Seal(key, blob)); !errors.Is(err, ErrSchema) {
				t.Fatalf("Open = %v, want ErrSchema", err)
			}
		})
	}
}

func TestModelFile_RejectsUnknownKind(t *testing.T) {
	c := goodContainer()
	c.Sections[0].Kind = 99
	if _, err := Decode(encode(t, c)); !errors.Is(err, ErrBounds) {
		t.Fatalf("Decode = %v, want ErrBounds", err)
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(encodeF(goodContainer()))
	f.Add(oversized([]uint32{65536, 65536}, 1))
	f.Add([]byte("ALFMODEL"))
	f.Fuzz(func(t *testing.T, blob []byte) {
		c, err := Decode(blob)
		if err != nil {
			return
		}
		// Whatever decodes re-encodes to the same bytes: no field is silently dropped.
		again, err := Encode(c)
		if err != nil || !bytes.Equal(again, blob) {
			t.Fatalf("re-encode: %v, equal=%v", err, bytes.Equal(again, blob))
		}
	})
}

func encodeF(c *Container) []byte {
	b, err := Encode(c)
	if err != nil {
		panic(err)
	}
	return b
}
