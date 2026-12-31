package guard

import (
	"encoding/binary"
	"slices"
	"testing"
)

func TestParseProcs(t *testing.T) {
	b := make([]byte, 2*procRecSize)
	binary.LittleEndian.PutUint32(b[0:], 7)
	binary.LittleEndian.PutUint32(b[4:], 101364)
	binary.LittleEndian.PutUint64(b[8:], 1<<40)
	binary.LittleEndian.PutUint32(b[16:], 1)
	binary.LittleEndian.PutUint32(b[20:], 4200)
	got, err := parseProcs(b)
	if err != nil {
		t.Fatal(err)
	}
	want := []ProcRec{{NSPid: 7, Tgid: 101364, Start: 1 << 40}, {NSPid: 1, Tgid: 4200}}
	if !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if _, err := parseProcs(b[:20]); err == nil {
		t.Fatal("a torn record must fail")
	}
}
