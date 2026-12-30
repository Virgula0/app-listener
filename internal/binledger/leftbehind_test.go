package binledger

import (
	"path/filepath"
	"reflect"
	"testing"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

func TestLeftBehindReplacesOnlyNamedPaths(t *testing.T) {
	l, err := Open(filepath.Join(t.TempDir(), "binaries.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	big := ebpf.InodeGen{Ino: 1<<63 | 7, Gen: 1<<31 | 5} // high bits: sqlite integers are signed
	for _, save := range []map[string][]ebpf.InodeGen{
		{"/a": {big, {Ino: 2, Gen: 1}}, "/b": {{Ino: 3, Gen: 1}}},
		{"/a": {big}},
		{"/c": nil},
	} {
		if err := l.SaveLeftBehind(save); err != nil {
			t.Fatal(err)
		}
	}
	got, err := l.LeftBehind()
	want := map[string][]ebpf.InodeGen{"/a": {big}, "/b": {{Ino: 3, Gen: 1}}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, %v; want %v", got, err, want)
	}
}
