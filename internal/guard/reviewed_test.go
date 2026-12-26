package guard

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

func TestCapReviewed(t *testing.T) {
	dir := t.TempDir()
	file, link, other := filepath.Join(dir, "git"), filepath.Join(dir, "alias"), filepath.Join(dir, "other")
	for _, p := range []string{file, other} {
		if err := os.WriteFile(p, []byte("\x7fELF"+p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	read, write, del, stat, open := ebpf.EventRead, ebpf.EventWrite, ebpf.EventDelete, ebpf.EventStat, ebpf.EventOpen
	type events = []ebpf.EventType
	mark := func(p string, e ...ebpf.EventType) daemonconfig.ReviewedLine {
		return daemonconfig.ReviewedLine{Path: p, Events: e}
	}
	for name, tt := range map[string]struct {
		reviewed []daemonconfig.ReviewedLine
		path     string
		events   events
		want     events
		out      bool
	}{
		"no review":              {path: file, events: events{read}, want: events{read}},
		"another program":        {reviewed: []daemonconfig.ReviewedLine{mark(file)}, path: other},
		"removed":                {reviewed: []daemonconfig.ReviewedLine{mark(file)}, path: file, out: true},
		"removed, another name":  {reviewed: []daemonconfig.ReviewedLine{mark(file)}, path: link, out: true},
		"limited, all events":    {reviewed: []daemonconfig.ReviewedLine{mark(file, read)}, path: file, want: events{read}},
		"limited, fewer events":  {reviewed: []daemonconfig.ReviewedLine{mark(file, read, del)}, path: file, events: events{del, write}, want: events{open, del, stat}},
		"nothing in common":      {reviewed: []daemonconfig.ReviewedLine{mark(file, stat)}, path: file, events: events{del}, out: true},
		"two reviews, tightest":  {reviewed: []daemonconfig.ReviewedLine{mark(file, read, write), mark(link, read)}, path: file, want: events{read}},
		"gone file, by its name": {reviewed: []daemonconfig.ReviewedLine{mark(dir + "/gone")}, path: dir + "/gone", out: true},
	} {
		got, ok := CapReviewed(tt.reviewed, tt.path, tt.events)
		slices.Sort(got)
		slices.Sort(tt.want)
		if ok == tt.out || ok && !slices.Equal(got, tt.want) {
			t.Errorf("%s: %v, %v; want %v, out %v", name, got, ok, tt.want, tt.out)
		}
	}
}
