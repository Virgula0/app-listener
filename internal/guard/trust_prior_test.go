package guard

import (
	"errors"
	"maps"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"
)

// fakeProc is one look at /proc per element, two per round; the last one repeats.
type fakeProc struct {
	looks []procLook
	n     int
	count int
}

type procLook struct {
	pids  []uint32 // alive, running the app
	forks int      // during the look
}

func (f *fakeProc) forks() (string, error) { return strconv.Itoa(f.count), nil }

func (f *fakeProc) exes(known map[uint32]GuardInodeKey) (map[uint32]GuardInodeKey, error) {
	p := f.looks[min(f.n, len(f.looks)-1)]
	f.n++
	f.count += p.forks
	out := map[uint32]GuardInodeKey{98: noExe, 99: {Dev: 1, Ino: 2}}
	for _, pid := range p.pids {
		out[pid] = GuardInodeKey{Dev: 1, Ino: 1}
	}
	maps.DeleteFunc(out, func(pid uint32, _ GuardInodeKey) bool { _, ok := known[pid]; return ok })
	return out, nil
}

func TestRefuseRunning(t *testing.T) {
	exes := map[GuardInodeKey]string{{Dev: 1, Ino: 1}: "/app"}
	for name, c := range map[string]struct {
		looks []procLook
		want  []uint32
		fails bool
	}{
		"none running":                 {[]procLook{{}}, nil, false},
		"one running":                  {[]procLook{{pids: []uint32{7}}}, []uint32{7}, false},
		"busy, but quiet for one look": {[]procLook{{nil, 9}, {}}, nil, false},
		"forked before the mark":       {[]procLook{{[]uint32{7}, 1}, {[]uint32{7, 8}, 0}}, []uint32{7, 8}, false},
		"parent gone meanwhile":        {[]procLook{{nil, 1}, {[]uint32{9}, 0}}, []uint32{9}, false},
		"missed by the second look": {[]procLook{{}, {nil, 1}, {nil, 1}, {nil, 1}, {[]uint32{9}, 0}, {[]uint32{9}, 0}},
			[]uint32{9}, false},
		"never quiet": {[]procLook{{nil, 1}}, nil, true},
	} {
		t.Run(name, func(t *testing.T) {
			got := map[uint32]int{}
			err := refuseRunning(&fakeProc{looks: c.looks}, exes, 200*time.Millisecond,
				func(pid uint32, _ string) error { got[pid]++; return nil })
			if (err != nil) != c.fails {
				t.Fatalf("err = %v", err)
			}
			if pids := slices.Sorted(maps.Keys(got)); !slices.Equal(pids, c.want) {
				t.Errorf("refused %v, want %v", pids, c.want)
			}
		})
	}
	bad := errors.New("no")
	if err := refuseRunning(&fakeProc{looks: []procLook{{pids: []uint32{7}}}}, exes, time.Second,
		func(uint32, string) error { return bad }); !errors.Is(err, bad) {
		t.Errorf("a process that could not be marked: %v", err)
	}
	found, err := refuseNew(map[uint32]GuardInodeKey{5: unreadableExe, 6: noExe}, exes, map[uint32]bool{},
		func(pid uint32, _ string) error {
			if pid != 5 {
				t.Errorf("refused %d", pid)
			}
			return nil
		})
	if !found || err != nil {
		t.Errorf("a process whose exe can't be read must be refused: %v, %v", found, err)
	}
}

func TestHostProc(t *testing.T) {
	if n, err := (hostProc{}).forks(); err != nil || n == "" {
		t.Errorf("forks %q, %v", n, err)
	}
	all, err := hostProc{}.exes(nil)
	if err != nil {
		t.Fatal(err)
	}
	self := uint32(os.Getpid())
	if k, ok := all[self]; !ok || k == noExe || k == unreadableExe {
		t.Errorf("own exe: %+v, %v", k, ok)
	}
	if late, err := (hostProc{}).exes(all); err != nil || late[self] != (GuardInodeKey{}) {
		t.Errorf("looked again at a known process: %v, %v", late[self], err)
	}
}
