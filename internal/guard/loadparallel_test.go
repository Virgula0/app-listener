package guard

import (
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"testing"
	"time"

	cilium "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/require"
)

type fakeProg struct{ closed atomic.Int32 }

func (p *fakeProg) Close() error { p.closed.Add(1); return nil }

func loadNames(n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("p%d", i)
	}
	return names
}

func TestLoadAll_EveryNameOnce(t *testing.T) {
	var loads, workers atomic.Int32
	out, err := loadAll(loadNames(50), 4, func() func(string) (*fakeProg, error) {
		workers.Add(1)
		return func(string) (*fakeProg, error) { loads.Add(1); return &fakeProg{}, nil }
	})
	require.NoError(t, err)
	require.Len(t, out, 50)
	require.EqualValues(t, 50, loads.Load())
	require.EqualValues(t, 4, workers.Load())
	for name, p := range out {
		require.Zerof(t, p.closed.Load(), "%s was closed", name)
	}
}

// Whichever load fails: none is left open, no worker is still loading, the error is the load's.
func TestLoadAll_FailureClosesEverything(t *testing.T) {
	boom := errors.New("rejected")
	for failAt := range 20 {
		var running atomic.Int32
		loaded := make(chan *fakeProg, 20)
		out, err := loadAll(loadNames(20), 4, func() func(string) (*fakeProg, error) {
			return func(name string) (*fakeProg, error) {
				running.Add(1)
				defer running.Add(-1)
				if name == fmt.Sprintf("p%d", failAt) {
					return nil, boom
				}
				time.Sleep(time.Millisecond) // still loading when the failure is noted
				p := &fakeProg{}
				loaded <- p
				return p, nil
			}
		})
		require.ErrorIs(t, err, boom)
		require.Nil(t, out)
		require.Zero(t, running.Load(), "a worker outlived the call")
		close(loaded)
		for p := range loaded {
			require.EqualValues(t, 1, p.closed.Load())
		}
	}
}

func loadSpecs(t *testing.T) map[string]*cilium.CollectionSpec {
	guard, _, err := guardSpec()
	require.NoError(t, err)
	trust, _, err := trustSpec()
	require.NoError(t, err)
	return map[string]*cilium.CollectionSpec{"guard": guard, "trust": trust}
}

// loadParallel creates the maps without the programs: one naming a program or a map can't be filled there.
func TestLoadParallelSpecs(t *testing.T) {
	for obj, spec := range loadSpecs(t) {
		for name, m := range spec.Maps {
			switch m.Type {
			case cilium.ProgramArray, cilium.ArrayOfMaps, cilium.HashOfMaps, cilium.StructOpsMap:
				t.Errorf("%s: map %s is a %s: loadParallel can't fill it", obj, name, m.Type)
			}
		}
	}
}

type progFacts struct {
	Type  cilium.ProgramType
	Tag   string
	Insns uint32
	Maps  []string
}

// collFacts describes a collection's programs as the kernel holds them, failing if one uses a map that
// isn't the collection's own.
func (s *guardUnitTest) collFacts(coll *cilium.Collection) map[string]progFacts {
	names := make(map[cilium.MapID]string, len(coll.Maps))
	for name, m := range coll.Maps {
		info, err := m.Info()
		s.Require().NoError(err)
		id, ok := info.ID()
		s.Require().True(ok)
		names[id] = name
	}
	out := make(map[string]progFacts, len(coll.Programs))
	for name, p := range coll.Programs {
		info, err := p.Info()
		s.Require().NoError(err)
		insns, _ := info.VerifiedInstructions()
		f := progFacts{Type: info.Type, Tag: info.Tag, Insns: insns}
		ids, _ := info.MapIDs()
		for _, id := range ids {
			s.Require().Containsf(names, id, "%s uses a map outside the shared set", name)
			f.Maps = append(f.Maps, names[id])
		}
		out[name] = f
	}
	return out
}

func (s *guardUnitTest) TestLoadParallelMatchesSerial() {
	if os.Getuid() != 0 {
		s.T().Skip("Skipping BPF test: requires root")
	}
	s.Require().NoError(rlimit.RemoveMemlock())
	shared, err := supersedeMaps()
	s.Require().NoError(err)
	for obj, spec := range loadSpecs(s.T()) {
		start := time.Now()
		serial, err := cilium.NewCollectionWithOptions(spec, cilium.CollectionOptions{MapReplacements: shared})
		s.Require().NoError(err)
		serialTook := time.Since(start)
		start = time.Now()
		parallel, err := loadParallel(spec, shared, loadWorkers)
		s.Require().NoError(err)
		s.T().Logf("%s: serial %v, parallel %v", obj, serialTook, time.Since(start))

		want, got := s.collFacts(serial), s.collFacts(parallel)
		s.Require().Len(got, len(spec.Programs))
		s.Require().Equal(want, got, obj)
		s.Require().Len(parallel.Maps, len(serial.Maps))
		for name := range shared {
			ours, err := parallel.Maps[name].Info()
			s.Require().NoError(err)
			process, err := shared[name].Info()
			s.Require().NoError(err)
			a, _ := ours.ID()
			b, _ := process.ID()
			s.Require().Equalf(b, a, "%s: %s must be the map both objects share", obj, name)
		}
		for name, m := range serial.Maps {
			a, err := m.Info()
			s.Require().NoError(err)
			b, err := parallel.Maps[name].Info()
			s.Require().NoError(err)
			s.Require().Equalf(a.Frozen(), b.Frozen(), "%s: %s", obj, name)
		}
		serial.Close()
		parallel.Close()
	}
}

// One rejected program refuses the whole load with the verifier's error, and leaves no program loaded.
func (s *guardUnitTest) TestLoadParallelRejectedProgram() {
	if os.Getuid() != 0 {
		s.T().Skip("Skipping BPF test: requires root")
	}
	s.Require().NoError(rlimit.RemoveMemlock())
	spec := loadSpecs(s.T())["trust"]
	ours := map[string]bool{}
	i := 0
	for _, p := range spec.Programs { // names of this run only: other tests load the same objects meanwhile
		p.Name = fmt.Sprintf("lp%d_%d", os.Getpid()%100000, i)
		ours[p.Name] = true
		i++
	}
	bad := InertProgram("bad")
	bad.Instructions = asm.Instructions{asm.Return()} // R0 is never set
	spec.Programs[GuardTrustProgTrustMmap] = bad

	for name, load := range map[string]func() (*cilium.Collection, error){
		"parallel":        func() (*cilium.Collection, error) { return loadParallel(spec, nil, loadWorkers) },
		"with the serial": func() (*cilium.Collection, error) { return loadCollection(spec, nil) },
	} {
		coll, err := load()
		s.Require().Nil(coll, name)
		var ve *cilium.VerifierError
		s.Require().ErrorAs(err, &ve, name)
	}
	s.Require().Eventually(func() bool { return !anyLoaded(ours) }, 10*time.Second, 100*time.Millisecond,
		"a program of a refused load is still in the kernel")
}

func anyLoaded(names map[string]bool) bool {
	for id := cilium.ProgramID(0); ; {
		next, err := cilium.ProgramGetNextID(id)
		if err != nil {
			return false
		}
		id = next
		p, err := cilium.NewProgramFromID(id)
		if err != nil {
			continue // freed meanwhile
		}
		info, err := p.Info()
		_ = p.Close()
		if err == nil && names[info.Name] {
			return true
		}
	}
}
