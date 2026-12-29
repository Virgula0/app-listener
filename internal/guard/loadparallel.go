package guard

import (
	"errors"
	"fmt"
	"io"
	"runtime"
	"sort"
	"sync"

	cilium "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	log "github.com/sirupsen/logrus"
)

// loadWorkers bounds the programs verified at once: each holds its verifier's states in kernel memory.
const loadWorkers = 4

// loadCollection is cilium.NewCollection, on the maps in shared, with the programs verified in parallel (the kernel
// serializes the verifier only for callers without CAP_BPF): that is most of a daemon's start.
//
// Fail closed: it returns with every program loaded or with none, no worker outlives it, and it attaches
// nothing, so the callers' load → attach → unlock order is untouched. Any failure in parallel is decided,
// and reported, by the serial load.
func loadCollection(spec *cilium.CollectionSpec, shared map[string]*cilium.Map) (*cilium.Collection, error) {
	if workers := min(loadWorkers, runtime.GOMAXPROCS(0)); workers > 1 {
		coll, err := loadParallel(spec, shared, workers)
		if err == nil {
			return coll, nil
		}
		log.Warnf("guard: loading the eBPF programs in parallel failed, loading them one at a time: %v", err)
	}
	return cilium.NewCollectionWithOptions(spec, cilium.CollectionOptions{MapReplacements: shared})
}

// loadParallel creates every map first and hands each program that one set: a program with a map of
// its own would decide on rows nobody writes. No map may refer to a program (TestLoadParallelSpecs).
func loadParallel(spec *cilium.CollectionSpec, shared map[string]*cilium.Map, workers int) (*cilium.Collection, error) {
	coll, err := cilium.NewCollectionWithOptions(&cilium.CollectionSpec{
		Maps: spec.Maps, Variables: spec.Variables, Types: spec.Types, ByteOrder: spec.ByteOrder,
	}, cilium.CollectionOptions{MapReplacements: shared})
	if err != nil {
		return nil, fmt.Errorf("creating the maps: %w", err)
	}

	names := make([]string, 0, len(spec.Programs))
	for name := range spec.Programs {
		names = append(names, name)
	}
	// The largest first, so none is left running alone at the end.
	sort.Slice(names, func(i, j int) bool {
		return len(spec.Programs[names[i]].Instructions) > len(spec.Programs[names[j]].Instructions)
	})

	progs, err := loadAll(names, workers, func() func(string) (*cilium.Program, error) {
		types := btf.NewCache()
		return func(name string) (*cilium.Program, error) { return loadProgram(spec, name, coll.Maps, types) }
	})
	if err != nil {
		coll.Close()
		return nil, err
	}
	coll.Programs = progs
	return coll, nil
}

// loadProgram loads one program of spec on maps, which must be all of spec's.
func loadProgram(spec *cilium.CollectionSpec, name string, maps map[string]*cilium.Map, types *btf.Cache) (*cilium.Program, error) {
	one, err := cilium.NewCollectionWithOptions(&cilium.CollectionSpec{
		Maps:      spec.Maps,
		Programs:  map[string]*cilium.ProgramSpec{name: spec.Programs[name]},
		Types:     spec.Types,
		ByteOrder: spec.ByteOrder,
	}, cilium.CollectionOptions{MapReplacements: maps, Cache: types})
	if err != nil {
		return nil, err
	}
	defer one.Close() // its map handles: the program holds the maps itself
	prog := one.DetachProgram(name)
	if prog == nil {
		return nil, fmt.Errorf("program %s was not loaded", name)
	}
	return prog, nil
}

// loadAll runs load for every name on a pool of workers, each with a load function of its own. It returns
// all the results, or, once every worker has stopped, closes those it got and returns the first error.
func loadAll[T io.Closer](names []string, workers int, newLoad func() func(string) (T, error)) (map[string]T, error) {
	var (
		mu     sync.Mutex
		wg     sync.WaitGroup
		next   int
		failed error
		out    = make(map[string]T, len(names))
	)
	take := func() (string, bool) {
		mu.Lock()
		defer mu.Unlock()
		if failed != nil || next == len(names) {
			return "", false
		}
		next++
		return names[next-1], true
	}
	for range workers {
		load := newLoad()
		wg.Go(func() {
			for name, ok := take(); ok; name, ok = take() {
				v, err := load(name)
				mu.Lock()
				if err == nil {
					out[name] = v
				} else if failed == nil {
					failed = err
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()

	if failed == nil && len(out) != len(names) {
		failed = errors.New("not every program was loaded")
	}
	if failed != nil {
		for _, v := range out {
			_ = v.Close()
		}
		return nil, failed
	}
	return out, nil
}
