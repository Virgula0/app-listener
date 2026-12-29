// Command bpfstats loads each BPF program of an object file on its own and reports the verifier's
// "processed N insns" count — the figure the 1M limit applies to, which program size only loosely
// predicts. Development aid and CI gate for keeping the guard programs inside the budget; needs
// root. Exits 1 when a program of the first object is rejected (over budget included: E2BIG).
//
//	sudo ./bpfstats new.o [base.o ...]
//
// BPFSTATS_MAX_ENTRIES=guard_inodes=65536[,map=n...] resizes maps before loading (daemon.conf
// [settings] max_inodes), to check the verifier's verdict doesn't depend on it.
package main

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	cilium "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/Virgula0/app-listener/internal/guard"
)

var processedRe = regexp.MustCompile(`processed (\d+) insns`)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: bpfstats <object.o> [object.o ...]")
		os.Exit(2)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		fmt.Fprintf(os.Stderr, "removing memlock rlimit (run as root): %v\n", err)
		os.Exit(1)
	}

	results := make([]map[string]int, 0, len(os.Args)-1)
	for _, path := range os.Args[1:] {
		fmt.Printf("== %s\n", path)
		results = append(results, measure(path))
	}
	if len(results) == 2 {
		compare(results[0], results[1])
	}
	rejected := false
	for name, n := range results[0] {
		if n < 0 {
			fmt.Fprintf(os.Stderr, "%s: %s rejected by this kernel's verifier\n", os.Args[1], name)
			rejected = true
		}
	}
	if rejected {
		os.Exit(1)
	}
}

// measure loads every program in the object separately, so one rejection does not hide the rest.
func measure(path string) map[string]int {
	spec, err := cilium.LoadCollectionSpec(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loading %s: %v\n", path, err)
		os.Exit(1)
	}
	if err := resizeMaps(spec, os.Getenv("BPFSTATS_MAX_ENTRIES")); err != nil {
		fmt.Fprintf(os.Stderr, "BPFSTATS_MAX_ENTRIES: %v\n", err)
		os.Exit(2)
	}

	out := make(map[string]int)
	names := make([]string, 0, len(spec.Programs))
	for name := range spec.Programs {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		insns, loadErr := loadOne(spec, name)
		switch {
		case spec.Programs[name].Type == cilium.Tracing && errors.Is(loadErr, cilium.ErrNotSupported):
			// A missing fexit target, not a verifier verdict: the loader skips such best-effort
			// programs (guard.trustSpec). Only tracing ones: an LSM program unsupported here means
			// the kernel lacks BPF-LSM, and must fail.
			out[name] = 0
			fmt.Printf("  %-32s SKIPPED   %v\n", name, loadErr)
		case spec.Programs[name].Type == cilium.LSM && lacksOnlyHook(spec.Programs[name].AttachTo):
			out[name] = 0
			fmt.Printf("  %-32s SKIPPED   this kernel has no such LSM hook\n", name)
		case loadErr != nil:
			out[name] = -1
			fmt.Printf("  %-32s REJECTED  %s\n", name, short(loadErr))
			dumpFullLog(name, loadErr)
			if os.Getenv("BPFSTATS_TRACE") != "" {
				dumpTrace(spec, name)
			}
		default:
			out[name] = insns
			fmt.Printf("  %-32s %9d insns\n", name, insns)
		}
	}
	return out
}

// lacksOnlyHook: the kernel has BPF-LSM but not this hook, whose program the loader swaps for an inert
// one (guard.newerHooks) or refuses to run without: either way not a verifier verdict.
func lacksOnlyHook(hook string) bool {
	return guard.KernelHasFunc("bpf_lsm_file_open") && !guard.KernelHasFunc("bpf_lsm_"+hook)
}

// resizeMaps applies "map=n,map=n" max_entries overrides; a map the object lacks is skipped.
func resizeMaps(spec *cilium.CollectionSpec, overrides string) error {
	for _, kv := range strings.FieldsFunc(overrides, func(r rune) bool { return r == ',' }) {
		name, val, ok := strings.Cut(kv, "=")
		n, err := strconv.ParseUint(val, 10, 32)
		if !ok || err != nil || n == 0 {
			return fmt.Errorf("%q is not map=entries", kv)
		}
		if m, found := spec.Maps[name]; found {
			m.MaxEntries = uint32(n)
			fmt.Printf("  (%s max_entries %d)\n", name, n)
		}
	}
	return nil
}

func loadOne(spec *cilium.CollectionSpec, name string) (int, error) {
	one := &cilium.CollectionSpec{
		Maps:     spec.Maps,
		Programs: map[string]*cilium.ProgramSpec{name: spec.Programs[name]},
	}
	coll, err := cilium.NewCollectionWithOptions(one, cilium.CollectionOptions{
		Programs: cilium.ProgramOptions{LogLevel: cilium.LogLevelStats},
	})
	if err != nil {
		return 0, err
	}
	defer coll.Close()

	m := processedRe.FindStringSubmatch(coll.Programs[name].VerifierLog)
	if m == nil {
		return 0, nil
	}
	n, _ := strconv.Atoi(m[1])
	return n, nil
}

// compare prints the delta between the first two objects, worst regression first.
func compare(newer, older map[string]int) {
	type row struct {
		name           string
		newVal, oldVal int
		delta          int
	}
	var rows []row
	for name, nv := range newer {
		ov, ok := older[name]
		if !ok {
			continue
		}
		rows = append(rows, row{name, nv, ov, nv - ov})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].delta > rows[j].delta })

	fmt.Printf("\n== delta (arg1 vs arg2), worst first\n")
	for _, r := range rows {
		fmt.Printf("  %-32s %9d -> %9d  %+d\n", r.name, r.oldVal, r.newVal, r.delta)
	}
}

// dumpFullLog writes the COMPLETE verifier log for a rejected program. The one-line form is the
// log's tail, which is usually not the line naming the actual rejection.
func dumpFullLog(name string, err error) {
	var ve *cilium.VerifierError
	if !errors.As(err, &ve) {
		return
	}
	path := fmt.Sprintf("/tmp/bpfstats-%s.log", name)
	_ = os.Remove(path) // a previous run's copy belongs to the sudo user; sticky /tmp blocks rewriting it
	if werr := os.WriteFile(path, fmt.Appendf(nil, "%+v\n", ve), 0o600); werr != nil {
		fmt.Fprintf(os.Stderr, "    writing %s: %v\n", path, werr)
		return
	}
	chownToSudoUser(path)
	fmt.Printf("    full log -> %s\n", path)
}

// dumpTrace reloads a rejected program with the instruction-level log and keeps its last lines:
// they show which code the verifier was walking when it hit the budget. The full trace of a
// 1M-step walk is hundreds of MiB, so only the tail is written.
func dumpTrace(spec *cilium.CollectionSpec, name string) {
	one := &cilium.CollectionSpec{
		Maps:     spec.Maps,
		Programs: map[string]*cilium.ProgramSpec{name: spec.Programs[name]},
	}
	_, err := cilium.NewCollectionWithOptions(one, cilium.CollectionOptions{
		Programs: cilium.ProgramOptions{LogLevel: cilium.LogLevelInstruction},
	})
	var ve *cilium.VerifierError
	if !errors.As(err, &ve) {
		fmt.Printf("    trace: %v\n", err)
		return
	}
	lines := ve.Log
	if len(lines) > 400 {
		lines = lines[len(lines)-400:]
	}
	path := fmt.Sprintf("/tmp/bpfstats-%s.trace", name)
	_ = os.Remove(path)
	if werr := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); werr != nil {
		fmt.Fprintf(os.Stderr, "    writing %s: %v\n", path, werr)
		return
	}
	chownToSudoUser(path)
	fmt.Printf("    trace tail -> %s\n", path)
}

// chownToSudoUser hands a file written as root back to the user who ran sudo.
func chownToSudoUser(path string) {
	if uid, err := strconv.Atoi(os.Getenv("SUDO_UID")); err == nil {
		gid, _ := strconv.Atoi(os.Getenv("SUDO_GID"))
		_ = os.Chown(path, uid, gid)
	}
}

func short(err error) string {
	if ve, ok := errors.AsType[*cilium.VerifierError](err); ok {
		return fmt.Sprintf("%v", ve)
	}
	s := err.Error()
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}
