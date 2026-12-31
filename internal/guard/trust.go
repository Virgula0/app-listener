package guard

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	cilium "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
	"github.com/Virgula0/app-listener/internal/logging"
)

// guard_trusted_files flags — must match guard_trust.bpf.c.
const (
	trustedBinary   uint8 = 1
	trustedLib      uint8 = 2
	trustedNode     uint8 = 4
	trustedJVM      uint8 = 8
	trustedChromium uint8 = 16
	trustedElectron uint8 = 32
	trustedBun      uint8 = 64
	// trustedBunfig: a Bun image that runs ./bunfig.toml's preload (bunAutoloadsBunfig). Not a
	// runtime class: its process is code-suspect from exec (no file name check survives a symlink).
	trustedBunfig uint8 = 128
)

// trust_event.kind — must match guard_trust.bpf.c.
const (
	trustLibload     uint32 = 0
	trustWriteblock  uint32 = 1
	trustPlant       uint32 = 2
	trustSuspect     uint32 = 3
	trustLaunch      uint32 = 4
	trustArgv        uint32 = 5
	trustArgvMatch   uint32 = 6
	trustArgvWarn    uint32 = 7
	trustBunfig      uint32 = 8
	trustProfile     uint32 = 9
	trustProfileMark uint32 = 10
	trustAnchored    uint32 = 11
	trustUnjudged    uint32 = 12
)

// TrustGuard owns guard_trusted_files and the daemon-wide trusted-binary/library protections
// (guard_trust.bpf.c). Created and attached ONCE for the whole daemon, independent of the
// per-resource guards. Both protections (#1 writer attribution, #2 library-load allowlist) are
// always enforced once attached.
type TrustGuard struct {
	objs  GuardTrustObjects
	memfd bool // trust_memfd_alloc's target exists (trustSpec)
	links []link.Link
	rd    *ringbuf.Reader
	done  chan struct{}
	// ownerByPath: UpdaterPlan.Owners, for AllowReplacement; ownerByRes: UpdaterPlan.Resources.
	ownerMu     sync.Mutex
	ownerByPath map[string]uint64
	ownerByRes  map[string]uint64
	// binaryStat: SetBinaryResolver; nil = ebpf.StatConfined. Guarded by ownerMu.
	binaryStat statFunc
	// mounts: guard_vouched_devs upkeep (trust_mounts.go).
	mounts *MountVouch
	// retiredMu guards retired: the rows forgetExe dropped for a freed key, so a replacement its
	// guards re-sync only after that prune can still adopt them (adoptRows). Userspace only: a
	// reused inode number gains nothing from them. Cleared by SetTrusted, which re-derives every row.
	retiredMu sync.Mutex
	retired   map[GuardTrustInodeKey]trustRows
	// appsMu guards apps: the LAUNCH_APP keys in trust_launch (SetElectronApps).
	appsMu sync.Mutex
	apps   map[string]bool
	// rootWriterMu serializes WithRootWriter: a nested caller must not delete the row early.
	rootWriterMu sync.Mutex
	// argvByPath, argvByName, allowEnv: SetLaunchRules; argvSets: canonical rule set -> its
	// trust_argv set id.
	argvMu     sync.Mutex
	argvByPath map[string][]daemonconfig.LaunchRule
	argvByName func(string) []daemonconfig.LaunchRule
	allowEnv   []string
	argvSets   map[string]uint64
	// judgedMu guards judged: the binaries whose every running process was judged or accepted (MayAdmit).
	judgedMu sync.Mutex
	judged   map[GuardInodeKey]bool
}

// trustRows is one key's rows across guard_trusted_files and the bit maps (trustBitMaps order).
type trustRows struct {
	flags uint8
	bits  [5]uint64
	has   [5]bool
}

// maxRetiredRows bounds TrustGuard.retired; past it the oldest prune's rows are simply not kept
// (a later replacement then waits for a reload: stricter).
const maxRetiredRows = 1024

func (t *TrustGuard) trustBitMaps() [5]*cilium.Map {
	return [5]*cilium.Map{t.objs.GuardBinOwner, t.objs.GuardBinUpdaters, t.objs.GuardGlobWriters,
		t.objs.GuardLibdirUsers, t.objs.GuardBinRules}
}

// trustEvent mirrors struct trust_event in guard_trust.bpf.c.
type trustEvent struct {
	PID  uint32
	UID  uint32
	Kind uint32
	Comm [16]byte
	Path [256]byte
}

// NewTrustGuard loads the trust BPF object. It does not attach anything or
// populate the set — call SetTrusted / SetGuardedDirs then Start.
func NewTrustGuard() (*TrustGuard, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Warnf("trust guard: removing memlock rlimit: %v", err)
	}
	shared, err := supersedeMaps()
	if err != nil {
		return nil, err
	}
	t := &TrustGuard{done: make(chan struct{})}
	spec, memfd, err := trustSpec()
	if err != nil {
		return nil, err
	}
	t.memfd = memfd
	coll, err := loadCollection(spec, shared)
	if err != nil {
		return nil, fmt.Errorf("loading trust BPF objects: %w", err)
	}
	defer coll.Close() // what Assign leaves: everything when it fails
	if err := coll.Assign(&t.objs); err != nil {
		return nil, fmt.Errorf("loading trust BPF objects: %w", err)
	}
	if err := t.recordHostRoot(); err != nil {
		t.objs.Close()
		return nil, err
	}
	t.mounts = NewMountVouch("trust guard", "daemon", t.objs.GuardVouchedDevs, t.objs.GuardDeadDevs,
		t.objs.GuardDevSeq)
	return t, nil
}

// recordHostRoot fills trust_host_root, which a chroot in a user namespace is compared with.
func (t *TrustGuard) recordHostRoot() error {
	dev, ino, err := ebpf.StatInode("/")
	if err != nil {
		return fmt.Errorf("trust guard: reading /: %w", err)
	}
	if err := t.objs.TrustHostRoot.Put(uint32(0), GuardTrustInodeKey{Dev: dev, Ino: ino}); err != nil {
		return fmt.Errorf("trust guard: recording /: %w", err)
	}
	return nil
}

// SetTrusted (re)populates guard_trusted_files from resolved binary and library paths. A path that
// is both carries both flags. Unresolvable paths are skipped with a warning. Idempotent: the map is
// synced to exactly the new set (drops entries for removed binaries, no stale over-trust). Uses
// syncMap (put-new-then-delete-stale) rather than clearing first, so a reload never opens a window
// where no binary is trusted — during that window the library allowlist and binary write-protection
// would enforce nothing (SIGHUP is the normal way the whitelist changes; see trustManager.reload).
func (t *TrustGuard) SetTrusted(binaries, libs []string) error {
	return t.setTrusted(binaries, libs, false)
}

// SetTrustedBinaries is SetTrusted for the binaries only: the trusted libraries stay the inodes they are.
// For a config that may yet be refused: looked up again, a library's path can name a file the user swapped in.
func (t *TrustGuard) SetTrustedBinaries(binaries []string) error {
	return t.setTrusted(binaries, nil, true)
}

func (t *TrustGuard) setTrusted(binaries, libs []string, keepLibs bool) error {
	t.forgetUntrusted()
	flags := make(map[GuardInodeKey]uint8)
	add := func(path string, flag uint8) {
		dev, ino, err := ebpf.StatConfined(path)
		if err != nil {
			log.Warnf("trust guard: skipping unresolvable %s: %v", path, err)
			return
		}
		k := GuardInodeKey{Dev: dev, Ino: ino}
		noteSubvolumeOf(path, k)
		flags[k] |= flag
	}
	rules, err := t.trustBinaries(binaries, flags)
	if err != nil {
		return err
	}
	for _, l := range libs {
		add(l, trustedLib)
	}
	for k := range flags {
		liftSuperseded(k)
	}
	t.retiredMu.Lock()
	t.retired = nil
	t.retiredMu.Unlock()
	configured := make(map[GuardInodeKey]bool, len(flags))
	for k := range flags {
		configured[k] = true
	}
	if keepLibs {
		if err := t.keepLibraries(flags); err != nil {
			return fmt.Errorf("keeping trusted libraries: %w", err)
		}
	}
	if err := t.keepLive(flags); err != nil {
		return fmt.Errorf("keeping live trusted files: %w", err)
	}
	if err := t.syncLaunchRows(rules, flags, configured); err != nil {
		return err
	}
	gained := t.withoutRow(flags)
	if err := syncMap(t.objs.GuardTrustedFiles, flags); err != nil {
		return fmt.Errorf("syncing trusted files: %w", err)
	}
	t.blockUntrusted()
	forgetHashes(gained)
	blockHeldOpen(binaries)
	log.Infof("trust guard: %d trusted inode(s) loaded (%d binaries, %d libraries requested)",
		len(flags), len(binaries), len(libs))
	return nil
}

func (t *TrustGuard) withoutRow(flags map[GuardInodeKey]uint8) (out []GuardInodeKey) {
	for k := range flags {
		if !t.trusts(k) {
			out = append(out, k)
		}
	}
	return out
}

// trustBinaries adds each binary's flags and returns its launch rule rows. One open per binary: the
// runtime class and the rules are read from the inode the key names.
func (t *TrustGuard) trustBinaries(binaries []string, flags map[GuardInodeKey]uint8) (map[GuardInodeKey]uint64, error) {
	rules := make(map[GuardInodeKey]uint64)
	for _, b := range binaries {
		f, err := ebpf.OpenConfined(b)
		if err != nil {
			log.Warnf("trust guard: skipping unresolvable %s: %v", b, err)
			continue
		}
		dev, ino, err := ebpf.StatFile(f)
		if err != nil {
			f.Close()
			continue
		}
		k := GuardInodeKey{Dev: dev, Ino: ino}
		flags[k] |= trustedBinary | runtimeClass(f, b)
		id, err := t.launchSet(b)
		f.Close()
		if err != nil {
			return nil, err
		}
		rules[k] = id
	}
	return rules, nil
}

// syncLaunchRows writes guard_bin_rules: a configured binary gets exactly its rules now, one kept
// live (keepLive) keeps its row.
func (t *TrustGuard) syncLaunchRows(rules map[GuardInodeKey]uint64, flags map[GuardInodeKey]uint8,
	configured map[GuardInodeKey]bool) error {
	for k := range flags {
		var id uint64
		if !configured[k] && t.objs.GuardBinRules.Lookup(GuardTrustInodeKey{Dev: k.Dev, Ino: k.Ino}, &id) == nil {
			rules[k] = id
		}
	}
	if err := syncMap(t.objs.GuardBinRules, rules); err != nil {
		return fmt.Errorf("syncing launch rule rows: %w", err)
	}
	return nil
}

// keepLive adds to flags every trusted inode a guard still admits without a config path naming it:
// a system binary admitted live (admitSystemMatches), or a superseded one a process started before
// its update still runs. A reload rebuilds the set from paths, and losing the flag would lift the
// library allowlist from a process that holds its resource's secrets. Bit rows (owners, updaters,
// writers) are not kept: their bits are reassigned per reload.
func (t *TrustGuard) keepLive(flags map[GuardInodeKey]uint8) error {
	var k GuardInodeKey
	var f uint8
	it := t.objs.GuardTrustedFiles.Iterate()
	for it.Next(&k, &f) {
		if _, ok := flags[k]; ok {
			continue
		}
		if mark, ok := supersededMark(k); (ok && mark.Freed == 0) || (!ok && sharedEngine.admitsExe(k)) {
			flags[k] = f
		}
	}
	return it.Err()
}

func (t *TrustGuard) keepLibraries(flags map[GuardInodeKey]uint8) error {
	var k GuardInodeKey
	var f uint8
	it := t.objs.GuardTrustedFiles.Iterate()
	for it.Next(&k, &f) {
		if f&trustedLib != 0 {
			flags[k] |= trustedLib
		}
	}
	return it.Err()
}

// trusts reports whether k is a trusted file.
func (t *TrustGuard) trusts(k GuardInodeKey) bool {
	var f uint8
	return t.objs.GuardTrustedFiles.Lookup(GuardTrustInodeKey{Dev: k.Dev, Ino: k.Ino}, &f) == nil
}

// forgetExe drops every trust row keyed by k (supersede.go). guard_bin_origin is left to the
// kernel: every creation rewrites or drops its row (origin_record).
func (t *TrustGuard) forgetExe(k GuardInodeKey) error {
	key := GuardTrustInodeKey{Dev: k.Dev, Ino: k.Ino}
	t.retire(key)
	bitMaps := t.trustBitMaps()
	for _, m := range append([]*cilium.Map{t.objs.GuardTrustedFiles}, bitMaps[:]...) {
		if err := m.Delete(key); err != nil && !errors.Is(err, cilium.ErrKeyNotExist) {
			return err
		}
	}
	return nil
}

// retire stashes key's rows before forgetExe drops them, if it is a trusted file.
func (t *TrustGuard) retire(key GuardTrustInodeKey) {
	var r trustRows
	if t.objs.GuardTrustedFiles.Lookup(key, &r.flags) != nil {
		return
	}
	for i, m := range t.trustBitMaps() {
		r.has[i] = m.Lookup(key, &r.bits[i]) == nil
	}
	t.retiredMu.Lock()
	defer t.retiredMu.Unlock()
	if t.retired == nil {
		t.retired = make(map[GuardTrustInodeKey]trustRows)
	}
	if len(t.retired) < maxRetiredRows {
		t.retired[key] = r
	}
}

// rowsOf reads key's live rows, else the ones retire stashed. ok false: neither.
func (t *TrustGuard) rowsOf(key GuardTrustInodeKey) (trustRows, bool) {
	var r trustRows
	if t.objs.GuardTrustedFiles.Lookup(key, &r.flags) == nil {
		for i, m := range t.trustBitMaps() {
			r.has[i] = m.Lookup(key, &r.bits[i]) == nil
		}
		return r, true
	}
	t.retiredMu.Lock()
	defer t.retiredMu.Unlock()
	r, ok := t.retired[key]
	return r, ok
}

// trustedDirAny mirrors TRUSTED_DIR_ANY in guard_trust.bpf.c.
const trustedDirAny = uint64(1) << 63

// TrustedDir is a guarded resource root for the library allowlist. Loaders nil: every whitelisted
// binary may load from it (a whitelist-mode root). Otherwise only those binaries may (a read-only
// lib_dir, whose Loaders are its writers).
type TrustedDir struct {
	Path    string
	Loaders []string
}

// planTrustedDirs assigns one guard_trusted_dirs bit per distinct loader set, returning each root's
// mask and each loader's bits. Past 63 sets the rest get mask 0 (nobody loads from them: fail
// closed) and are returned in refused.
func planTrustedDirs(dirs []TrustedDir) (roots, loaders map[string]uint64, refused []string) {
	roots = make(map[string]uint64, len(dirs))
	loaders = make(map[string]uint64)
	bitOf := make(map[string]uint64)
	for _, d := range dirs {
		if d.Loaders == nil {
			roots[d.Path] |= trustedDirAny
			continue
		}
		set := append([]string(nil), d.Loaders...)
		sort.Strings(set)
		set = slices.Compact(set) // zeroes the tail it drops: never range the uncompacted slice
		key := strings.Join(set, "\x00")
		bit, ok := bitOf[key]
		if !ok {
			if len(bitOf) >= 63 {
				refused = append(refused, d.Path)
				if _, seen := roots[d.Path]; !seen {
					roots[d.Path] = 0
				}
				continue
			}
			bit = uint64(1) << len(bitOf)
			bitOf[key] = bit
			for _, l := range set {
				loaders[l] |= bit
			}
		}
		roots[d.Path] |= bit
	}
	return roots, loaders, refused
}

// SetGuardedDirs records every guarded resource root and who may load libraries from below it
// (under_guarded_tree in guard_trust.bpf.c), each by the inode its live guard protects (guardedRootKey).
// Unresolvable paths are skipped with a warning.
// Idempotent: synced to exactly the new set via syncMap (put-then-delete-stale), never cleared
// first, so a reload never opens a window where the library allowlist trusts no one.
func (t *TrustGuard) SetGuardedDirs(dirs []TrustedDir) error {
	roots, loaders, refused := planTrustedDirs(dirs)
	for _, p := range refused {
		log.Warnf("trust guard: too many distinct lib_dir writer sets, libraries under %s are "+
			"trusted for no one", p)
	}
	userBits := make(map[GuardInodeKey]uint64)
	for path, bits := range singleBinaryPaths(loaders, "lib_dir loader") {
		dev, ino, err := ebpf.StatConfined(path)
		if err != nil {
			log.Warnf("trust guard: skipping unresolvable lib_dir writer %s: %v", path, err)
			continue
		}
		userBits[GuardInodeKey{Dev: dev, Ino: ino}] |= bits
	}
	if err := syncMap(t.objs.GuardLibdirUsers, userBits); err != nil {
		return fmt.Errorf("syncing lib_dir loaders: %w", err)
	}
	rootKeys, planned := make(map[GuardInodeKey]uint64, len(roots)), make(map[string]GuardInodeKey, len(roots))
	for r, mask := range roots {
		key, err := t.guardedRootKey(r)
		if err != nil {
			log.Warnf("trust guard: no library below guarded root %s is trusted: %v", r, err)
			continue
		}
		rootKeys[key], planned[r] = mask, key
	}
	if err := syncMap(t.objs.GuardTrustedDirs, rootKeys); err != nil {
		return fmt.Errorf("syncing guarded dirs: %w", err)
	}
	// A guard that left its root since its key was read may have untrusted it before the row was put back.
	for r, key := range planned {
		if now, err := t.guardedRootKey(r); err == nil && now == key {
			continue
		}
		log.Warnf("trust guard: the guarded root %s changed: no library below the old one is trusted", r)
		delete(rootKeys, key)
		if err := t.objs.GuardTrustedDirs.Delete(key); err != nil && !errors.Is(err, cilium.ErrKeyNotExist) {
			return fmt.Errorf("untrusting the old root of %s: %w", r, err)
		}
	}
	log.Infof("trust guard: %d guarded resource root(s) recorded (libraries inside them are trusted)", len(rootKeys))
	return nil
}

// guardedRootKey is the inode guarded at path: looked up by path again, it could be a tree the user
// swapped in since the guard anchored its own, full of libraries nobody protected. Before Start no
// guard runs yet: what a process loads then, it could have loaded before the daemon ran.
func (t *TrustGuard) guardedRootKey(path string) (GuardInodeKey, error) {
	if guardedRoots.Load() == t {
		return liveRootAt(path)
	}
	dev, ino, err := ebpf.StatInode(path)
	return GuardInodeKey{Dev: dev, Ino: ino}, err
}

// guardedRoots is the started trust guard whose guard_trusted_dirs releaseRootTrust edits. Atomic
// rather than supersede.mu: Guard.Stop calls it under g.mu (lock order is supersede.mu, then g.mu).
var guardedRoots atomic.Pointer[TrustGuard]

// releaseRootTrust drops key from guard_trusted_dirs unless another live resource anchors it (a
// reload's replacement guard). Called BEFORE a guard stops write-protecting key's tree (Stop, a
// sweep re-anchor): a tree anyone may write must not keep its libraries trusted until the next
// trust apply (under_guarded_tree reads only this map). The new root is never added here: a
// re-anchored path's tree is trusted only once SetGuardedDirs re-resolves it.
func releaseRootTrust(self uint32, key GuardInodeKey) error {
	t := guardedRoots.Load()
	if t == nil || key == (GuardInodeKey{}) || sharedEngine.objs.GuardInodes == nil ||
		sharedEngine.liveOwner(self, key) != 0 {
		return nil
	}
	if err := t.objs.GuardTrustedDirs.Delete(key); err != nil && !errors.Is(err, cilium.ErrKeyNotExist) {
		return err
	}
	return nil
}

// trustHook pairs an LSM program with a human name for logging; required marks a hook whose attach
// failure must fail the whole trust guard.
type trustHook struct {
	prog     *cilium.Program
	name     string
	required bool
}

func (t *TrustGuard) hooks() []trustHook {
	return []trustHook{
		// mmap_file is protection #2 — the library-load allowlist that stops LD_PRELOAD of attacker
		// code into a whitelisted process. It is REQUIRED: without it the trust guard denies nothing
		// meaningful, so if it can't attach (e.g. the per-attach-point trampoline cap
		// BPF_MAX_TRAMP_LINKS is exhausted) the guard must fail rather than report success.
		{t.objs.TrustMmap, hookMmapFile, true},
		{t.objs.TrustFileOpen, hookFileOpen, false},
		{t.objs.TrustPathUnlink, "path_unlink", false},
		{t.objs.TrustPathRename, "path_rename", false},
		{t.objs.TrustPathTruncate, "path_truncate", false},
		{t.objs.TrustPathMknod, "path_mknod", false},
		{t.objs.TrustPathMkdir, "path_mkdir", false},
		{t.objs.TrustPathRmdir, "path_rmdir", false},
		{t.objs.TrustPathSymlink, "path_symlink", false},
		{t.objs.TrustPathLink, "path_link", false},
		{t.objs.TrustInodeCreate, "inode_create", false},
		{t.objs.TrustInodeMknod, "inode_mknod", false},
		{t.objs.TrustInodeMkdir, "inode_mkdir", false},
		{t.objs.TrustInodeSymlink, "inode_symlink", false},
		{t.objs.TrustInodeRmdir, "inode_rmdir", false},
		{t.objs.TrustInodeLink, "inode_link", false},
		// The code-suspect lifecycle (trust_code_suspect). bprm_committed_creds and task_free clear
		// marks; without them marks go stale. Required together with the fork tracepoint
		// (attachSuspectFork), or a suspect process's children would escape the mark.
		{t.objs.TrustBprmCommitted, hookBprmCommitted, true},
		{t.objs.TrustTaskAlloc, hookTaskAlloc, true}, // before the tracepoint: see proc_state.h
		{t.objs.TrustTaskFree, hookTaskFree, true},
		// Without it a program could be taken over between its launch and its admission.
		{t.objs.TrustPtraceAccess, hookPtraceAccess, true},
		// Superseded keys for trusted libraries (exe_supersede.h): without them a freed library's
		// number, reused by any file, would stay TRUSTED_LIB.
		{t.objs.TrustInodeUnlink, hookInodeUnlink, true},
		{t.objs.TrustInodeRename, hookInodeRename, true},
		{t.objs.TrustInodeFree, "inode_free_security", true},
	}
}

// Start attaches every trust program and drains events. A required hook (mmap_file, the
// code-suspect lifecycle, sb_delete) that cannot attach fails the start; other hooks are
// best-effort. It never blocks the per-resource guards.
func (t *TrustGuard) Start() error {
	if err := t.startMountVouch(); err != nil {
		t.detachLinks()
		return err
	}
	for _, h := range t.hooks() {
		l, err := link.AttachLSM(link.LSMOptions{Program: h.prog})
		if err != nil {
			if h.required {
				t.detachLinks()
				return fmt.Errorf("required trust hook %s failed to attach: %w — the LD_PRELOAD "+
					"library allowlist would be unenforced", h.name, err)
			}
			log.Warnf("trust guard: skipping %s (%v) — that protection is unavailable; "+
				"per-resource enforcement is unaffected", h.name, err)
			continue
		}
		t.links = append(t.links, l)
	}
	if len(t.links) == 0 {
		return errors.New("no trust programs attached")
	}
	if err := t.attachSuspectFork(); err != nil {
		t.detachLinks()
		return err
	}
	if err := t.attachLaunchScan(); err != nil {
		t.detachLinks()
		return err
	}
	t.attachMemfdProvenance()
	if err := t.mounts.StartWatch(); err != nil {
		t.detachLinks()
		return err
	}

	rd, err := ringbuf.NewReader(t.objs.TrustRb)
	if err != nil {
		return fmt.Errorf("opening trust ringbuf: %w", err)
	}
	t.rd = rd
	go t.readLoop()
	setSupersedeTrust(t)
	guardedRoots.Store(t)
	return nil
}

// attachSuspectFork attaches the fork tracepoint that carries a code-suspect mark to the child,
// which shares the parent's mapped code. Required: without it a suspect process escapes the mark
// by forking.
func (t *TrustGuard) attachSuspectFork() error {
	l, err := link.AttachTracing(link.TracingOptions{
		Program:    t.objs.TrustSchedProcessFork,
		AttachType: cilium.AttachTraceRawTp,
	})
	if err != nil {
		return fmt.Errorf("required trust hook sched_process_fork failed to attach: %w — code "+
			"preloaded before a binary was whitelisted would survive a fork", err)
	}
	t.links = append(t.links, l)
	return nil
}

// attachMemfdProvenance attaches an fexit on the kernel's memfd allocation, recording that a
// whitelisted process created this anonymous inode (trust_memfd_alloc in guard_trust.bpf.c). A
// memfd never reaches security_file_open, so without it the first step of a GPU driver's JIT
// fallback chain has no provenance.
//
// Best-effort and fail-closed: without the record a memfd exec-map stays denied and the driver
// falls through to O_TMPFILE/mkstemp, which file_open sees.
func (t *TrustGuard) attachMemfdProvenance() {
	if !t.memfd {
		log.Warnf("trust guard: skipping memfd provenance (this kernel has no %s) — a whitelisted "+
			"process's memfd-backed runtime code stays denied (GPU drivers fall back to their "+
			"file-backed JIT paths, which are covered); every other protection is unaffected", memfdTarget)
		return
	}
	l, err := link.AttachTracing(link.TracingOptions{
		Program:    t.objs.TrustMemfdAlloc,
		AttachType: cilium.AttachTraceFExit,
	})
	if err != nil {
		log.Warnf("trust guard: skipping memfd provenance (%v) — a whitelisted process's "+
			"memfd-backed runtime code stays denied (GPU drivers fall back to their "+
			"file-backed JIT paths, which are covered); every other protection is unaffected", err)
		return
	}
	t.links = append(t.links, l)
}

// argvMatch: the deny-rule words a launch matched (TRUST_ARGV_MATCH, emitted at exec, before any of
// that launch's denials), shown on its ARGV denials. Display only: keyed by pid, so a reused pid may
// show a stale word, never alter a verdict.
type argvMatch struct {
	words string
	shown bool
}

type argvMatches map[uint32]*argvMatch

const argvMatchMax = 4096

func (m argvMatches) note(pid uint32, word string) {
	switch w := m[pid]; {
	case w == nil || w.shown:
		if len(m) >= argvMatchMax {
			clear(m)
		}
		m[pid] = &argvMatch{words: word}
	case !slices.Contains(strings.Split(w.words, ","), word):
		w.words += "," + word
	}
}

func (m argvMatches) label(pid uint32, path string) string {
	w := m[pid]
	if w == nil {
		return path
	}
	w.shown = true
	return path + "  word=" + w.words
}

// procCaller is display data, read racily ("~" once the process is gone): pid's exe and its
// parent's, so a launch rule's denial names who ran the CLI.
func procCaller(pid uint32) string {
	exe := func(p string) string {
		if target, err := os.Readlink("/proc/" + p + "/exe"); err == nil {
			return logging.SanitizeText(target)
		}
		return "~"
	}
	self := strconv.FormatUint(uint64(pid), 10)
	parent := "~"
	if status, err := os.ReadFile("/proc/" + self + "/status"); err == nil {
		for line := range strings.SplitSeq(string(status), "\n") {
			if v, ok := strings.CutPrefix(line, "PPid:"); ok {
				parent = exe(strings.TrimSpace(v))
				break
			}
		}
	}
	return "  commFullPath=" + exe(self) + "  parentFullPath=" + parent
}

// trustDenials are the reports whose op and reason are fixed text.
var trustDenials = map[uint32][2]string{
	trustWriteblock: {"WRITE", "a non-whitelisted process tried to modify a protected binary"},
	trustPlant:      {"PLANT", "only the owning app's binaries may create or modify a file a catalog glob reserves"},
	trustSuspect: {"PRELOADED",
		"this process started before its binary was whitelisted, or mapped untrusted code then; restart it"},
	trustLaunch: {"LAUNCH", "this process was started with an env var or flag that runs other code in it " +
		"(NODE_OPTIONS, ELECTRON_RUN_AS_NODE, JAVA_TOOL_OPTIONS, --inspect, --remote-debugging-port, " +
		"--load-extension); start it without"},
	trustBunfig: {"BUNFIG", "this Bun app runs the preload of any bunfig.toml in its working directory, so it " +
		"never reads a secret; rebuild it with --no-compile-autoload-bunfig"},
	trustProfile: {"PROFILE", "this browser runs on a profile outside its guarded tree (--profile, " +
		"--user-data-dir, HOME), whose settings or extensions are its caller's; it and what it starts never " +
		"read a secret"},
	trustUnjudged: {"UNJUDGED", "the kernel skipped the check of this launch's arguments and env (many programs " +
		"started at once); start it again"},
	trustAnchored: {"ANCHORED", "the app reads this file only below its own directory: a symlink or mount on " +
		"the way leads to another file"},
	trustLibload: {"LIBLOAD", "a whitelisted binary tried to exec-map an untrusted file " +
		"(not root-owned, not in a guarded tree, not allow_lib, not its app's reserved library)"},
}

func (t *TrustGuard) readLoop() {
	matched := argvMatches{}
	for {
		rec, err := t.rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			continue
		}
		var ev trustEvent
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &ev); err != nil {
			continue
		}
		comm, path := logging.SanitizeText(cStr(ev.Comm[:])), logging.SanitizeText(cStr(ev.Path[:]))
		switch ev.Kind {
		case trustArgv:
			logTrustDenied("ARGV", comm+procCaller(ev.PID), ev.PID, ev.UID, matched.label(ev.PID, path),
				"launched with arguments, env or a file system view a launch rule denies")
		case trustArgvMatch:
			matched.note(ev.PID, path)
		case trustProfileMark:
			log.Warnf("trust guard: PROFILE comm=%s pid=%d uid=%d anchor=%s%s: a browser started on a profile "+
				"outside its guarded tree is refused its secrets for life", comm, ev.PID, ev.UID, path, procCaller(ev.PID))
		case trustArgvWarn:
			log.Warnf("trust guard: ARGV comm=%s pid=%d uid=%d word=%s: a warn-only launch rule matched",
				comm, ev.PID, ev.UID, path)
		default:
			d, ok := trustDenials[ev.Kind]
			if !ok {
				d = trustDenials[trustLibload]
			}
			logTrustDenied(d[0], comm, ev.PID, ev.UID, path, d[1])
		}
	}
}

// logTrustDenied prints a denial with the syslog <4> (warning) marker so journald colors it
// yellow like DAEMON DENIED. Callers must pass sanitized comm/path (event-controlled).
func logTrustDenied(op, comm string, pid, uid uint32, path, reason string) {
	fmt.Fprintf(os.Stderr, "<4>TRUST DENIED  op=%s  comm=%s  pid=%d  uid=%d  path=%s — %s\n",
		op, comm, pid, uid, path, reason)
}

// Stop detaches the trust programs and stops the reader. Safe to call once.
func (t *TrustGuard) Stop() {
	select {
	case <-t.done:
		return
	default:
		close(t.done)
	}
	supersede.mu.Lock()
	if supersede.trust == t {
		supersede.trust = nil
	}
	supersede.mu.Unlock()
	guardedRoots.CompareAndSwap(t, nil)
	if t.rd != nil {
		_ = t.rd.Close()
	}
	t.detachLinks()
	t.mounts.Stop()
	_ = t.objs.Close()
}

// detachLinks closes every attached LSM link (used both by Stop and by a failed Start that must not
// leave a partial attach behind).
func (t *TrustGuard) detachLinks() {
	for _, l := range t.links {
		_ = l.Close()
	}
	t.links = nil
}

func cStr(b []byte) string {
	if before, _, ok := bytes.Cut(b, []byte{0}); ok {
		return string(before)
	}
	return string(b)
}
