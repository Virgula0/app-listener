package guard

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	cilium "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/infrastructure"
	"github.com/Virgula0/app-listener/internal/logging"
	"github.com/Virgula0/app-listener/internal/pulse"
)

type Mode int

const (
	ModeBlacklist Mode = iota
	ModeWhitelist
	// ModeReadOnly lets every process READ the tree but gates all modifying ops (write, truncate,
	// rename, unlink, chmod, mkdir, mknod, xattr, writable mmap) on the whitelist, like
	// ModeWhitelist. Backs the self-protection guard on /etc/app-listener (daemon.conf stays
	// world-readable). mount(2) over the dir is NOT blocked: doing so broke systemd's
	// mount-namespace setup for ExecReload. Mirrors GUARD_MODE_READONLY in guard.bpf.c.
	ModeReadOnly
)

const (
	GUARD_BLOCK = 1
	GUARD_ALLOW = 2
	// GUARD_ALLOW_ROOT is honored only for uid 0, so other users executing the owner's binary don't
	// inherit the allow. See WithSelfAllowBinary.
	GUARD_ALLOW_ROOT = 3
)

// BinaryEntry aliases the shared infrastructure type, keeping the guard's public API unchanged.
type BinaryEntry = ebpf.BinaryEntry

// ComputeBinaryEntry hashes a binary and derives its comm.
var ComputeBinaryEntry = ebpf.ComputeBinaryEntry

type GuardEvent struct {
	ebpf.FileEvent
	Blocked bool
	// FsGate labels a gate denial that names no resource (RawDeviceResourceLabel, BtrfsIoctlResourceLabel,
	// ConfinedConnectResourceLabel, AgentOnlyResourceLabel); don't attribute it to a watched path.
	FsGate string
	// Process names a process-gate denial ("PTRACE", "TRACED_EXEC", "PROC_MEM", "PERF"): no file involved;
	// Path is "pid=<n> comm=<name>" of the other task, with the caller's Suspect mark. Empty for path-keyed events.
	Process string
	// Scope labels a process-gate denial judged for several resources: MultipleResourceLabel (the
	// GLOBAL slot) or a taint set's paths, comma-separated. Empty: the receiving guard's own.
	Scope string
	// Suspect names why a whitelisted exe's process was denied ("PRELOADED", "LAUNCH", "ARGV"): it runs
	// code its exe doesn't vouch for (trust_code_suspect). Empty otherwise.
	Suspect string
	// Exe is the acting process's exe inode as the kernel judged it; zero when it has none.
	Exe GuardInodeKey
}

// Op is the label ev is logged under: its process gate or suspect mark, else its event type.
func (ev *GuardEvent) Op() string {
	switch {
	case ev.Process != "":
		return ev.Process
	case ev.Suspect != "":
		return ev.Suspect
	}
	return ev.Type.String()
}

// MultipleResourceLabel is GuardEvent.Scope for the GLOBAL slot: the process holds content of
// resources no taint set covers, and which ones is not recorded.
const MultipleResourceLabel = "multiple"

// CrossResourceLabel is GuardEvent.Scope for a rename or link between two resources, judged by the
// GLOBAL slot (xres_judge in guard.bpf.c): it belongs to neither resource's guard.
const CrossResourceLabel = "cross-resource"

// ResourceLabel is what ev is logged under when delivered to the guard of resource.
func (ev *GuardEvent) ResourceLabel(resource string) string {
	switch {
	case ev.FsGate != "":
		return ev.FsGate
	case ev.Scope != "":
		return ev.Scope
	}
	return resource
}

// guard_event.reason values — mirror GUARD_REASON_* in guard.bpf.c. Bits 0-7 hold the gate,
// bits 8-15 the SUSPECT_* mark behind a whitelist denial.
const (
	guardReasonRawDevice  = 1
	guardReasonPtrace     = 2
	guardReasonTracedExec = 3
	guardReasonProcMem    = 4
	guardReasonBtrfsIoctl = 5
	guardReasonPortAddr   = 6
	guardReasonPortSMC    = 7
	guardReasonConfined   = 8
	guardReasonAgentOnly  = 9
	guardReasonCoredump   = 10
	guardReasonOffline    = 11
	guardReasonPerf       = 12

	guardReasonGateMask     = 0xff
	guardReasonSuspectShift = 8
	suspectPreload          = 1
	suspectLaunch           = 2
	suspectArgv             = 3
	suspectBunfig           = 4
	suspectProfile          = 5
	suspectUnjudged         = 6
)

// suspectLabel maps a reason's SUSPECT_* mark to its logged op label; "" when unmarked.
func suspectLabel(reason uint32) string {
	switch (reason >> guardReasonSuspectShift) & 0xff {
	case suspectPreload:
		return "PRELOADED"
	case suspectLaunch:
		return "LAUNCH"
	case suspectArgv:
		return "ARGV"
	case suspectBunfig:
		return "BUNFIG"
	case suspectProfile:
		return "PROFILE"
	case suspectUnjudged:
		return "UNJUDGED"
	default:
		return ""
	}
}

// processGateLabel maps a process-gate reason to its logged op label; "" for path-keyed events.
func processGateLabel(reason uint32) string {
	switch reason & guardReasonGateMask {
	case guardReasonPtrace:
		return "PTRACE"
	case guardReasonTracedExec:
		return "TRACED_EXEC"
	case guardReasonProcMem:
		return "PROC_MEM"
	case guardReasonCoredump:
		return "COREDUMP"
	case guardReasonPerf:
		return "PERF"
	default:
		return ""
	}
}

// PortAddrLabel is the Dest of a refused listen on a guarded port at a non-loopback address;
// PortSMCLabel of a refused SMC bind to one.
const (
	PortAddrLabel = "non-loopback-address"
	PortSMCLabel  = "smc-socket"
)

// Resource strings logged for gate denials that name no resource (GuardEvent.FsGate).
const (
	RawDeviceResourceLabel  = "raw-block-device"
	BtrfsIoctlResourceLabel = "btrfs-ioctl"
	// A ConnectConfinedNames binary's unix connect to a socket outside every guarded tree.
	ConfinedConnectResourceLabel = "unguarded-socket"
	// A non-AgentNames binary's use of the server end of a ConnectConfinedNames connection.
	AgentOnlyResourceLabel = "agent-only-connection"
	// A HelperConfinedNames binary's connect, addressed send, or send on a non-AF_UNIX socket.
	OfflineResourceLabel = "network"
)

// fsGateLabel maps a filesystem-wide gate reason to its label; "" for every other event.
func fsGateLabel(reason uint32) string {
	switch reason & guardReasonGateMask {
	case guardReasonRawDevice:
		return RawDeviceResourceLabel
	case guardReasonBtrfsIoctl:
		return BtrfsIoctlResourceLabel
	case guardReasonConfined:
		return ConfinedConnectResourceLabel
	case guardReasonAgentOnly:
		return AgentOnlyResourceLabel
	case guardReasonOffline:
		return OfflineResourceLabel
	default:
		return ""
	}
}

const maxResolveAttempts = 5

type deferredBinary struct {
	rule     daemonconfig.BinaryRule
	attempts int
	waiting  bool // for its trust rows (SetAdmissionGate)
}

type Guard struct {
	// resID is this resource's slot in the shared engine's kernel tables; every per-resource map
	// key carries it. See engine.
	resID uint32
	// eventsDropped counts events discarded because this guard's consumer stalled (dispatch).
	eventsDropped atomic.Uint64
	events        chan GuardEvent
	done          chan struct{}
	mu            sync.Mutex
	stopped       bool

	path      string
	mode      Mode
	binaries  []BinaryEntry
	exeEvents map[string][]ebpf.EventType
	recursive bool
	depth     int
	// canonicalPaths maps configured binary paths to symlink-resolved real paths (set in NewGuard),
	// so events from symlinked entries aren't reported as spoofed comm.
	canonicalPaths map[string]string
	// deferred: whitelist entries unreadable while the tree was fscrypt-locked; denied until
	// ResolvePendingBinaries runs post-unlock.
	deferred []deferredBinary
	// selfBinary is the owner's own executable (the daemon), registered GUARD_ALLOW_ROOT (uid 0
	// only) with a minimal event mask (WithSelfAllowBinary).
	selfBinary *BinaryEntry
	selfEvents []ebpf.EventType
	// selfKey/selfKeySet: inode key of selfBinary, so Grant/RevokeSelfEditAccess can widen/restore
	// its guard_exe_events mask. selfGrantMu serializes the pair.
	selfKey     GuardInodeKey
	selfKeySet  bool
	selfGrantMu sync.Mutex
	selfGranted bool
	// binaryVerifyStates pins admitted binaries' inode keys and hashes for the in-place replacement
	// detector; verifyStop stops it (startBinaryHashVerifier).
	binaryVerifyStates map[string]*binaryVerifyState
	verifyStop         chan struct{}
	// policyMu serializes SetBinaries against Stop: a write after Stop would land in a released
	// slot another guard may already own.
	policyMu sync.Mutex
	// deployed: per canonical whitelisted path, the (dev, ino) in the BPF maps. A replaced key stays
	// in the maps, admitting only processes started before its supersede, until its inode is gone
	// (supersede.go).
	deployed map[string]GuardInodeKey
	// keyPaths: every key this guard admitted from a whitelist line, to that line's path. Outlives
	// deployed's entry, so a superseded key can be carried across a reload (inheritSuperseded).
	keyPaths map[GuardInodeKey]string
	// retired: per canonical path, the deployed key forgetExe dropped once its inode was freed. A
	// replacement re-synced after that prune is still judged against it (updaterCreated's same-dev
	// test), not as a path that never had a binary.
	retired map[string]GuardInodeKey
	// links: per whitelist line that is a symlink, the target admitted for it (linkresync.go).
	// Guarded by mu.
	links map[string]string
	// refused: replacements ReSyncBinaries declined, reported once each.
	refused refusedReplacements
	// namesakes: executables reportNamesake already named.
	namesakes seenKeys
	// eagerPopulate scans the whole guarded tree into guard_inodes while LSM hooks are detached (see WithEagerPopulate).
	eagerPopulate bool
	// sweepRootMtime/sweepLastFull fingerprint a DIRECTORY root between SweepInodes ticks:
	// unchanged mtime = no top-level change, skip the re-scan (deeper changes are covered by BPF
	// discovery and the ancestor walk).
	sweepRootMtime time.Time
	sweepLastFull  time.Time
	// rowsLeft is guard_rows_left as of the last ReconcileInodes; staleRows: a moved anchor left the old
	// tree's rows behind. Guarded by mu.
	rowsLeft  uint64
	staleRows bool
	// rootKey is the watch root's (dev, ino): sole source for the kernel root-confinement check
	// (guard_config[3]/[4], root_in_chain) and the one key ReconcileInodes never evicts, so a
	// transient stat failure can't unguard the tree. Set in populateMaps; re-anchored by
	// updateRootKey when a single-file root is recreated (a stale anchor stops guarding the real
	// file and guards whatever reuses the freed inode). Guarded by mu.
	rootKey GuardInodeKey
	// rootSlot: where rootKey was anchored (anchorAlive). Guarded by mu.
	rootSlot rootSlot
	// rootReal is where the root path resolved when anchored (d_path); a sweep never re-anchors
	// onto a root that now resolves elsewhere. anchorRefused: last refused key (log once). Both
	// guarded by mu.
	rootReal      string
	anchorRefused GuardInodeKey
	// canonicalRoot: the configured path IS its resolved root (no symlink on the way). Decides a
	// tie between resources anchored on one inode (tieRank); read by other guards' claims.
	canonicalRoot atomic.Bool
	// pinPrefix (WithPinning) is the bpffs prefix each LSM link is pinned at (prefix+hook) so
	// enforcement survives SIGKILL/OOM. Stop() removes pins; CleanupStalePins retires a killed
	// process's. Cleared if pinning fails mid-attach (pinDegraded).
	pinPrefix string
	// rawDevices/rawDevicesSet override the raw block-device gate's default (device of the own
	// watched path): when set, write exactly rawDevices (major<<20|minor) to guard_fs_devices;
	// empty disables the gate. The daemon passes the cross-resource union to one guard
	// (WithBackingDevices).
	rawDevices    []uint32
	rawDevicesSet bool
	// dropAllowed: no consumer wants allowed events (WithoutAllowedEvents).
	dropAllowed bool
	// quietPID: WithoutOwnAllowedEvents.
	quietPID uint32
	// chmodDropWrite: WithChmodDropWrite.
	chmodDropWrite bool
	// movePeer: WithMovePeer.
	movePeer uint64
	// nested: WithNested. agentSockets: WithAgentSockets.
	nested       bool
	agentSockets bool
	// handOver: may be kept enforced across a clean stop (WithHandOver); handingOver: the next
	// Stop does (HandOver).
	handOver    bool
	handingOver bool
	// leftBehind: WithLeftBehind's files; leftTracked: their marks are in, so LeftBehindFiles may list
	// this path (an earlier list would have the saved ones overwritten).
	leftBehind []ebpf.InodeGen
	leftSaved  bool
	// vaultFiles: WithVaultFiles. takenOut: TakenOut.
	vaultFiles  []ebpf.InodeGen
	takenOut    []ebpf.InodeGen
	leftTracked atomic.Bool
	// systemPatterns: WithSystemPatterns.
	systemPatterns []daemonconfig.BinaryRule
	refuseMatch    func(path string) error
	// reviewed: WithReviewed.
	reviewed []daemonconfig.ReviewedLine
	// vetted: whitelist path -> the inode it was hashed from (binaryKey). Guarded by mu.
	vetted map[string]GuardInodeKey
	// held: an fd on each vetted inode not yet written to the maps, so its number can't be freed and
	// reused in between. Guarded by mu.
	held map[string]*os.File
	// admit: WithAdmissionCheck.
	admit AdmissionCheck
	// tap: SetEventTap.
	tap atomic.Pointer[func(GuardEvent)]
	// rootMount is the mount the root was last reached through (noteRootMount): localizePaths maps
	// the kernel's superblock-relative event paths through it. Nil when unknown.
	rootMount atomic.Pointer[ebpf.MountInfo]
	// port: WithPort.
	port uint32
}

// GuardOption customizes a Guard before its BPF maps are populated.
type GuardOption func(*Guard)

// WithEagerPopulate scans the whole tree into guard_inodes BEFORE the hooks attach: in whitelist
// mode a post-attach walk is denied by the guard's own file_open hook. Unlock-time guards omit it
// and call PopulateInodes.
func WithEagerPopulate() GuardOption {
	return func(g *Guard) {
		g.eagerPopulate = true
	}
}

// WithBinaryEvents restricts listed binaries to the given event types (others get EPERM); unlisted
// binaries allow all events.
func WithBinaryEvents(events map[string][]ebpf.EventType) GuardOption {
	return func(g *Guard) {
		g.exeEvents = events
	}
}

// WithPendingBinaries registers entries unreadable while the tree was locked
// (daemonconfig.Resource.PendingBinaries); they stay denied until ResolvePendingBinaries succeeds
// post-unlock.
func WithPendingBinaries(rules []daemonconfig.BinaryRule) GuardOption {
	return func(g *Guard) {
		g.deferred = make([]deferredBinary, len(rules))
		for i, r := range rules {
			g.deferred[i] = deferredBinary{rule: r}
		}
	}
}

// WithSelfAllowBinary registers the owner's executable as GUARD_ALLOW_ROOT (uid 0 only, limited to
// the given events) for the fscrypt lifecycle; the uid gate stops other users running the same file
// from inheriting a universal key. Whitelist mode only; kept out of the plain whitelist so re-sync
// can't re-register it as unconditional GUARD_ALLOW.
func WithSelfAllowBinary(entry BinaryEntry, events []ebpf.EventType) GuardOption {
	return func(g *Guard) {
		g.selfBinary = &entry
		g.selfEvents = events
	}
}

// WithBackingDevices sets exactly rdevs (major<<20|minor, from BackingDevice) in guard_fs_devices
// instead of deriving one from the watched path. Pass the cross-resource union to one guard and an
// empty slice to the rest (the gate is device-granular; this avoids N duplicate, misattributed
// stamps). Empty disables the gate.
func WithBackingDevices(rdevs []uint32) GuardOption {
	return func(g *Guard) {
		g.rawDevices = rdevs
		g.rawDevicesSet = true
	}
}

// WithoutAllowedEvents discards allowed events before they are queued, for a consumer that prints
// only denials: a whitelisted app's normal I/O (Steam's CEF cache) otherwise floods the queue.
func WithoutAllowedEvents() GuardOption {
	return func(g *Guard) {
		g.dropAllowed = true
	}
}

// WithoutOwnAllowedEvents discards allowed events of this process (the kernel reports the tgid):
// the daemon's own I/O on its state (the binary ledger's SQLite pages, populate walks) is noise
// that otherwise floods the queue. Its denials are still reported.
func WithoutOwnAllowedEvents() GuardOption {
	return func(g *Guard) {
		g.quietPID = uint32(os.Getpid()) //nolint:gosec // pids fit in 32 bits (PID_MAX_LIMIT 2^22)
	}
}

// WithMovePeer sets a lib_dir's move-peer class (daemonconfig.Resource.MovePeer): a file may be
// renamed between two lib_dirs of one nonzero class by their (identical) writers; see
// xres_judge_move in guard.bpf.c.
func WithMovePeer(peer uint64) GuardOption {
	return func(g *Guard) {
		g.movePeer = peer
	}
}

// WithNested marks a [narrow] root inside another resource's tree: its directory root's stat is
// judged like its contents (guard_inode_getattr).
func WithNested() GuardOption {
	return func(g *Guard) {
		g.nested = true
	}
}

// WithAgentSockets marks a resource holding an ssh agent's socket: an AgentClientNames binary's
// connections to its sockets are served by AgentNames binaries only.
func WithAgentSockets() GuardOption {
	return func(g *Guard) {
		g.agentSockets = true
	}
}

// WithHandOver lets HandOver keep this resource enforced past its Stop: a runtime section must not
// be open to plants while the daemon is down.
func WithHandOver() GuardOption {
	return func(g *Guard) {
		g.handOver = true
	}
}

// WithChmodDropWrite lets any process clear write bits of a non-root-owned regular file in a
// ModeReadOnly tree (a lib_dir); see chmod_only_drops_write in guard.bpf.c.
func WithChmodDropWrite() GuardOption {
	return func(g *Guard) {
		g.chmodDropWrite = true
	}
}

// VettedInode is the inode a whitelist path was hashed from (ConfinedEntry), held open until the
// guard writes its key.
type VettedInode struct {
	Key GuardInodeKey
	f   *os.File
}

// File is the open inode, for checks that must judge exactly it.
func (v VettedInode) File() *os.File { return v.f }

// Close releases the inode; WithVettedKeys takes ownership instead.
func (v VettedInode) Close() {
	if v.f != nil {
		v.f.Close()
	}
}

// WithVettedKeys pins whitelist paths to the inodes their entries were hashed from
// (ConfinedEntry): the guard admits those inodes and never resolves the paths again. The guard
// owns the inodes' fds from here.
func WithVettedKeys(keys map[string]VettedInode) GuardOption {
	return func(g *Guard) {
		for p, v := range keys {
			g.vetted[p] = v.Key
			g.holdLocked(p, v.f)
		}
	}
}

// AdmissionCheck approves admitting the inode f holds (key, content hash) for a whitelist line
// (rule.Link when the line is a symlink, else rule.Path) resolved to resolved.
type AdmissionCheck func(rule daemonconfig.BinaryRule, resolved string, f *os.File, key GuardInodeKey, hash [32]byte) bool

// WithAdmissionCheck judges every deferred whitelist entry once it resolves: one the check refuses
// is dropped for this guard's lifetime (fail closed), never retried.
func WithAdmissionCheck(fn AdmissionCheck) GuardOption {
	return func(g *Guard) { g.admit = fn }
}

// holdLocked keeps f open until path's key is written (addBinaryActions). Caller holds mu, or owns g.
func (g *Guard) holdLocked(path string, f *os.File) {
	if g.held == nil {
		g.held = make(map[string]*os.File)
	}
	if old := g.held[path]; old != nil && old != f {
		old.Close()
	}
	if f == nil {
		delete(g.held, path)
		return
	}
	g.held[path] = f
}

func (g *Guard) releaseHeldLocked() {
	for _, f := range g.held {
		f.Close()
	}
	g.held = nil
}

// WithSystemPatterns lists the resource's absolute catalog whitelist patterns (fixed paths or
// globs). ReSyncBinaries admits a new match only root could have installed with no reload
// (admitSystemMatches).
// refuse names what no catalog line may admit, whatever the match is called.
func WithSystemPatterns(rules []daemonconfig.BinaryRule, refuse func(path string) error) GuardOption {
	return func(g *Guard) {
		g.systemPatterns, g.refuseMatch = rules, refuse
	}
}

// WithReviewed limits what WithSystemPatterns may admit to what the user's reviews left
// (CapReviewed): a re-sync must not bring back a line they removed.
func WithReviewed(lines []daemonconfig.ReviewedLine) GuardOption {
	return func(g *Guard) {
		g.reviewed = lines
	}
}

// WithPinning pins each LSM link at prefix+<hook> on bpffs so enforcement survives daemon death.
// prefix must be unique per guard and encode the generation (PinPrefix). Stop() unpins;
// CleanupStalePins retires leftovers.
func WithPinning(prefix string) GuardOption {
	return func(g *Guard) {
		g.pinPrefix = prefix
	}
}

// eventMask converts event types to the guard_exe_events bitmask. READ, WRITE or MMAP imply OPEN
// and STAT (else `ssh READ,WRITE` is denied at inode_getattr when probing ~/.ssh/config).
// DELETE/RENAME/HARDLINK stay independent.
func eventMask(types []ebpf.EventType) (uint32, error) {
	var mask uint32
	for _, t := range types {
		if t < 0 || t >= 32 {
			return 0, fmt.Errorf("event type %d out of range", t)
		}
		mask |= 1 << uint(t)
		switch t {
		case ebpf.EventRead, ebpf.EventWrite, ebpf.EventMmap:
			mask |= 1 << uint(ebpf.EventOpen)
			mask |= 1 << uint(ebpf.EventStat)
		}
	}
	return mask, nil
}

// VerifyLoad loads every guard and trust eBPF program into this kernel's verifier and releases
// them; it attaches nothing.
//
// A non-nil error means a program was rejected (verifier complexity budget or CO-RE relocation):
// enforcement is impossible, so callers MUST treat it as fatal (daemon refuses to start; install
// aborts before enabling the service). CO-RE fixes offsets but not verifier complexity, so a
// prebuilt binary can fail on a newer kernel. The trust object is best-effort at runtime, but a
// rejection there silently drops every trust protection, so the preflight refuses it too.
func VerifyLoad() error {
	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("removing memlock rlimit (need CAP_SYS_RESOURCE / root): %w", err)
	}
	guard := func() (*cilium.CollectionSpec, error) {
		spec, _, err := guardSpec()
		return spec, err
	}
	trust := func() (*cilium.CollectionSpec, error) {
		spec, _, err := trustSpec()
		return spec, err
	}
	for _, obj := range []struct {
		name string
		load func() (*cilium.CollectionSpec, error)
	}{{"guard", guard}, {"trust", trust}} {
		spec, err := obj.load()
		if err != nil {
			return fmt.Errorf("reading embedded %s objects: %w", obj.name, err)
		}
		if err := verifyCollection(spec); err != nil {
			return err
		}
	}
	return nil
}

func verifyCollection(spec *cilium.CollectionSpec) error {
	coll, err := loadCollection(spec, nil)
	if err != nil {
		// Dump the FULL verifier log (%+v) to a file; the wrapped error is truncated.
		if ve, ok := errors.AsType[*cilium.VerifierError](err); ok {
			const logPath = "/tmp/app-listener-verifier.log"
			if werr := os.WriteFile(logPath, fmt.Appendf(nil, "%+v\n", ve), 0o600); werr == nil {
				log.Errorf("full verifier log written to %s (read with sudo)", logPath)
			}
			// Echo the log tail (where the rejection happens) to the terminal/journal.
			log.Errorf("verifier log tail:\n%v", ve)
		}
		return fmt.Errorf("this kernel's verifier rejected a guard eBPF program: %w", err)
	}
	coll.Close()
	return nil
}

func NewGuard(path string, mode Mode, binaries []BinaryEntry, recursive bool, depth int, opts ...GuardOption) (*Guard, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Warnf("failed to remove memlock rlimit: %v", err)
	}

	entries := make([]BinaryEntry, len(binaries))
	copy(entries, binaries)

	g := &Guard{
		events:         make(chan GuardEvent, 1024),
		done:           make(chan struct{}),
		path:           path,
		mode:           mode,
		binaries:       entries,
		canonicalPaths: canonicalPaths(entries),
		recursive:      recursive,
		depth:          depth,
		deployed:       make(map[string]GuardInodeKey),
		keyPaths:       make(map[GuardInodeKey]string),
		vetted:         make(map[string]GuardInodeKey),
		links:          make(map[string]string),
	}
	for _, opt := range opts {
		opt(g)
	}
	defer func() {
		g.mu.Lock()
		g.releaseHeldLocked()
		g.mu.Unlock()
	}()
	if g.chmodDropWrite && mode != ModeReadOnly {
		return nil, fmt.Errorf("guard %s: WithChmodDropWrite needs ModeReadOnly (it would widen a secret tree)", path)
	}

	// Join the shared engine: the LSM programs attach once for the whole process (see engine).
	// The slot starts INACTIVE and denies nothing until activated below; every other resource
	// stays enforced throughout.
	resID, err := sharedEngine.acquire(g)
	if err != nil {
		return nil, err
	}
	g.resID = resID

	// Write the policy (mode, root anchor, whitelist) but claim NO inodes yet.
	if err := g.populateMaps(); err != nil {
		g.cleanup()
		return nil, fmt.Errorf("populating BPF maps: %w", err)
	}
	// Before the slot activates and claims the root: from its first inode on, it judges processes
	// still running a binary replaced under the guard it replaces.
	g.inheritSuperseded()

	for _, step := range g.startSteps() {
		if err := step(); err != nil {
			g.cleanup()
			return nil, err
		}
	}

	g.pinSelfMaps()

	log.Infof("guard created \u2014 resource %d watching: %s (%s)", g.resID, path, modeString(mode))
	return g, nil
}

func canonicalPaths(entries []BinaryEntry) map[string]string {
	canonical := make(map[string]string, len(entries))
	for _, b := range entries {
		resolved, err := filepath.EvalSymlinks(b.Path)
		if err != nil {
			resolved = b.Path // unresolvable now (stays equal, fail-closed)
		}
		canonical[b.Path] = resolved
	}
	return canonical
}

// startSteps is NewGuard's activate / claim-root / populate sequence for this guard.
func (g *Guard) startSteps() []func() error {
	// With the claim: before any unlock (the caller's, once every guard is built).
	restore := func() error { return sharedEngine.restoreLeftBehind(g) }
	claimRoot := func() error {
		// populateMaps recorded the root ANCHOR (guard_config[3..4]) but not its guard_inodes row.
		root, err := g.openAnchoredRoot()
		if err == nil {
			key, statPath := g.rootEntry(root)
			err = sharedEngine.claimInode(g, g.path, statPath, key, false)
			root.close()
		}
		if err != nil {
			return fmt.Errorf("claiming guard root inode for %s: %w", g.path, err)
		}
		return nil
	}
	populate := func() error {
		if err := g.PopulateInodes(); err != nil {
			return fmt.Errorf("populating inode map for %s (is the path readable?): %w", g.path, err)
		}
		return nil
	}
	activate := func() error {
		if err := g.activate(); err != nil {
			return fmt.Errorf("activating guard for %s: %w", g.path, err)
		}
		return nil
	}
	if g.port != 0 {
		// Once its anchor resolves to this slot: a port row ahead of it judges by GUARD_RES_GLOBAL.
		claimAnchor := claimRoot
		claimRoot = func() error {
			if err := claimAnchor(); err != nil {
				return err
			}
			return g.publishPort()
		}
	}

	// Ordering. Normally ACTIVATE BEFORE claiming any inode: an active slot with no rows denies
	// nothing, and claiming then displaces a prior owner's row into an ALREADY-ACTIVE slot — closing
	// the reload gap where a replacement guard moved the live guard's root inode into a still-inactive
	// slot, briefly unguarding it (res_cfg treats an inactive slot as unknown → not guarded).
	// The exception is an eager guard that does NOT whitelist its own process (standalone `guard`):
	// once the slot is live and the root is claimed, the guard's own file_open hook denies the
	// populating walk (WithEagerPopulate), so it must claim+walk BEFORE activating. That is safe
	// because such guards never reload — no live prior owner exists to displace into the inactive slot.
	switch {
	case g.eagerPopulate && g.selfBinary == nil:
		return []func() error{claimRoot, populate, restore, activate}
	case g.eagerPopulate:
		return []func() error{activate, claimRoot, restore, populate}
	}
	return []func() error{activate, claimRoot, restore}
}

// objs is the shared engine's loaded BPF objects; every Guard keys into them by resID.
func (g *Guard) objs() *GuardObjects { return &sharedEngine.objs }

// activate flips this resource's slot live, so the kernel starts resolving its inodes to a real
// policy. Called only after the inode map and whitelist are populated.
func (g *Guard) activate() error {
	cfg, err := g.resConfig()
	if err != nil {
		return err
	}
	cfg.Active = 1
	return g.objs().GuardResConfig.Put(g.resID, cfg)
}

// resConfig reads this resource's current kernel config slot.
func (g *Guard) resConfig() (GuardResConfig, error) {
	var cfg GuardResConfig
	if err := g.objs().GuardResConfig.Lookup(g.resID, &cfg); err != nil {
		return cfg, fmt.Errorf("reading resource slot %d: %w", g.resID, err)
	}
	return cfg, nil
}

// PinDegraded reports that requested pinning was refused: enforcing, but won't survive SIGKILL.
func (g *Guard) PinDegraded() bool { return SharedPinDegraded() }

// requiredHooks: without the first two, files could be opened and read unchecked; without the
// inode/bprm ones, a superseded binary or a reused inode number would keep its whitelist entry
// (exe_supersede.h); without the ioctl ones, a btrfs snapshot copies a guarded tree unguarded;
// without task_prctl, a process repoints mm->exe_file at a whitelisted inode (prctl PR_SET_MM) and
// borrows its identity, so the guard's inode-keyed policy is bypassable; without the socket ones,
// anyone can talk to an agent socket bound inside a guarded tree or a guarded loopback port;
// without cred_prepare, any same-uid process SIGSEGVs a whitelisted app and reads its core dump;
// without perf_event_alloc, one samples its stack;
// without task_alloc, a child whose fork tracepoint the kernel skips loses its parent's taint and
// stamp, and without task_free a reused task address or a full map mixes processes up; without
// sb_delete, a file on a new filesystem under an unmounted one's device passes for its binary.
// LSM hook names shared by the guard and trust attach tables.
const (
	hookFileOpen      = "file_open"
	hookMmapFile      = "mmap_file"
	hookBprmCommitted = "bprm_committed_creds"
	hookInodeUnlink   = "inode_unlink"
	hookInodeRename   = "inode_rename"
	hookTaskAlloc     = "task_alloc"
	hookTaskFree      = "task_free"
	hookPtraceAccess  = "ptrace_access_check"

	hookFileIoctlCompat = "file_ioctl_compat"
)

var requiredHooks = map[string]bool{
	hookFileOpen: true, "file_permission": true,
	hookInodeUnlink: true, hookInodeRename: true, hookBprmCommitted: true,
	"file_ioctl": true, hookFileIoctlCompat: true,
	"task_prctl": true, "unix_stream_connect": true, "unix_may_send": true,
	"socket_sendmsg": true, "socket_recvmsg": true, "socket_connect": true, "socket_listen": true,
	"socket_bind": true, "socket_accept": true, "sock_graft": true, "socket_getsockopt": true, hookMmapFile: true,
	"cred_prepare": true, "perf_event_alloc": true, hookTaskAlloc: true, hookTaskFree: true, "sb_delete": true,
}

// ExeActionsPinName/ExeEventsPinName are the pin suffixes of guard_exe_actions/guard_exe_events
// (g.pinPrefix+suffix); exported so `daemon lockdown` (no live Guard) can reopen just those maps.
const (
	ExeActionsPinName = "exe-actions"
	ExeEventsPinName  = "exe-events"
	// ResIDPinName holds one u32: which resource slot this guard owns. The whitelist maps are
	// shared and keyed by (res_id, inode), so a process with no live Guard needs the id to find
	// this resource's rows in them.
	ResIDPinName = "res-id"
	ownerPinName = "owner" // guard_owner
)

// pinSelfMaps pins guard_exe_actions/guard_exe_events when a self binary is registered and pinning
// is on, solely for `daemon lockdown`, which widens a file-vault's self access from a fresh
// process to lock it after a crash. Failure is logged, not fatal (only that recovery path is lost).
func (g *Guard) pinSelfMaps() {
	if g.pinPrefix == "" || !g.selfKeySet {
		return
	}
	// The whitelist maps are shared, so they are pinned once by the engine; what is per-resource is
	// only which slot this guard owns.
	sharedEngine.pinSharedMaps()

	m, err := cilium.NewMap(&cilium.MapSpec{
		Type:       cilium.Array,
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: 1,
	})
	if err != nil {
		log.Errorf("guard %s: creating resource-id map failed (%v) — 'daemon lockdown' will not be "+
			"able to widen self-access here if the daemon crashes while this resource is unlocked",
			g.path, err)
		return
	}
	defer m.Close()
	if err := m.Put(uint32(0), g.resID); err != nil {
		log.Errorf("guard %s: recording resource id failed: %v", g.path, err)
		return
	}
	if err := m.Pin(g.pinPrefix + ResIDPinName); err != nil {
		log.Errorf("guard %s: pinning %s failed (%v) — 'daemon lockdown' will not be able to widen "+
			"self-access here if the daemon crashes while this resource is unlocked",
			g.path, ResIDPinName, err)
	}
}

// unpinSelfMaps removes the map pins on clean shutdown (pins outlive only unclean death).
// Best-effort; CleanupStalePins retires leftovers.
func (g *Guard) unpinSelfMaps() {
	if g.pinPrefix == "" || !g.selfKeySet {
		return
	}
	for _, name := range []string{ResIDPinName} {
		if err := os.Remove(g.pinPrefix + name); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Errorf("guard %s: removing pinned %s failed (%v) — remove it manually under %s*",
				g.path, name, err, g.pinPrefix)
		}
	}
}

type lsmHook struct {
	prog *cilium.Program
	hook string
}

// guardLSMHooks lists the LSM programs to attach, without the hooks in missing (see guardSpec).
func guardLSMHooks(o *GuardObjects, missing map[string]bool) []lsmHook {
	hooks := []lsmHook{
		{o.GuardFileOpen, hookFileOpen},
		{o.GuardFilePermission, "file_permission"},
		{o.GuardFileTruncate, "file_truncate"},
		{o.GuardMmapFile, hookMmapFile},
		{o.GuardPathUnlink, "path_unlink"},
		{o.GuardPathRename, "path_rename"},
		{o.GuardPathSymlink, "path_symlink"},
		{o.GuardPathLink, "path_link"},
		{o.GuardPathMkdir, "path_mkdir"},
		{o.GuardPathTruncate, "path_truncate"},
		{o.GuardInodeSetattr, "inode_setattr"},
		{o.GuardInodeSetxattr, "inode_setxattr"},
		{o.GuardInodeRemovexattr, "inode_removexattr"},
		{o.GuardInodeSetAcl, "inode_set_acl"},
		{o.GuardInodeGetAcl, "inode_get_acl"},
		{o.GuardInodeRemoveAcl, "inode_remove_acl"},
		{o.GuardInodeFileGetattr, "inode_file_getattr"},
		{o.GuardInodeFileSetattr, "inode_file_setattr"},
		{o.GuardPathNotify, "path_notify"},
		{o.GuardPathMknod, "path_mknod"},
		{o.GuardPathRmdir, "path_rmdir"},
		{o.GuardInodeGetattr, "inode_getattr"},
		{o.GuardInodeGetxattr, "inode_getxattr"},
		{o.GuardInodeListxattr, "inode_listxattr"},
		{o.GuardInodeReadlink, "inode_readlink"},
		{o.GuardSbMount, "sb_mount"},
		{o.GuardMoveMount, "move_mount"},
		{o.GuardTaskPrctl, "task_prctl"},
		{o.GuardPtraceAccessCheck, hookPtraceAccess},
		{o.GuardPerfEventAlloc, "perf_event_alloc"},
		{o.GuardCredPrepare, "cred_prepare"},
		{o.GuardBprmCheckSecurity, "bprm_check_security"},
		{o.GuardTaskAlloc, hookTaskAlloc},
		{o.GuardTaskFree, hookTaskFree},
		{o.GuardInodeFree, "inode_free_security"},
		{o.GuardSbDelete, "sb_delete"},
		{o.GuardBprmCommitted, hookBprmCommitted},
		{o.GuardInodeUnlink, hookInodeUnlink},
		{o.GuardInodeRename, hookInodeRename},
		{o.GuardInodeCreate, "inode_create"},
		{o.GuardInodeMknod, "inode_mknod"},
		{o.GuardInodeMkdir, "inode_mkdir"},
		{o.GuardInodeSymlink, "inode_symlink"},
		{o.GuardInodeRmdir, "inode_rmdir"},
		{o.GuardInodeLink, "inode_link"},
		{o.GuardFileIoctl, "file_ioctl"},
		{o.GuardFileIoctlCompat, hookFileIoctlCompat},
		{o.GuardUnixStreamConnect, "unix_stream_connect"},
		{o.GuardUnixMaySend, "unix_may_send"},
		{o.GuardSocketSendmsg, "socket_sendmsg"},
		{o.GuardSocketRecvmsg, "socket_recvmsg"},
		{o.GuardSocketConnect, "socket_connect"},
		{o.GuardSocketListen, "socket_listen"},
		{o.GuardSocketBind, "socket_bind"},
		{o.GuardSocketAccept, "socket_accept"},
		{o.GuardSockGraft, "sock_graft"},
		{o.GuardSocketGetsockopt, "socket_getsockopt"},
	}
	return slices.DeleteFunc(hooks, func(h lsmHook) bool { return missing[h.hook] })
}

func modeString(mode Mode) string {
	switch mode {
	case ModeWhitelist:
		return "whitelist"
	case ModeReadOnly:
		return "readonly"
	default:
		return "blacklist"
	}
}

// guardModeKey converts a Mode to the uint64 value stored in the BPF config map, rejecting unknown modes.
func guardModeKey(m Mode) (uint64, error) {
	switch m {
	case ModeBlacklist, ModeWhitelist, ModeReadOnly:
		return uint64(m), nil
	default:
		return 0, fmt.Errorf("invalid guard mode %d", m)
	}
}

// binaryKey is the inode path was hashed from through a confined open (WithVettedKeys, or a
// resolved deferred rule): never resolved again. Otherwise path resolved by StatConfined.
func (g *Guard) binaryKey(path string) (GuardInodeKey, error) {
	g.mu.Lock()
	key, ok := g.vetted[path]
	g.mu.Unlock()
	if ok {
		return key, nil
	}
	dev, ino, err := ebpf.StatConfined(path)
	return GuardInodeKey{Dev: dev, Ino: ino}, err
}

// addBinaryActions stores per-binary allow/block flags and event masks, keyed by filesystem inode (by
// applet for a uutils multicall, ExeKey). Action and mask share one key write: a mask under another
// key is never looked up, which leaves the binary unrestricted.
func (g *Guard) addBinaryActions(binaries []BinaryEntry, events map[string][]ebpf.EventType) error {
	if err := g.checkBinaryEvents(binaries, events); err != nil {
		return err
	}
	for _, b := range binaries {
		inodeKey, err := g.binaryKey(b.Path)
		if err != nil {
			return fmt.Errorf("storing exe action for %s: %w", b.Path, err)
		}
		if inodeKey, err = ExeKey(b.Path, nil, inodeKey); err != nil {
			return fmt.Errorf("storing exe action for %s: %w", b.Path, err)
		}
		liftSuperseded(inodeKey)
		noteSubvolumeOf(b.Path, inodeKey)
		if err := g.putBinaryKey(inodeKey, b.Path, events); err != nil {
			return err
		}
		g.mu.Lock()
		g.deployed[canonicalBinaryPath(b.Path)] = inodeKey
		g.keyPaths[inodeKey] = b.Path
		g.holdLocked(b.Path, nil)
		g.mu.Unlock()
		if err := g.recheckGate(inodeKey, b.Path); err != nil {
			return err
		}
	}
	return nil
}

// addAllowRootBinary stores the owner's executable as GUARD_ALLOW_ROOT (uid-0 gated in BPF) with an
// optional event mask. Never touches g.binaries, so re-sync/deferred resolution can't re-register
// it as a plain GUARD_ALLOW.
func (g *Guard) addAllowRootBinary(b BinaryEntry, events []ebpf.EventType) error {
	// ModeReadOnly reuses the whitelist path for modifying ops, so the root-gated self allow
	// applies. The event mask is only consulted by the whitelist branch, so register the self
	// binary maskless there (as the daemon does).
	if g.mode != ModeWhitelist && g.mode != ModeReadOnly {
		return fmt.Errorf("self allow is only supported in whitelist / read-only mode")
	}

	dev, ino, err := ebpf.StatInode(b.Path)
	if err != nil {
		return fmt.Errorf("storing self exe action for %s: %w", b.Path, err)
	}
	key := GuardInodeKey{Dev: dev, Ino: ino}

	if err := g.putExeAction(key, uint8(GUARD_ALLOW_ROOT)); err != nil {
		return fmt.Errorf("storing self exe action for %s: %w", b.Path, err)
	}
	g.mu.Lock()
	g.selfKey = key
	g.selfKeySet = true
	g.mu.Unlock()
	if len(events) > 0 {
		mask, err := eventMask(events)
		if err != nil {
			return fmt.Errorf("invalid self event mask for %s: %w", b.Path, err)
		}
		if err := g.objs().GuardExeEvents.Put(g.resKey(key), mask); err != nil {
			return fmt.Errorf("storing self exe events for %s: %w", b.Path, err)
		}
	}
	return nil
}

// editGrantEvents is the widened self mask for a live edit-protected session: the read set plus
// what the editor's atomic save does (create temp, write, rename, new file/dir, delete, chmod).
// SYMLINK, HARDLINK, MMAP are excluded; the post-edit audit flags any.
var editGrantEvents = []ebpf.EventType{
	ebpf.EventOpen, ebpf.EventRead, ebpf.EventStat,
	ebpf.EventWrite, ebpf.EventDelete, ebpf.EventRename,
	ebpf.EventMkdir, ebpf.EventMknod, ebpf.EventAttr,
}

// GrantSelfEditAccess widens the root-gated self binary's mask (editGrantEvents) for an
// authenticated live edit session. Touches only the self key, never the whitelist; BPF-map only
// (gone on restart). Pair with RevokeSelfEditAccess. Whitelist/read-only mode only.
func (g *Guard) GrantSelfEditAccess() error {
	g.selfGrantMu.Lock()
	defer g.selfGrantMu.Unlock()

	g.mu.Lock()
	key, ok := g.selfKey, g.selfKeySet
	g.mu.Unlock()
	if !ok {
		return fmt.Errorf("guard %s: no self binary registered — cannot grant edit access", g.path)
	}

	mask, err := eventMask(editGrantEvents)
	if err != nil {
		return err
	}
	if err := g.objs().GuardExeEvents.Put(g.resKey(key), mask); err != nil {
		return fmt.Errorf("guard %s: widening self edit mask: %w", g.path, err)
	}
	g.selfGranted = true
	log.Warnf("guard %s: edit-protected write access GRANTED to the app-listener binary (uid 0 only) for this resource", g.path)
	return nil
}

// RevokeSelfEditAccess restores the baseline self mask. Idempotent; safe if the grant never took.
func (g *Guard) RevokeSelfEditAccess() error {
	g.selfGrantMu.Lock()
	defer g.selfGrantMu.Unlock()

	g.mu.Lock()
	key, ok := g.selfKey, g.selfKeySet
	base := append([]ebpf.EventType(nil), g.selfEvents...)
	g.mu.Unlock()
	if !ok {
		return nil
	}

	var restoreErr error
	if len(base) == 0 {
		// No baseline mask means "all events allowed": drop the entry.
		if err := g.objs().GuardExeEvents.Delete(g.resKey(key)); err != nil && !errors.Is(err, cilium.ErrKeyNotExist) {
			restoreErr = fmt.Errorf("guard %s: clearing self edit mask: %w", g.path, err)
		}
	} else {
		mask, err := eventMask(base)
		if err != nil {
			return err
		}
		if err := g.objs().GuardExeEvents.Put(g.resKey(key), mask); err != nil {
			restoreErr = fmt.Errorf("guard %s: restoring self edit mask: %w", g.path, err)
		}
	}
	if restoreErr == nil && g.selfGranted {
		log.Infof("guard %s: edit-protected write access REVOKED — self binary back to read-only", g.path)
	}
	g.selfGranted = false
	return restoreErr
}

// vaultAccessEvents is the minimal self mask for the file-vault's in-place unlock/lock on its own
// path: open, read, stat, write (file_truncate checks EVENT_WRITE). Narrower than editGrantEvents:
// no delete/rename/mkdir/mknod/attr, since the transform only truncates and rewrites the same file.
var vaultAccessEvents = []ebpf.EventType{
	ebpf.EventOpen, ebpf.EventRead, ebpf.EventWrite, ebpf.EventStat,
}

// WithSelfVaultAccess widens the self mask to vaultAccessEvents for the duration of fn, then always
// restores the baseline. Needed for single-file resources, whose vault must rewrite its own bytes
// (the baseline open/read/stat mask would deny the daemon by its own guard).
//
// Deliberately separate from GrantSelfEditAccess so a boot-time vault unlock is never mistaken for,
// or widens, a live-edit grant. Whitelist/read-only mode only; returns fn's error, or an error if
// no self binary is registered.
func (g *Guard) WithSelfVaultAccess(fn func() error) error {
	return g.withSelfMask(vaultAccessEvents, "vault", false, fn)
}

// replaceRootEvents: rename a file over the root, then give it the old one's owner, mode and xattrs.
var replaceRootEvents = []ebpf.EventType{ebpf.EventOpen, ebpf.EventRead, ebpf.EventStat, ebpf.EventRename, ebpf.EventAttr}

// ReplaceRoot runs replace, which renames a file over this single-file guard's root, and re-anchors on that file. It
// is guarded from the rename on (succeed_root in guard.bpf.c). The caller checks with HoldsRoot that the guard
// followed: a path re-pointed through an unguarded ancestor keeps the old anchor.
func (g *Guard) ReplaceRoot(replace func() error) error {
	if err := g.withSelfMask(replaceRootEvents, "root replacement", true, replace); err != nil {
		return err
	}
	return g.sweepTree()
}

// runtimeAccessEvents lets the daemon commit a maintainer run into a read-only lib_dir
// (internal/maintainer): editGrantEvents plus the symlinks it creates.
var runtimeAccessEvents = append(append([]ebpf.EventType(nil), editGrantEvents...), ebpf.EventSymlink)

// WithSelfRuntimeAccess is WithSelfVaultAccess with runtimeAccessEvents. Refused while a live edit
// grant holds the mask: restoring the baseline afterwards would end that session's access.
func (g *Guard) WithSelfRuntimeAccess(fn func() error) error {
	return g.withSelfMask(runtimeAccessEvents, "runtime", true, fn)
}

// ownerAccessEvents lets the daemon finish a runtime directory: plant its sentinel (one found at a
// start or reload has none), hand one it made to its user (fchown), or move aside a found one it
// didn't make (rename of the root).
var ownerAccessEvents = []ebpf.EventType{ebpf.EventOpen, ebpf.EventRead, ebpf.EventStat, ebpf.EventAttr,
	ebpf.EventMkdir, ebpf.EventMknod, ebpf.EventWrite, ebpf.EventRename}

// WithSelfOwnerAccess is WithSelfRuntimeAccess with ownerAccessEvents.
func (g *Guard) WithSelfOwnerAccess(fn func() error) error {
	return g.withSelfMask(ownerAccessEvents, "owner", true, fn)
}

// withSelfMask widens the self mask to events for fn. exclusive refuses while a live edit grant
// holds it; the vault's lock must never wait on one.
func (g *Guard) withSelfMask(events []ebpf.EventType, what string, exclusive bool, fn func() error) error {
	g.selfGrantMu.Lock()
	defer g.selfGrantMu.Unlock()

	g.mu.Lock()
	key, ok := g.selfKey, g.selfKeySet
	base := append([]ebpf.EventType(nil), g.selfEvents...)
	g.mu.Unlock()
	if !ok {
		return fmt.Errorf("guard %s: no self binary registered — cannot grant %s access", g.path, what)
	}
	if exclusive && g.selfGranted {
		return fmt.Errorf("guard %s: a live edit grant is active — %s access must wait", g.path, what)
	}

	mask, err := eventMask(events)
	if err != nil {
		return err
	}
	if err := g.objs().GuardExeEvents.Put(g.resKey(key), mask); err != nil {
		return fmt.Errorf("guard %s: widening self %s mask: %w", g.path, what, err)
	}
	defer func() {
		var restoreErr error
		if len(base) == 0 {
			if derr := g.objs().GuardExeEvents.Delete(g.resKey(key)); derr != nil && !errors.Is(derr, cilium.ErrKeyNotExist) {
				restoreErr = derr
			}
		} else if baseMask, merr := eventMask(base); merr != nil {
			restoreErr = merr
		} else if perr := g.objs().GuardExeEvents.Put(g.resKey(key), baseMask); perr != nil {
			restoreErr = perr
		}
		if restoreErr != nil {
			log.Errorf("guard %s: restoring self baseline mask after %s access: %v — self access may be left WIDENED until the next restart", g.path, what, restoreErr)
		}
	}()

	return fn()
}

// WithPinnedSelfVaultAccess is WithSelfVaultAccess for a process with no live *Guard: `daemon
// lockdown` (ExecStopPost) locking a file-vault after its daemon died. It works on the pinned
// guard_exe_actions/guard_exe_events maps left by pinSelfMaps. pinPrefix must be
// base+gen+resource-hash (PinPrefix); the caller recovers gen (see pinstate.go).
//
// Security invariants:
//   - The self key is always computed internally from /proc/self/exe, never a parameter.
//   - It only WIDENS an existing GUARD_ALLOW_ROOT entry for that key in the pinned actions map; if
//     the pin is missing/unreadable or the key isn't GUARD_ALLOW_ROOT it errors without touching
//     guard_exe_events.
//   - The mask is read first and restored via defer, even if fn fails.
//   - Worst case (restore fails): pinned maps are per-generation and retired by CleanupStalePins on
//     next start (RestartSec=2s).
func WithPinnedSelfVaultAccess(pinPrefix, sharedPrefix string, fn func() error) error {
	if pinPrefix == "" || sharedPrefix == "" {
		return errors.New("no pin prefix given — cannot widen a self grant that was never pinned")
	}

	dev, ino, err := ebpf.StatInode("/proc/self/exe")
	if err != nil {
		return fmt.Errorf("resolving own executable: %w", err)
	}

	// The whitelist maps are shared by every resource and keyed by (res_id, inode), so the
	// resource's own slot, pinned beside it, selects this resource's rows.
	resID, err := readPinnedResID(pinPrefix)
	if err != nil {
		return err
	}
	key := GuardResInodeKey{ResId: resID, Ino: GuardInodeKey{Dev: dev, Ino: ino}}

	if allowErr := requirePinnedSelfAllowRoot(sharedPrefix, pinPrefix, key); allowErr != nil {
		return allowErr
	}

	events, err := cilium.LoadPinnedMap(sharedPrefix+ExeEventsPinName, nil)
	if err != nil {
		return fmt.Errorf("loading pinned %s: %w", ExeEventsPinName, err)
	}
	defer events.Close()

	var baseMask uint32
	hadBase := events.Lookup(key, &baseMask) == nil // absent baseline means "all events allowed" (whitelist mode's convention)

	widened, err := eventMask(vaultAccessEvents)
	if err != nil {
		return err
	}
	if putErr := events.Put(key, widened); putErr != nil {
		return fmt.Errorf("widening pinned self vault mask at %s: %w", pinPrefix, putErr)
	}
	defer func() {
		var restoreErr error
		if !hadBase {
			if derr := events.Delete(key); derr != nil && !errors.Is(derr, cilium.ErrKeyNotExist) {
				restoreErr = derr
			}
		} else if perr := events.Put(key, baseMask); perr != nil {
			restoreErr = perr
		}
		if restoreErr != nil {
			log.Errorf("lockdown: restoring pinned self baseline mask at %s failed (%v) — left WIDENED; "+
				"the next daemon start's CleanupStalePins will retire this pin regardless", pinPrefix, restoreErr)
		}
	}()

	return fn()
}

// checkBinaryEvents refuses event lists that can't be stored, before any row is written: a
// restriction outside whitelist mode would be silently dropped (widening the binary).
func (g *Guard) checkBinaryEvents(binaries []BinaryEntry, events map[string][]ebpf.EventType) error {
	for _, b := range binaries {
		types, ok := events[b.Path]
		// Empty list = no restriction, valid in every mode.
		if !ok || len(types) == 0 {
			continue
		}
		if g.mode != ModeWhitelist {
			return fmt.Errorf("per-binary event restrictions are only supported in whitelist mode (binary %s)", b.Path)
		}
		if _, err := eventMask(types); err != nil {
			return fmt.Errorf("invalid event mask for binary %s: %w", b.Path, err)
		}
	}
	return nil
}

// resolveDeferred hashes every deferred rule now readable; returns entries, event lists (by
// canonical path) and still-unreadable rules. It only records each hashed inode (binaryKey).
func (g *Guard) resolveDeferred(sweep bool) (resolved []BinaryEntry, events map[string][]ebpf.EventType,
	links map[string]string, stillDeferred []deferredBinary) {
	g.mu.Lock()
	deferredList := append([]deferredBinary(nil), g.deferred...)
	g.mu.Unlock()

	resolved = make([]BinaryEntry, 0, len(deferredList))
	events = make(map[string][]ebpf.EventType, len(deferredList))
	links = make(map[string]string)
	for _, deferred := range deferredList {
		rule := deferred.rule
		line := rule.Path
		if rule.Link != "" {
			line = rule.Link // resolve the configured link now, not where it pointed at parse time
		}
		path, entry, key, f, err := confinedEntry(line)
		if err != nil {
			if g.keepDeferred(&deferred, line, err, sweep) {
				stillDeferred = append(stillDeferred, deferred)
			}
			continue
		}
		if g.admit != nil && !g.admit(rule, path, f, key, entry.Hash) {
			f.Close()
			continue
		}
		resolved = append(resolved, entry)
		g.mu.Lock()
		if g.vetted == nil {
			g.vetted = make(map[string]GuardInodeKey)
		}
		g.vetted[path] = key
		g.holdLocked(path, f)
		g.mu.Unlock()
		if len(rule.Events) > 0 {
			events[path] = rule.Events
		}
		if path != line {
			links[line] = path
		}
	}
	return resolved, events, links, stillDeferred
}

// keepDeferred reports whether to try d again after err. Only the periodic sweep counts towards
// maxResolveAttempts: denials and reloads can ask many times a minute.
func (g *Guard) keepDeferred(d *deferredBinary, line string, err error, sweep bool) bool {
	if errors.Is(err, errNoTrustRows) {
		if !d.waiting {
			log.Warnf("guard %s: not admitting %s before the trust guard protects it: %v", g.path,
				logging.SanitizeText(line), err)
		}
		d.waiting, d.attempts = true, 0
		return true
	}
	if sweep {
		d.attempts++
	}
	if d.attempts >= maxResolveAttempts {
		log.Warnf("guard %s: aborting deferred binary after %d attempts: %v", g.path, d.attempts, err)
		return false
	}
	log.Warnf("guard %s: keeping binary deferred: %v", g.path, err)
	return true
}

// gateFile asks the admission gate about f, before it is hashed.
func gateFile(f *os.File) error {
	dev, ino, err := ebpf.StatFile(f)
	if err != nil {
		return err
	}
	return gateAdmission(GuardInodeKey{Dev: dev, Ino: ino})
}

// confinedEntry opens path once (OpenConfined) and hashes the inode reached, returning its resolved
// path, the entry, that inode's key and the open fd holding it.
func confinedEntry(path string) (resolved string, entry BinaryEntry, key GuardInodeKey, f *os.File, err error) {
	f, err = ebpf.OpenConfined(path)
	if err != nil {
		return "", entry, key, nil, err
	}
	if resolved, err = os.Readlink(fmt.Sprintf("/proc/self/fd/%d", f.Fd())); err == nil {
		err = gateFile(f)
	}
	if err == nil {
		var fp ebpf.BinaryStat
		entry, fp, err = hashFileShared(f, resolved)
		key = GuardInodeKey{Dev: fp.Dev, Ino: fp.Ino}
	}
	if err != nil {
		f.Close()
		return "", entry, key, nil, err
	}
	return resolved, entry, key, f, nil
}

// ConfinedEntry hashes the inode a whitelist path reaches through one confined open and returns it
// held open; the entry keeps path as its name. Pass it to WithVettedKeys, or Close it.
func ConfinedEntry(path string) (entry BinaryEntry, v VettedInode, err error) {
	f, err := ebpf.OpenConfined(path)
	if err != nil {
		return entry, v, err
	}
	if err = gateFile(f); err != nil {
		f.Close()
		return entry, v, err
	}
	entry, fp, err := hashFileShared(f, path)
	if err != nil {
		f.Close()
		return entry, VettedInode{}, err
	}
	v.Key = GuardInodeKey{Dev: fp.Dev, Ino: fp.Ino}
	v.f = f
	return entry, v, nil
}

// ResolvePendingBinaries retries entries deferred while their resource was locked; run only after
// unlock + populateInodes. Readable rules are hashed, canonicalized and written to the whitelist
// maps; the rest stay deferred (logged), never weakening protection.
func (g *Guard) ResolvePendingBinaries() error {
	g.mu.Lock()
	hasDeferred := len(g.deferred) > 0
	g.mu.Unlock()

	if !hasDeferred {
		return nil
	}

	// Maps stay writable while attached; inode-keyed entries make the write idempotent by construction.
	resolved, events, links, stillDeferred := g.resolveDeferred(false)
	if err := g.retryDeferredBinaries(resolved, events, links, stillDeferred); err != nil {
		return err
	}
	if len(resolved) == 0 {
		return nil
	}
	g.mu.Lock()
	for _, b := range resolved {
		g.canonicalPaths[b.Path] = b.Path
	}
	g.mu.Unlock()

	log.Infof("guard %s: resolved %d deferred binary whitelist entries", g.path, len(resolved))
	return nil
}

// canonicalBinaryPath resolves symlinks for whitelist bookkeeping; falls back to the literal path if broken.
func canonicalBinaryPath(path string) string {
	if target, err := filepath.EvalSymlinks(path); err == nil {
		return target
	}
	return path
}

// putBinaryKey writes, in whitelist mode, a binary's event mask to guard_exe_events, then its
// allow/block action to guard_exe_actions: an ALLOW row is never live without its mask.
func (g *Guard) putBinaryKey(key GuardInodeKey, path string, events map[string][]ebpf.EventType) error {
	action := uint8(GUARD_BLOCK)
	if (g.mode == ModeWhitelist || g.mode == ModeReadOnly) && !isHeldOpen(key) {
		action = uint8(GUARD_ALLOW)
	}
	if g.mode == ModeWhitelist {
		if types, ok := events[path]; ok && len(types) > 0 {
			mask, err := eventMask(types)
			if err != nil {
				return fmt.Errorf("invalid event mask for binary %s: %w", path, err)
			}
			if err := g.objs().GuardExeEvents.Put(g.resKey(key), mask); err != nil {
				return fmt.Errorf("storing exe events for %s: %w", path, err)
			}
		}
	}
	if action == GUARD_ALLOW {
		if err := confineConnect(key, path); err != nil {
			return err
		}
	}
	if err := g.putExeAction(key, action); err != nil {
		return fmt.Errorf("storing exe action for %s: %w", path, err)
	}
	return nil
}

// retryDeferredBinaries admits deferred rules that became readable (map entries + bookkeeping).
// Shared by ResolvePendingBinaries and ReSyncBinaries.
func (g *Guard) retryDeferredBinaries(resolved []BinaryEntry, resolvedEvents map[string][]ebpf.EventType,
	links map[string]string, stillDeferred []deferredBinary) error {
	g.mu.Lock()
	g.deferred = stillDeferred
	g.mu.Unlock()

	if len(resolved) == 0 {
		return nil
	}
	if err := g.addBinaryActions(resolved, resolvedEvents); err != nil {
		return err
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	g.binaries = append(g.binaries, resolved...)
	if g.exeEvents == nil {
		g.exeEvents = make(map[string][]ebpf.EventType)
	}
	maps.Copy(g.exeEvents, resolvedEvents)
	maps.Copy(g.links, links)
	// Pin the freshly resolved binaries so in-place replacement detection covers them.
	if g.binaryVerifyStates != nil {
		for i := range resolved {
			entry := resolved[i]
			canonical := canonicalBinaryPath(entry.Path)
			if key, ok := g.deployed[canonical]; ok {
				g.binaryVerifyStates[canonical] = newVerifyState(key, entry.Hash)
			}
		}
	}
	return nil
}

// ReSyncBinaries re-stats whitelisted binaries and admits a replacement inode only when the
// SetReplacementCheck check approves it. A replaced key stays admitted for processes started
// before its supersede (supersede.go). Still-deferred rules are retried.
func (g *Guard) ReSyncBinaries() (int, error) { return g.reSyncBinaries(false) }

// SweepReSyncBinaries is ReSyncBinaries for the periodic sweep: a binary that another guard's
// confined open resolved, moments ago, to the key this guard deploys is skipped (sweepShared).
// Deferred rules, links and system matches are still re-checked fresh.
func (g *Guard) SweepReSyncBinaries() (int, error) { return g.reSyncBinaries(true) }

// resyncLive is ReSyncBinaries for a caller outside the daemon's guard lifecycle (the prune):
// policyMu keeps Stop from releasing the slot mid-write, and a stopped guard is skipped.
func (g *Guard) resyncLive() {
	g.policyMu.Lock()
	defer g.policyMu.Unlock()
	g.mu.Lock()
	stopped := g.stopped
	g.mu.Unlock()
	if stopped {
		return
	}
	if _, err := g.ReSyncBinaries(); err != nil {
		log.Warnf("guard %s: re-sync before forgetting freed binaries: %v", g.path, err)
	}
}

func (g *Guard) reSyncBinaries(shared bool) (int, error) {
	// Retry deferred rules first; addBinaryActions records newly resolved binaries in deployed, so the pass below skips them.
	resolved, resolvedEvents, links, stillDeferred := g.resolveDeferred(shared)
	if err := g.retryDeferredBinaries(resolved, resolvedEvents, links, stillDeferred); err != nil {
		return 0, err
	}

	g.mu.Lock()
	binaries := append([]BinaryEntry(nil), g.binaries...)
	exeEvents := make(map[string][]ebpf.EventType, len(g.exeEvents))
	maps.Copy(exeEvents, g.exeEvents)
	g.mu.Unlock()

	var changed int
	for _, b := range binaries {
		if shared && g.unchangedPerShared(b.Path, time.Now()) {
			continue
		}
		ok, err := g.resyncOne(b.Path, exeEvents)
		if err != nil {
			return changed, err
		}
		if ok {
			changed++
		}
	}
	if changed > 0 {
		log.Infof("guard %s: re-synced %d binary inode(s) after replacement", g.path, changed)
	}
	relinked, err := g.resyncLinks(exeEvents)
	if err != nil {
		return changed + relinked, err
	}
	added, err := g.admitSystemMatches()
	return changed + relinked + added, err
}

// resyncOne admits the inode now at the whitelisted binPath when it replaced the deployed one and
// the replacement check approves it. The key admitted is the one the check judged, from one
// confined open: a rename after it cannot slip another inode in.
func (g *Guard) resyncOne(binPath string, exeEvents map[string][]ebpf.EventType) (bool, error) {
	path := canonicalBinaryPath(binPath)
	f, err := ebpf.OpenConfined(binPath)
	if err != nil {
		// Vanished mid-update (rename, then removal) or re-pointed out of its tree; the previously
		// deployed key stays valid.
		return false, nil
	}
	defer f.Close()
	dev, ino, err := ebpf.StatFile(f)
	if err != nil {
		return false, nil // unreadable now: keep the deployed key
	}
	key := GuardInodeKey{Dev: dev, Ino: ino}
	sweepShared.record(binPath, path, key, time.Now())

	g.mu.Lock()
	old, deployed := g.deployed[path]
	if !deployed {
		old = g.retired[path] // a new file may reuse the freed number: still a replacement
	}
	g.mu.Unlock()
	if old.Real() == key && (deployed && !exeGone(key) || g.remounted(path, f, key)) {
		return false, nil
	}
	exe, ok := g.appletKeyOrRefuse(binPath, f, key)
	if !ok {
		return false, nil
	}
	// Re-admitting by path alone let anyone who could swap the path (or a parent directory)
	// inherit the entry; only an inode its updater created, or a system file at a name only root
	// could have placed, qualifies. Reload is the operator's path for anything else.
	if !replacementAllowed(binPath, f, old.Real(), key) {
		if g.refused.firstTime(path, key) {
			log.Warnf("guard %s: replacement of %s (inode %d) was neither created by its updater nor a "+
				"system file at a root-placed name — not re-admitted; reload the daemon after verifying it", g.path,
				path, key.Ino)
		}
		return false, nil
	}
	liftSuperseded(key)
	noteSubvolume(f, key)
	if err := g.putBinaryKey(exe, binPath, exeEvents); err != nil {
		return false, err
	}
	g.mu.Lock()
	g.deployed[path] = exe
	delete(g.retired, path)
	g.keyPaths[exe] = binPath
	g.mu.Unlock()
	return true, nil
}

// maxPatternMatches caps one system pattern's matches per re-sync.
const maxPatternMatches = 64

// admitSystemMatches admits each new match of the resource's absolute catalog patterns
// (WithSystemPatterns) that is a system file, with no reload. Other matches wait for the catalog
// refresh, which vets them by its own rules.
func (g *Guard) admitSystemMatches() (int, error) {
	g.mu.Lock()
	patterns := g.systemPatterns
	known := make(map[string]bool, len(g.binaries)+len(g.deferred))
	for _, b := range g.binaries {
		known[b.Path] = true
	}
	for _, d := range g.deferred {
		known[d.rule.Path] = true
	}
	g.mu.Unlock()

	added := 0
	for _, r := range patterns {
		for _, m := range patternMatches(r.Path) {
			if known[m] {
				continue
			}
			events, ok := CapReviewed(g.reviewed, m, r.Events)
			if !ok {
				continue
			}
			if refusal := g.refuseMatch(m); refusal != nil {
				log.Debugf("guard %s: not admitting a match of a catalog pattern: %v", g.path, refusal) // every re-sync
				continue
			}
			ok, err := g.admitSystemMatch(m, events)
			if err != nil {
				return added, err
			}
			if ok {
				known[m] = true
				added++
			}
		}
	}
	return added, nil
}

// patternMatches expands a fixed path or glob through root-placed directories only
// (ebpf.GlobSystemPlaced), at most maxPatternMatches.
func patternMatches(pattern string) []string {
	if !strings.ContainsAny(pattern, "*?[") {
		return []string{pattern}
	}
	return ebpf.GlobSystemPlaced(pattern, maxPatternMatches)
}

func (g *Guard) deploys(path string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	_, ok := g.deployed[path]
	return ok
}

// admitSystemMatch admits path when only root could have placed it (ebpf.OpenSystemPlaced). Hash,
// key and resolved path all come from that open.
func (g *Guard) admitSystemMatch(path string, events []ebpf.EventType) (bool, error) {
	f, err := ebpf.OpenSystemPlaced(path)
	if err != nil {
		return false, nil // not installed (any more), or a name a user could have placed
	}
	defer f.Close()
	dev, ino, err := ebpf.StatFile(f)
	if err != nil {
		return false, nil // unreadable now: next re-sync
	}
	key := GuardInodeKey{Dev: dev, Ino: ino}
	resolved, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	if err != nil {
		return false, nil // unreadable now: next re-sync
	}
	// Deployed: another whitelist line already names this file.
	if g.deploys(resolved) || !replacementAllowed(path, f, GuardInodeKey{}, key) {
		return false, nil
	}
	entry, _, err := hashFileShared(f, path)
	if err != nil {
		return false, nil // unreadable now: next re-sync
	}
	key, ok := g.appletKeyOrRefuse(path, f, key)
	if !ok {
		return false, nil
	}
	liftSuperseded(key)
	noteSubvolumeOf(path, key)
	if err := g.putBinaryKey(key, path, map[string][]ebpf.EventType{path: events}); err != nil {
		return false, err
	}
	g.mu.Lock()
	g.binaries = append(g.binaries, entry)
	if g.exeEvents == nil {
		g.exeEvents = make(map[string][]ebpf.EventType)
	}
	g.exeEvents[path] = events
	g.canonicalPaths[path] = resolved
	g.deployed[resolved] = key
	g.keyPaths[key] = path
	if g.binaryVerifyStates != nil {
		g.binaryVerifyStates[resolved] = newVerifyState(key, entry.Hash)
	}
	g.mu.Unlock()
	log.Infof("guard %s: admitted %s (inode %d): a new system binary at a root-placed name matching a catalog pattern",
		g.path, logging.SanitizeText(path), key.Ino)
	return true, nil
}

// writeGuardConfig stores this resource's mode, recursion flag and depth limit in its slot,
// leaving it inactive: NewGuard activates it once the inode map is populated.
func (g *Guard) writeGuardConfig(modeKey uint64) error {
	if g.depth < 0 {
		return fmt.Errorf("invalid depth %d", g.depth)
	}
	recursiveVal := uint64(0)
	if g.recursive {
		recursiveVal = 1
	}
	cfg := GuardResConfig{
		Mode:      modeKey,
		Recursive: recursiveVal,
		Depth:     uint64(g.depth),
	}
	if g.chmodDropWrite {
		cfg.ChmodDropWrite = 1
	}
	if g.mode == ModeReadOnly {
		cfg.MovePeer = g.movePeer
	}
	if g.nested {
		cfg.Nested = 1
	}
	if g.agentSockets {
		cfg.AgentSockets = 1
	}
	if putErr := g.objs().GuardResConfig.Put(g.resID, cfg); putErr != nil {
		return fmt.Errorf("writing resource slot %d: %w", g.resID, putErr)
	}
	if putErr := g.objs().GuardRootNext.Put(g.resID, GuardInodeKey{}); putErr != nil {
		return fmt.Errorf("clearing the root successor of slot %d: %w", g.resID, putErr)
	}
	return nil
}

func (g *Guard) populateMaps() error {
	modeKey, err := guardModeKey(g.mode)
	if err != nil {
		return err
	}
	if err := checkBtrfsKeys(g.path, g.binaries); err != nil {
		return err
	}
	if cfgErr := g.writeGuardConfig(modeKey); cfgErr != nil {
		return cfgErr
	}

	// Watch root (dev, ino) feeds the BPF root-confinement check (guard_config[3..4]): an entry
	// only guards an access whose dentry chain reaches this root, so inode reuse elsewhere can't
	// deny unrelated files.
	root, rootErr := openRoot(g.path)
	if rootErr != nil {
		return fmt.Errorf("stating guard root %s: %w", g.path, rootErr)
	}
	g.noteRootMount(root)
	root.close()
	if keyErr := g.updateRootKey(root); keyErr != nil {
		return keyErr
	}
	g.mu.Lock()
	g.rootReal = root.resolved
	g.mu.Unlock()
	g.canonicalRoot.Store(filepath.Clean(g.path) == root.resolved)

	// Validate the path is present before writing policy; the root's guard_inodes row is claimed by
	// NewGuard AFTER activation (statable even while an encrypted tree is locked).
	if _, statErr := os.Stat(g.path); statErr != nil {
		return fmt.Errorf("stating guarded path %s: %w", g.path, statErr)
	}

	if binErr := g.addBinaryActions(g.binaries, g.exeEvents); binErr != nil {
		return binErr
	}

	if g.selfBinary != nil {
		if selfErr := g.addAllowRootBinary(*g.selfBinary, g.selfEvents); selfErr != nil {
			return selfErr
		}
	}

	// Register the watch root for path_symlink's target check (guard_path: path -> resource).
	if putErr := g.objs().GuardPath.Put(g.pathKey(), g.resID); putErr != nil {
		return fmt.Errorf("storing guarded path: %w", putErr)
	}

	// Block the backing block device: debugfs(8)/dd can read /dev/sda1 etc. without open()ing the
	// guarded path, bypassing VFS access control.
	if err := g.addBackingBlockDevice(); err != nil {
		log.Warnf("backing block device detection: %v", err)
	}
	if err := g.addFsDeviceGate(root.sbdev); err != nil {
		return fmt.Errorf("filesystem device gate: %w", err)
	}

	return nil
}

// addFsDeviceGate records the root's superblock device in guard_fs_sbdevs so the ancestor walk
// skips other filesystems in one lookup. The superblock's, not st_dev: on btrfs st_dev names the
// subvolume. Must not fail open: without its device the walk answers "not guarded" on the whole
// filesystem, so rename/unlink/stat of an unmapped inode below the root go unchecked.
func (g *Guard) addFsDeviceGate(sbdev uint64) error {
	var val uint8 = 1
	if err := g.objs().GuardFsSbdevs.Put(sbdev, val); err != nil {
		return fmt.Errorf("storing filesystem device %d:%d in map: %w", sbdev>>20, sbdev&0xfffff, err)
	}
	return nil
}

// BackingDevices returns the guard_fs_devices keys (dev_t, major<<20|minor) of path's backing
// block devices: every member device on btrfs, whose st_dev names none; nil for tmpfs, overlayfs,
// procfs and other major-0 pseudo-filesystems.
func BackingDevices(path string) ([]uint32, error) {
	var s syscall.Stat_t
	if statErr := syscall.Stat(path, &s); statErr != nil {
		return nil, fmt.Errorf("stating %s: %w", path, statErr)
	}
	major := unix.Major(s.Dev)
	if major != 0 {
		return []uint32{major<<20 | unix.Minor(s.Dev)}, nil
	}
	if on, err := ebpf.OnBtrfs(path); err != nil || !on {
		return nil, err
	}
	return ebpf.BtrfsDevices(path)
}

// addBackingBlockDevice populates guard_fs_devices so raw opens of the hosting block device(s) are
// blocked: the WithBackingDevices set if given (empty = opt out), else the device of the watched
// path.
func (g *Guard) addBackingBlockDevice() error {
	if g.rawDevicesSet {
		return g.putBackingDevices(g.rawDevices)
	}
	rdevs, err := BackingDevices(g.path)
	if err != nil {
		return err
	}
	return g.putBackingDevices(rdevs)
}

func (g *Guard) putBackingDevices(rdevs []uint32) error {
	if len(rdevs) > 0 {
		sharedEngine.claimRawDevices(g)
	}
	var val uint8 = 1
	for _, rdev := range rdevs {
		if err := g.objs().GuardFsDevices.Put(rdev, val); err != nil {
			return fmt.Errorf("storing backing block device %d:%d in map: %w",
				rdev>>20, rdev&0xFFFFF, err)
		}
		log.Infof("blocking raw access to backing block device %d:%d", rdev>>20, rdev&0xFFFFF)
	}
	return nil
}

// updateRootKey re-anchors the watch-root identity to root's key on its superblock in the resource's
// config (root_in_chain), g.rootKey and g.rootSlot. Called from populateMaps and from SweepInodes
// when a root is recreated. root's fd may already be closed.
func (g *Guard) updateRootKey(root *rootHandle) error {
	newKey, sbdev, slot := root.key, root.sbdev, slotOf(root)
	cfg, err := g.resConfig()
	if err != nil {
		return err
	}
	cfg.RootDev = newKey.Dev
	cfg.RootIno = newKey.Ino
	cfg.RootSbdev = sbdev
	if putErr := g.objs().GuardResConfig.Put(g.resID, cfg); putErr != nil {
		return fmt.Errorf("setting watch root in resource slot %d: %w", g.resID, putErr)
	}
	if err := g.clearRootMoved(); err != nil {
		return err
	}
	g.mu.Lock()
	g.rootKey, g.rootSlot = newKey, slot
	g.mu.Unlock()
	return g.publishPort()
}

// treeInode returns the inode a tree walk records for path. Whitelist guards follow a symlink entry
// (viaLink: claimInode then checks where its target physically lies). Read-only guards (`lib_dir`)
// must not: trees like Steam's pressure-vessel link into host /usr/lib (would guard system libs, or
// fail on dangling links and trip the locked-vault heuristic); the link's own entry belongs to the
// tree. The entry is lstat'ed first, so a non-link's key is the entry's own, whatever a racing
// rename puts there afterwards.
func (g *Guard) treeInode(path string) (GuardInodeKey, bool, error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return GuardInodeKey{}, false, err
	}
	key := GuardInodeKey{Dev: ebpf.KernelDev(unix.Major(st.Dev), unix.Minor(st.Dev)), Ino: st.Ino}
	if g.mode == ModeReadOnly || st.Mode&unix.S_IFMT != unix.S_IFLNK {
		return key, false, nil
	}
	dev, ino, err := ebpf.StatInode(path)
	return GuardInodeKey{Dev: dev, Ino: ino}, true, err
}

// addInode claims the entry at statPath (below a pinned root's proc path) as logical path.
func (g *Guard) addInode(statPath, path string) error {
	key, viaLink, err := g.treeInode(statPath)
	if err != nil {
		return err
	}
	if err := sharedEngine.claimInode(g, path, statPath, key, viaLink); err != nil {
		return fmt.Errorf("adding inode %s to map: %w", path, err)
	}
	return nil
}

// openAnchoredRoot pins the root and requires it to still be the anchored one.
func (g *Guard) openAnchoredRoot() (*rootHandle, error) {
	root, err := openRoot(g.path)
	if err != nil {
		return nil, fmt.Errorf("stating guarded path %s: %w", g.path, err)
	}
	g.mu.Lock()
	key, resolved := g.rootKey, g.rootReal
	g.mu.Unlock()
	if root.key != key || root.resolved != resolved {
		root.close()
		return nil, fmt.Errorf("guard root %s changed since it was anchored (was %s inode %d, now %s inode %d)",
			g.path, resolved, key.Ino, root.resolved, root.key.Ino)
	}
	return root, nil
}

// PopulateInodes fills guard_inodes with every file/dir under the path; run once the path is
// readable (after unlock; the root inode is already mapped, so the ancestor walk protects the tree
// meanwhile). Tolerant (see walkInodes): degraded coverage weakens rename/unlink/mmap precision,
// not open/read.
func (g *Guard) PopulateInodes() error {
	root, err := g.openAnchoredRoot()
	if err != nil {
		return err
	}
	defer root.close()
	return g.scanRoot(root)
}

// ClaimLockedTree gives every file of a still locked vault its guard_inodes row, for the caller to unlock it
// after: a descriptor on a file's removed name outside the tree would else read plaintext until
// PopulateInodes. No link count tells of one. What the vault no longer holds at all is marked (WithVaultFiles).
// Any error means a file may be left out: don't unlock.
func (g *Guard) ClaimLockedTree() error {
	root, err := g.openAnchoredRoot()
	if err != nil {
		return err
	}
	defer root.close()
	if !root.dir {
		return nil // the root's own row is in since the guard was built
	}
	held := map[GuardInodeKey]struct{}{}
	if err := g.claimLocked(root, root.proc, 0, held); err != nil {
		return err
	}
	if len(g.vaultFiles) == 0 {
		return nil
	}
	if !g.recursive || g.depth > 0 {
		return fmt.Errorf("guard %s covers a part of its vault: what was taken out of it can't be told", g.path)
	}
	return g.markTakenOut(root, held)
}

// claimLocked claims the tree at dir and adds what it walks to held.
func (g *Guard) claimLocked(root *rootHandle, dir string, depth int, held map[GuardInodeKey]struct{}) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("listing the locked %s: %w", root.logical(g.path, dir), err)
	}
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		logical := root.logical(g.path, path)
		var st unix.Stat_t
		if err := unix.Lstat(path, &st); err != nil {
			return fmt.Errorf("stating the locked %s: %w", logical, err)
		}
		key := GuardInodeKey{Dev: ebpf.KernelDev(unix.Major(st.Dev), unix.Minor(st.Dev)), Ino: st.Ino}
		held[key] = struct{}{}
		isDir := st.Mode&unix.S_IFMT == unix.S_IFDIR
		if st.Mode&unix.S_IFMT == unix.S_IFLNK || isDir && (!g.recursive || g.depth > 0 && depth+1 >= g.depth) {
			continue // as in treeInode and walkEntries
		}
		if err := sharedEngine.claimInode(g, logical, path, key, false); errors.Is(err, unix.E2BIG) {
			return fmt.Errorf("the inode map is full: raise max_inodes in daemon.conf's [settings] and restart: %w", err)
		} else if err != nil {
			return fmt.Errorf("adding inode %s to map: %w", logical, err)
		}
		if isDir {
			if err := g.claimLocked(root, path, depth+1, held); err != nil {
				return err
			}
		}
	}
	return nil
}

// rootEntry returns the root's own guard_inodes row and where to stat it: the anchor, except that
// a read-only root which is a symlink records the link, as treeInode does for any entry.
func (g *Guard) rootEntry(root *rootHandle) (key GuardInodeKey, statPath string) {
	var st unix.Stat_t
	if g.mode == ModeReadOnly && unix.Lstat(g.path, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return GuardInodeKey{Dev: ebpf.KernelDev(unix.Major(st.Dev), unix.Minor(st.Dev)), Ino: st.Ino}, g.path
	}
	return root.key, root.proc
}

// scanRoot claims root and, for a directory, the tree below it, walking through root's fd. A guard
// outranked on a shared root claims nothing: the tree is the other resource's.
func (g *Guard) scanRoot(root *rootHandle) error {
	if rival := sharedEngine.outrankedOnRoot(g, root.key); rival != "" {
		log.Errorf("guard %s: CRITICAL: its root is the same directory as resource %s, reached through a "+
			"symlink — not scanning it; fix the path and reload the daemon", g.path, rival)
		return nil
	}
	key, statPath := g.rootEntry(root)
	if err := sharedEngine.claimInode(g, g.path, statPath, key, false); err != nil {
		return fmt.Errorf("adding inode %s to map: %w", g.path, err)
	}
	if !root.dir {
		return nil
	}
	add := func(p string) error {
		if p == root.proc {
			return nil // claimed above: the proc path itself is the magic link, not the tree
		}
		return g.addInode(p, root.logical(g.path, p))
	}
	return walkInodes(root.proc, g.recursive, g.depth, 0, add)
}

// reanchorRoot moves the root identity from oldKey to the pinned root: rescan through it, move the
// guard_config[3..4] anchor and g.rootKey, then evict oldKey. A stale anchor would stop guarding
// the recreated resource and deny whatever reuses the freed inode number.
func (g *Guard) reanchorRoot(oldKey GuardInodeKey, root *rootHandle) error {
	cfg, err := g.resConfig()
	if err != nil {
		return err
	}
	// guard_inode_free zeroed the anchor and dropped the row: one at oldKey now is a new file's.
	freed := cfg.RootIno == 0
	if err := g.scanRoot(root); err != nil {
		return err
	}
	// Before the anchor moves: from then on the old tree is unguarded (see releaseRootTrust).
	if err := releaseRootTrust(g.resID, oldKey); err != nil {
		return fmt.Errorf("untrusting libraries under the old root of %s: %w", g.path, err)
	}
	if err := g.updateRootKey(root); err != nil {
		return err
	}
	// Again: a trust apply that read the anchor before it moved may have put the row back.
	if err := releaseRootTrust(g.resID, oldKey); err != nil {
		return fmt.Errorf("untrusting libraries under the old root of %s: %w", g.path, err)
	}
	g.mu.Lock()
	g.staleRows = true
	g.mu.Unlock()
	if freed {
		return nil
	}
	if delErr := g.objs().GuardInodes.Delete(oldKey); delErr != nil && !errors.Is(delErr, cilium.ErrKeyNotExist) {
		log.Warnf("guard %s: evicting the stale root inode %+v: %v", g.path, oldKey, delErr)
	}
	return nil
}

// reanchorRefusal says why the root may not move from oldKey to root, "" if it may. A recreated
// root (fscrypt migration, backup restore, app rebuild) keeps its path, filesystem and is nobody
// else's; a root path re-pointed through an unguarded ancestor or a symlink would otherwise take
// over whatever it now names (another resource's tree, rows and all).
func (g *Guard) reanchorRefusal(oldKey GuardInodeKey, root *rootHandle, resolved string) string {
	switch {
	case root.resolved != resolved:
		return fmt.Sprintf("it now resolves to %s instead of %s", root.resolved, resolved)
	case root.key.Dev != oldKey.Dev:
		return "it moved to another filesystem"
	}
	if owner := sharedEngine.liveOwner(g.resID, root.key); owner != 0 {
		return fmt.Sprintf("its inode belongs to resource %d", owner)
	}
	if alive, err := g.anchorAlive(oldKey); err != nil || alive {
		return "the previous root still exists (an ancestor directory was moved or replaced)"
	}
	return ""
}

// anchorAlive reports whether key is still the anchor and no allowed operation released it. A
// root moved by an ancestor swap stays anchored (re-anchoring would leave that tree unguarded);
// guard_root_moved records one an allowed rename, unlink or rmdir released, and
// inode_free_security zeroes the anchor of one freed with no links. The hooks record before the
// kernel's own checks, so a failed delete leaves a record behind: it counts only once the root has
// left its slot, or a later ancestor swap would pass as that release.
func (g *Guard) anchorAlive(key GuardInodeKey) (bool, error) {
	cfg, err := g.resConfig()
	if err != nil {
		return false, err
	}
	if cfg.RootDev != key.Dev || cfg.RootIno != key.Ino {
		return false, nil
	}
	var moved GuardInodeKey
	if err := g.objs().GuardRootMoved.Lookup(g.resID, &moved); err != nil {
		return false, fmt.Errorf("reading moved root of resource slot %d: %w", g.resID, err)
	}
	if moved != key {
		return true, nil
	}
	g.mu.Lock()
	slot := g.rootSlot
	g.mu.Unlock()
	return slot.holds(key), nil
}

// clearRootMoved forgets a recorded root move: the anchor it released is gone or back in place.
func (g *Guard) clearRootMoved() error {
	if err := g.objs().GuardRootMoved.Put(g.resID, GuardInodeKey{}); err != nil {
		return fmt.Errorf("clearing moved root of resource slot %d: %w", g.resID, err)
	}
	return nil
}

// RootAnchor returns the root this guard is confined to and whether that inode still exists (see
// anchorAlive).
func (g *Guard) RootAnchor() (GuardInodeKey, bool, error) {
	g.mu.Lock()
	key := g.rootKey
	g.mu.Unlock()
	alive, err := g.anchorAlive(key)
	return key, alive, err
}

// HoldsRoot refuses f unless it is the root this guard was attached to: until then a path can be given another
// file or directory, which nothing guards. For whoever is about to unlock what f is.
func (g *Guard) HoldsRoot(f *os.File) error {
	st, err := statFD(int(f.Fd()))
	if err != nil {
		return fmt.Errorf("stating what is at %s: %w", g.path, err)
	}
	g.mu.Lock()
	key := g.rootKey
	g.mu.Unlock()
	if st.key != key {
		return fmt.Errorf("%s is not what its guard was attached to (inode %d, now inode %d): another one was put there",
			g.path, key.Ino, st.key.Ino)
	}
	return nil
}

// OwnsRootInode reports whether guard_inodes maps this guard's root inode to its own resource. A
// root claimed first by an enclosing resource (claimInode keeps it when the chain can't be verified)
// is judged by that resource's mode, not this guard's.
func (g *Guard) OwnsRootInode() (bool, error) {
	g.mu.Lock()
	key := g.rootKey
	g.mu.Unlock()
	var owner uint32
	if err := g.objs().GuardInodes.Lookup(key, &owner); err != nil {
		if errors.Is(err, cilium.ErrKeyNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("looking up root inode of %s: %w", g.path, err)
	}
	return owner == g.resID, nil
}

// sweepRoot re-anchors a root whose inode changed. handled: the sweep must not re-scan by mtime
// this tick (re-anchored, or refused: a refused root's path names a tree that is not ours).
func (g *Guard) sweepRoot(root *rootHandle) (handled bool, err error) {
	g.mu.Lock()
	oldKey, resolved, refused := g.rootKey, g.rootReal, g.anchorRefused
	g.mu.Unlock()
	if root.key == oldKey && root.resolved == resolved {
		// A move whose rename failed, or that was undone, must not release the root later.
		return false, g.clearRootMoved()
	}
	if why := g.reanchorRefusal(oldKey, root, resolved); why != "" {
		if refused != root.key {
			log.Errorf("guard %s: CRITICAL: refusing to re-anchor the guard root: %s. Keeping the old "+
				"anchor; restore the path or reload the daemon after verifying it", g.path, why)
			g.mu.Lock()
			g.anchorRefused = root.key
			g.mu.Unlock()
		}
		return true, nil
	}
	// The whole subtree is new (new inodes even for same names): re-scan fully, including the
	// root's entry, before moving the anchor. Stale non-root entries age out via inode GC.
	return true, g.reanchorRoot(oldKey, root)
}

// SweepInodes is the cheap periodic refresh of guard_inodes (a full re-walk per tick cost ~14%
// daemon CPU):
//   - root whose inode changed (deleted and recreated): re-anchor, unthrottled, unless the path
//     now names something else (reanchorRefusal);
//   - directory root: otherwise re-scan the top level only if the dir mtime moved. Deeper
//     additions are covered by the path_mkdir hook and the ancestor walk;
//   - something left the tree (guard_rows_left, a moved anchor): ReconcileInodes.
func (g *Guard) SweepInodes() error {
	if err := g.sweepTree(); err != nil {
		return err
	}
	left, err := g.leftRows()
	if err != nil {
		return err
	}
	g.mu.Lock()
	due := g.staleRows || left != g.rowsLeft
	g.mu.Unlock()
	if !due {
		return nil
	}
	return g.ReconcileInodes()
}

func (g *Guard) leftRows() (n uint64, err error) {
	if err := g.objs().GuardRowsLeft.Lookup(g.resID, &n); err != nil {
		return 0, fmt.Errorf("reading what left the tree of %s: %w", g.path, err)
	}
	return n, nil
}

func (g *Guard) sweepTree() error {
	root, err := openRoot(g.path)
	if err != nil {
		return fmt.Errorf("stating guarded path %s: %w", g.path, err)
	}
	defer root.close()
	g.noteRootMount(root)

	if handled, anchorErr := g.sweepRoot(root); anchorErr != nil || handled || !root.dir {
		if handled && anchorErr == nil && root.dir {
			g.markSwept(root)
		}
		return anchorErr
	}

	var st unix.Stat_t
	if statErr := unix.Fstat(root.fd, &st); statErr != nil {
		return fmt.Errorf("stating guarded path %s: %w", g.path, statErr)
	}
	mtime := time.Unix(st.Mtim.Unix())
	g.mu.Lock()
	// Re-walk only when a top-level entry changed, and no more often than dirRescanMinGap; new
	// subtrees meanwhile are covered by path_mkdir and the ancestor walk.
	skip := mtime.Equal(g.sweepRootMtime) || time.Since(g.sweepLastFull) < dirRescanMinGap
	g.mu.Unlock()
	if skip {
		return nil
	}
	if scanErr := g.scanRoot(root); scanErr != nil {
		return scanErr
	}
	g.markSwept(root)
	return nil
}

func (g *Guard) markSwept(root *rootHandle) {
	var st unix.Stat_t
	if unix.Fstat(root.fd, &st) != nil {
		return
	}
	now := time.Now()
	g.mu.Lock()
	g.sweepRootMtime = time.Unix(st.Mtim.Unix())
	g.sweepLastFull = now
	g.mu.Unlock()
}

const dirRescanMinGap = 5 * time.Minute

// addErrKind classifies a failed addInode stat for the walk.
type addErrKind int

const (
	addErrOther   addErrKind = iota // unclassified failure: entry skipped
	addErrMissing                   // ENOENT/ENOTDIR: entry vanished mid-walk
	addErrFull                      // E2BIG: inode map full
)

// classifyAddErr maps an add error to walk semantics: E2BIG degrades coverage (open/read survive
// via the ancestor walk); anything else is logged and skipped.
func classifyAddErr(path string, err error) addErrKind {
	switch {
	case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ENOTDIR):
		return addErrMissing
	case errors.Is(err, unix.E2BIG):
		log.Warnf("guard inode map full while scanning %s: continuing with degraded coverage", path)
		return addErrFull
	default:
		log.Warnf("guard: skipping unreadable entry %s: %v", path, err)
		return addErrOther
	}
}

// walkInodes walks dir depth-first, calling add for dir and every entry: ENOENT/ENOTDIR and other
// per-entry stat errors are skipped with a warning; E2BIG stops the walk with degraded coverage
// (open/read survive via the ancestor walk); a dir whose every entry fails to stat is almost
// certainly locked fscrypt (error).
func walkInodes(dir string, recursive bool, depthLimit, currentDepth int, add func(string) error) error {
	if err := add(dir); err != nil {
		switch classifyAddErr(dir, err) {
		case addErrMissing, addErrFull:
			// Root vanished mid-walk (nothing left to scan) or map already full: stop without failing.
			return nil
		default:
			return fmt.Errorf("adding inode %s: %w", dir, err)
		}
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("reading %s: %w", dir, err)
	}

	return walkEntries(dir, entries, recursive, depthLimit, currentDepth, add)
}

// walkEntries visits one directory level; errors only if a nested recursion fails or every entry
// failed to stat (locked-encrypted-tree signature).
func walkEntries(dir string, entries []os.DirEntry, recursive bool, depthLimit, currentDepth int, add func(string) error) error {
	total := 0
	missing := 0
	descend := recursive && (depthLimit <= 0 || currentDepth+1 < depthLimit)
	for _, entry := range entries {
		fullPath := filepath.Join(dir, entry.Name())
		if entry.IsDir() {
			if !descend {
				continue
			}
			if err := walkInodes(fullPath, recursive, depthLimit, currentDepth+1, add); err != nil {
				return err
			}
			continue
		}
		total++
		if err := add(fullPath); err != nil {
			switch classifyAddErr(fullPath, err) {
			case addErrMissing:
				missing++
			case addErrFull:
				return nil
			}
		}
	}

	if total > 0 && missing == total {
		return fmt.Errorf("all %d entries under %s failed to stat: the directory is probably fscrypt-encrypted and locked (unlock it before building the guard)",
			total, dir)
	}
	return nil
}

// walkLiveEntries mirrors walkInodes but is strict at the root: reconcile must not mistake a
// momentarily unreadable root (e.g. mid fscrypt lock/unlock) for an empty tree and evict
// everything, so a root add() failure is a hard error. Below the root, per-entry tolerance is
// unchanged (a vanished file is simply not live).
func walkLiveEntries(root string, recursive bool, depthLimit int, add func(string) error) error {
	if err := add(root); err != nil {
		return fmt.Errorf("collecting root inode %s: %w", root, err)
	}

	entries, err := os.ReadDir(root)
	if err != nil {
		return fmt.Errorf("reading %s: %w", root, err)
	}
	return walkEntries(root, entries, recursive, depthLimit, 0, add)
}

// liveInodeKeys stats the guarded tree now, for ReconcileInodes to diff against guard_inodes.
// Errors whenever the walk can't be trusted as complete, collecting nothing — including when the
// root path no longer names the anchored root (it would judge our rows against another tree).
func (g *Guard) liveInodeKeys() (map[GuardInodeKey]struct{}, error) {
	root, err := g.openAnchoredRoot()
	if err != nil {
		return nil, err
	}
	defer root.close()
	entry, _ := g.rootEntry(root)
	live := map[GuardInodeKey]struct{}{root.key: {}, entry: {}}
	if !root.dir {
		return live, nil
	}
	marked, err := sharedEngine.leftMarks(g.resID)
	if err != nil {
		return nil, err
	}
	var unread error
	collect := func(path string) error {
		if path == root.proc {
			return nil
		}
		// Same stat flavor as addInode: populate and reconcile must agree on each path's inode.
		key, viaLink, err := g.treeInode(path)
		if err != nil {
			if !viaLink && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ENOTDIR) {
				unread = err // in the tree, but its row can't be told from a stale one
			}
			return err
		}
		live[key] = struct{}{}
		if _, ok := marked[key]; ok {
			g.dropMootMark(path, root.logical(g.path, path), key)
		}
		return nil
	}
	if err := walkLiveEntries(root.proc, g.recursive, g.depth, collect); err != nil {
		return nil, err
	}
	return live, unread
}

// TaintSlot is the slot this guard's tainted processes are judged by, for the AdoptTaint of the guard
// replacing it.
func (g *Guard) TaintSlot() uint32 { return g.resID }

// AdoptTaint moves the processes tainted by from's content alone to this guard, in the kernel and
// one swap each: a process that gains another resource's content meanwhile keeps the merged taint.
// resGlobal marks one holding several resources' content, which stays.
func (g *Guard) AdoptTaint(from uint32) error {
	if err := runSyscall(g.objs().GuardCarryTaint, struct{ From, To uint32 }{from, g.resID}); err != nil {
		return fmt.Errorf("carrying taint from slot %d to %s: %w", from, g.path, err)
	}
	return nil
}

// ReconcileInodes deletes guard_inodes entries whose (dev, ino) no longer belongs to anything under
// the tree. Everything else only adds, and a row is proof wherever its file is reached from
// (guarded_by_other_name): what left the tree would stay denied.
//
// Over-evicting is unsafe (a file held through a removed outside name is guarded by its row alone), so it
// deletes nothing unless liveInodeKeys returns a complete, error-free walk, only what a second walk misses
// too (a rename can carry a file past one), and never the root key.
func (g *Guard) ReconcileInodes() error {
	left, err := g.leftRows() // before the walks: a later move counts again
	if err != nil {
		return err
	}
	stale, err := g.staleRowKeys()
	if err != nil {
		return err
	}
	if len(stale) > 0 {
		again, walkErr := g.liveInodeKeys()
		if walkErr != nil {
			return fmt.Errorf("second inode GC walk incomplete for %s, skipping this cycle: %w", g.path, walkErr)
		}
		stale = slices.DeleteFunc(stale, func(k GuardInodeKey) bool { _, ok := again[k]; return ok })
	}
	evicted, err := g.evictRows(stale)
	if err != nil {
		return err
	}
	if evicted > 0 {
		log.Infof("guard %s: evicted %d stale inode(s) no longer present on disk", g.path, evicted)
	}
	g.mu.Lock()
	g.rowsLeft, g.staleRows = left, false
	g.mu.Unlock()
	return nil
}

// staleRowKeys lists this resource's rows but the root's that a walk of the tree didn't meet.
func (g *Guard) staleRowKeys() ([]GuardInodeKey, error) {
	// Before the walk: a row the kernel adds meanwhile isn't a candidate. The map is shared by every
	// resource; another resource's rows are not ours to judge.
	owned, err := inodeRowsOf(g.objs().GuardInodes, g.resID)
	if err != nil {
		return nil, fmt.Errorf("iterating guard_inodes for %s: %w", g.path, err)
	}
	live, err := g.liveInodeKeys()
	if err != nil {
		return nil, fmt.Errorf("inode GC walk incomplete for %s, skipping this cycle: %w", g.path, err)
	}
	g.mu.Lock()
	rootKey := g.rootKey
	g.mu.Unlock()
	return slices.DeleteFunc(owned, func(k GuardInodeKey) bool {
		_, ok := live[k]
		return ok || k == rootKey
	}), nil
}

func (g *Guard) evictRows(stale []GuardInodeKey) (evicted int, err error) {
	for _, k := range stale {
		// Re-read: a row another resource claimed since the walk is not ours to delete.
		var cur uint32
		if g.objs().GuardInodes.Lookup(k, &cur) != nil || cur != g.resID {
			continue
		}
		// Saved over the root since the walk: the kernel guards it, the next follow anchors it.
		var next GuardInodeKey
		if g.objs().GuardRootNext.Lookup(g.resID, &next) != nil || next == k {
			continue
		}
		if delErr := g.objs().GuardInodes.Delete(k); delErr != nil && !errors.Is(delErr, cilium.ErrKeyNotExist) {
			return evicted, fmt.Errorf("evicting stale inode from guard_inodes for %s: %w", g.path, delErr)
		}
		evicted++
	}
	return evicted, nil
}

func (g *Guard) Events() <-chan GuardEvent {
	return g.events
}

func (g *Guard) Start() error {
	// Events arrive from the shared engine's reader, which routes each one by resource id.
	log.Infof("guard started \u2014 guarding: %s", g.path)
	g.syncQuietAllow()

	if g.mode == ModeWhitelist && len(g.binaries) > 0 {
		g.startBinaryHashVerifier()
	}
	return nil
}

// BPF degradation counter slots (guard_degrade).
const (
	degradeInodesFull = 0 // guard_inodes map full: discovery adds dropped
	degradeTaintFull  = 1 // guard_tainted_pids map full: taint stamps lost
	degradeLeftFull   = 2 // guard_left_behind map full: deletes and replacements refused
)

const degradeWatchInterval = 30 * time.Second

var degradeLabels = [...]string{
	degradeInodesFull: "guard_inodes map full: runtime inode discovery dropped entries, coverage degrades to the ancestor walk",
	degradeTaintFull:  "tainted-pids map full: processes that read a secret can be inspected (/proc), not attached to",
	degradeLeftFull: "left-behind map full: deleting or replacing a guarded file that has other hard links is refused; " +
		"restart to clear it",
}

// degradeWatchLoop logs otherwise-silent BPF-side degradation (kernel map allocation failures
// reduce inode-discovery coverage or disable ptrace protection) while the engine lives. One per
// engine: guard_degrade is shared by every resource. Observability only.
func (e *engine) degradeWatchLoop(done <-chan struct{}) {
	ticker := time.NewTicker(degradeWatchInterval)
	defer ticker.Stop()
	var seen [len(degradeLabels)]uint64
	for tick := 1; ; tick++ {
		select {
		case <-done:
			return
		case <-ticker.C:
			e.reportDegradation(done, &seen)
			if tick%occupancyEveryTicks == 0 {
				WarnInodeOccupancy() // runtime discovery grows the map between populates
			}
		}
	}
}

// occupancyEveryTicks: guard_inodes is counted every 10 min (a full-map walk).
const occupancyEveryTicks = int(10 * time.Minute / degradeWatchInterval)

func (e *engine) reportDegradation(done <-chan struct{}, seen *[len(degradeLabels)]uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	select {
	case <-done:
		return // stopped (under e.mu): e.objs is closed or belongs to a later start
	default:
	}
	for slot, label := range degradeLabels {
		var count uint64
		if err := e.objs.GuardDegrade.Lookup(uint32(slot), &count); err != nil {
			continue
		}
		if count > seen[slot] {
			log.Warnf("guard: degraded coverage: %s (%d time(s) so far)", label, count)
			seen[slot] = count
		}
	}
}

// binaryVerifyState is the verifier's pinned identity of an admitted binary: inode key, content
// hash, and the stat fingerprint it was computed from (unchanged binaries aren't re-hashed).
type binaryVerifyState struct {
	key     GuardInodeKey
	stat    ebpf.BinaryStat
	hash    [32]byte
	hashed  bool // a real content hash has been taken at least once
	demoted bool
}

// binaryHashVerifyInterval is short because an unchanged binary costs one stat and no read
// (verifyBinaryHashesOnce).
const binaryHashVerifyInterval = 10 * time.Second

// startBinaryHashVerifier pins each admitted binary's content hash and periodically re-verifies it:
// identity is the exe inode alone, so anyone who can write an admitted binary outside the guarded
// tree could replace it in place and inherit the allow. A same-inode hash change demotes the entry
// to GUARD_BLOCK until the inode changes (a package-style replacement is re-admitted by
// ReSyncBinaries/reload and re-pinned next tick).
func (g *Guard) startBinaryHashVerifier() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.binaryVerifyStates = make(map[string]*binaryVerifyState, len(g.binaries))
	for _, b := range g.binaries {
		canonical := canonicalBinaryPath(b.Path)
		key, ok := g.deployed[canonical]
		if !ok {
			continue // deferred and not yet resolved: nothing admitted yet
		}
		g.binaryVerifyStates[canonical] = newVerifyState(key, b.Hash)
	}
	g.verifyStop = make(chan struct{})
	go g.verifyBinaryHashLoop()
}

// binaryVerifyPulse: one shared tick for every guard's verifier (see pulse.Sub's delivery rule).
var binaryVerifyPulse = pulse.New(binaryHashVerifyInterval)

func (g *Guard) verifyBinaryHashLoop() {
	tick := binaryVerifyPulse.Subscribe()
	for {
		select {
		case <-g.verifyStop:
			return
		case <-tick.C():
			tick.Ack()
			g.verifyBinaryHashesOnce()
		}
	}
}

// verifyBinaryHashesOnce re-hashes binaries whose stat fingerprint moved and demotes same-inode
// replacements. States are owned by this goroutine (extended by ReSyncBinaries under g.mu), so no
// extra locking.
func (g *Guard) verifyBinaryHashesOnce() {
	g.mu.Lock()
	states := make(map[string]*binaryVerifyState, len(g.binaryVerifyStates))
	maps.Copy(states, g.binaryVerifyStates)
	g.mu.Unlock()

	for canonical, st := range states {
		if !st.demoted && g.awaitsRelease(st.key) && !g.takeBackHeld(canonical, st) {
			continue
		}
		fp, err := ebpf.StatBinary(canonical)
		if err != nil {
			continue // vanished mid-update: ReSyncBinaries handles it
		}
		// Same inode and size/mtime/ctime: an in-place overwrite always bumps mtime/ctime, so
		// unchanged. No read.
		if st.hashed && (GuardInodeKey{Dev: fp.Dev, Ino: fp.Ino}) == st.key.Real() && fp == st.stat {
			continue
		}

		// Inode and fingerprint from the fd hashed, not the stat above: a rename in between can't
		// pin one inode's content to another's key.
		entry, fp, err := hashPathShared(canonical)
		if err != nil {
			continue // unreadable right now: keep the current decision
		}
		hash := entry.Hash
		if (GuardInodeKey{Dev: fp.Dev, Ino: fp.Ino}) != st.key.Real() {
			g.adoptReplacedIdentity(canonical, st, fp, hash)
			continue
		}
		st.stat = fp
		st.hashed = settled(fp) // a fresh one is re-read next tick
		if !st.demoted && hash != st.hash {
			g.demoteInPlace(canonical, st)
		}
	}
}

// demoteInPlace blocks st's key: same inode, different content, so it was rewritten in place (fail
// closed). Once demoted the entry stays blocked.
func (g *Guard) demoteInPlace(canonical string, st *binaryVerifyState) {
	if exeGone(st.key) {
		return // not in place: a new file reuses a freed inode's number (supersede.go)
	}
	if putErr := g.putExeAction(st.key, uint8(GUARD_BLOCK)); putErr != nil {
		log.Errorf("guard %s: demoting in-place replaced binary %s: %v", g.path, canonical, putErr)
		return
	}
	st.demoted = true
	log.Errorf("guard %s: whitelisted binary %s was modified in place (inode unchanged, hash changed) \u2014 whitelist entry demoted to BLOCK", g.path, canonical)
}

// adoptReplacedIdentity re-pins st to a new inode at canonical. ReSyncBinaries owns re-admission,
// so only an inode it admitted is adopted; a refused one must not be pinned as the binary's.
func (g *Guard) adoptReplacedIdentity(canonical string, st *binaryVerifyState, fp ebpf.BinaryStat, hash [32]byte) {
	freshKey := GuardInodeKey{Dev: fp.Dev, Ino: fp.Ino}
	g.mu.Lock()
	deployedKey := g.deployed[canonical]
	g.mu.Unlock()
	if deployedKey.Real() != freshKey {
		return
	}
	st.key = deployedKey
	st.stat = fp
	st.hash = hash
	st.hashed = settled(fp)
	st.demoted = false
}

// parseGuardEvent decodes one ringbuf record, returning the event and the resource that produced
// it. The engine calls it once per record and routes the result.
func parseGuardEvent(raw []byte) (*GuardEvent, uint32, bool) {
	var be bpfGuardEvent
	if !decodeGuardEvent(raw, &be) {
		log.Errorf("decode guard event: short record (%d of %d bytes)", len(raw), bpfGuardEventSize)
		return nil, 0, false
	}

	fe := be.toFileEvent()
	fe.Timestamp = time.Now().UnixNano()

	ge := &GuardEvent{
		FileEvent: fe,
		Blocked:   be.Blocked != 0,
		FsGate:    fsGateLabel(be.Reason),
		Process:   processGateLabel(be.Reason),
		Suspect:   suspectLabel(be.Reason),
		Exe:       GuardInodeKey{Dev: be.ExeDev, Ino: be.ExeIno},
	}
	switch be.Reason & guardReasonGateMask {
	case guardReasonPortAddr:
		ge.Dest = PortAddrLabel
	case guardReasonPortSMC:
		ge.Dest = PortSMCLabel
	}
	if ge.Process != "" {
		// The kernel sends the other task's comm in path and its tgid in fd.
		ge.Path = fmt.Sprintf("pid=%d comm=%s", be.FD, ge.Path)
		if ge.Dest != "" {
			// READ = /proc metadata only; ATTACH = memory access.
			ge.Path += " mode=" + ge.Dest
			ge.Dest = ""
		}
		if ge.Suspect != "" {
			ge.Path += " caller=" + ge.Suspect // why a whitelisted program was refused
		}
	}
	return ge, be.ResID, true
}

// noteRootMount records the mount root was reached through; mountinfo is re-read only when the
// mount id changed (a remount, a vault mounted after unlock).
func (g *Guard) noteRootMount(root *rootHandle) {
	if m := g.rootMount.Load(); m != nil && m.ID == root.mnt {
		return
	}
	m, err := ebpf.MountByID(root.mnt)
	if err != nil {
		log.Debugf("guard %s: event paths stay filesystem-relative: %v", g.path, err)
		g.rootMount.Store(nil)
		return
	}
	g.rootMount.Store(&m)
}

// localizePaths rewrites a file event's paths, which the BPF dentry walk yields relative to the
// superblock root, to absolute ones through the root's mount. Root confinement means every file
// event of this slot walked through the root's dentry, so it is on the root's filesystem. Display
// only: no decision reads these paths.
func (g *Guard) localizePaths(ev *GuardEvent) {
	if g.port != 0 && ev.Path == "" {
		ev.Path = g.path // a port decision has no dentry: name the section's anchor
		return
	}
	m := g.rootMount.Load()
	if m == nil || (m.Root == "/" && m.Mountpoint == "/") {
		return
	}
	if p, ok := m.MountPath(ev.Path); ok {
		ev.Path = p
	}
	// Only RENAME and HARDLINK walk dest from a dentry; SYMLINK's is the link body.
	if ev.Type == ebpf.EventRename || ev.Type == ebpf.EventHardlink {
		if p, ok := m.MountPath(ev.Dest); ok {
			ev.Dest = p
		}
	}
}

// dispatch delivers one decoded event to this guard's consumer.
//
// Never blocks: one reader now serves every resource, so waiting on a slow or absent consumer
// would stall event delivery for ALL of them (the daemon runs dozens). A full channel drops the
// event and counts it, which costs only telemetry — enforcement already happened in the kernel,
// synchronously, and the BPF ringbuf itself drops on overflow for the same reason.
func (g *Guard) dispatch(ev *GuardEvent) {
	if tap := g.tap.Load(); tap != nil {
		(*tap)(*ev)
	}
	if !g.Reports(ev) {
		return
	}
	// comm is telemetry: the spoof warning is diagnostic only, never enforcement (BPF decisions
	// key on exe inode).
	local := *ev
	g.checkCommSpoof(&local)

	select {
	case g.events <- local:
	case <-g.done:
	default:
		if local.Blocked {
			logBacklogDenial(local.ResourceLabel(g.path), &local) // audit data: never lost behind a flood of allowed events
			return
		}
		if dropped := g.eventsDropped.Add(1); dropped == 1 || dropped%1000 == 0 {
			log.Warnf("guard %s: event consumer is not keeping up, %d allowed event(s) dropped — "+
				"enforcement is unaffected, only reporting", g.path, dropped)
		}
	}
}

// SetEventTap hands fn every event this guard reads, allowed ones included whatever the consumer
// filters (WithoutAllowedEvents); nil removes it. fn runs on the ringbuf reader: it must not block.
func (g *Guard) SetEventTap(fn func(GuardEvent)) {
	if fn == nil {
		g.tap.Store(nil)
	} else {
		g.tap.Store(&fn)
	}
	g.syncQuietAllow()
}

// syncQuietAllow stops the kernel emitting this resource's allowed events while nobody reads them
// (WithoutAllowedEvents and no tap: FORWARD's idle timer counts the granted binaries' allowed
// events). Reporting only: a failed write keeps today's behavior or, for a tap, ends a grant early.
func (g *Guard) syncQuietAllow() {
	var quiet uint8
	if g.dropAllowed && g.tap.Load() == nil {
		quiet = 1
	}
	if err := g.objs().GuardQuietAllow.Put(g.resID, quiet); err != nil {
		log.Warnf("guard %s: setting allowed-event reporting (quiet=%d): %v", g.path, quiet, err)
	}
}

// Reports reports whether the guard queues ev for its consumer; a denial always is.
func (g *Guard) Reports(ev *GuardEvent) bool {
	if ev.Blocked {
		return true
	}
	return !g.dropAllowed && (g.quietPID == 0 || ev.PID != g.quietPID)
}

// logBacklogDenial prints ev in the daemon's DAEMON DENIED layout (scripts/trace-app-libs.sh
// parses it); commFullPath is best-effort telemetry, "~" when unresolved.
func logBacklogDenial(resource string, ev *GuardEvent) {
	op := ev.Op()
	exe := "~"
	if target, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", ev.PID)); err == nil {
		exe = logging.SanitizeText(target)
	}
	fmt.Fprintf(os.Stderr, "<4>DAEMON DENIED  op=%s  comm=%s  commFullPath=%s  pid=%d  uid=%d  resource=%s  path=%s\n",
		op, logging.SanitizeText(ev.Comm), exe, ev.PID, ev.UID, logging.SanitizeText(resource),
		logging.SanitizeText(ev.Path))
}

// checkCommSpoof warns when an event's comm claims a guarded binary's name but the real binary
// differs (also for blocked events). Binaries that rename their threads (Chromium, Bun) are normal
// and don't warn.
func (g *Guard) checkCommSpoof(ge *GuardEvent) {
	// Cheap string gate first: this runs per event and most comms don't collide; only a collision
	// warrants a /proc lookup.
	if !commMatchesGuardedBinary(ge.Comm, g.binaries) {
		return
	}

	link := fmt.Sprintf("/proc/%d/exe", ge.PID)
	exePath, err := os.Readlink(link)
	if err != nil {
		return
	}
	if g.isGuardedBinary(exePath) {
		return
	}
	if truncComm(filepath.Base(strings.TrimSuffix(exePath, " (deleted)"))) == ge.Comm {
		if ge.Blocked {
			g.reportNamesake(ge, link, exePath)
		}
		return
	}

	log.Warnf("process %d (%s) spoofed comm \u2014 actual binary: %s",
		ge.PID, ge.Comm, exePath)
}

// reportNamesake says, once per executable inode, that a denied program under its own name is not
// the listed file of that name: another copy, a new version, or a container's (whose path is the
// container's own, hence the inode comparison).
func (g *Guard) reportNamesake(ge *GuardEvent, link, exePath string) {
	exe, err := os.Stat(link)
	if err != nil {
		return
	}
	var listed string
	for _, b := range g.binaries {
		if truncComm(filepath.Base(b.Path)) != ge.Comm {
			continue
		}
		if fi, err := os.Stat(b.Path); err == nil && os.SameFile(fi, exe) {
			return
		}
		listed = b.Path
	}
	st, ok := exe.Sys().(*syscall.Stat_t)
	if !ok || !g.namesakes.firstTime(GuardInodeKey{Dev: st.Dev, Ino: st.Ino}) {
		return
	}
	log.Warnf("process %d runs %s, a different file than the listed %s: it has no access of its own. "+
		"A new version is admitted by the next catalog refresh, or by `app-listener trust` when it asks for it",
		ge.PID, logging.SanitizeText(exePath), logging.SanitizeText(listed))
}

// maxNamesakes bounds the inodes seenKeys remembers; past it the set starts over.
const maxNamesakes = 256

type seenKeys struct {
	mu   sync.Mutex
	seen map[GuardInodeKey]struct{}
}

func (s *seenKeys) firstTime(key GuardInodeKey) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.seen[key]; ok {
		return false
	}
	if s.seen == nil || len(s.seen) >= maxNamesakes {
		s.seen = make(map[GuardInodeKey]struct{})
	}
	s.seen[key] = struct{}{}
	return true
}

// truncComm cuts name as the kernel does a comm (TASK_COMM_LEN).
func truncComm(name string) string {
	return name[:min(len(name), 15)]
}

// commMatchesGuardedBinary reports whether comm claims a guarded binary's name; the kernel
// truncates comm to 15 bytes (TASK_COMM_LEN), so both sides are truncated.
func commMatchesGuardedBinary(comm string, binaries []BinaryEntry) bool {
	for _, b := range binaries {
		if comm == truncComm(filepath.Base(b.Path)) {
			return true
		}
	}
	return false
}

func (g *Guard) isGuardedBinary(exePath string) bool {
	// Resolve the process's exe once, not once per whitelist entry.
	absExe, absErr := filepath.EvalSymlinks(exePath)
	for _, b := range g.binaries {
		canonical := g.canonicalPaths[b.Path]
		if canonical == "" {
			canonical = b.Path // guard created without canonical map
		}
		if exePath == b.Path || exePath == canonical {
			return true
		}
		if absErr == nil && (absExe == b.Path || absExe == canonical) {
			return true
		}
	}
	return false
}

func (g *Guard) Stop() {
	g.policyMu.Lock()
	defer g.policyMu.Unlock()
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.stopped {
		return
	}
	g.stopped = true
	g.releaseHeldLocked()
	if g.verifyStop != nil {
		close(g.verifyStop)
		g.verifyStop = nil
	}
	close(g.done)
	if g.handingOver && sharedEngine.retainSlot(g.resID) {
		return
	}
	g.cleanup()
}

// cleanup retires this resource. The shared LSM links stay attached while any other guard holds
// the engine, so a reload that swaps resources never drops enforcement.
func (g *Guard) cleanup() {
	// Before the rows go (see releaseRootTrust); Stop can't refuse, so a failure is only logged.
	if err := releaseRootTrust(g.resID, g.rootKey); err != nil {
		log.Errorf("guard %s: CRITICAL: could not untrust libraries under the released root (%v) — "+
			"they stay loadable by its writers until the next reload", g.path, err)
	}
	sharedEngine.unpublishPort(g)
	sharedEngine.forgetResource(g.resID)
	g.dropResourceState()
	g.unpinSelfMaps()
	sharedEngine.release(g.resID)
}

// dropResourceState removes this resource's rows from the shared maps, so a slot reused later
// starts empty and no stale inode can be judged by another resource's policy.
func (g *Guard) dropResourceState() {
	if sharedEngine.objs.GuardInodes == nil {
		return // engine already torn down
	}
	if err := sharedEngine.releaseInodes(g.resID); err != nil {
		log.Warnf("guard %s: clearing inode entries: %v", g.path, err)
	}
	if err := deleteResKeys(g.objs().GuardExeActions, g.resID); err != nil {
		log.Warnf("guard %s: clearing whitelist entries: %v", g.path, err)
	}
	if err := deleteResKeys(g.objs().GuardExeEvents, g.resID); err != nil {
		log.Warnf("guard %s: clearing event masks: %v", g.path, err)
	}
	// Only if still ours: a reload registers the same path for the replacement guard before this
	// one stops, and deleting it then would drop that guard's symlink-target check.
	var owner uint32
	if g.objs().GuardPath.Lookup(g.pathKey(), &owner) == nil && owner == g.resID {
		if err := g.objs().GuardPath.Delete(g.pathKey()); err != nil && !errors.Is(err, cilium.ErrKeyNotExist) {
			log.Warnf("guard %s: clearing watch path: %v", g.path, err)
		}
	}
}

// deleteInoKeys drops every row of a (res_id, inode)-keyed map naming exe, whatever the resource.
// Keys only, as deleteResKeys.
func deleteInoKeys(m *cilium.Map, exe GuardInodeKey) error {
	var stale []GuardResInodeKey
	var next GuardResInodeKey
	var prev any
	for {
		err := m.NextKey(prev, &next)
		if errors.Is(err, cilium.ErrKeyNotExist) {
			break
		}
		if err != nil {
			return err
		}
		if next.Ino.Real() == exe {
			stale = append(stale, next)
		}
		cur := next
		prev = cur
	}
	for i := range stale {
		if err := m.Delete(stale[i]); err != nil && !errors.Is(err, cilium.ErrKeyNotExist) {
			return err
		}
	}
	return nil
}

// deleteResKeys drops every row of a (res_id, inode)-keyed map belonging to res. It walks keys only
// (NextKey): the maps it serves have different value types, and a mismatched value makes Iterate
// fail on the first row — leaving the rows behind for whichever resource reuses the slot id.
func deleteResKeys(m *cilium.Map, res uint32) error {
	var stale []GuardResInodeKey
	var cur, next GuardResInodeKey
	var prev any // nil starts from the first key
	for {
		err := m.NextKey(prev, &next)
		if errors.Is(err, cilium.ErrKeyNotExist) {
			break
		}
		if err != nil {
			return err
		}
		if next.ResId == res {
			stale = append(stale, next)
		}
		cur = next
		prev = cur
	}
	for i := range stale {
		if err := m.Delete(stale[i]); err != nil && !errors.Is(err, cilium.ErrKeyNotExist) {
			return err
		}
	}
	return nil
}

type bpfGuardEvent struct {
	PID     uint32
	UID     uint32
	GID     uint32
	Type    uint32
	FD      uint32
	Blocked uint32
	Reason  uint32
	ResID   uint32
	ExeDev  uint64
	ExeIno  uint64
	Comm    [16]byte
	Path    [256]byte
	Dest    [256]byte
	KTime   uint64
}

// bpfGuardEventSize is struct guard_event's wire size (guard.bpf.c): 8 x u32, 2 x u64, comm, path,
// dest, ktime. Keep in sync with the C layout.
const bpfGuardEventSize = 8*4 + 2*8 + 16 + 256 + 256 + 8

// decodeGuardEvent fills e from a ringbuf record at fixed offsets: binary.Read's reflection was the
// reader's main cost. False for a short record.
func decodeGuardEvent(raw []byte, e *bpfGuardEvent) bool {
	if len(raw) < bpfGuardEventSize {
		return false
	}
	le := binary.LittleEndian
	e.PID = le.Uint32(raw[0:4])
	e.UID = le.Uint32(raw[4:8])
	e.GID = le.Uint32(raw[8:12])
	e.Type = le.Uint32(raw[12:16])
	e.FD = le.Uint32(raw[16:20])
	e.Blocked = le.Uint32(raw[20:24])
	e.Reason = le.Uint32(raw[24:28])
	e.ResID = le.Uint32(raw[28:32])
	e.ExeDev = le.Uint64(raw[32:40])
	e.ExeIno = le.Uint64(raw[40:48])
	copy(e.Comm[:], raw[48:64])
	copy(e.Path[:], raw[64:320])
	copy(e.Dest[:], raw[320:576])
	e.KTime = le.Uint64(raw[576:584])
	return true
}

func (e *bpfGuardEvent) toFileEvent() ebpf.FileEvent {
	return ebpf.FileEvent{
		PID:   e.PID,
		UID:   e.UID,
		GID:   e.GID,
		Type:  ebpf.EventType(e.Type),
		FD:    e.FD,
		Comm:  ebpf.Cstr(e.Comm[:]),
		Path:  ebpf.Cstr(e.Path[:]),
		Dest:  ebpf.Cstr(e.Dest[:]),
		KTime: e.KTime,
	}
}

// resKey scopes an executable's inode to this resource: a binary whitelisted for one resource must
// not inherit that allow on another.
func (g *Guard) resKey(ik GuardInodeKey) GuardResInodeKey {
	return GuardResInodeKey{ResId: g.resID, Ino: ik}
}

// putExeAction records a whitelist/blacklist decision for this resource, keeping the shared
// cross-resource views in step when it is an allow.
func (g *Guard) putExeAction(ik GuardInodeKey, action uint8) error {
	if ik.tagged() {
		if err := sharedEngine.ensureMulticall(ik.Real()); err != nil {
			return err
		}
		// A blacklist also blocks the exec whose applet wasn't attested: `exec -a x cat` runs cat.
		if action == GUARD_BLOCK && g.mode == ModeBlacklist {
			if err := g.objs().GuardExeActions.Put(g.resKey(ik.withTag(mcTagNone)), action); err != nil {
				return err
			}
		}
	}
	if action == GUARD_ALLOW || action == GUARD_ALLOW_ROOT {
		if err := sharedEngine.noteAllowUntraced(g.resID, ik, action); err != nil {
			return err
		}
		return g.objs().GuardExeActions.Put(g.resKey(ik), action)
	}
	if err := g.objs().GuardExeActions.Put(g.resKey(ik), action); err != nil {
		return err
	}
	return sharedEngine.noteDeny(g.resID, ik)
}

// readPinnedResID recovers which resource slot the guard pinned at pinPrefix owned.
func readPinnedResID(pinPrefix string) (uint32, error) {
	m, err := cilium.LoadPinnedMap(pinPrefix+ResIDPinName, nil)
	if err != nil {
		return 0, fmt.Errorf("loading pinned %s (was this resource's guard ever pinned?): %w", ResIDPinName, err)
	}
	defer m.Close()

	var resID uint32
	if err := m.Lookup(uint32(0), &resID); err != nil {
		return 0, fmt.Errorf("reading pinned resource id at %s: %w", pinPrefix, err)
	}
	if resID == resGlobal || resID >= GuardMaxRes {
		return 0, fmt.Errorf("pinned resource id %d at %s is not a real resource slot", resID, pinPrefix)
	}
	return resID, nil
}

// requirePinnedSelfAllowRoot refuses unless the pinned whitelist already grants this exact key
// GUARD_ALLOW_ROOT: the lockdown path may only WIDEN an existing self grant, never create one.
func requirePinnedSelfAllowRoot(sharedPrefix, pinPrefix string, key GuardResInodeKey) error {
	actions, err := cilium.LoadPinnedMap(sharedPrefix+ExeActionsPinName, nil)
	if err != nil {
		return fmt.Errorf("loading pinned %s (was this daemon's guard ever pinned?): %w", ExeActionsPinName, err)
	}
	defer actions.Close()

	var action uint8
	if lookupErr := actions.Lookup(key, &action); lookupErr != nil {
		return fmt.Errorf("this process is not the registered self binary for the pinned guard at %s: %w", pinPrefix, lookupErr)
	}
	if action != GUARD_ALLOW_ROOT {
		return fmt.Errorf("refusing to widen: self key is not GUARD_ALLOW_ROOT in the pinned guard at %s (got action %d)", pinPrefix, action)
	}
	return nil
}

// pathKey is this watch root as a guard_path key: no trailing slash (path_symlink matches at '/'
// boundaries), zero-padded to MAX_PATH.
func (g *Guard) pathKey() [256]byte {
	var key [256]byte
	p := g.path
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	copy(key[:], p)
	return key
}
