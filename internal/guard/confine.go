package guard

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	cilium "github.com/cilium/ebpf"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// guard_unix_roles values (guard.bpf.c UNIX_CONFINED / UNIX_AGENT / UNIX_AGENT_CLIENT / HELPER_CONFINED).
const (
	unixConfined    uint8 = 1
	unixAgent       uint8 = 2
	unixAgentClient uint8 = 4
	helperConfined  uint8 = 8
)

// ConnectConfinedNames are whitelisted binaries that may unix-connect only to a socket bound inside
// a guarded tree, whose server end only an AgentNames binary may use: ssh-add sends the key it read
// to whatever agent SSH_AUTH_SOCK names. A name only adds denials, so matching the line's name (or
// its target's) weakens nothing.
var ConnectConfinedNames = []string{"ssh-add"}

// AgentClientNames are whitelisted binaries whose connections to a socket in a WithAgentSockets
// resource only an AgentNames binary may serve: ssh hands a key it loads to the agent it names
// (AddKeysToAgent), and a socket unit hands an agent's path to whatever its caller runs. Their
// other sockets (ControlMaster, X11) stay open.
var AgentClientNames = []string{"ssh"}

// AgentNames are the whitelisted binaries that may serve a ConnectConfinedNames connection. A name
// match (never another file) only lets that inode read what the confined client sends.
var AgentNames = []string{"ssh-agent", "gpg-agent", "gcr-ssh-agent", "1password"}

// HelperConfinedNames are whitelisted helpers that connect no socket (a unix one included: libcurl
// reaches a SOCKS proxy over one), send only on inherited unix channels, and move or link no guarded
// file out of every guarded tree: Discord's crash handler reads every report of whatever --database
// it is given, a fake one leading into Crashpad included, and would upload or move them out.
var HelperConfinedNames = []string{"chrome_crashpad_handler"}

// maxUnixRoles mirrors guard_unix_roles's max_entries in guard.bpf.c.
const maxUnixRoles = 64

// unixRoles holds every guard_unix_roles binary open (under sharedEngine.mu): its inode can't be
// freed and its number reused by another program while the row names it.
var unixRoles = map[GuardInodeKey]heldRole{}

// releasedRoots are the vault roots ReleaseUnixRolesWithin let go of (under sharedEngine.mu):
// confineConnect refuses to hold a binary there again.
var releasedRoots []string

type heldRole struct {
	f    *os.File
	role uint8
}

// confineConnect lists key in guard_unix_roles when path, or the file it resolves to, has a
// ConnectConfinedNames, AgentClientNames, AgentNames or HelperConfinedNames name. Called before the allow row is written, so no moment
// admits a confined binary unconfined.
func confineConnect(key GuardInodeKey, path string) error {
	role := unixRole(path) | unixRole(canonicalBinaryPath(path))
	if role == 0 {
		return nil
	}
	e := &sharedEngine
	e.mu.Lock()
	defer e.mu.Unlock()
	held, ok := unixRoles[key.Real()]
	if ok && held.role&role == role {
		return nil
	}
	if e.objs.GuardUnixRoles == nil {
		return fmt.Errorf("confining %s: guard engine not running", path)
	}
	if !ok && len(unixRoles) >= maxUnixRoles {
		return fmt.Errorf("confining %s: more than %d unix-role binaries", path, maxUnixRoles)
	}
	f, err := ebpf.OpenConfined(path)
	if err != nil {
		return fmt.Errorf("confining %s: %w", path, err)
	}
	if root := releasedRootOf(f); root != "" {
		f.Close()
		return fmt.Errorf("confining %s: %s is locking, its binaries are no longer held", path, root)
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		f.Close()
		return fmt.Errorf("confining %s: %w", path, err)
	}
	// The allow row names key: listing another inode would leave that one unconfined.
	got := GuardInodeKey{Dev: ebpf.KernelDev(unix.Major(st.Dev), unix.Minor(st.Dev)), Ino: st.Ino}
	if got != key.Real() {
		f.Close()
		return fmt.Errorf("confining %s: replaced while it was admitted (inode %d, want %d)", path, st.Ino, key.Ino)
	}
	role |= held.role
	if err := e.objs.GuardUnixRoles.Put(got, role); err != nil {
		f.Close()
		return fmt.Errorf("confining %s: %w", path, err)
	}
	if ok && held.f != nil {
		f.Close()
		f = held.f
	}
	unixRoles[got] = heldRole{f: f, role: role}
	return nil
}

// ReleaseUnixRolesWithin closes the held fd of every unix-role binary at or below root, before the
// daemon's lockdown removes root's key: an open file is a busy one, and the lock would wait on the
// daemon itself forever. Restriction bits stay listed (a reused number only gains denials); the
// UNIX_AGENT grant goes. A kill needs none of this: the kernel closes the fds, the pinned rows stay.
func ReleaseUnixRolesWithin(root string) {
	roots := []string{filepath.Clean(root)}
	if resolved, err := filepath.EvalSymlinks(root); err == nil && resolved != roots[0] {
		roots = append(roots, resolved)
	}
	e := &sharedEngine
	e.mu.Lock()
	defer e.mu.Unlock()
	releasedRoots = append(releasedRoots, roots...)
	for k, h := range unixRoles {
		if h.f == nil || releasedRootOf(h.f) == "" {
			continue
		}
		h.f.Close()
		h.f = nil
		if h.role&unixAgent != 0 {
			h.role &^= unixAgent
			dropAgentRole(e, k, h.role)
		}
		unixRoles[k] = h
	}
}

func dropAgentRole(e *engine, k GuardInodeKey, role uint8) {
	if e.objs.GuardUnixRoles == nil {
		return
	}
	var err error
	if role == 0 {
		err = e.objs.GuardUnixRoles.Delete(k)
	} else {
		err = e.objs.GuardUnixRoles.Put(k, role)
	}
	if err != nil && !errors.Is(err, cilium.ErrKeyNotExist) {
		log.Errorf("guard: dropping the agent role of exe inode %d: %v", k.Ino, err)
	}
}

// releasedRootOf is the released root f's inode sits at or below (kernel d_path), "" when none.
func releasedRootOf(f *os.File) string {
	if len(releasedRoots) == 0 {
		return ""
	}
	at, err := os.Readlink(procFDDir + strconv.Itoa(int(f.Fd())))
	if err != nil {
		return ""
	}
	at = strings.TrimSuffix(at, " (deleted)")
	for _, r := range releasedRoots {
		if pathWithin(at, r) {
			return r
		}
	}
	return ""
}

func unixRole(path string) uint8 {
	var r uint8
	if slices.Contains(ConnectConfinedNames, filepath.Base(path)) {
		r |= unixConfined
	}
	if slices.Contains(AgentNames, filepath.Base(path)) {
		r |= unixAgent
	}
	if slices.Contains(AgentClientNames, filepath.Base(path)) {
		r |= unixAgentClient
	}
	if slices.Contains(HelperConfinedNames, filepath.Base(path)) {
		r |= helperConfined
	}
	return r
}

// syncUnixRolesLocked lists the binaries already held in a fresh engine's map: confineConnect skips
// a held one.
func (e *engine) syncUnixRolesLocked() error {
	for k, h := range unixRoles {
		if err := e.objs.GuardUnixRoles.Put(k, h.role); err != nil {
			return fmt.Errorf("confining exe inode %d: %w", k.Ino, err)
		}
	}
	return nil
}

// agentPaths is guard_agent_paths's content (under sharedEngine.mu), re-listed in a fresh engine.
var agentPaths = map[string]bool{}

// AddAgentSocketPaths lists the agent socket paths SSH_AUTH_SOCK may name: an AgentClientNames
// binary dialing one must reach a guarded socket, which a path alone can't prove (a mount or a
// chroot puts any listener there). Call before any guard admits such a binary.
func AddAgentSocketPaths(paths []string) error {
	e := &sharedEngine
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, p := range paths {
		k, err := agentPathKey(p)
		if err != nil {
			return err
		}
		if e.objs.GuardAgentPaths != nil {
			if err := e.objs.GuardAgentPaths.Put(k, uint8(1)); err != nil {
				return fmt.Errorf("listing agent socket %s: %w", p, err)
			}
		}
		agentPaths[p] = true
	}
	return nil
}

// PruneAgentSocketPaths drops every listed path not in keep (a stale one only refuses more).
func PruneAgentSocketPaths(keep []string) error {
	e := &sharedEngine
	e.mu.Lock()
	defer e.mu.Unlock()
	for p := range agentPaths {
		if slices.Contains(keep, p) {
			continue
		}
		if e.objs.GuardAgentPaths != nil {
			k, _ := agentPathKey(p)
			if err := e.objs.GuardAgentPaths.Delete(k); err != nil && !errors.Is(err, cilium.ErrKeyNotExist) {
				return fmt.Errorf("unlisting agent socket %s: %w", p, err)
			}
		}
		delete(agentPaths, p)
	}
	return nil
}

func (e *engine) syncAgentPathsLocked() error {
	for p := range agentPaths {
		k, _ := agentPathKey(p)
		if err := e.objs.GuardAgentPaths.Put(k, uint8(1)); err != nil {
			return fmt.Errorf("listing agent socket %s: %w", p, err)
		}
	}
	return nil
}

// agentPathKey is p as the kernel's sun_path, NUL-padded (guard.bpf.c struct agent_path).
func agentPathKey(p string) (GuardAgentPath, error) {
	var k GuardAgentPath
	if !filepath.IsAbs(p) || len(p) >= len(k.P) || strings.IndexByte(p, 0) >= 0 {
		return k, fmt.Errorf("agent socket %q: not an absolute path under %d bytes", p, len(k.P))
	}
	for i := range len(p) {
		k.P[i] = int8(p[i]) //nolint:gosec // byte reinterpreted as a C char
	}
	return k, nil
}
