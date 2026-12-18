package protected

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// LockdownStatusPath is where a daemon whose stop waits on busy vaults says what it waits for, for
// the `install`/`catalog refresh`/GUI stop to relay. Root-only; gone once the lockdown ends.
const LockdownStatusPath = "/run/app-listener-daemon.lockdown"

// Holder is a process keeping a vault's key busy: a file of it open, mapped, or its cwd or root.
// Comm and Exe are the process's own claims: for display, never a policy input. Self: the daemon
// reporting it, which must never hold a vault it locks.
type Holder struct {
	PID  int    `json:"pid"`
	Comm string `json:"comm"`
	Exe  string `json:"exe"`
	Self bool   `json:"self,omitempty"`
}

func (h Holder) String() string {
	if h.Self {
		return fmt.Sprintf("the app-listener daemon itself (pid %d: a bug, please report it)", h.PID)
	}
	return fmt.Sprintf("%s (pid %d, %s)", h.Comm, h.PID, h.Exe)
}

// BlockedVault is one vault the lockdown can't lock yet and who holds it.
type BlockedVault struct {
	Path    string   `json:"path"`
	Holders []Holder `json:"holders,omitempty"`
}

// LockdownStatus is the content of LockdownStatusPath.
type LockdownStatus struct {
	Since  time.Time      `json:"since"`
	Vaults []BlockedVault `json:"vaults"`
}

// FindHolders lists, by pid, the processes under procRoot holding a path at or below dir. Only a
// caller /proc lets read a guarded app's fds names it (the daemon: root's lsof is denied there).
func FindHolders(procRoot, dir string) []Holder {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil
	}
	var out []Holder
	for _, e := range entries {
		pid, convErr := strconv.Atoi(e.Name())
		if convErr != nil || !e.IsDir() {
			continue
		}
		base := filepath.Join(procRoot, e.Name())
		if !holds(base, dir) {
			continue
		}
		comm, _ := os.ReadFile(filepath.Join(base, "comm"))
		exe, _ := os.Readlink(filepath.Join(base, "exe"))
		out = append(out, Holder{PID: pid, Comm: strings.TrimSpace(string(comm)), Exe: exe})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out
}

func holds(base, dir string) bool {
	for _, link := range []string{"cwd", "root"} {
		if target, err := os.Readlink(filepath.Join(base, link)); err == nil && within(target, dir) {
			return true
		}
	}
	if fds, err := os.ReadDir(filepath.Join(base, "fd")); err == nil {
		for _, fd := range fds {
			if target, err := os.Readlink(filepath.Join(base, "fd", fd.Name())); err == nil && within(target, dir) {
				return true
			}
		}
	}
	return mapsHold(filepath.Join(base, "maps"), dir)
}

// mapsHold: a mapping's path is the sixth field of a maps line, to its end.
func mapsHold(path, dir string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.SplitN(sc.Text(), " ", 6)
		if len(fields) == 6 && within(strings.TrimLeft(fields[5], " "), dir) {
			return true
		}
	}
	return false
}

func within(target, dir string) bool {
	target = strings.TrimSuffix(target, " (deleted)")
	return target == dir || strings.HasPrefix(target, dir+"/")
}

// WriteLockdownStatus replaces the status at path with st (0600, renamed into place), or removes it
// when st is nil.
func WriteLockdownStatus(path string, st *LockdownStatus) error {
	if st == nil {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(data)
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tmp.Name(), path)
	}
	if werr != nil {
		_ = os.Remove(tmp.Name())
	}
	return werr
}

// ReadLockdownStatus reads the status at path; nil, nil when there is none.
func ReadLockdownStatus(path string) (*LockdownStatus, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st LockdownStatus
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}
	return &st, nil
}
