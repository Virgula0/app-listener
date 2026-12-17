// Package usersession finds the desktop session of the user sudo or pkexec ran a root process for:
// sudo's env_reset drops its display variables, so they are read from that user's nearest
// ancestor process and kept only when they name what that user owns.
package usersession

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// DisplayRe is a well-formed X11 DISPLAY value.
var DisplayRe = regexp.MustCompile(`^[A-Za-z0-9.\-]*:\d+(\.\d+)?$`)

// InvokingUID is the non-root user sudo or pkexec ran us for (both set it themselves).
func InvokingUID() (uint32, bool) {
	for _, name := range []string{"SUDO_UID", "PKEXEC_UID"} {
		if v, err := strconv.ParseUint(os.Getenv(name), 10, 32); err == nil && v != 0 {
			return uint32(v), true
		}
	}
	return 0, false
}

// AncestorEnv reads keys from the closest ancestor whose real uid is uid (the shell that ran sudo;
// sudo's own processes in between run as root). The values are unchecked.
func AncestorEnv(uid uint32, keys []string) map[string]string {
	out := map[string]string{}
	pid := os.Getppid()
	for depth := 0; depth < 8 && pid > 1; depth++ {
		status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil {
			return out
		}
		ruid, ppid := statusField(status, "Uid:"), statusField(status, "PPid:")
		if ruid == strconv.FormatUint(uint64(uid), 10) {
			environ, envErr := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
			if envErr != nil {
				return out
			}
			for kv := range bytes.SplitSeq(environ, []byte{0}) {
				k, v, ok := strings.Cut(string(kv), "=")
				if ok && slices.Contains(keys, k) {
					out[k] = v
				}
			}
			return out
		}
		next, err := strconv.Atoi(ppid)
		if err != nil {
			return out
		}
		pid = next
	}
	return out
}

// statusField returns the first value of a /proc/<pid>/status line ("Uid:" → real uid).
func statusField(status []byte, key string) string {
	for line := range strings.SplitSeq(string(status), "\n") {
		if rest, ok := strings.CutPrefix(line, key); ok {
			if f := strings.Fields(rest); len(f) > 0 {
				return f[0]
			}
		}
	}
	return ""
}

// OwnedBy reports whether path is (without following a symlink) of the given type (0 = regular
// file) and owned by uid.
func OwnedBy(path string, uid uint32, typ os.FileMode) bool {
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode().Type() != typ {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uid
}

// WaylandSocketOK reports whether WAYLAND_DISPLAY name (absolute, or a bare name in runtimeDir)
// is a socket uid owns.
func WaylandSocketOK(runtimeDir, name string, uid uint32) bool {
	path := name
	if !filepath.IsAbs(name) {
		if name == "" || strings.Contains(name, "/") || !filepath.IsAbs(runtimeDir) {
			return false
		}
		path = filepath.Join(runtimeDir, name)
	}
	return OwnedBy(path, uid, os.ModeSocket)
}
