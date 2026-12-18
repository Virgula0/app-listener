//go:build gui

package gui

import (
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"

	"github.com/Virgula0/app-listener/internal/usersession"
)

// sessionVars are the display variables sudo's env_reset drops; nothing else is ever imported.
var sessionVars = []string{"XDG_RUNTIME_DIR", "WAYLAND_DISPLAY", "DISPLAY", "XAUTHORITY"}

// wmVars locate the tiling WM's IPC socket (wm.Detect checks its owner). They are read from the
// same ancestor but never exported: only the floating request uses them.
var wmVars = []string{"HYPRLAND_INSTANCE_SIGNATURE", "SWAYSOCK", "I3SOCK"}

// restoreSessionEnv lets a root GUI reach the invoking user's compositor or X server under
// sudo/pkexec. Only unset variables are filled, from the nearest ancestor running as that user,
// and each must name a socket/dir/file that user owns (see xauthority for the cookie file). It
// returns that ancestor's wmVars.
func restoreSessionEnv() (wmEnv map[string]string) {
	if os.Geteuid() != 0 {
		return nil
	}
	uid, ok := usersession.InvokingUID()
	if !ok {
		return nil
	}
	found := usersession.AncestorEnv(uid, append(slices.Clone(sessionVars), wmVars...))
	wmEnv = map[string]string{}
	for _, k := range wmVars {
		wmEnv[k] = found[k]
	}
	if os.Getenv("XDG_RUNTIME_DIR") == "" {
		dir := found["XDG_RUNTIME_DIR"]
		if dir == "" {
			dir = fmt.Sprintf("/run/user/%d", uid)
		}
		if usersession.OwnedBy(dir, uid, os.ModeDir) {
			_ = os.Setenv("XDG_RUNTIME_DIR", dir)
		}
	}
	if os.Getenv("WAYLAND_DISPLAY") == "" {
		name := found["WAYLAND_DISPLAY"]
		if name != "" && usersession.WaylandSocketOK(os.Getenv("XDG_RUNTIME_DIR"), name, uid) {
			_ = os.Setenv("WAYLAND_DISPLAY", name)
		}
	}
	if os.Getenv("DISPLAY") == "" && usersession.DisplayRe.MatchString(found["DISPLAY"]) {
		_ = os.Setenv("DISPLAY", found["DISPLAY"])
	}
	if os.Getenv("XAUTHORITY") == "" {
		if auth := xauthority(found["XAUTHORITY"], uid); auth != "" {
			_ = os.Setenv("XAUTHORITY", auth)
		}
	}
	return wmEnv
}

// xauthority copies the user's cookie file (their XAUTHORITY, else ~/.Xauthority) into a private
// root-owned file, opened once with O_NOFOLLOW: libXau never opens a path the user can swap.
func xauthority(fromEnv string, uid uint32) string {
	candidates := []string{fromEnv}
	if u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10)); err == nil {
		candidates = append(candidates, filepath.Join(u.HomeDir, ".Xauthority"))
	}
	for _, c := range candidates {
		if c == "" || !filepath.IsAbs(c) {
			continue
		}
		if cookie, ok := readOwnedFile(c, uid); ok {
			if copyPath := writePrivate(cookie); copyPath != "" {
				return copyPath
			}
		}
	}
	return ""
}

func readOwnedFile(path string, uid uint32) ([]byte, bool) {
	const maxCookieFile = 1 << 20
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxCookieFile {
		return nil, false
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Uid != uid {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCookieFile))
	return data, err == nil
}

func writePrivate(data []byte) string {
	f, err := os.CreateTemp("", "app-listener-xauth-*")
	if err != nil {
		return ""
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		_ = os.Remove(f.Name())
		return ""
	}
	xauthCopy = f.Name()
	return f.Name()
}

// xauthCopy is the private cookie copy restoreSessionEnv made, removed by cleanupSessionEnv.
var xauthCopy string

func cleanupSessionEnv() {
	if xauthCopy != "" {
		_ = os.Remove(xauthCopy)
	}
}

// invokingHome is the home of the user sudo/pkexec ran us for, else ours.
func invokingHome() string {
	if uid, ok := usersession.InvokingUID(); ok {
		if u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10)); err == nil {
			return u.HomeDir
		}
	}
	home, _ := os.UserHomeDir()
	return home
}
