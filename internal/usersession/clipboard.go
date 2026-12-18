package usersession

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// clipboardVars are the only variables a clipboard tool gets from the session.
var clipboardVars = []string{"XDG_RUNTIME_DIR", "WAYLAND_DISPLAY", "DISPLAY", "XAUTHORITY"}

// clipboardTools are tried in order; a tool is used only at a root-placed path.
var clipboardTools = []struct {
	name    string
	wayland bool
	args    []string
}{
	{"wl-copy", true, nil},
	{"xclip", false, []string{"-selection", "clipboard", "-in"}},
	{"xsel", false, []string{"--clipboard", "--input"}},
}

var toolDirs = []string{"/usr/bin", "/bin", "/usr/local/bin"}

const copyTimeout = 3 * time.Second

// CopyToClipboard puts text on the desktop clipboard with the session's own tool (wl-copy, xclip,
// xsel). As root it runs the tool as the user sudo/pkexec ran us for, never as root, and only when
// that user's session variables name a display they own: OSC 52 alone stops at a terminal or tmux
// that drops it. The tool forks to serve the clipboard, so it is not waited on past its start.
func CopyToClipboard(text string) error {
	s, err := currentSession()
	if err != nil {
		return err
	}
	tool, args, err := s.tool()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), copyTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.Env = s.env
	cmd.Dir = "/"
	cmd.Stdin = strings.NewReader(text)
	// Setsid: no controlling terminal, so the tool can't read or draw over the editor's tty.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Credential: s.cred}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(tool), err)
	}
	return nil
}

// session is where a clipboard tool runs: its credential (nil: ours) and whole environment.
type session struct {
	cred    *syscall.Credential
	env     []string
	wayland bool
	x11     bool
}

func currentSession() (*session, error) {
	if os.Geteuid() != 0 {
		get := os.Getenv
		return &session{
			env:     os.Environ(),
			wayland: get("WAYLAND_DISPLAY") != "",
			x11:     get("DISPLAY") != "",
		}, nil
	}
	uid, ok := InvokingUID()
	if !ok {
		return nil, errors.New("no invoking user to copy for")
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return nil, err
	}
	found := AncestorEnv(uid, clipboardVars)
	get := func(k string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return found[k]
	}
	s := sessionEnv(uid, u, get)
	if s.cred, err = credential(uid, u); err != nil {
		return nil, err
	}
	return s, nil
}

// sessionEnv keeps each display variable get yields only when it names what uid owns.
func sessionEnv(uid uint32, u *user.User, get func(string) string) *session {
	s := &session{env: []string{
		"PATH=/usr/bin:/bin", "LANG=C.UTF-8", "HOME=" + u.HomeDir, "USER=" + u.Username,
		"LOGNAME=" + u.Username,
	}}
	runtime := get("XDG_RUNTIME_DIR")
	if runtime == "" {
		runtime = fmt.Sprintf("/run/user/%d", uid)
	}
	if filepath.IsAbs(runtime) && OwnedBy(runtime, uid, os.ModeDir) {
		s.env = append(s.env, "XDG_RUNTIME_DIR="+runtime)
		if name := get("WAYLAND_DISPLAY"); WaylandSocketOK(runtime, name, uid) {
			s.env = append(s.env, "WAYLAND_DISPLAY="+name)
			s.wayland = true
		}
	}
	if d := get("DISPLAY"); DisplayRe.MatchString(d) {
		s.env = append(s.env, "DISPLAY="+d)
		s.x11 = true
		// Read by the tool as the user, so it reaches nothing that user couldn't open.
		if a := get("XAUTHORITY"); filepath.IsAbs(a) {
			s.env = append(s.env, "XAUTHORITY="+a)
		}
	}
	return s
}

func credential(uid uint32, u *user.User) (*syscall.Credential, error) {
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return nil, err
	}
	ids, err := u.GroupIds()
	if err != nil {
		return nil, err
	}
	groups := make([]uint32, 0, len(ids))
	for _, id := range ids {
		if g, err := strconv.ParseUint(id, 10, 32); err == nil {
			groups = append(groups, uint32(g))
		}
	}
	return &syscall.Credential{Uid: uid, Gid: uint32(gid), Groups: groups}, nil
}

func (s *session) tool() (path string, args []string, err error) {
	for _, t := range clipboardTools {
		if t.wayland && !s.wayland || !t.wayland && !s.x11 {
			continue
		}
		for _, dir := range toolDirs {
			p := filepath.Join(dir, t.name)
			if f, err := ebpf.OpenSystemPlaced(p); err == nil {
				f.Close()
				return p, t.args, nil
			}
		}
	}
	return "", nil, errors.New("no desktop clipboard tool for this session")
}
