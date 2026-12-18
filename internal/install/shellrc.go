package install

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	"github.com/Virgula0/app-listener/internal/safeio"
)

const (
	rcBegin    = "# >>> app-listener ssh-agent >>>"
	rcEnd      = "# <<< app-listener ssh-agent <<<"
	bunRCBegin = "# >>> app-listener bun tmpdir >>>"
	bunRCEnd   = "# <<< app-listener bun tmpdir <<<"

	shellZsh  = "zsh"
	shellBash = "bash"
	shellFish = "fish"
)

// rcTarget is one user file that may carry our marked block. Begin/End delimit the block (a file may
// carry an ssh-agent block and a bun block, told apart by their markers). Create: made when missing
// (else only existing files are touched). Dedicated: deleted when its block is removed and nothing
// else is left. Setting: keyword whose presence in a non-comment line means the user configured it
// themselves (case-insensitive; empty skips the check). Prepend: block goes first (ssh_config scopes
// a trailing directive to the last Host/Match, and the first value wins). Refresh: an existing block
// that differs is rewritten (the ssh-agent socket path moved between releases). Last: the block is
// kept at the end of the file, after any line of the user's setting Setting, so it wins.
type rcTarget struct {
	Path      string
	Begin     string
	End       string
	Block     string
	Setting   string
	Mode      os.FileMode
	Create    bool
	Dedicated bool
	Prepend   bool
	Refresh   bool
	Last      bool
}

func rcBlock(begin, end string, lines ...string) string {
	return begin + "\n" + strings.Join(lines, "\n") + "\n" + end + "\n"
}

// rcTargets lists every startup file the installer may edit for u: the interactive rc of each
// shell (made for the login shell) and, when present, the login profiles a display manager or a
// login shell reads after it. The socket path mirrors ssh-agent.service (%t = $XDG_RUNTIME_DIR). It
// overrides an inherited or earlier SSH_AUTH_SOCK: the daemon refuses ssh every agent socket
// outside a guarded tree (a forwarded one, the desktop's), so keeping one only hides this agent.
func rcTargets(u User) []rcTarget {
	posix := rcBlock(rcBegin, rcEnd, fmt.Sprintf(
		`export SSH_AUTH_SOCK="${XDG_RUNTIME_DIR:-/run/user/%d}/ssh-agent/socket"`, u.UID))
	fish := rcBlock(rcBegin, rcEnd, fmt.Sprintf(
		`set -gx SSH_AUTH_SOCK (set -q XDG_RUNTIME_DIR; and echo $XDG_RUNTIME_DIR; or echo /run/user/%d)/ssh-agent/socket`,
		u.UID))
	sh := filepath.Base(u.Shell)
	rc := func(name, block string, create bool) rcTarget {
		return rcTarget{Path: filepath.Join(u.Home, name), Begin: rcBegin, End: rcEnd, Block: block,
			Setting: authSock, Mode: 0o644, Create: create, Refresh: true, Last: true}
	}
	fishRC := rc(filepath.Join(".config", "fish", "conf.d", "app-listener-ssh-agent.fish"), fish, sh == shellFish)
	fishRC.Dedicated = true
	return []rcTarget{
		rc(".zshrc", posix, sh == shellZsh),
		rc(".zprofile", posix, false),
		rc(".zlogin", posix, false),
		rc(".bashrc", posix, sh == shellBash),
		rc(".bash_profile", posix, false),
		rc(".bash_login", posix, false),
		rc(".profile", posix, false),
		fishRC,
	}
}

const authSock = "SSH_AUTH_SOCK"

// bunTargets lists every startup file the installer may edit to wrap u's Bun launchers so each runs
// with $TMPDIR pointed at BunTmpDir(u.Home) — scoping the redirect to just those commands (not a
// global export, which would relocate every program's temp files). `command`/`env` re-invoke the
// real binary by PATH, so the function does not recurse. Interactive shells only; a GUI-launched Bun
// app does not pick it up.
func bunTargets(u User, launchers []string) []rcTarget {
	dir := BunTmpDir(u.Home)
	posixLines := make([]string, 0, len(launchers))
	fishLines := make([]string, 0, len(launchers))
	for _, l := range launchers {
		posixLines = append(posixLines, fmt.Sprintf(`%s() { TMPDIR=%q command %s "$@"; }`, l, dir, l))
		fishLines = append(fishLines, fmt.Sprintf(`function %s; env TMPDIR=%q %s $argv; end`, l, dir, l))
	}
	posix := rcBlock(bunRCBegin, bunRCEnd, posixLines...)
	fish := rcBlock(bunRCBegin, bunRCEnd, fishLines...)
	sh := filepath.Base(u.Shell)
	return []rcTarget{
		{Path: filepath.Join(u.Home, ".zshrc"), Begin: bunRCBegin, End: bunRCEnd, Block: posix, Mode: 0o644,
			Create: sh == shellZsh, Refresh: true},
		{Path: filepath.Join(u.Home, ".bashrc"), Begin: bunRCBegin, End: bunRCEnd, Block: posix, Mode: 0o644,
			Create: sh == shellBash, Refresh: true},
		{Path: filepath.Join(u.Home, ".config", "fish", "conf.d", "app-listener-bun.fish"),
			Begin: bunRCBegin, End: bunRCEnd, Block: fish, Mode: 0o644, Create: sh == shellFish, Dedicated: true,
			Refresh: true},
	}
}

// testHookBeforeRCRemove runs between the content check and the removal of a dedicated rc file.
var testHookBeforeRCRemove = func(string) {}

// sshConfigTarget is ~/.ssh/config with AddKeysToAgent, so ssh (whitelisted for ~/.ssh) loads a
// key into the agent on first use; the daemon itself never touches the agent.
func sshConfigTarget(u User) rcTarget {
	return rcTarget{
		Path:      filepath.Join(u.Home, ".ssh", "config"),
		Begin:     rcBegin,
		End:       rcEnd,
		Block:     rcBlock(rcBegin, rcEnd, "AddKeysToAgent yes"),
		Setting:   "AddKeysToAgent",
		Mode:      0o600,
		Create:    true,
		Dedicated: true,
		Prepend:   true,
	}
}

// EnsureAddKeysToAgent puts `AddKeysToAgent yes` at the top of u's ~/.ssh/config (created when
// missing). A config that already sets AddKeysToAgent is left alone. Run before ~/.ssh is
// encrypted so the file is part of the migrated tree. Reports whether the file was modified.
func EnsureAddKeysToAgent(u User) (path string, changed bool, err error) {
	t := sshConfigTarget(u)
	if _, statErr := os.Stat(filepath.Dir(t.Path)); os.IsNotExist(statErr) {
		return t.Path, false, nil // never create ~/.ssh here (needs 0700 and its own guard)
	}
	changed, err = ensureRCBlock(&t, u)
	if err != nil {
		return t.Path, false, fmt.Errorf("%s: %w", t.Path, err)
	}
	return t.Path, changed, nil
}

// EnsureSSHAgentEnv appends the SSH_AUTH_SOCK block to u's shell startup files (login shell's
// always, others only when present). Idempotent; a file that already sets SSH_AUTH_SOCK itself is
// left alone. Returns the files modified.
func EnsureSSHAgentEnv(u User) ([]string, error) {
	return applyRC(rcTargets(u), u, ensureRCBlock)
}

// RemoveSSHAgentEnv strips the blocks EnsureSSHAgentEnv and EnsureAddKeysToAgent added from every
// startup file and ~/.ssh/config of u. Returns the files modified.
func RemoveSSHAgentEnv(u User) ([]string, error) {
	return applyRC(append(rcTargets(u), sshConfigTarget(u)), u, removeRCBlock)
}

// RemoveSSHAgentShellEnv is RemoveSSHAgentEnv without ~/.ssh/config: for a guarded ~/.ssh, which
// the installer can't edit while the daemon guards it (or reach while its vault is locked).
func RemoveSSHAgentShellEnv(u User) ([]string, error) {
	return applyRC(rcTargets(u), u, removeRCBlock)
}

// HasSSHAgentEnv reports whether any of u's shell startup files carries the SSH_AUTH_SOCK block.
func HasSSHAgentEnv(u User) bool { return hasRCBlock(rcTargets(u), u) }

// SSHAgentEnvCurrent reports whether EnsureSSHAgentEnv would change none of u's startup files.
func SSHAgentEnvCurrent(u User) bool { return rcCurrent(rcTargets(u), u) }

// BunLauncherEnvCurrent reports whether EnsureBunLauncherEnv(u, launchers) would change none of u's
// startup files.
func BunLauncherEnvCurrent(u User, launchers []string) bool {
	return rcCurrent(bunTargets(u, launchers), u)
}

// rcCurrent reports whether ensureRCBlock would leave every target as it is.
func rcCurrent(targets []rcTarget, u User) bool {
	for _, t := range targets {
		f, err := openOwnedRegular(t.Path, u.UID)
		if errors.Is(err, fs.ErrNotExist) {
			if t.Create {
				return false
			}
			continue
		}
		if err != nil {
			return false
		}
		data, err := io.ReadAll(f)
		_ = f.Close()
		if err != nil || !rcTextCurrent(string(data), &t) {
			return false
		}
	}
	return true
}

func rcTextCurrent(text string, t *rcTarget) bool {
	if t.Last {
		want, err := lastRCText(text, t)
		return err == nil && want == text
	}
	if strings.Contains(text, t.Begin) {
		if !t.Refresh {
			return true
		}
		start, end, err := rcBlockSpan(text, t)
		return err == nil && text[start:end] == t.Block
	}
	return t.Setting != "" && setsKeyword(text, t.Setting)
}

// HasBunLauncherEnv reports whether any of u's shell startup files carries the Bun launcher block.
func HasBunLauncherEnv(u User) bool { return hasRCBlock(bunTargets(u, nil), u) }

func hasRCBlock(targets []rcTarget, u User) bool {
	for _, t := range targets {
		f, err := openOwnedRegular(t.Path, u.UID)
		if err != nil {
			continue
		}
		data, err := io.ReadAll(f)
		_ = f.Close()
		if err == nil && strings.Contains(string(data), t.Begin) {
			return true
		}
	}
	return false
}

// EnsureBunLauncherEnv writes the Bun launcher wrappers for exactly launchers to u's shell startup
// files (login shell's always, others only when present), rewriting a block that wraps another set.
// Idempotent. Returns the files modified.
func EnsureBunLauncherEnv(u User, launchers []string) ([]string, error) {
	return applyRC(bunTargets(u, launchers), u, ensureRCBlock)
}

// RemoveBunLauncherEnv strips the Bun launcher block EnsureBunLauncherEnv added from every startup
// file of u. Returns the files modified.
func RemoveBunLauncherEnv(u User) ([]string, error) {
	return applyRC(bunTargets(u, nil), u, removeRCBlock)
}

// applyRC runs op (ensureRCBlock / removeRCBlock) on every target, stopping at the first error.
// Returns the files modified.
func applyRC(targets []rcTarget, u User, op func(*rcTarget, User) (bool, error)) ([]string, error) {
	var changed []string
	for _, t := range targets {
		ok, err := op(&t, u)
		if err != nil {
			return changed, fmt.Errorf("%s: %w", t.Path, err)
		}
		if ok {
			changed = append(changed, t.Path)
		}
	}
	return changed, nil
}

// EnsureBunTmpDir creates BunTmpDir(u.Home) (0700, owned by u) if missing, resolving the chain from
// home O_NOFOLLOW so a user-planted symlink at any parent can't redirect root's mkdir/chown. The
// trust reservation for .bun-* activates only once this dir exists, so the launcher wrapper and the
// dir go in together. Returns the directory path.
func EnsureBunTmpDir(u User) (string, error) {
	dir := BunTmpDir(u.Home)
	homeFD, err := unix.Open(u.Home, unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return dir, fmt.Errorf("opening %s: %w", u.Home, err)
	}
	leafFD, err := safeio.DescendCreateOwned(homeFD, strings.Split(BunTmpRelDir, "/"), int(u.UID), int(u.GID))
	if err != nil {
		_ = unix.Close(homeFD) // DescendCreateOwned returns dirFD unchanged on error
		return dir, fmt.Errorf("creating %s: %w", dir, err)
	}
	defer unix.Close(leafFD)
	// 0700: user-private cache, so a same-user process is the only local planter, shrinking the
	// pre-reservation plant window a world-writable /tmp would leave wide open.
	if err := unix.Fchmod(leafFD, 0o700); err != nil {
		return dir, fmt.Errorf("chmod %s: %w", dir, err)
	}
	return dir, nil
}

func ensureRCBlock(t *rcTarget, u User) (bool, error) {
	f, err := openOwnedRegular(t.Path, u.UID)
	if errors.Is(err, fs.ErrNotExist) {
		if !t.Create {
			return false, nil
		}
		f, err = createOwned(u.Home, t.Path, u.UID, u.GID, t.Mode)
	}
	if err != nil {
		return false, err
	}
	defer f.Close()

	data, err := io.ReadAll(f)
	if err != nil {
		return false, err
	}
	text := string(data)
	if t.Last {
		return ensureLastRCBlock(f, text, t)
	}
	if strings.Contains(text, t.Begin) {
		if !t.Refresh {
			return false, nil
		}
		return replaceRCBlock(f, text, t)
	}
	if t.Setting != "" && setsKeyword(text, t.Setting) {
		log.Infof("%s already sets %s: leaving it alone", t.Path, t.Setting)
		return false, nil
	}
	if t.Prepend {
		// Rewrites the whole (small) file in place, longer than before, so no truncate is needed.
		merged := t.Block
		if len(data) > 0 {
			merged += "\n" + text
		}
		_, err = f.WriteAt([]byte(merged), 0)
		return err == nil, err
	}
	_, err = f.WriteString(appendRCBlock(text, t.Block)[len(text):])
	return err == nil, err
}

// appendRCBlock is text with block appended after a blank separator line (stripRCBlocks' inverse).
func appendRCBlock(text, block string) string {
	switch {
	case text == "":
		return block
	case strings.HasSuffix(text, "\n"):
		return text + "\n" + block
	default:
		return text + "\n\n" + block
	}
}

// lastRCText is text with t's block, current, as its last lines: one already last stays in place.
func lastRCText(text string, t *rcTarget) (string, error) {
	stripped, err := stripRCBlocks(text, t.Begin, t.End, false)
	if err != nil {
		return "", err
	}
	return appendRCBlock(stripped, t.Block), nil
}

// ensureLastRCBlock rewrites f so t's block, current, ends it (see rcTarget.Last).
func ensureLastRCBlock(f *os.File, text string, t *rcTarget) (bool, error) {
	want, err := lastRCText(text, t)
	if err != nil || want == text {
		return false, err
	}
	if stripped, _ := stripRCBlocks(text, t.Begin, t.End, false); t.Setting != "" && setsKeyword(stripped, t.Setting) {
		log.Infof("%s sets %s itself: the app-listener block after it takes precedence until it is removed",
			t.Path, t.Setting)
	}
	if _, err := f.WriteAt([]byte(want), 0); err != nil {
		return false, err
	}
	return true, f.Truncate(int64(len(want)))
}

// rcBlockSpan is the byte range of t's first block in text, its trailing newline included.
func rcBlockSpan(text string, t *rcTarget) (start, end int, err error) {
	start = strings.Index(text, t.Begin)
	n := strings.Index(text[start:], t.End)
	if n < 0 {
		return 0, 0, errors.New("unterminated app-listener block: remove it by hand")
	}
	end = start + n + len(t.End)
	if strings.HasPrefix(text[end:], "\n") {
		end++
	}
	return start, end, nil
}

// replaceRCBlock rewrites a block of t that differs from t.Block in place.
func replaceRCBlock(f *os.File, text string, t *rcTarget) (bool, error) {
	start, blockEnd, err := rcBlockSpan(text, t)
	if err != nil {
		return false, err
	}
	if text[start:blockEnd] == t.Block {
		return false, nil
	}
	merged := text[:start] + t.Block + text[blockEnd:]
	if _, err := f.WriteAt([]byte(merged), 0); err != nil {
		return false, err
	}
	return true, f.Truncate(int64(len(merged)))
}

func removeRCBlock(t *rcTarget, u User) (bool, error) {
	f, err := openOwnedRegular(t.Path, u.UID)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()

	data, err := io.ReadAll(f)
	if err != nil {
		return false, err
	}
	orig := string(data)
	text, err := stripRCBlocks(orig, t.Begin, t.End, t.Prepend)
	if err != nil {
		return false, err
	}
	if text == orig {
		return false, nil
	}
	if t.Dedicated && strings.TrimSpace(text) == "" {
		testHookBeforeRCRemove(t.Path)
		return true, removeCheckedFile(u.Home, t.Path, f)
	}
	// Shorter than before: overwrite in place first, truncate last, so a crash never leaves an
	// empty rc file.
	if _, err := f.WriteAt([]byte(text), 0); err != nil {
		return false, err
	}
	return true, f.Truncate(int64(len(text)))
}

// stripRCBlocks removes every begin/end-marked block from text together with the blank separator
// that was added alongside it.
func stripRCBlocks(text, begin, end string, prepend bool) (string, error) {
	for {
		start := strings.Index(text, begin)
		if start < 0 {
			return text, nil
		}
		n := strings.Index(text[start:], end)
		if n < 0 {
			return "", errors.New("unterminated app-listener block: remove it by hand")
		}
		blockEnd := start + n + len(end)
		if strings.HasPrefix(text[blockEnd:], "\n") {
			blockEnd++
		}
		switch {
		case prepend && start == 0 && strings.HasPrefix(text[blockEnd:], "\n"):
			blockEnd++
		case !prepend && strings.HasSuffix(text[:start], "\n\n"):
			start--
		}
		text = text[:start] + text[blockEnd:]
	}
}

// setsKeyword reports whether any non-comment line mentions keyword (case-insensitive).
func setsKeyword(text, keyword string) bool {
	keyword = strings.ToLower(keyword)
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.ToLower(strings.TrimSpace(line))
		if !strings.HasPrefix(line, "#") && strings.Contains(line, keyword) {
			return true
		}
	}
	return false
}

// openOwnedRegular opens path read-write and fstat-checks the descriptor: root edits a
// user-writable file, so a symlink swapped in to a root-owned target must be refused. Symlinks to
// the user's own files (dotfile managers) still work.
func openOwnedRegular(path string, uid uint32) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || !ok || st.Uid != uid {
		f.Close()
		return nil, fmt.Errorf("refusing to edit: not a regular file owned by uid %d", uid)
	}
	return f, nil
}

// createOwned creates path (owned by uid/gid, missing parents made 0755) as root inside the user's
// home. The descent is symlink-safe: home is the trusted anchor, and every component below it is
// opened O_NOFOLLOW, so a parent directory the user has replaced with a symlink (e.g.
// ~/.config/fish/conf.d -> /etc/systemd/system) is refused instead of letting root create and chown
// a file outside the home. The final component is created O_EXCL|O_NOFOLLOW.
func createOwned(home, path string, uid, gid uint32, mode os.FileMode) (*os.File, error) {
	rel, err := filepath.Rel(home, filepath.Clean(path))
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return nil, fmt.Errorf("%s is not inside %s", path, home)
	}
	comps := strings.Split(rel, string(os.PathSeparator))

	dirfd, err := unix.Open(home, unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", home, err)
	}
	defer func() {
		if dirfd >= 0 {
			_ = unix.Close(dirfd)
		}
	}()

	dirfd, err = safeio.DescendCreateOwned(dirfd, comps[:len(comps)-1], int(uid), int(gid))
	if err != nil {
		return nil, err
	}
	return safeio.CreateExclNoFollow(dirfd, comps[len(comps)-1], mode, int(uid), int(gid))
}

// removeCheckedFile unlinks path only while it still names the file f was opened on, through a
// parent reached from home without following symlinks: a parent swapped for a symlink after the
// content check can't redirect root's unlink into another directory.
func removeCheckedFile(home, path string, f *os.File) error {
	rel, err := filepath.Rel(home, filepath.Clean(path))
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("%s is not inside %s", path, home)
	}
	comps := strings.Split(rel, string(os.PathSeparator))

	dirfd, err := unix.Open(home, unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("opening %s: %w", home, err)
	}
	dirfd, err = safeio.DescendNoFollow(dirfd, comps[:len(comps)-1], false, 0)
	defer unix.Close(dirfd)
	if err != nil {
		return err
	}

	name := comps[len(comps)-1]
	var want, got unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &want); err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	// Following a final symlink is fine (dotfile managers): the unlink stays in the pinned parent.
	if err := unix.Fstatat(dirfd, name, &got, 0); err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if got.Dev != want.Dev || got.Ino != want.Ino {
		return fmt.Errorf("refusing to remove %s: it changed after it was checked", path)
	}
	return unix.Unlinkat(dirfd, name, 0)
}
