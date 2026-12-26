package daemon

import (
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/guard"
	ebpf "github.com/Virgula0/app-listener/internal/infrastructure"
)

// categoryNames are the system binaries an exec is categorized by, resolved once per analysis to
// the inodes root placed under systemDirs; an exe matches by its key, never its name.
var categoryNames = map[features.Category][]string{
	features.CategoryShell:       {"sh", "bash", "dash", "zsh", "fish", "ksh", "mksh"},
	features.CategoryInterpreter: {"python3", "python", "perl", "ruby", "node", "nodejs", "bun", "deno", "php", "lua", "java"},
	features.CategoryDownloader:  {"curl", "wget", "nc", "ncat", "netcat", "socat", "scp", "sftp", "rsync", "ftp", "aria2c"},
	features.CategoryArchiver:    {"tar", "zip", "unzip", "gzip", "bzip2", "xz", "zstd", "7z", "7za", "cpio"},
	features.CategoryEncoder:     {"base64", "base32", "basenc", "xxd", "od", "openssl", "uuencode"},
}

var systemDirs = []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin"}

// exeContext is features.ExeContext for one analysis: trust and supersede marks from the guards'
// own maps (re-stat'ing config paths instead would read a replaced binary, which the guard
// demoted, as whitelisted), placement only for a path that still opens the exe's inode.
type exeContext struct {
	rows       map[guard.GuardInodeKey]guard.TrustRow
	categories map[forensics.InodeKey]features.Category
	// placed opens path and reports its inode and whether root placed it; ok false: unopenable.
	placed func(path string) (key forensics.InodeKey, rootPlaced, ok bool)
	cache  map[forensics.InodeKey]features.ExeInfo
}

// newExeContext reads the guard maps once; nil (no context) when they can't be read.
func newExeContext() features.ExeContext {
	rows, err := guard.TrustSnapshot()
	if err != nil {
		return nil
	}
	cx := &exeContext{rows: rows, placed: openPlaced, categories: map[forensics.InodeKey]features.Category{}}
	for cat, names := range categoryNames {
		for _, n := range names {
			for _, d := range systemDirs {
				if k, root, ok := openPlaced(filepath.Join(d, n)); ok && root {
					cx.categories[k] = cat
				}
			}
		}
	}
	return cx
}

func (c *exeContext) Exe(k forensics.InodeKey, path string) features.ExeInfo {
	if v, ok := c.cache[k]; ok {
		return v
	}
	key := guard.GuardInodeKey{Dev: k.Dev, Ino: k.Ino}
	row := c.rows[key]
	var in features.ExeInfo
	switch {
	case row.Blocked:
		in.Trust = features.TrustBlocked
	case row.Allowed:
		in.Trust = features.TrustAllowed
	}
	in.Confined = row.Confined
	in.Superseded = row.Superseded || c.rows[key.Real()].Superseded
	file := forensics.InodeKey{Dev: key.Real().Dev, Ino: k.Ino}
	in.Category = c.categories[file]
	if filepath.IsAbs(path) && !strings.HasPrefix(path, "/memfd:") && !strings.HasSuffix(path, " (deleted)") {
		if got, root, ok := c.placed(path); ok && got == file {
			in.PlacedKnown, in.RootPlaced = true, root
		}
	}
	if c.cache == nil {
		c.cache = map[forensics.InodeKey]features.ExeInfo{}
	}
	c.cache[k] = in
	return in
}

// openPlaced opens path O_PATH (no content read, no open hook) for its key, then asks whether
// root placed it (ebpf.OpenSystemPlaced, which judges the inode it holds).
func openPlaced(path string) (forensics.InodeKey, bool, bool) {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return forensics.InodeKey{}, false, false
	}
	var st unix.Stat_t
	err = unix.Fstat(fd, &st)
	_ = unix.Close(fd)
	if err != nil {
		return forensics.InodeKey{}, false, false
	}
	key := forensics.InodeKey{Dev: ebpf.KernelDev(unix.Major(st.Dev), unix.Minor(st.Dev)), Ino: st.Ino}
	f, err := ebpf.OpenSystemPlaced(path)
	if err != nil {
		return key, false, true
	}
	defer f.Close()
	dev, ino, err := ebpf.StatFile(f)
	return key, err == nil && dev == key.Dev && ino == key.Ino, true
}
