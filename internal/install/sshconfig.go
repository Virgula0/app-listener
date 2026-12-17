package install

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// sshIncludeDepth is ssh's own READCONF_MAX_DEPTH.
const sshIncludeDepth = 16

// sshConfigInputs is the SSH entry's ConfigInputs: location's config and what it Includes there. ssh
// prints every line of a config it can't parse, so a file it reads as config that anyone can write,
// or that a whitelisted binary writes (ssh -E, a ssh-keygen .pub through a link), makes ssh print an
// Include'd key. A config that is a link, or an Include outside location (or one only ssh resolves:
// %tokens, ${VAR}, ~user), refuses the location: nothing guards the file ssh would read. ssh expands a
// relative or ~/ Include against $HOME, which the catalog keeps at the passwd home ({Env: "HOME"}).
func sshConfigInputs(location string) (map[string]bool, error) {
	r := sshConfigScan{location: location, home: filepath.Dir(location), inputs: map[string]bool{}}
	if err := r.file("config", 0); err != nil {
		return nil, err
	}
	return r.inputs, nil
}

type sshConfigScan struct {
	location, home string
	inputs         map[string]bool
}

// file records rel (a file ssh reads as config) and scans it, when it exists, for Includes.
func (r *sshConfigScan) file(rel string, depth int) error {
	if _, seen := r.inputs[rel]; seen {
		return nil
	}
	if depth > sshIncludeDepth {
		return fmt.Errorf("its Includes nest deeper than ssh's %d levels", sshIncludeDepth)
	}
	r.inputs[rel] = false
	p := filepath.Join(r.location, rel)
	fi, err := os.Lstat(p)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil // made at install, so no whitelisted binary creates it
	case err != nil:
		return err
	case fi.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("%s is a symlink", p)
	case !fi.Mode().IsRegular():
		return fmt.Errorf("%s is not a regular file", p)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
		return fmt.Errorf("%s is hard-linked (%d links)", p, st.Nlink)
	}
	args, err := r.includes(rel)
	if err != nil {
		return err
	}
	for _, a := range args {
		if err := r.include(rel, a, depth); err != nil {
			return err
		}
	}
	return nil
}

// includes reads rel's Include arguments, never through a link out of location.
func (r *sshConfigScan) includes(rel string) ([]string, error) {
	root, err := os.OpenRoot(r.location)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	for sc.Scan() {
		args, ok, err := sshIncludeArgs(sc.Text())
		if err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Join(r.location, rel), err)
		}
		if ok {
			out = append(out, args...)
		}
	}
	return out, sc.Err()
}

// include records what one Include argument names: a file, or the directory a last-component glob
// lists (a [narrow] there also judges files made later).
func (r *sshConfigScan) include(from, arg string, depth int) error {
	where := filepath.Join(r.location, from)
	p, rel, err := r.resolve(where, arg)
	if err != nil {
		return err
	}
	parts := strings.Split(rel, "/")
	if slices.ContainsFunc(parts[:len(parts)-1], hasGlobMeta) {
		return fmt.Errorf("%s includes %s, a glob over directories", where, p)
	}
	if linkErr := r.noLinkedDirs(parts[:len(parts)-1]); linkErr != nil {
		return fmt.Errorf("%s includes %s: %w", where, p, linkErr)
	}
	if !hasGlobMeta(parts[len(parts)-1]) {
		return r.file(rel, depth+1)
	}
	dir := filepath.Dir(rel)
	if dir == "." {
		return fmt.Errorf("%s includes %s, a glob directly in %s", where, p, r.location)
	}
	r.inputs[dir] = true
	matches, err := filepath.Glob(p)
	if err != nil {
		return fmt.Errorf("%s includes %s: %w", where, p, err)
	}
	for _, m := range matches {
		mrel, _ := filepath.Rel(r.location, m)
		if err := r.file(mrel, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// resolve is where ssh finds an Include argument of a user config (relative: in location), and its
// location-relative path.
func (r *sshConfigScan) resolve(where, arg string) (p, rel string, err error) {
	if strings.ContainsAny(arg, "%$") || (strings.HasPrefix(arg, "~") && !strings.HasPrefix(arg, "~/")) {
		return "", "", fmt.Errorf("%s includes %q, which only ssh resolves", where, arg)
	}
	switch {
	case strings.HasPrefix(arg, "~/"):
		p = filepath.Join(r.home, arg[2:])
	case filepath.IsAbs(arg):
		p = filepath.Clean(arg)
	default:
		p = filepath.Join(r.location, arg)
	}
	rel, err = filepath.Rel(r.location, p)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", "", fmt.Errorf("%s includes %s, outside %s", where, p, r.location)
	}
	return p, rel, nil
}

// noLinkedDirs: no existing directory on the way below location is a symlink (the daemon refuses a
// [narrow] below one).
func (r *sshConfigScan) noLinkedDirs(dirs []string) error {
	cur := r.location
	for _, d := range dirs {
		cur = filepath.Join(cur, d)
		fi, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !fi.IsDir() {
			return fmt.Errorf("%s is a symlink or not a directory", cur)
		}
	}
	return nil
}

func hasGlobMeta(s string) bool { return strings.ContainsAny(s, `*?[\`) }

// sshIncludeArgs parses one ssh_config line as ssh does (readconf.c: keyword case-insensitive, `=`
// or whitespace before the arguments, double quotes around one); ok false for any other keyword.
func sshIncludeArgs(line string) (args []string, ok bool, err error) {
	s := strings.TrimLeft(line, " \t\r\f")
	if s == "" || s[0] == '#' {
		return nil, false, nil
	}
	end := strings.IndexAny(s, " \t\r\f=")
	if end < 0 || !strings.EqualFold(s[:end], "include") {
		return nil, false, nil
	}
	rest := strings.TrimLeft(s[end:], " \t\r\f")
	rest = strings.TrimLeft(strings.TrimPrefix(rest, "="), " \t\r\f")
	for rest != "" {
		var a string
		if rest[0] == '"' {
			q := strings.IndexByte(rest[1:], '"')
			if q < 0 {
				return nil, false, errors.New("an Include with an unterminated quote")
			}
			a, rest = rest[1:1+q], rest[2+q:]
		} else {
			e := strings.IndexAny(rest, " \t\r\f")
			if e < 0 {
				e = len(rest)
			}
			a, rest = rest[:e], rest[e:]
		}
		if strings.HasPrefix(a, "#") {
			break // ssh ends the line at an unquoted comment
		}
		args = append(args, a)
		rest = strings.TrimLeft(rest, " \t\r\f")
	}
	return args, true, nil
}
