package install

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
)

// User is a login account that may have directories worth protecting.
type User struct {
	Name  string
	UID   uint32
	GID   uint32
	Home  string
	Shell string
}

// shell returns the login shell field of a parsed passwd line ("" when absent).
func shell(fields []string) string {
	if len(fields) > 6 {
		return fields[6]
	}
	return ""
}

// minLoginUID is the lower bound for "real" users (system accounts below are skipped). Root (UID 0)
// is exempt: its home holds the most sensitive credentials.
const minLoginUID = 1000

// ListUsers returns the local login users — root plus every user with a
// UID >= 1000 — whose home directory exists.
func ListUsers() ([]User, error) {
	users, err := ListAccounts()
	return withHome(users), err
}

// ListAccounts is ListUsers with the users whose home doesn't exist now, such as one mounted at login.
func ListAccounts() ([]User, error) {
	data, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return nil, fmt.Errorf("read /etc/passwd: %w", err)
	}
	return parsePasswd(data)
}

func withHome(users []User) []User {
	return slices.DeleteFunc(users, func(u User) bool {
		_, err := os.Stat(u.Home)
		return err != nil
	})
}

// parsePasswd parses /etc/passwd content: keeps UID 0 or >= minLoginUID entries whose home is a
// plausible absolute path.
func parsePasswd(data []byte) ([]User, error) {
	var users []User
	for lineno, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 6 {
			return nil, fmt.Errorf("/etc/passwd line %d: expected 7 colon-separated fields, got %d", lineno+1, len(fields))
		}
		uid, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil {
			return nil, fmt.Errorf("/etc/passwd line %d: bad UID %q: %w", lineno+1, fields[2], err)
		}
		gid, err := strconv.ParseUint(fields[3], 10, 32)
		if err != nil {
			return nil, fmt.Errorf("/etc/passwd line %d: bad GID %q: %w", lineno+1, fields[3], err)
		}
		home := fields[5]
		if (uid < minLoginUID && uid != 0) || home == "" || home == "/" || !strings.HasPrefix(home, "/") {
			continue
		}
		users = append(users, User{Name: fields[0], UID: uint32(uid), GID: uint32(gid), Home: home, Shell: shell(fields)})
	}
	return users, nil
}
