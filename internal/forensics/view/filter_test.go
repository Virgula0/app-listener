package view

import (
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics"
)

func TestParseInodeKey(t *testing.T) {
	for in, want := range map[string]forensics.InodeKey{
		"259:1838": {Dev: 259, Ino: 1838}, " 1:2 ": {Dev: 1, Ino: 2}, "": {},
	} {
		got, err := ParseInodeKey(in)
		if err != nil || got != want {
			t.Errorf("ParseInodeKey(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"259", "a:b", "1:2:3", "-1:2", "1:", ":2", "/usr/bin/node"} {
		if _, err := ParseInodeKey(in); err == nil {
			t.Errorf("ParseInodeKey(%q) accepted", in)
		}
	}
}
