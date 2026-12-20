package daemon

import (
	"testing"

	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/features"
	"github.com/Virgula0/app-listener/internal/guard"
)

func TestExeContext_TrustFromGuardRows(t *testing.T) {
	allowed := forensics.InodeKey{Dev: 8, Ino: 1}
	blocked := forensics.InodeKey{Dev: 8, Ino: 2}
	applet := forensics.InodeKey{Dev: 8 | 5<<32, Ino: 3} // a multicall applet's tagged key
	cx := &exeContext{rows: map[guard.GuardInodeKey]guard.TrustRow{
		{Dev: 8, Ino: 1}:         {Allowed: true, Confined: true},
		{Dev: 8, Ino: 2}:         {Blocked: true},
		{Dev: 8 | 5<<32, Ino: 3}: {Allowed: true},
		{Dev: 8, Ino: 3}:         {Superseded: true}, // marks hold the real key
	}, placed: func(string) (forensics.InodeKey, bool, bool) { return forensics.InodeKey{}, false, false }}

	if got := cx.Exe(allowed, ""); got.Trust != features.TrustAllowed || !got.Confined {
		t.Fatalf("allowed: %+v", got)
	}
	if got := cx.Exe(blocked, ""); got.Trust != features.TrustBlocked {
		t.Fatalf("blocked: %+v", got)
	}
	if got := cx.Exe(applet, ""); got.Trust != features.TrustAllowed || !got.Superseded {
		t.Fatalf("applet: %+v (its row is tagged, its mark is not)", got)
	}
	if got := cx.Exe(forensics.InodeKey{Dev: 8, Ino: 9}, ""); got.Trust != features.TrustUnlisted {
		t.Fatalf("no row: %+v", got)
	}
}

// The path is a display hint: placement counts only when the file it opens is the exe's inode.
func TestExeContext_RootPlacedNeedsMatchingInode(t *testing.T) {
	exe := forensics.InodeKey{Dev: 8, Ino: 1}
	opened := map[string]struct {
		key        forensics.InodeKey
		rootPlaced bool
	}{
		"/usr/bin/tool": {exe, true},
		"/home/u/tool":  {exe, false},
		"/usr/bin/swap": {forensics.InodeKey{Dev: 8, Ino: 99}, true}, // another file now
	}
	cx := &exeContext{rows: map[guard.GuardInodeKey]guard.TrustRow{},
		placed: func(p string) (forensics.InodeKey, bool, bool) {
			o, ok := opened[p]
			return o.key, o.rootPlaced, ok
		}}
	for path, want := range map[string]features.ExeInfo{
		"/usr/bin/tool":      {PlacedKnown: true, RootPlaced: true},
		"/home/u/tool":       {PlacedKnown: true},
		"/usr/bin/swap":      {},
		"/gone":              {},
		"/memfd:x (deleted)": {},
		"":                   {},
	} {
		cx.cache = nil
		if got := cx.Exe(exe, path); got != want {
			t.Errorf("%q: %+v, want %+v", path, got, want)
		}
	}
}

func TestExeContext_CategoryByInode(t *testing.T) {
	sh := forensics.InodeKey{Dev: 8, Ino: 40}
	cx := &exeContext{rows: map[guard.GuardInodeKey]guard.TrustRow{},
		categories: map[forensics.InodeKey]features.Category{sh: features.CategoryShell},
		placed:     func(string) (forensics.InodeKey, bool, bool) { return forensics.InodeKey{}, false, false }}
	if got := cx.Exe(sh, "/tmp/not-a-shell-name"); got.Category != features.CategoryShell {
		t.Fatalf("category follows the inode, not the name: %+v", got)
	}
	if got := cx.Exe(forensics.InodeKey{Dev: 8, Ino: 41}, "/usr/bin/bash"); got.Category != features.CategoryNone {
		t.Fatalf("a name alone is no category: %+v", got)
	}
}
