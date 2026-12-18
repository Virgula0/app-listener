package daemon

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Virgula0/app-listener/internal/protected"
)

// A holder that is the daemon itself is marked Self and named as a bug, never as an app to close.
func TestLockdownReporterMarksSelf(t *testing.T) {
	const vault = "/home/u/.config/discord"
	proc := t.TempDir()
	for pid, comm := range map[int]string{100: "Discord", 7: "app-listener"} {
		dir := filepath.Join(proc, strconv.Itoa(pid))
		if err := os.MkdirAll(filepath.Join(dir, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "comm"), []byte(comm+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(vault+"/app-1/chrome_crashpad_handler", filepath.Join(dir, "fd", "3")); err != nil {
			t.Fatal(err)
		}
	}
	r := &lockdownReporter{procRoot: proc, statusPath: filepath.Join(t.TempDir(), "status"), self: 7}
	names := r.Waiting([]string{vault})[vault]
	if len(names) != 2 || !strings.HasPrefix(names[0], "the app-listener daemon itself (pid 7") ||
		!strings.HasPrefix(names[1], "Discord (pid 100") {
		t.Fatalf("names %q", names)
	}
	st, err := protected.ReadLockdownStatus(r.statusPath)
	if err != nil || st == nil || len(st.Vaults) != 1 {
		t.Fatalf("status %+v, %v", st, err)
	}
	for _, h := range st.Vaults[0].Holders {
		if h.Self != (h.PID == 7) {
			t.Errorf("holder %+v: Self %v", h, h.Self)
		}
	}
}
