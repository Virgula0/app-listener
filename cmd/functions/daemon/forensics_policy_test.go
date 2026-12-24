package daemon

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/forensics/analyze"
)

func TestPolicySections(t *testing.T) {
	dir := t.TempDir()
	at := func(p string) string { return filepath.Join(dir, p) }
	for _, d := range []string{"ssh", "vault/a", "vault/b", "whole/nested", "whole/narrow", "lib"} {
		if err := os.MkdirAll(at(d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	bin, link := at("tool"), at("link")
	if err := os.WriteFile(bin, []byte("\x7fELF"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(bin, link); err != nil {
		t.Fatal(err)
	}
	cfg, err := daemonconfig.Parse(fmt.Appendf(nil, `[watch "%[1]s/ssh"]
need_encryption: false
lib_dir "%[1]s/lib"
"%[1]s/link" READ,STAT
"%[1]s/missing"

[watch "%[1]s/vault"]
need_encryption: false
watch: %[1]s/vault/a
watch: %[1]s/vault/b
"%[1]s/tool"

[watch "%[1]s/whole"]
need_encryption: false
"%[1]s/tool"
scoped_binary "%[1]s/whole/nested" "%[1]s/link"

[port tcp/9999]
"%[1]s/tool"
`, dir))
	if err != nil {
		t.Fatal(err)
	}
	want := []analyze.Section{
		// The line as written, and one whose file is not there now.
		{Path: at("ssh"), Resources: []string{at("ssh")}, Lines: []analyze.SectionLine{
			{Path: link, Events: []string{"READ", "STAT"}}, {Path: at("missing")}}},
		{Path: at("vault"), Resources: []string{at("vault/a"), at("vault/b")}, Lines: []analyze.SectionLine{{Path: bin}}},
		{Path: at("whole"), Resources: []string{at("whole"), at("whole/nested")}, Lines: []analyze.SectionLine{{Path: bin}},
			ByHand: true},
	}
	if got := policySections(cfg.Resources); !reflect.DeepEqual(got, want) {
		t.Errorf("sections =\n%+v\nwant\n%+v", got, want)
	}

	var st syscall.Stat_t
	if err := syscall.Stat(bin, &st); err != nil {
		t.Fatal(err)
	}
	if k, ok := lineExe(link); !ok || k.Ino != st.Ino {
		t.Errorf("lineExe(link) = %v, %v, want inode %d", k, ok, st.Ino)
	}
	if _, ok := lineExe(at("missing")); ok {
		t.Error("a line whose file is gone has a program")
	}
}
