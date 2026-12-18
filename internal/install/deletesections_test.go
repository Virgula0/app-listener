package install

import (
	"testing"
)

const deleteFixture = `# header comment
[watch "/home/a/.ssh"]

"/usr/bin/ssh"

need_encryption: true

[narrow /home/a/.ssh/keys]

"/usr/bin/ssh"

[watch /home/a/.config/app]

watch: "/home/a/.config/app/Local Storage"

"/usr/bin/app"

need_encryption: true

[readable "/home/a/.config/app/Local Storage/pub.txt"]

"/usr/bin/app"

[narrow /home/a/.sshother]

"/usr/bin/ssh"

[port tcp/22]

"/usr/bin/sshd"

[secret gh]

match host=github.com

[libraries "App (a)"]

lib_dir "/opt/app"
`

func TestListSections(t *testing.T) {
	got := ListSections(deleteFixture)
	want := []struct {
		kind  SectionKind
		key   string
		paths int
	}{
		{SectionWatch, "/home/a/.ssh", 1},
		{SectionWatch, "/home/a/.config/app", 2},
		{SectionPort, "tcp/22", 0},
		{SectionSecret, "gh", 0},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d sections %+v, want %d", len(got), got, len(want))
	}
	for i, w := range want {
		if got[i].Kind != w.kind || got[i].Key != w.key || len(got[i].Paths) != w.paths {
			t.Errorf("section %d = %+v, want %+v", i, got[i], w)
		}
	}
	if got[1].Paths[1] != "/home/a/.config/app/Local Storage" {
		t.Errorf("watch: path = %q", got[1].Paths[1])
	}
}

func TestRemoveSectionsDropsNestedChildrenOnly(t *testing.T) {
	secs := ListSections(deleteFixture)
	out := RemoveSections(deleteFixture, []ConfigSection{secs[0], secs[1]})
	want := `# header comment
[narrow /home/a/.sshother]

"/usr/bin/ssh"

[port tcp/22]

"/usr/bin/sshd"

[secret gh]

match host=github.com

[libraries "App (a)"]

lib_dir "/opt/app"
`
	if out != want {
		t.Errorf("got:\n%s\nwant:\n%s", out, want)
	}
}

func TestRemoveSectionsPortSecretAndLast(t *testing.T) {
	secs := ListSections(deleteFixture)
	out := RemoveSections(deleteFixture, []ConfigSection{secs[2], secs[3]})
	for _, s := range ListSections(out) {
		if s.Kind != SectionWatch {
			t.Errorf("%s survived", s.Label())
		}
	}
	if got := len(ListSections(out)); got != 2 {
		t.Errorf("got %d sections, want the 2 watch sections", got)
	}
	last := "[watch /x]\n\n\"/usr/bin/a\"\n"
	if got := RemoveSections("[watch /y]\n\n\"/usr/bin/b\"\n\n"+last, ListSections(last)); got != "[watch /y]\n\n\"/usr/bin/b\"\n" {
		t.Errorf("removing the last section: %q", got)
	}
}

// Blank runs elsewhere stay: only the seam a removed span leaves is collapsed.
func TestRemoveSectionsKeepsUnrelatedBlankRuns(t *testing.T) {
	text := "[watch /a]\n\n\n\"/usr/bin/a\"\n\n[watch /b]\n\n\"/usr/bin/b\"\n"
	secs := ListSections(text)
	if got := RemoveSections(text, secs[1:]); got != "[watch /a]\n\n\n\"/usr/bin/a\"\n" {
		t.Errorf("got %q", got)
	}
}

func TestRemoveLibraryBlock(t *testing.T) {
	out := RemoveLibraryBlock(deleteFixture, "App (a)")
	if out == deleteFixture {
		t.Fatal("block not removed")
	}
	if RemoveLibraryBlock(out, "App (a)") != out {
		t.Error("an absent block must leave the text unchanged")
	}
	for _, s := range ListSections(out) {
		if s.Kind == SectionSecret && s.Key == "gh" {
			return
		}
	}
	t.Error("the section before the block was lost")
}
