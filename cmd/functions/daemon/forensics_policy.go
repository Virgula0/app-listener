package daemon

import (
	"slices"

	"github.com/Virgula0/app-listener/internal/daemonconfig"
	"github.com/Virgula0/app-listener/internal/forensics"
	"github.com/Virgula0/app-listener/internal/forensics/analyze"
	"github.com/Virgula0/app-listener/internal/guard"
)

// minHabit overrides analyze.MinHabit (test builds only, forensicsfault_ci.go).
var minHabit = analyze.MinHabit

// newRulePolicy is what a finding's rule proposal is compared with: the configuration the guards run.
func newRulePolicy(resources func() []daemonconfig.Resource) *analyze.Policy {
	return &analyze.Policy{Sections: func() []analyze.Section { return policySections(resources()) }, Exe: lineExe,
		MinHabit: minHabit}
}

// policySections groups resources by their [watch] section, leaving out what no whitelist line of
// one decides: library directories, ports and secrets.
func policySections(resources []daemonconfig.Resource) []analyze.Section {
	var out []analyze.Section
	at := map[string]int{}
	for i := range resources {
		r := &resources[i]
		if r.ReadOnly || r.Anchored() {
			continue
		}
		path := r.EncryptionRootOrPath()
		n, ok := at[path]
		if !ok {
			n = len(out)
			at[path], out = n, append(out, analyze.Section{Path: path})
		}
		sec := &out[n]
		sec.Resources = append(sec.Resources, r.Path)
		if r.NarrowOf != "" {
			sec.ByHand = true
			continue
		}
		var lines []analyze.SectionLine
		for _, b := range slices.Concat(r.Binaries, r.PendingBinaries) {
			if b.Scoped {
				sec.ByHand = true
				continue
			}
			lines = append(lines, sectionLine(b))
		}
		sec.Lines = lines // a group's folders share them
	}
	return out
}

func sectionLine(b daemonconfig.BinaryRule) analyze.SectionLine {
	l := analyze.SectionLine{Path: b.Path}
	if b.Link != "" {
		l.Path = b.Link
	}
	for _, e := range b.Events {
		l.Events = append(l.Events, e.String())
	}
	return l
}

// lineExe is the program a line admits now. A multicall applet has none: its file is many programs,
// and the monitor's records name only the file.
func lineExe(path string) (forensics.InodeKey, bool) {
	k, err := guard.LineKey(path)
	if err != nil || k != k.Real() {
		return forensics.InodeKey{}, false
	}
	return forensics.InodeKey{Dev: k.Dev, Ino: k.Ino}, true
}
