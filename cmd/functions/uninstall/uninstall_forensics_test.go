package uninstall

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/Virgula0/app-listener/internal/wizard"
)

// answerUI answers every confirmation; any other prompt panics on the nil UI.
type answerUI struct {
	wizard.UI
	answer bool
	err    error
	asked  []wizard.Question
}

func (u *answerUI) Confirm(q wizard.Question) (bool, error) {
	u.asked = append(u.asked, q)
	return u.answer, u.err
}

func forensicsStore(t *testing.T) (parent, dir string) {
	t.Helper()
	parent = filepath.Join(t.TempDir(), "app-listener")
	dir = filepath.Join(parent, "forensics")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	for _, n := range []string{"forensics.db", "forensics.db-journal"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600))
	}
	return parent, dir
}

func TestOfferForensicsCleanup(t *testing.T) {
	canceled := errors.New("canceled")
	for _, c := range []struct {
		name         string
		flag, answer bool
		err          error
		asked        int
		kept         bool
	}{
		{name: "kept", asked: 1, kept: true},
		{name: "confirmed", answer: true, asked: 1},
		{name: "flag skips the question", flag: true},
		{name: "canceled", err: canceled, asked: 1, kept: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			parent, dir := forensicsStore(t)
			ui := &answerUI{answer: c.answer, err: c.err}
			defer wizard.Use(ui)()
			require.ErrorIs(t, offerForensicsCleanup(dir, c.flag), c.err)
			require.Len(t, ui.asked, c.asked)
			for _, q := range ui.asked {
				require.False(t, q.Default, "deleting must not be the default")
			}
			if c.kept {
				require.FileExists(t, filepath.Join(dir, "forensics.db"))
				return
			}
			require.NoDirExists(t, parent, "the emptied parent goes too")
		})
	}
}

func TestOfferForensicsCleanup_LeavesTheRest(t *testing.T) {
	ui := &answerUI{answer: true}
	defer wizard.Use(ui)()

	require.NoError(t, offerForensicsCleanup(filepath.Join(t.TempDir(), "none"), false))
	require.Empty(t, ui.asked, "asked about a store that isn't there")

	parent, dir := forensicsStore(t)
	other := filepath.Join(parent, "maintain")
	require.NoError(t, os.Mkdir(other, 0o700))
	require.NoError(t, offerForensicsCleanup(dir, true))
	require.NoDirExists(t, dir)
	require.DirExists(t, other)

	_, target := forensicsStore(t)
	link := filepath.Join(t.TempDir(), "forensics")
	require.NoError(t, os.Symlink(target, link))
	require.NoError(t, offerForensicsCleanup(link, true))
	require.FileExists(t, filepath.Join(target, "forensics.db"), "followed a symlink")
}
