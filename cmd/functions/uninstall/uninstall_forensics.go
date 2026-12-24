package uninstall

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/internal/wizard"
)

// offerForensicsCleanup deletes the forensics store dir if remove (--forensics-too) or once
// confirmed (default: keep). The daemon is stopped, so nothing has the database open.
func offerForensicsCleanup(dir string, remove bool) error {
	fi, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("checking the forensics store: %w", err)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || !fi.IsDir() || int(st.Uid) != os.Geteuid() {
		log.Warnf("leaving %s: it is not a directory of root's", dir)
		return nil
	}
	if !remove {
		if remove, err = wizard.Confirm(wizard.Question{
			Title: "Delete the forensics data too?",
			Description: "Every dataset, finding, verdict and trained model in " + dir + ". It names your " +
				"protected paths and only root can read it. It can't be recovered once deleted.",
			Affirmative: "Delete",
			Negative:    "Keep",
		}); err != nil {
			return err
		}
	}
	if !remove {
		log.Infof("keeping the forensics data at %s", dir)
		return nil
	}
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("deleting the forensics data: %w", err)
	}
	_ = os.Remove(filepath.Dir(dir)) // only if nothing else is in it
	log.Infof("deleted the forensics data at %s", dir)
	return nil
}
