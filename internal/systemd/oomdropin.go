package systemd

import (
	"path/filepath"

	log "github.com/sirupsen/logrus"
)

// OOMDropInFile is a drop-in, not a line of the shipped unit: that one stays byte-identical, or every
// update asks about the difference. A package var so tests can point it at a temp directory.
var OOMDropInFile = filepath.Join(SystemdDir, DaemonServiceName+".service.d", "app-listener.conf")

// The daemon itself being the victim still fails the unit: ExecStopPost and Restart= apply.
var oomDropIn = []byte(`# Installed by app-listener: if the kernel ends a forensics worker for memory, keep the daemon,
# and the guards it holds, running. Without this, no forensics worker starts.
[Service]
OOMPolicy=continue
`)

// WriteOOMDropIn installs the drop-in unless it is already current; the caller daemon-reloads.
func WriteOOMDropIn() error {
	written, err := installFile(OOMDropInFile, oomDropIn)
	if written {
		log.Infof("installed %s", OOMDropInFile)
	}
	return err
}

// RemoveOOMDropIn deletes the drop-in and its directory once empty; the caller daemon-reloads.
func RemoveOOMDropIn() (bool, error) {
	removed, err := removeFile(OOMDropInFile, true)
	if removed {
		log.Infof("removed %s", OOMDropInFile)
	}
	return removed, err
}

// writeDropIns installs both drop-ins; the caller daemon-reloads.
func writeDropIns() error {
	if err := WriteLoginDropIn(); err != nil {
		return err
	}
	return WriteOOMDropIn()
}
