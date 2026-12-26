// fake_systemd stands in for systemd in containers that run none: it answers app-listener on
// systemd's private socket, with the daemon's unit up and enabled. Reloading it sends SIGHUP to the
// daemon named by its pid file, so the reload is real.
package main

import (
	"context"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/Virgula0/app-listener/internal/systemdbus/fakesystemd"
)

const (
	socket  = "/run/systemd/private"
	unit    = "app-listener-daemon.service"
	pidFile = "/run/app-listener-daemon.pid"
)

func main() {
	if err := os.MkdirAll(filepath.Dir(socket), 0o755); err != nil {
		log.Fatal(err)
	}
	_ = os.Remove(socket)
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", socket)
	if err != nil {
		log.Fatal(err)
	}
	s := &fakesystemd.Server{
		Active:  map[string]string{unit: "active"},
		Enabled: map[string]string{unit: "enabled"},
		OnJob: func(method, name string) {
			if method == "ReloadUnit" && name == unit {
				hup()
			}
		},
	}
	log.Fatal(s.Serve(l))
}

func hup() {
	b, err := os.ReadFile(pidFile)
	if err != nil {
		return
	}
	if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 1 {
		_ = syscall.Kill(pid, syscall.SIGHUP)
	}
}
