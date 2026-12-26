package main

import (
	"errors"
	"os"
	"runtime"

	log "github.com/sirupsen/logrus"

	"github.com/Virgula0/app-listener/cmd"
	"github.com/Virgula0/app-listener/internal/catalogfetch"
	"github.com/Virgula0/app-listener/internal/constants"
	"github.com/Virgula0/app-listener/internal/forensics/sandbox"
	"github.com/Virgula0/app-listener/internal/forensics/scorer"
	"github.com/Virgula0/app-listener/internal/forensics/trainer"
)

func main() {
	// Set only by a completed jail (internal/forensics/sandbox): this process is a worker, not the CLI.
	switch sandbox.Role() {
	case "":
	case sandbox.RoleScore:
		os.Exit(scorer.RunWorker())
	case sandbox.RoleTrain:
		os.Exit(trainer.RunWorker())
	case sandbox.RoleFetch:
		os.Exit(catalogfetch.RunWorker())
	default:
		os.Exit(sandbox.FailedJail)
	}
	runtime.GOMAXPROCS(runtime.NumCPU())

	if err := cmd.Execute(); err != nil {
		log.Error(err.Error())
		// A critical startup failure (constants.ErrCriticalStartup) reproduces on every restart:
		// exit with a distinct status (not log.Fatal's 1) so the unit's RestartPreventExitStatus
		// stops systemd retrying. Every other error still exits 1, so Restart=on-failure keeps
		// retrying transient failures.
		if errors.Is(err, constants.ErrCriticalStartup) {
			os.Exit(constants.CriticalExitCode)
		}
		os.Exit(1)
	}
}
