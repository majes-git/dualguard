package main

import (
	"os"

	"golang.org/x/sys/unix"
)

const logPath = "/var/log/dualguard.log" // also in packaging/macos/daemon.plist

// limitLog takes over the file that launchd has opened as standard error.
// launchd would let it grow for ever and everybody read it.
func limitLog() error {
	info, err := os.Stderr.Stat()
	if err != nil {
		return err
	}
	if file, err := os.Stat(logPath); err != nil || !os.SameFile(info, file) {
		return nil // started by hand
	}
	if err := os.Stderr.Chmod(0o600); err != nil {
		return err
	}
	return logTo(logPath, func(f *os.File) {
		unix.Dup2(int(f.Fd()), 2) // a crash of the service belongs there as well
	})
}
