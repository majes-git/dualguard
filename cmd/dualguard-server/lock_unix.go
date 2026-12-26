//go:build unix

package main

import (
	"os"
	"path/filepath"
	"syscall"
)

// lockConfig waits until no other process changes the configuration.
func lockConfig() (unlock func(), err error) {
	dir, err := os.Open(filepath.Dir(configPath))
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX); err != nil {
		dir.Close()
		return nil, err
	}
	return func() { dir.Close() }, nil
}
