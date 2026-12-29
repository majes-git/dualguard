//go:build !windows

package main

import (
	"errors"
	"log"
	"net"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/majes-git/dualguard/internal/client"
	"github.com/majes-git/dualguard/internal/ipc"
)

func systemCommand(name string, _ []string) (bool, error) {
	switch name {
	case "service":
		return true, service()
	case "security-key-helper":
		return true, helper(os.Stdin, os.Stdout)
	}
	return false, nil
}

func service() error {
	dir := "/etc/dualguard/profiles"
	if runtime.GOOS == "darwin" {
		dir = "/Library/Application Support/dualguard/profiles"
		// launchd starts services with a minimal path
		os.Setenv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
		// launchd lets everybody read the log, but it has the output of commands
		if info, err := os.Stderr.Stat(); err == nil && info.Mode().IsRegular() {
			os.Stderr.Chmod(0o600)
		}
	}
	log.SetFlags(log.LstdFlags)
	if os.Getenv("JOURNAL_STREAM") != "" {
		log.SetFlags(0)
	}
	if os.Geteuid() != 0 {
		return errors.New("the service must run as root")
	}
	m, err := client.NewManager(dir)
	if err != nil {
		return err
	}
	l, err := ipc.Listen()
	if err != nil {
		return err
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-stop
		l.Close()
	}()
	log.Print("ready")
	err = ipc.Serve(l, m.Handle)
	m.Close()
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}
