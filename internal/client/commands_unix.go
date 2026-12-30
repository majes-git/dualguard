//go:build !windows

package client

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// checkProtected makes sure that only the user of the service, which is root,
// could write the commands.
func checkProtected(f *os.File) error {
	info, err := f.Stat()
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(owner.Uid) != os.Geteuid() || info.Mode().Perm()&0o022 != 0 {
		return errors.New("only root may own and change this file")
	}
	return nil
}

func shellCommand(ctx context.Context, command, device string) (*exec.Cmd, error) {
	if strings.Contains(command, "%i") {
		if device == "" {
			return nil, errors.New("macOS chooses the name of the interface later, so it cannot be used here")
		}
		command = strings.ReplaceAll(command, "%i", device)
	}
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", command)
	// Its own process group, so that a timeout also ends what it has started.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	return cmd, nil
}

func consoleText(output []byte) string { return string(output) }
