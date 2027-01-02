package fido

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// usagePage is how the descriptor of a security key begins: usage page 0xf1d0.
var usagePage = []byte{0x06, 0xd0, 0xf1}

func list() (paths []string, err error) {
	entries, err := filepath.Glob("/sys/class/hidraw/*/device/report_descriptor")
	for _, e := range entries {
		if d, err := os.ReadFile(e); err == nil && bytes.Contains(d, usagePage) {
			paths = append(paths, "/dev/"+filepath.Base(filepath.Dir(filepath.Dir(e))))
		}
	}
	return paths, err
}

type hidraw struct{ fd int }

func open(path string) (Device, error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
		return nil, ErrPermission
	} else if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return &hidraw{fd}, nil
}

func (h *hidraw) Write(report []byte) error {
	_, err := unix.Write(h.fd, append([]byte{0}, report...)) // number of the report
	return err
}

func (h *hidraw) Read(timeout time.Duration) ([]byte, error) {
	fds := []unix.PollFd{{Fd: int32(h.fd), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, int(timeout.Milliseconds())+1)
	if n == 0 || errors.Is(err, unix.EINTR) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	report := make([]byte, reportSize)
	n, err = unix.Read(h.fd, report)
	if err != nil {
		return nil, err
	}
	return report[:n], nil
}

func (h *hidraw) Close() error { return unix.Close(h.fd) }
