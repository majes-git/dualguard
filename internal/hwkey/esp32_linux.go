package hwkey

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func init() {
	drivers = append(drivers, esp32s{devices: "/sys/bus/usb/devices", nodes: "/dev", processes: "/proc"})
}

// esp32s finds them by the USB part of the chip, whose names cannot be changed.
// Other firmware for an ESP32-C3, C6, H2 or S3 looks the same.
type esp32s struct{ devices, nodes, processes string }

func (esp32s) Kind() string { return ESP32 }

func (s esp32s) attribute(path, name string) string {
	data, _ := os.ReadFile(filepath.Join(s.devices, path, name))
	return strings.TrimSpace(string(data))
}

func (s esp32s) List() (list []Device, err error) {
	entries, err := os.ReadDir(s.devices)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil // no USB
	}
	for _, e := range entries {
		if s.attribute(e.Name(), "idVendor") != "303a" || s.attribute(e.Name(), "idProduct") != "1001" {
			continue
		}
		d := Device{Kind: ESP32, Path: e.Name(), Name: "ESP32", Serial: strings.ToLower(strings.ReplaceAll(s.attribute(e.Name(), "serial"), ":", ""))}
		stick, err := s.open(d.Path)
		if err != nil {
			d.Error = err.Error()
			list = append(list, d)
			continue
		}
		d.Name = "ESP32-C3 (" + stick.info["version"] + ")"
		d.Serial = stick.info["serial"]
		d.Ready = stick.ready()
		d.Warning = stick.warning()
		stick.Close()
		list = append(list, d)
	}
	return list, err
}

func (s esp32s) Open(path string) (Token, error) { return s.open(path) }

func (s esp32s) open(path string) (*esp32, error) {
	found, _ := filepath.Glob(filepath.Join(s.devices, path, path+":*", "tty", "*"))
	if len(found) == 0 {
		return nil, errors.New("the ESP32 has no serial port, the kernel module cdc-acm is missing (package kmod-usb-acm)")
	}
	port, err := s.openPort(filepath.Join(s.nodes, filepath.Base(found[0])))
	if err != nil {
		return nil, err
	}
	return openESP32(port)
}

func (s esp32s) openPort(name string) (*os.File, error) {
	busy := errors.New("another program uses this ESP32")
	// It may be something else, for example a radio stick, that must not get our text.
	if s.inUse(name) {
		return nil, busy
	}
	fd, err := unix.Open(name, unix.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.EBUSY) {
		return nil, busy
	} else if err != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: err}
	}
	// a second DualGuard, for example on the command line
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		return nil, busy
	}
	t, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err == nil {
		// raw, or the terminal changes the text and sends it back
		t.Iflag, t.Oflag, t.Lflag = 0, 0, 0
		t.Cflag = t.Cflag&^(unix.CSIZE|unix.PARENB|unix.CRTSCTS) | unix.CS8 | unix.CREAD | unix.CLOCAL
		t.Cc[unix.VMIN], t.Cc[unix.VTIME] = 1, 0
		err = unix.IoctlSetTermios(fd, unix.TCSETS, t)
	}
	if err != nil {
		unix.Close(fd)
		return nil, os.NewSyscallError("ioctl", err)
	}
	return os.NewFile(uintptr(fd), name), nil
}

func (s esp32s) inUse(name string) bool {
	files, _ := filepath.Glob(filepath.Join(s.processes, "[0-9]*", "fd", "*"))
	for _, f := range files {
		if target, err := os.Readlink(f); err == nil && target == name {
			return true
		}
	}
	return false
}
