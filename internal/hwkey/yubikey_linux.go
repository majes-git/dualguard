package hwkey

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func init() {
	// The TPM goes last, because without a choice something plugged in goes first.
	drivers = append(drivers, yubiKeys{devices: "/sys/bus/usb/devices", nodes: "/dev/bus/usb"}, tpms{class: "/sys/class/tpm", nodes: "/dev", table: "/sys/firmware/acpi/tables/TPM2"})
}

const yubico = "1050" // vendor

// yubiKeys talks to them over USB directly, so pcscd is not necessary.
type yubiKeys struct{ devices, nodes string }

func (yubiKeys) Kind() string { return YubiKey }

func (y yubiKeys) attribute(path, name string) string {
	data, _ := os.ReadFile(filepath.Join(y.devices, path, name))
	return strings.TrimSpace(string(data))
}

func (y yubiKeys) List() (list []Device, err error) {
	entries, err := os.ReadDir(y.devices)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil // no USB
	}
	for _, e := range entries {
		// DUALGUARD_CCID is for tests with another reader.
		vendor := y.attribute(e.Name(), "idVendor")
		if vendor == "" || vendor != yubico && vendor != os.Getenv("DUALGUARD_CCID") {
			continue
		}
		d := Device{Kind: YubiKey, Path: e.Name(), Name: y.attribute(e.Name(), "product")}
		if d.Name == "" {
			d.Name = "YubiKey"
		}
		p, err := y.open(d.Path)
		if err != nil {
			d.Error = err.Error()
			list = append(list, d)
			continue
		}
		d.Name += " (" + p.versionText() + ")"
		d.Serial = p.serial()
		switch _, err := p.Key(); {
		case err == nil:
			d.Ready = true
		case errors.Is(err, ErrOccupied):
			d.Warning = "Another program has a key in this place of the YubiKey (PIV slot 95). A new key replaces it for good."
		case !errors.Is(err, ErrNoKey):
			d.Error = err.Error()
		}
		p.Close()
		list = append(list, d)
	}
	return list, err
}

func (y yubiKeys) Open(path string) (Token, error) { return y.open(path) }

func (y yubiKeys) open(path string) (*piv, error) {
	descriptors, err := os.ReadFile(filepath.Join(y.devices, path, "descriptors"))
	if err != nil {
		return nil, err
	}
	e := findCCID(descriptors)
	if e == nil || e.in == 0 || e.out == 0 {
		return nil, errors.New("the smart card function (CCID) is turned off in this YubiKey")
	}
	bus, _ := strconv.Atoi(y.attribute(path, "busnum"))
	number, _ := strconv.Atoi(y.attribute(path, "devnum"))
	usb, err := openUSB(filepath.Join(y.nodes, fmt.Sprintf("%03d/%03d", bus, number)), e)
	if err != nil {
		return nil, err
	}
	c, err := newCCID(usb, e)
	if err != nil {
		usb.Close()
		return nil, err
	}
	p, err := openPIV(c)
	if err != nil {
		c.Close()
		return nil, err
	}
	return p, nil
}

// usbDevice uses the interface of the kernel for programs, see
// https://docs.kernel.org/driver-api/usb/usb.html#the-usb-character-device-nodes
type usbDevice struct {
	file *os.File
	e    *endpoints
}

type usbTransfer struct {
	endpoint, length, timeout uint32 // timeout in milliseconds
	data                      unsafe.Pointer
}

const (
	usbInterfaceSize = 4
	usbClaim         = 2<<30 | usbInterfaceSize<<16 | 'U'<<8 | 15
	usbRelease       = 2<<30 | usbInterfaceSize<<16 | 'U'<<8 | 16
	usbBulk          = 3<<30 | unsafe.Sizeof(usbTransfer{})<<16 | 'U'<<8 | 2
	usbMostBytes     = 16 << 10 // in one transfer, for old kernels
)

func openUSB(path string, e *endpoints) (*usbDevice, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	d := &usbDevice{f, e}
	number := uint32(e.number)
	if _, err := d.control(usbClaim, unsafe.Pointer(&number)); err != nil {
		f.Close()
		if errors.Is(err, unix.EBUSY) {
			return nil, errors.New("another program uses the smart card function, for example pcscd")
		}
		return nil, err
	}
	return d, nil
}

func (d *usbDevice) control(request uintptr, argument unsafe.Pointer) (int, error) {
	n, _, errno := unix.Syscall(unix.SYS_IOCTL, d.file.Fd(), request, uintptr(argument))
	if errno != 0 {
		return 0, os.NewSyscallError("ioctl", errno)
	}
	return int(n), nil
}

func (d *usbDevice) transfer(endpoint byte, data []byte, timeout time.Duration) (int, error) {
	t := usbTransfer{endpoint: uint32(endpoint), length: uint32(len(data)), timeout: uint32(timeout.Milliseconds()), data: unsafe.Pointer(&data[0])}
	return d.control(usbBulk, unsafe.Pointer(&t))
}

func (d *usbDevice) write(data []byte) error {
	n, err := d.transfer(d.e.out, data, ccidTimeout)
	if err == nil && n != len(data) {
		err = errors.New("the USB device took only a part of the data")
	}
	return err
}

func (d *usbDevice) read(buffer []byte, timeout time.Duration) (int, error) {
	return d.transfer(d.e.in, buffer[:min(len(buffer), usbMostBytes)], timeout)
}

func (d *usbDevice) Close() error {
	number := uint32(d.e.number)
	d.control(usbRelease, unsafe.Pointer(&number))
	return d.file.Close()
}
