package hwkey

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
	"golang.org/x/sys/unix"
)

// tpms finds the TPM of this computer. A driver of the kernel hides how it is connected.
type tpms struct{ class, nodes, table string }

func (tpms) Kind() string { return TPM }

func (t tpms) List() (list []Device, err error) {
	entries, err := os.ReadDir(t.class)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, e := range entries {
		// A second one is very rare, and the TPM has no serial number to tell them apart.
		if e.Name() != "tpm0" {
			continue
		}
		d := Device{Kind: TPM, Path: e.Name(), Name: "TPM"}
		if err := t.describe(&d); err != nil {
			d.Error = err.Error()
		}
		return []Device{d}, nil
	}
	if err := t.missingDriver(); err != nil {
		return []Device{{Kind: TPM, Name: "TPM", Error: err.Error()}}, nil
	}
	return nil, nil
}

func (t tpms) describe(d *Device) error {
	if version, err := os.ReadFile(filepath.Join(t.class, d.Path, "tpm_version_major")); err == nil && strings.TrimSpace(string(version)) != "2" {
		return errors.New("this TPM is too old, version 2.0 is needed")
	}
	chip, err := t.open(d.Path)
	if err != nil {
		return err
	}
	defer chip.Close()
	name, err := chip.name()
	if err != nil {
		return err
	}
	d.Name = name
	switch _, err := chip.Key(); {
	case err == nil:
		d.Ready = true
	case errors.Is(err, ErrOccupied):
		d.Warning = "Another program has a key in this place of the TPM (handle 81006447). A new key replaces it for good."
	case !errors.Is(err, ErrNoKey):
		return err
	}
	return nil
}

func (t tpms) Open(path string) (Token, error) { return t.open(path) }

func (t tpms) open(path string) (*tpm, error) {
	// with the resource manager of the kernel, so that other programs do not disturb
	c, err := linuxtpm.Open(filepath.Join(t.nodes, strings.Replace(path, "tpm", "tpmrm", 1)))
	if err != nil {
		return nil, err
	}
	return &tpm{c}, nil
}

// missingDriver explains why a TPM that the firmware announces is not there.
func (t tpms) missingDriver() error {
	table, err := os.ReadFile(t.table)
	if err != nil || len(table) < 52 {
		return nil // no TPM, or one that is turned off
	}
	var driver string
	switch binary.LittleEndian.Uint32(table[48:]) { // start method
	case 6:
		driver = "kmod-tpm-tis"
	case 2, 7, 8:
		driver = "kmod-dualguard-tpm-crb"
	}
	if _, err := os.Stat("/etc/openwrt_release"); err != nil || driver == "" {
		return errors.New("the kernel has no driver for this TPM")
	}
	var u unix.Utsname
	unix.Uname(&u)
	return fmt.Errorf("the driver for this TPM is missing (package %s for kernel %s)", driver, unix.ByteSliceToString(u.Release[:]))
}
