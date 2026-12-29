package fido

/*
#cgo LDFLAGS: -framework IOKit -framework CoreFoundation
#include <stdlib.h>
#include "hid_darwin.h"
*/
import "C"

import (
	"fmt"
	"runtime"
	"strconv"
	"time"
	"unsafe"
)

func list() ([]string, error) {
	ids := make([]C.uint64_t, 16)
	n := C.fido_list(&ids[0], C.int(len(ids)))
	paths := []string{}
	for _, id := range ids[:n] {
		paths = append(paths, strconv.FormatUint(uint64(id), 10))
	}
	return paths, nil
}

// iokit runs all calls on one thread, because the reports arrive in its run loop.
type iokit struct {
	calls chan func()
	dev   *C.fido_device
}

func open(path string) (device, error) {
	id, err := strconv.ParseUint(path, 10, 64)
	if err != nil {
		return nil, err
	}
	k := &iokit{calls: make(chan func())}
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		for f := range k.calls {
			f()
		}
	}()
	var code C.int
	k.do(func() { k.dev = C.fido_open(C.uint64_t(id), &code) })
	if k.dev == nil {
		close(k.calls)
		return nil, fmt.Errorf("macOS does not open the security key (IOKit error 0x%08x)", uint32(code))
	}
	return k, nil
}

func (k *iokit) do(f func()) {
	done := make(chan struct{})
	k.calls <- func() { f(); close(done) }
	<-done
}

func (k *iokit) Write(report []byte) error {
	var code C.int
	k.do(func() { code = C.fido_write(k.dev, (*C.uint8_t)(unsafe.Pointer(&report[0])), C.int(len(report))) })
	if code != 0 {
		return fmt.Errorf("cannot write to the security key (IOKit error 0x%08x)", uint32(code))
	}
	return nil
}

func (k *iokit) Read(timeout time.Duration) ([]byte, error) {
	report := make([]byte, reportSize)
	var n C.int
	k.do(func() { n = C.fido_read(k.dev, (*C.uint8_t)(unsafe.Pointer(&report[0])), C.double(timeout.Seconds())) })
	if n < 0 {
		return nil, ErrNoKey // unplugged
	}
	if n == 0 {
		return nil, nil
	}
	return report[:n], nil
}

func (k *iokit) Close() error {
	k.do(func() { C.fido_close(k.dev) })
	close(k.calls)
	return nil
}
