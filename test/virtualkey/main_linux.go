// Command virtualkey plugs in a security key in software, whose PIN is 123456, so
// that the way through the system can be tested without a real one. macOS does
// not allow this without an entitlement from Apple.
package main

import (
	"encoding/binary"
	"log"
	"os"

	"github.com/majes-git/dualguard/internal/fido"
)

func main() {
	f, err := os.OpenFile("/dev/uhid", os.O_RDWR, 0)
	if err != nil {
		log.Fatal(err)
	}
	// struct uhid_create2_req in linux/uhid.h
	event := make([]byte, 4+128+64+64+2+2+4*4+4096)
	binary.NativeEndian.PutUint32(event, 11) // UHID_CREATE2
	copy(event[4:], "DualGuard virtual key")
	binary.NativeEndian.PutUint16(event[260:], uint16(len(fido.ReportDescriptor)))
	binary.NativeEndian.PutUint16(event[262:], 3) // USB
	binary.NativeEndian.PutUint32(event[264:], 0x1209)
	binary.NativeEndian.PutUint32(event[268:], 1)
	copy(event[280:], fido.ReportDescriptor)
	if _, err := f.Write(event); err != nil {
		log.Fatal(err)
	}
	receive := fido.Plug(func(report []byte) {
		input := make([]byte, 4+2+4096)
		binary.NativeEndian.PutUint32(input, 12) // UHID_INPUT2
		binary.NativeEndian.PutUint16(input[4:], uint16(len(report)))
		copy(input[6:], report)
		if _, err := f.Write(input); err != nil {
			log.Fatal(err)
		}
	})
	for {
		in := make([]byte, 4380)
		if _, err := f.Read(in); err != nil {
			log.Fatal(err)
		}
		if binary.NativeEndian.Uint32(in) == 6 { // UHID_OUTPUT, with the number of the report
			receive(in[5 : 5+64])
		}
	}
}
