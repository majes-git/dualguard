// Command virtualcard is a YubiKey for the smart card reader of QEMU, for
// test/openwrt-client.sh: virtualcard ADDRESS, where QEMU listens with
// -device usb-ccid -device ccid-card-passthru. It speaks the protocol of vscclient.
package main

import (
	"encoding/binary"
	"io"
	"log"
	"net"
	"os"
	"time"

	"github.com/majes-git/dualguard/internal/hwkey"
)

const ( // types of messages
	msgInit = iota + 1
	msgError
	msgReaderAdd
	msgReaderRemove
	msgATR
	msgCardRemove
	msgAPDU
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: virtualcard ADDRESS")
	}
	card := hwkey.NewVirtual(5, 7, 1)
	var conn net.Conn
	for start := time.Now(); ; time.Sleep(100 * time.Millisecond) {
		var err error
		if conn, err = net.Dial("tcp", os.Args[1]); err == nil {
			break
		}
		if time.Since(start) > 20*time.Second {
			log.Fatal(err)
		}
	}
	send := func(kind uint32, data []byte) {
		var b []byte
		for _, n := range []uint32{kind, 0, uint32(len(data))} {
			b = binary.BigEndian.AppendUint32(b, n)
		}
		if _, err := conn.Write(append(b, data...)); err != nil {
			log.Fatal(err)
		}
	}
	// magic number, version 0.0.2, no capabilities
	send(msgInit, []byte("VSCD\x00\x00\x00\x02\x00\x00\x00\x00"))
	for {
		var header [3]uint32
		if err := binary.Read(conn, binary.BigEndian, &header); err != nil {
			log.Fatal(err)
		}
		data := make([]byte, header[2])
		if _, err := io.ReadFull(conn, data); err != nil {
			log.Fatal(err)
		}
		switch header[0] {
		case msgInit:
			send(msgReaderAdd, []byte("YubiKey"))
			send(msgATR, card.ATR())
		case msgAPDU:
			answer := card.Transmit(data)
			log.Printf("%x: %d bytes, %x", data[:min(len(data), 5)], len(answer)-2, answer[len(answer)-2:])
			send(msgAPDU, answer)
		}
	}
}
