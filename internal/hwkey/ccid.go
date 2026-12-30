package hwkey

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// CCID is how USB carries smart cards: messages with ten bytes in front, see
// https://www.usb.org/document-library/smart-card-ccid-version-110
const (
	ccidClass      = 0x0b
	ccidDescriptor = 0x21
	ccidHeader     = 10

	ccidPowerOn  = 0x62
	ccidPowerOff = 0x63
	ccidTransfer = 0x6f
	ccidData     = 0x80
	ccidStatus   = 0x81

	ccidTimeout = 5 * time.Second
)

// endpoints are those of the interface for smart cards.
type endpoints struct {
	number   byte // of the interface
	in, out  byte
	features uint32
	longest  uint32 // message
}

// findCCID looks for smart cards in the descriptors of a USB device: elements that start
// with their length and their type.
func findCCID(descriptors []byte) (e *endpoints) {
	for d := descriptors; len(d) >= 2 && int(d[0]) >= 2 && int(d[0]) <= len(d); d = d[d[0]:] {
		switch v := d[:d[0]]; {
		case v[1] == 4 && len(v) >= 9: // interface
			if e != nil {
				return e
			}
			if v[5] == ccidClass {
				e = &endpoints{number: v[2]}
			}
		case e == nil:
		case v[1] == ccidDescriptor && len(v) >= 48:
			e.features, e.longest = binary.LittleEndian.Uint32(v[40:]), binary.LittleEndian.Uint32(v[44:])
		case v[1] == 5 && len(v) >= 7 && v[3]&3 == 2: // bulk
			if v[2]&0x80 != 0 {
				e.in = v[2]
			} else {
				e.out = v[2]
			}
		}
	}
	return e
}

// bulk moves data over USB. A read returns one transfer.
type bulk interface {
	write([]byte) error
	read(buffer []byte, timeout time.Duration) (int, error)
	Close() error
}

type ccid struct {
	usb      bulk
	sequence byte
	buffer   []byte
	// tpdu: The reader passes bytes on without knowing where a command ends. Then T=0
	// forbids the expected length after data.
	tpdu bool
}

// newCCID turns the card on.
func newCCID(usb bulk, e *endpoints) (*ccid, error) {
	c := &ccid{usb: usb, buffer: make([]byte, min(max(e.longest, 271), 1<<16)), tpdu: e.features&0x70000 == 0x10000}
	c.exchange(ccidPowerOff, nil) // in case that another program has used it
	if _, err := c.exchange(ccidPowerOn, nil); err != nil {
		return nil, fmt.Errorf("turning on the smart card: %w", err)
	}
	return c, nil
}

func (c *ccid) transmit(apdu []byte) ([]byte, error) {
	if n := len(apdu); c.tpdu && n > 5 {
		apdu = apdu[:n-1]
	}
	return c.exchange(ccidTransfer, apdu)
}

func (c *ccid) exchange(kind byte, data []byte) ([]byte, error) {
	c.sequence++
	message := []byte{kind, 0, 0, 0, 0, 0, c.sequence, 0, 0, 0}
	binary.LittleEndian.PutUint32(message[1:], uint32(len(data)))
	if err := c.usb.write(append(message, data...)); err != nil {
		return nil, err
	}
	for deadline := time.Now().Add(6 * ccidTimeout); time.Now().Before(deadline); {
		n, err := c.usb.read(c.buffer, ccidTimeout)
		if err != nil {
			return nil, err
		}
		answer := c.buffer[:n]
		if n < ccidHeader || answer[0] != ccidData && answer[0] != ccidStatus || answer[6] != c.sequence {
			continue // left over from before
		}
		switch answer[7] >> 6 {
		case 1:
			return nil, fmt.Errorf("the smart card reader reports error %#02x", answer[8])
		case 2: // needs more time
			continue
		}
		length := binary.LittleEndian.Uint32(answer[1:])
		if uint64(length) != uint64(n-ccidHeader) {
			return nil, errors.New("the smart card reader sent an incomplete answer")
		}
		return append([]byte(nil), answer[ccidHeader:]...), nil
	}
	return nil, errors.New("the smart card does not answer")
}

func (c *ccid) Close() error {
	c.exchange(ccidPowerOff, nil)
	return c.usb.Close()
}
