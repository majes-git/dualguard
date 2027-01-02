package fido

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

const (
	reportSize = 64

	hidInit      = 0x06
	hidCBOR      = 0x10
	hidCancel    = 0x11
	hidKeepalive = 0x3b
	hidError     = 0x3f

	keepaliveTouch = 2 // the key waits for the user

	broadcast  = 0xffffffff
	maxMessage = reportSize - 7 + 128*(reportSize-5)
	// A key that is busy sends keepalives much more often than this.
	silence = 3 * time.Second
)

// Device sends and receives reports of 64 bytes.
type Device interface {
	Write(report []byte) error
	// Read returns nil without an error if nothing came in time.
	Read(timeout time.Duration) ([]byte, error)
	Close() error
}

var errSilent = errors.New("the security key does not answer")

// channel is a connection with a key: CTAPHID.
type channel struct {
	dev   Device
	id    uint32
	touch func() // called when the key waits for a touch, may be nil
}

func openChannel(dev Device) (*channel, error) {
	c := &channel{dev: dev, id: broadcast}
	nonce := make([]byte, 8)
	rand.Read(nonce)
	if err := c.send(hidInit, nonce); err != nil {
		return nil, err
	}
	// Answers for other programs that use the key arrive here as well.
	for end := time.Now().Add(silence); time.Now().Before(end); {
		command, data, err := c.receive(time.Until(end))
		if err != nil {
			return nil, err
		}
		if command == hidInit && len(data) >= 17 && bytes.Equal(data[:8], nonce) {
			c.id = binary.BigEndian.Uint32(data[8:])
			return c, nil
		}
	}
	return nil, errSilent
}

func (c *channel) close() error { return c.dev.Close() }

func (c *channel) send(command byte, data []byte) error {
	if len(data) > maxMessage {
		return errors.New("the message for the security key is too long")
	}
	report := binary.BigEndian.AppendUint32(nil, c.id)
	report = append(report, command|0x80, byte(len(data)>>8), byte(len(data)))
	for sequence := byte(0); ; sequence++ {
		n := min(len(data), reportSize-len(report))
		report = append(report, data[:n]...)
		data = data[n:]
		if err := c.dev.Write(append(report, make([]byte, reportSize-len(report))...)); err != nil {
			return err
		}
		if len(data) == 0 {
			return nil
		}
		report = append(binary.BigEndian.AppendUint32(nil, c.id), sequence)
	}
}

// receive returns the next message on the channel.
func (c *channel) receive(timeout time.Duration) (command byte, data []byte, err error) {
	end := time.Now().Add(timeout)
	next := func() ([]byte, error) {
		for {
			left := time.Until(end)
			if left <= 0 {
				return nil, errSilent
			}
			report, err := c.dev.Read(left)
			if err != nil {
				return nil, err
			}
			if len(report) == reportSize && binary.BigEndian.Uint32(report) == c.id {
				return report[4:], nil
			}
		}
	}
	report, err := next()
	for err == nil && report[0]&0x80 == 0 { // the rest of something older
		report, err = next()
	}
	if err != nil {
		return 0, nil, err
	}
	command, size := report[0]&0x7f, int(binary.BigEndian.Uint16(report[1:]))
	if size > maxMessage {
		return 0, nil, errors.New("invalid message from the security key")
	}
	data = append(data, report[3:]...)
	for sequence := byte(0); len(data) < size; sequence++ {
		if report, err = next(); err != nil {
			return 0, nil, err
		}
		if report[0] != sequence {
			return 0, nil, errors.New("invalid message from the security key")
		}
		data = append(data, report[1:]...)
	}
	return command, data[:size], nil
}

// call sends a CBOR command and waits for its answer. That can take until the
// user has touched the key. If the context ends, the key stops blinking.
func (c *channel) call(ctx context.Context, data []byte) ([]byte, error) {
	if err := c.send(hidCBOR, data); err != nil {
		return nil, err
	}
	cancelled, asked := false, false
	last := time.Now()
	for {
		if ctx.Err() != nil && !cancelled {
			cancelled = true
			if err := c.send(hidCancel, nil); err != nil {
				return nil, err
			}
		}
		command, answer, err := c.receive(200 * time.Millisecond)
		if errors.Is(err, errSilent) && time.Since(last) < silence {
			continue
		} else if err != nil {
			if cancelled {
				return nil, ErrCancelled
			}
			return nil, err
		}
		last = time.Now()
		switch command {
		case hidKeepalive:
			if len(answer) > 0 && answer[0] == keepaliveTouch && !asked && c.touch != nil {
				asked = true
				c.touch()
			}
		case hidCBOR:
			if cancelled {
				return nil, ErrCancelled
			}
			return answer, nil
		case hidError:
			if len(answer) > 0 && answer[0] == 0x06 {
				return nil, errors.New("another program is using the security key")
			}
			return nil, fmt.Errorf("the security key reports a transport error (%x)", answer)
		}
	}
}
