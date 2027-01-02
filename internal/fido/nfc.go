package fido

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// Card is a security key close to the phone.
type Card interface {
	// Transceive sends a command and returns the answer with the two bytes of its
	// status (ISO 7816-4).
	Transceive(command []byte) ([]byte, error)
}

// ErrNoFIDO is for other things with NFC, like a bank card.
var ErrNoFIDO = errors.New("this is no security key")

// fidoApplet is what to select on a key that can do more.
var fidoApplet = []byte{0xa0, 0x00, 0x00, 0x06, 0x47, 0x2f, 0x00, 0x01}

const (
	maxPart    = 240      // as in libfido2
	maxAnswer  = 64 << 10 // more is an error
	statusOK   = 0x9000
	statusMore = 0x61 // and how many bytes
)

// card speaks CTAP2 over NFC. Holding the key to the phone replaces the touch, so
// there is nothing to wait for.
type card struct{ c Card }

// OpenCard uses a key over NFC.
func OpenCard(c Card) (*Key, error) {
	k := &card{c}
	version, status, err := k.send([]byte{0x00, 0xa4, 0x04, 0x00}, fidoApplet)
	if err != nil {
		return nil, err
	}
	if status != statusOK || string(version) != "U2F_V2" && string(version) != "FIDO_2_0" {
		return nil, ErrNoFIDO
	}
	return start(k)
}

func (k *card) close() error { return nil }

func (k *card) call(ctx context.Context, data []byte) ([]byte, error) {
	// A command takes no longer than the user holds the key anyway.
	if ctx.Err() != nil {
		return nil, ErrCancelled
	}
	answer, status, err := k.send([]byte{0x80, 0x10, 0x00, 0x00}, data)
	if err != nil {
		return nil, err
	}
	if status != statusOK {
		return nil, fmt.Errorf("the security key reports a transport error (%04x)", status)
	}
	return answer, nil
}

// send splits long data and puts a long answer together. Every key can do that, in
// contrast to long commands.
func (k *card) send(header, data []byte) (answer []byte, status int, err error) {
	exchange := func(command []byte) (part []byte, err error) {
		part, err = k.c.Transceive(command)
		if err == nil && len(part) < 2 {
			err = errors.New("invalid message from the security key")
		}
		if err != nil {
			return nil, err
		}
		end := len(part) - 2
		status = int(part[end])<<8 | int(part[end+1])
		return part[:end], nil
	}
	for len(data) > maxPart {
		part := slices.Concat([]byte{header[0] | 0x10}, header[1:], []byte{maxPart}, data[:maxPart])
		if _, err := exchange(part); err != nil || status != statusOK {
			return nil, status, err
		}
		data = data[maxPart:]
	}
	part, err := exchange(slices.Concat(header, []byte{byte(len(data))}, data, []byte{0}))
	for {
		answer = append(answer, part...)
		if err != nil || status>>8 != statusMore {
			return answer, status, err
		}
		if len(answer) > maxAnswer {
			return nil, status, errors.New("invalid message from the security key")
		}
		part, err = exchange([]byte{header[0], 0xc0, 0x00, 0x00, byte(status)})
	}
}
