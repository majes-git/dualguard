package hwkey

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

func TestPIV(t *testing.T) {
	for _, version := range [][3]byte{{4, 3, 5}, {5, 2, 7}, {5, 4, 3}, {5, 7, 4}} {
		v := NewVirtual(version[0], version[1], version[2])
		p, err := openPIV(v)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Key(); !errors.Is(err, ErrNoKey) {
			t.Fatalf("%v: a new YubiKey: %v", version, err)
		}
		if serial := p.serial(); serial != "12345678" {
			t.Errorf("%v: serial %q without a key", version, serial)
		}
		if v.NoOTP = true; version[0] < 5 && p.serial() != "" {
			t.Errorf("%v: a serial without OTP", version)
		}
		key, err := p.Generate(context.Background(), Options{})
		if err != nil {
			t.Fatalf("%v: %v", version, err)
		}
		hash := sha256.Sum256([]byte("message"))
		signature, err := key.Sign(rand.Reader, hash[:], crypto.SHA256)
		if err != nil || !ecdsa.VerifyASN1(key.Public().(*ecdsa.PublicKey), hash[:], signature) {
			t.Fatalf("%v: wrong signature, %v", version, err)
		}
		if serial := p.serial(); serial != "12345678" {
			t.Errorf("%v: serial %q", version, serial)
		}
		if chain, err := p.Attestation(); err != nil || len(chain) != 2 {
			t.Errorf("%v: attestation: %d, %v", version, len(chain), err)
		}
		if _, err := p.Generate(context.Background(), Options{}); !errors.Is(err, ErrOccupied) {
			t.Errorf("%v: replaced a key without being asked: %v", version, err)
		}
		if again, err := p.Generate(context.Background(), Options{Replace: true}); err != nil || again.Public().(*ecdsa.PublicKey).Equal(key.Public()) {
			t.Errorf("%v: replacing the key: %v", version, err)
		}
		v.Import()
		if _, err := p.Key(); !errors.Is(err, ErrOccupied) {
			t.Errorf("%v: an imported key: %v", version, err)
		}
	}
}

func TestPIVRefuses(t *testing.T) {
	v := NewVirtual(5, 4, 3)
	v.ManagementKey = make([]byte, 24)
	v.ManagementKey[3] = 9
	p, _ := openPIV(v)
	if _, err := p.Generate(context.Background(), Options{}); !errors.Is(err, ErrManagement) {
		t.Errorf("wrong management key: %v", err)
	}
	if _, err := p.Generate(context.Background(), Options{ManagementKey: v.ManagementKey}); err != nil {
		t.Errorf("own management key: %v", err)
	}
	v.Policy = [2]byte{1, 2} // needs a touch
	if _, err := p.Generate(context.Background(), Options{Replace: true, ManagementKey: v.ManagementKey}); !errors.Is(err, ErrOccupied) {
		t.Errorf("a key with touch: %v", err)
	}
	old, _ := openPIV(NewVirtual(4, 2, 1))
	if _, err := old.Generate(context.Background(), Options{}); err == nil {
		t.Error("made a key in a YubiKey without attestation")
	}
}

// reader connects a card to CCID messages.
type reader struct {
	v       *Virtual
	answers [][]byte
}

func (r *reader) write(m []byte) error {
	answer := []byte{ccidData, 0, 0, 0, 0, 0, m[6], 0, 0, 0}
	wait := append([]byte(nil), answer...)
	wait[7] = 0x80
	switch m[0] {
	case ccidPowerOn:
		answer = append(answer, r.v.ATR()...)
	case ccidTransfer:
		answer = append(answer, r.v.Transmit(m[ccidHeader:])...)
	default:
		r.v.Reset()
		answer[0] = ccidStatus
	}
	binary.LittleEndian.PutUint32(answer[1:], uint32(len(answer)-ccidHeader))
	stale := append([]byte(nil), answer...)
	stale[6]--
	r.answers = append(r.answers, stale, nil, wait, answer)
	return nil
}

func (r *reader) read(b []byte, _ time.Duration) (int, error) {
	a := r.answers[0]
	r.answers = r.answers[1:]
	return copy(b, a), nil
}

func (r *reader) Close() error { return nil }

func TestCCID(t *testing.T) {
	// a YubiKey with keyboard and smart card: configuration, two interfaces
	descriptors := []byte{
		9, 2, 0, 0, 2, 1, 0, 0x80, 15,
		9, 4, 0, 0, 1, 3, 1, 1, 0, 9, 0x21, 0x10, 1, 0, 1, 0x22, 71, 0, 7, 5, 0x81, 3, 8, 0, 10,
		9, 4, 1, 0, 3, 11, 0, 0, 0,
	}
	class := make([]byte, 54)
	class[0], class[1], class[42] = 54, 0x21, 4
	binary.LittleEndian.PutUint32(class[44:], 3072)
	descriptors = append(descriptors, class...)
	descriptors = append(descriptors, 7, 5, 2, 2, 64, 0, 0, 7, 5, 0x82, 2, 64, 0, 0, 7, 5, 0x83, 3, 8, 0, 32)
	e := findCCID(descriptors)
	if e == nil || *e != (endpoints{number: 1, in: 0x82, out: 2, features: 0x40000, longest: 3072}) {
		t.Fatalf("%+v", e)
	}
	if findCCID(descriptors[:34]) != nil || findCCID([]byte{0, 1, 2}) != nil {
		t.Error("found a smart card in other descriptors")
	}
	c, err := newCCID(&reader{v: NewVirtual(5, 4, 3)}, e)
	if err != nil {
		t.Fatal(err)
	}
	p, err := openPIV(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Generate(context.Background(), Options{}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Attestation(); err != nil {
		t.Fatal(err)
	}
}
