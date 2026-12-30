package hwkey

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
)

// YubiKey is the kind of the keys here.
const YubiKey = "yubikey"

const (
	// pivSlot is the last one for "retired" keys. Other programs hardly use it, unlike
	// the slot for authentication.
	pivSlot        = 0x95
	pivCertificate = 0x5fc120 // of pivSlot
	pivAttestation = 0x5fff01 // certificate of the key that signs attestations
	pivManagement  = 0x9b
	algorithmP256  = 0x11
	algorithm3DES  = 0x03
	policyNever    = 0x01
)

var (
	pivApplet = []byte{0xa0, 0, 0, 3, 8}
	otpApplet = []byte{0xa0, 0, 0, 5, 0x27, 0x20, 1, 1}
	// oidPolicy is in the certificate of a key: when it wants the PIN and a touch.
	oidPolicy = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 8}
	oidSerial = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 7}

	// defaultManagementKey is the same in every new YubiKey, see
	// https://docs.yubico.com/yesdk/users-manual/application-piv/pin-puk-mgmt-key.html
	defaultManagementKey = bytes.Repeat([]byte{1, 2, 3, 4, 5, 6, 7, 8}, 3)
)

// card is a smart card. The answer ends with the two bytes of the status.
type card interface {
	transmit(apdu []byte) ([]byte, error)
	io.Closer
}

// statusError is an answer other than 9000.
type statusError uint16

func (e statusError) Error() string { return fmt.Sprintf("the smart card answers %04X", uint16(e)) }

// piv is the applet for smart card keys in a YubiKey.
type piv struct {
	card
	version [3]byte
}

func openPIV(c card) (*piv, error) {
	p := &piv{card: c}
	if _, err := p.do(0xa4, 0x04, 0, pivApplet); err != nil {
		return nil, fmt.Errorf("no PIV applet: %w", err)
	}
	version, err := p.do(0xfd, 0, 0, nil)
	if err != nil || len(version) != len(p.version) {
		return nil, errors.New("this is no YubiKey")
	}
	copy(p.version[:], version)
	return p, nil
}

func (p *piv) atLeast(major, minor byte) bool {
	return p.version[0] > major || p.version[0] == major && p.version[1] >= minor
}

// do sends a short command and collects the whole answer.
func (p *piv) do(instruction, p1, p2 byte, data []byte) (answer []byte, err error) {
	apdu := []byte{0, instruction, p1, p2}
	if len(data) > 0 {
		if len(data) > 255 {
			return nil, errors.New("the command is too long")
		}
		apdu = append(append(apdu, byte(len(data))), data...)
	}
	apdu = append(apdu, 0) // any length of the answer
	for {
		part, err := p.transmit(apdu)
		if err != nil {
			return nil, err
		}
		if len(part) < 2 {
			return nil, errors.New("the answer of the smart card is too short")
		}
		status := binary.BigEndian.Uint16(part[len(part)-2:])
		answer = append(answer, part[:len(part)-2]...)
		switch {
		case status == 0x9000:
			return answer, nil
		case status>>8 == 0x61 && len(answer) < 1<<16: // there is more
			apdu = []byte{0, 0xc0, 0, 0, byte(status)}
		default:
			return nil, statusError(status)
		}
	}
}

// tlv has a tag with one or two bytes.
func tlv(tag uint16, value []byte) []byte {
	var out []byte
	if tag > 0xff {
		out = append(out, byte(tag>>8))
	}
	out = append(out, byte(tag))
	switch n := len(value); {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	return append(out, value...)
}

// find returns the value of the first element with this tag.
func find(data []byte, tag uint16) ([]byte, error) {
	for len(data) > 0 {
		t, rest := uint16(data[0]), data[1:]
		if t&0x1f == 0x1f && len(rest) > 0 {
			t, rest = t<<8|uint16(rest[0]), rest[1:]
		}
		if len(rest) == 0 {
			break
		}
		n := int(rest[0])
		rest = rest[1:]
		if n >= 0x80 {
			size := n - 0x80
			if size > 2 || len(rest) < size {
				break
			}
			n = 0
			for _, b := range rest[:size] {
				n = n<<8 | int(b)
			}
			rest = rest[size:]
		}
		if n > len(rest) {
			break
		}
		if t == tag {
			return rest[:n], nil
		}
		data = rest[n:]
	}
	return nil, errors.New("the answer of the smart card is not valid")
}

// object reads a file from the applet.
func (p *piv) object(id uint32) ([]byte, error) {
	data, err := p.do(0xcb, 0x3f, 0xff, []byte{0x5c, 3, byte(id >> 16), byte(id >> 8), byte(id)})
	if err != nil {
		return nil, err
	}
	return find(data, 0x53)
}

// attested returns the certificate that the YubiKey makes for its own key.
func (p *piv) attested() (*x509.Certificate, error) {
	data, err := p.do(0xf9, pivSlot, 0, nil)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(data)
}

// withoutPerson reports whether the key needs neither a PIN nor a touch.
func withoutPerson(c *x509.Certificate) bool {
	for _, e := range c.Extensions {
		if e.Id.Equal(oidPolicy) {
			return bytes.Equal(e.Value, []byte{policyNever, policyNever})
		}
	}
	return false
}

func serialOf(c *x509.Certificate) string {
	for _, e := range c.Extensions {
		var serial int64
		if e.Id.Equal(oidSerial) {
			if _, err := asn1.Unmarshal(e.Value, &serial); err == nil {
				return strconv.FormatInt(serial, 10)
			}
		}
	}
	return ""
}

// occupied reports whether there is something that Generate would destroy. An imported
// key has no attestation, so it also asks for the certificate.
func (p *piv) occupied() (bool, error) {
	var status statusError
	if p.atLeast(5, 3) {
		_, err := p.do(0xf7, 0, pivSlot, nil)
		if err != nil && !errors.As(err, &status) {
			return false, err
		}
		return err == nil, nil
	}
	if _, err := p.attested(); err == nil {
		return true, nil
	} else if !errors.As(err, &status) {
		return false, err
	}
	_, err := p.object(pivCertificate)
	if err != nil && !errors.As(err, &status) {
		return false, err
	}
	return err == nil, nil
}

func (p *piv) serial() string {
	if p.version[0] >= 5 {
		if data, err := p.do(0xf8, 0, 0, nil); err == nil && len(data) == 4 {
			return strconv.FormatUint(uint64(binary.BigEndian.Uint32(data)), 10)
		}
	}
	if c, err := p.attested(); err == nil {
		return serialOf(c)
	}
	if p.version[0] >= 5 {
		return ""
	}
	// Without a key, only the applet for OTP of a YubiKey 4 knows it.
	var serial string
	if _, err := p.do(0xa4, 4, 0, otpApplet); err == nil {
		if data, err := p.do(1, 0x10, 0, nil); err == nil && len(data) == 4 {
			serial = strconv.FormatUint(uint64(binary.BigEndian.Uint32(data)), 10)
		}
	}
	p.do(0xa4, 4, 0, pivApplet) // the following commands show an error of this
	return serial
}

func (p *piv) Key() (crypto.Signer, error) {
	c, err := p.attested()
	var status statusError
	if errors.As(err, &status) {
		if taken, err := p.occupied(); err != nil {
			return nil, err
		} else if taken {
			return nil, ErrOccupied
		}
		return nil, ErrNoKey
	} else if err != nil {
		return nil, err
	}
	public, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok || public.Curve != elliptic.P256() || !withoutPerson(c) {
		return nil, ErrOccupied
	}
	return &pivKey{p, public}, nil
}

func (p *piv) Attestation() ([][]byte, error) {
	c, err := p.attested()
	if err != nil {
		return nil, err
	}
	data, err := p.object(pivAttestation)
	if err == nil {
		data, err = find(data, 0x70)
	}
	if err != nil {
		return nil, fmt.Errorf("certificate for attestations: %w", err)
	}
	return [][]byte{c.Raw, data}, nil
}

func (p *piv) Generate(_ context.Context, o Options) (crypto.Signer, error) {
	if !p.atLeast(4, 3) {
		return nil, fmt.Errorf("the YubiKey has version %s, but 4.3 or newer is needed", p.versionText())
	}
	if !o.Replace {
		if taken, err := p.occupied(); err != nil {
			return nil, err
		} else if taken {
			return nil, ErrOccupied
		}
	}
	key := o.ManagementKey
	if len(key) == 0 {
		key = defaultManagementKey
	}
	if err := p.authenticate(key); err != nil {
		return nil, err
	}
	template := tlv(0xac, bytes.Join([][]byte{
		tlv(0x80, []byte{algorithmP256}), tlv(0xaa, []byte{policyNever}), tlv(0xab, []byte{policyNever}),
	}, nil))
	if _, err := p.do(0x47, 0, pivSlot, template); err != nil {
		return nil, fmt.Errorf("making the key: %w", err)
	}
	return p.Key()
}

// authenticate proves to know the management key, and that the card does as well.
func (p *piv) authenticate(key []byte) error {
	algorithm := byte(algorithm3DES)
	if p.atLeast(5, 3) {
		data, err := p.do(0xf7, 0, pivManagement, nil)
		if err == nil {
			data, err = find(data, 1)
		}
		if err != nil || len(data) != 1 {
			return fmt.Errorf("asking for the kind of the management key: %w", err)
		}
		algorithm = data[0]
	}
	var block cipher.Block
	var err error
	if algorithm == algorithm3DES {
		block, err = des.NewTripleDESCipher(key)
	} else {
		if want := map[byte]int{0x08: 16, 0x0a: 24, 0x0c: 32}[algorithm]; want != len(key) {
			return ErrManagement
		}
		block, err = aes.NewCipher(key)
	}
	if err != nil {
		return ErrManagement
	}
	exchange := func(request []byte, tag uint16) ([]byte, error) {
		data, err := p.do(0x87, algorithm, pivManagement, tlv(0x7c, request))
		if err == nil {
			data, err = find(data, 0x7c)
		}
		if err == nil {
			data, err = find(data, tag)
		}
		if err == nil && len(data) != block.BlockSize() {
			err = errors.New("the answer of the smart card has the wrong length")
		}
		return data, err
	}
	witness, err := exchange(tlv(0x80, nil), 0x80)
	if err != nil {
		return err
	}
	block.Decrypt(witness, witness)
	challenge := make([]byte, block.BlockSize())
	rand.Read(challenge)
	answer, err := exchange(append(tlv(0x80, witness), tlv(0x81, challenge)...), 0x82)
	var status statusError
	if errors.As(err, &status) {
		return ErrManagement
	} else if err != nil {
		return err
	}
	block.Encrypt(challenge, challenge)
	if subtle.ConstantTimeCompare(answer, challenge) != 1 {
		return ErrManagement
	}
	return nil
}

func (p *piv) versionText() string {
	return fmt.Sprintf("%d.%d.%d", p.version[0], p.version[1], p.version[2])
}

type pivKey struct {
	p      *piv
	public *ecdsa.PublicKey
}

func (k *pivKey) Public() crypto.PublicKey { return k.public }

func (k *pivKey) Sign(_ io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	data, err := k.p.do(0x87, algorithmP256, pivSlot, tlv(0x7c, append(tlv(0x82, nil), tlv(0x81, digest)...)))
	if err == nil {
		data, err = find(data, 0x7c)
	}
	if err == nil {
		data, err = find(data, 0x82)
	}
	if err != nil {
		return nil, fmt.Errorf("signing with the YubiKey: %w", err)
	}
	return data, nil
}
