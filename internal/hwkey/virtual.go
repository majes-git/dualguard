package hwkey

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"math/big"
	"slices"
	"time"
)

// Virtual is a YubiKey for tests, as far as this package uses one.
type Virtual struct {
	Version       [3]byte
	Serial        uint32
	ManagementKey []byte
	Policy        [2]byte // of the next key instead of the wanted one, if not zero
	Root          *x509.Certificate
	Signatures    int
	NoOTP         bool // turned off

	management    byte // algorithm
	key           *ecdsa.PrivateKey
	policy        [2]byte
	imported      bool // the key has no attestation
	attestKey     *ecdsa.PrivateKey
	attestCert    *x509.Certificate
	selected      bool
	otp           bool // selected
	authenticated bool
	witness       []byte
	rest          []byte // of the last answer
}

// NewVirtual returns one as it leaves the factory.
func NewVirtual(major, minor, patch byte) *Virtual {
	v := &Virtual{Version: [3]byte{major, minor, patch}, Serial: 12345678, ManagementKey: defaultManagementKey, management: algorithm3DES}
	if major > 5 || major == 5 && minor >= 7 {
		v.management = 0x0a
	}
	rootKey := newKey()
	v.Root = certificate("Test PIV Root CA", nil, rootKey, &rootKey.PublicKey, true)
	v.attestKey = newKey()
	v.attestCert = certificate("Test PIV Attestation", v.Root, rootKey, &v.attestKey.PublicKey, true)
	return v
}

// Import puts a key there that was not made in the YubiKey.
func (v *Virtual) Import() { v.key, v.imported, v.policy = newKey(), true, [2]byte{1, 1} }

func newKey() *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return key
}

func certificate(name string, parent *x509.Certificate, signer *ecdsa.PrivateKey, public *ecdsa.PublicKey, ca bool, extensions ...pkix.Extension) *x509.Certificate {
	c := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: ca, BasicConstraintsValid: ca, ExtraExtensions: extensions,
	}
	if parent == nil {
		parent = c
	}
	data, err := x509.CreateCertificate(rand.Reader, c, parent, public, signer)
	if err == nil {
		c, err = x509.ParseCertificate(data)
	}
	if err != nil {
		panic(err)
	}
	return c
}

func (v *Virtual) Close() error { return nil }

// ATR is the greeting of the card.
func (v *Virtual) ATR() []byte {
	return []byte{0x3b, 0xf8, 0x13, 0x00, 0x00, 0x81, 0x31, 0xfe, 0x15, 0x59, 0x75, 0x62, 0x69, 0x6b, 0x65, 0x79, 0x34, 0xd4}
}

// Reset is what happens when the card loses its power.
func (v *Virtual) Reset() { v.selected, v.authenticated, v.witness, v.rest = false, false, nil, nil }

// Transmit answers a command.
func (v *Virtual) Transmit(apdu []byte) []byte {
	status := func(s uint16) []byte { return binary.BigEndian.AppendUint16(nil, s) }
	if len(apdu) < 4 {
		return status(0x6700)
	}
	var data []byte
	if len(apdu) > 5 {
		if data = apdu[5:]; len(data) < int(apdu[4]) {
			return status(0x6700)
		}
		data = data[:apdu[4]]
	}
	if apdu[1] != 0xc0 {
		answer, s := v.command(apdu[1], apdu[2], apdu[3], data)
		if s != 0x9000 {
			return status(s)
		}
		v.rest = answer
	}
	n := min(len(v.rest), 256)
	part := slices.Clone(v.rest[:n])
	if v.rest = v.rest[n:]; len(v.rest) > 0 {
		return append(part, 0x61, byte(min(len(v.rest), 255)))
	}
	return append(part, 0x90, 0)
}

func (v *Virtual) transmit(apdu []byte) ([]byte, error) { return v.Transmit(apdu), nil }

func (v *Virtual) block() cipher.Block {
	var block cipher.Block
	var err error
	if v.management == algorithm3DES {
		block, err = des.NewTripleDESCipher(v.ManagementKey)
	} else {
		block, err = aes.NewCipher(v.ManagementKey)
	}
	if err != nil {
		panic(err)
	}
	return block
}

func (v *Virtual) command(instruction, p1, p2 byte, data []byte) ([]byte, uint16) {
	const notFound, refused, unknown, wrong, ok = 0x6a82, 0x6982, 0x6d00, 0x6a80, 0x9000
	if instruction == 0xa4 {
		v.authenticated = false
		if v.otp = bytes.Equal(data, otpApplet) && !v.NoOTP; v.otp {
			v.selected = false
			return nil, ok
		}
		if v.selected = bytes.Equal(data, pivApplet); !v.selected {
			return nil, notFound
		}
		return tlv(0x61, nil), ok
	}
	if v.otp && instruction == 1 && p1 == 0x10 {
		return binary.BigEndian.AppendUint32(nil, v.Serial), ok
	}
	if !v.selected {
		return nil, unknown
	}
	metadata := v.Version[0] == 5 && v.Version[1] >= 3
	switch {
	case instruction == 0xfd:
		return v.Version[:], ok
	case instruction == 0xf8 && v.Version[0] >= 5:
		return binary.BigEndian.AppendUint32(nil, v.Serial), ok
	case instruction == 0xf7 && metadata && p2 == pivManagement:
		return tlv(1, []byte{v.management}), ok
	case instruction == 0xf7 && metadata && p2 == pivSlot:
		if v.key == nil {
			return nil, 0x6a88
		}
		return tlv(1, []byte{algorithmP256}), ok
	case instruction == 0xcb && bytes.HasSuffix(data, []byte{0x5f, 0xff, 1}):
		return tlv(0x53, append(tlv(0x70, v.attestCert.Raw), 0x71, 1, 0, 0xfe, 0)), ok
	case instruction == 0xcb && v.imported:
		return tlv(0x53, tlv(0x70, v.attestCert.Raw)), ok
	case instruction == 0xcb:
		return nil, notFound
	case instruction == 0xf9 && p1 == pivSlot:
		if v.key == nil || v.imported {
			return nil, wrong
		}
		serial, _ := asn1.Marshal(int64(v.Serial))
		return certificate("YubiKey PIV Attestation 95", v.attestCert, v.attestKey, &v.key.PublicKey, false,
			pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 3}, Value: v.Version[:]},
			pkix.Extension{Id: oidSerial, Value: serial}, pkix.Extension{Id: oidPolicy, Value: v.policy[:]}).Raw, ok
	case instruction == 0x47 && p2 == pivSlot:
		if !v.authenticated {
			return nil, refused
		}
		template, err := find(data, 0xac)
		if err != nil {
			return nil, wrong
		}
		v.policy = [2]byte{2, 1} // unless the command asks for something else
		for i, tag := range []uint16{0xaa, 0xab} {
			if p, err := find(template, tag); err == nil && len(p) == 1 {
				v.policy[i] = p[0]
			}
		}
		if v.Policy != [2]byte{} {
			v.policy = v.Policy
		}
		v.key, v.imported = newKey(), false
		public, _ := v.key.PublicKey.Bytes()
		return tlv(0x7f49, tlv(0x86, public)), ok
	case instruction == 0x87:
		request, err := find(data, 0x7c)
		if err != nil {
			return nil, wrong
		}
		if p2 == pivManagement && p1 == v.management {
			return v.authenticate(request)
		}
		digest, err := find(request, 0x81)
		if p2 != pivSlot || p1 != algorithmP256 || v.key == nil || err != nil {
			return nil, wrong
		}
		if v.policy != [2]byte{1, 1} {
			return nil, refused
		}
		v.Signatures++
		signature, err := ecdsa.SignASN1(rand.Reader, v.key, digest)
		if err != nil {
			panic(err)
		}
		return tlv(0x7c, tlv(0x82, signature)), ok
	}
	return nil, unknown
}

func (v *Virtual) authenticate(request []byte) ([]byte, uint16) {
	block := v.block()
	challenge, err := find(request, 0x81)
	if err != nil {
		v.witness = make([]byte, block.BlockSize())
		rand.Read(v.witness)
		encrypted := make([]byte, len(v.witness))
		block.Encrypt(encrypted, v.witness)
		return tlv(0x7c, tlv(0x80, encrypted)), 0x9000
	}
	witness, err := find(request, 0x80)
	if err != nil || v.witness == nil || !bytes.Equal(witness, v.witness) || len(challenge) != block.BlockSize() {
		return nil, 0x6982
	}
	v.authenticated, v.witness = true, nil
	answer := make([]byte, len(challenge))
	block.Encrypt(answer, challenge)
	return tlv(0x7c, tlv(0x82, answer)), 0x9000
}
