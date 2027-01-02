package fido

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"log"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// fakeKey is a security key in software. It follows the text of CTAP 2.1, but
// was written together with the client, so only a real key can show that both
// have not misread it in the same way.
type fakeKey struct {
	protocol uint
	old      bool // CTAP 2.0
	pin      string
	retries  int
	noTouch  bool // nobody touches it
	shared   bool // another program uses it at the same time

	id      uint32
	out     [][]byte
	message []byte
	size    int
	command byte

	private     *ecdh.PrivateKey
	token       []byte
	permissions uint
	rpID        string
	keys        map[string]*credential
	counter     uint32
}

type credential struct {
	key          *ecdsa.PrivateKey
	rpID         string
	user         []byte
	discoverable bool
}

func newFake(protocol uint) *fakeKey {
	private, _ := ecdh.P256().GenerateKey(rand.Reader)
	return &fakeKey{protocol: protocol, pin: "123456", retries: 8, private: private, keys: map[string]*credential{}}
}

func (f *fakeKey) Close() error { return nil }

func (f *fakeKey) Read(timeout time.Duration) ([]byte, error) {
	if len(f.out) == 0 {
		time.Sleep(min(timeout, 5*time.Millisecond))
		return nil, nil
	}
	r := f.out[0]
	f.out = f.out[1:]
	return r, nil
}

func (f *fakeKey) send(id uint32, command byte, data []byte) {
	r := append(binary.BigEndian.AppendUint32(nil, id), command|0x80, byte(len(data)>>8), byte(len(data)))
	for sequence := byte(0); ; sequence++ {
		n := min(len(data), 64-len(r))
		r = append(r, data[:n]...)
		data = data[n:]
		f.out = append(f.out, append(r, make([]byte, 64-len(r))...))
		if len(data) == 0 {
			return
		}
		r = append(binary.BigEndian.AppendUint32(nil, id), sequence)
	}
}

func (f *fakeKey) Write(r []byte) error {
	if len(r) != 64 {
		log.Panicf("report with %d bytes", len(r))
	}
	id := binary.BigEndian.Uint32(r)
	if r[4]&0x80 != 0 {
		f.command, f.size = r[4]&0x7f, int(binary.BigEndian.Uint16(r[5:]))
		f.message = bytes.Clone(r[7:])
	} else {
		f.message = append(f.message, r[5:]...)
	}
	if len(f.message) < f.size {
		return nil
	}
	m := f.message[:f.size]
	switch f.command {
	case hidInit:
		if f.shared {
			f.send(broadcast, hidInit, append([]byte("othernon"), make([]byte, 9)...)) // for another program
		}
		f.id = 0x01020304
		answer := binary.BigEndian.AppendUint32(bytes.Clone(m), f.id)
		f.send(id, hidInit, append(answer, 2, 5, 4, 3, 5))
	case hidCancel:
		f.send(id, hidCBOR, []byte{0x2d})
	case hidCBOR:
		if id != f.id {
			log.Panic("wrong channel")
		}
		if m[0] == makeCredential || m[0] == getAssertion {
			f.send(id, hidKeepalive, []byte{1})
			f.send(id, hidKeepalive, []byte{keepaliveTouch})
			if f.noTouch {
				return nil
			}
		}
		f.send(id, hidCBOR, f.answer(m))
	}
	return nil
}

// answer is the one to a command of CTAP2.
func (f *fakeKey) answer(command []byte) []byte {
	status, answer := f.handle(command[0], command[1:])
	data := []byte{status}
	if answer != nil {
		b, err := encoding.Marshal(answer)
		if err != nil {
			log.Panic(err)
		}
		data = append(data, b...)
	}
	return data
}

type m = map[int]any

func (f *fakeKey) handle(command byte, data []byte) (byte, any) {
	var r map[int]cbor.RawMessage
	if len(data) > 0 {
		if err := cbor.Unmarshal(data, &r); err != nil {
			log.Panic(err)
		}
	}
	get := func(i int, v any) {
		if r[i] != nil {
			if err := cbor.Unmarshal(r[i], v); err != nil {
				log.Panic(i, err)
			}
		}
	}
	allowed := func(auth []byte, message []byte, permission uint, rpID string) bool {
		if !f.old && (f.permissions&permission == 0 || rpID != f.rpID) {
			return false
		}
		return f.token != nil && bytes.Equal((&token{f.protocol, f.token}).sign(message), auth)
	}
	switch command {
	case getInfo:
		options := map[string]bool{"rk": true, "clientPin": f.pin != "", "credMgmt": true, "pinUvAuthToken": true}
		if f.old {
			options = map[string]bool{"rk": true, "clientPin": f.pin != ""}
		}
		return 0, m{1: []string{"FIDO_2_0"}, 3: make([]byte, 16), 4: options, 5: 1200, 6: []uint{f.protocol, 1}, 14: 0x050403}
	case clientPIN:
		var protocol, sub uint
		get(1, &protocol)
		get(2, &sub)
		if protocol != f.protocol && sub != pinRetries {
			return 0x02, nil
		}
		switch sub {
		case pinRetries:
			return 0, m{3: f.retries}
		case pinKeyAgreement:
			return 0, m{1: publicCOSE(f.private.PublicKey())}
		case pinToken, pinTokenPIN:
			if f.old != (sub == pinToken) {
				return 0x3e, nil
			}
			var public coseKey
			var hash []byte
			get(3, &public)
			get(6, &hash)
			f.permissions, f.rpID = 0, ""
			get(9, &f.permissions)
			get(10, &f.rpID)
			s, err := newSecret(protocol, f.private, &public)
			if err != nil {
				log.Panic(err)
			}
			want := sha256.Sum256([]byte(f.pin))
			if got, err := s.decrypt(hash); err != nil || !bytes.Equal(got, want[:16]) {
				f.retries--
				return 0x31, nil
			}
			f.token = make([]byte, 32)
			rand.Read(f.token)
			encrypted, _ := s.encrypt(f.token)
			return 0, m{2: encrypted}
		}
	case makeCredential:
		var hash, auth []byte
		var rp rpEntity
		var user userEntity
		var exclude []descriptor
		var options map[string]bool
		get(1, &hash)
		get(2, &rp)
		get(3, &user)
		get(5, &exclude)
		get(7, &options)
		get(8, &auth)
		if !allowed(auth, hash, mayCreate, rp.ID) {
			return 0x33, nil
		}
		for _, d := range exclude {
			if f.keys[string(d.ID)] != nil {
				return 0x19, nil
			}
		}
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		id := make([]byte, 64)
		rand.Read(id)
		f.keys[string(id)] = &credential{key, rp.ID, user.ID, options["rk"]}
		public, _ := key.PublicKey.ECDH()
		cose := publicCOSE(public)
		cose.Algorithm = -7
		b, _ := encoding.Marshal(cose)
		attested := append(make([]byte, 16), 0, 64)
		attested = append(append(attested, id...), b...)
		authData := append(f.authData(rp.ID, 0x45), attested...)
		sum := sha256.Sum256(append(bytes.Clone(authData), hash...))
		signature, _ := ecdsa.SignASN1(rand.Reader, key, sum[:])
		return 0, m{1: "packed", 2: authData, 3: map[string]any{"alg": -7, "sig": signature}}
	case getAssertion:
		var hash, auth []byte
		var rpID string
		var allow []descriptor
		get(1, &rpID)
		get(2, &hash)
		get(3, &allow)
		get(6, &auth)
		if !allowed(auth, hash, mayLogin, rpID) {
			return 0x33, nil
		}
		for id, c := range f.keys {
			listed := len(allow) == 0 && c.discoverable
			for _, d := range allow {
				listed = listed || string(d.ID) == id
			}
			if !listed || c.rpID != rpID {
				continue
			}
			data := f.authData(rpID, 0x05)
			sum := sha256.Sum256(append(bytes.Clone(data), hash...))
			signature, _ := ecdsa.SignASN1(rand.Reader, c.key, sum[:])
			return 0, m{1: descriptor{[]byte(id), "public-key"}, 2: data, 3: signature, 4: userEntity{ID: c.user}}
		}
		return 0x2e, nil
	case credentialManagement:
		var auth []byte
		var p deleteParameters
		get(2, &p)
		get(4, &auth)
		if !allowed(auth, append([]byte{6}, r[2]...), mayManage, "") {
			return 0x33, nil
		}
		if f.keys[string(p.Credential.ID)] == nil {
			return 0x2e, nil
		}
		delete(f.keys, string(p.Credential.ID))
		return 0, nil
	}
	return 0x01, nil
}

func (f *fakeKey) authData(rpID string, flags byte) []byte {
	sum := sha256.Sum256([]byte(rpID))
	f.counter++
	return binary.BigEndian.AppendUint32(append(sum[:], flags), f.counter)
}

// Plug is a virtual USB port: write gets what a security key in software sends.
// Its PIN is 123456. The result takes the reports for it. Only for tests.
func Plug(write func(report []byte)) func(report []byte) {
	f := newFake(2)
	return func(report []byte) {
		f.Write(report)
		for _, r := range f.out {
			write(r)
		}
		f.out = nil
	}
}

// Virtual opens a security key in software. Its PIN is 123456. Only for tests.
func Virtual() (*Key, error) { return newKey(newFake(2), nil) }

// VirtualCard is a security key in software for NFC. Its PIN is 123456. Only for tests.
type VirtualCard struct {
	key      *fakeKey
	selected bool
	command  []byte // what has come of it so far
	rest     []byte // of the answer

	chained, continued int
}

func NewVirtualCard() *VirtualCard { return &VirtualCard{key: newFake(2)} }

// Transceive answers like a YubiKey: with at most 256 bytes at once.
func (v *VirtualCard) Transceive(command []byte) ([]byte, error) {
	if len(command) < 5 {
		return []byte{0x67, 0x00}, nil
	}
	switch [2]byte(command) {
	case [2]byte{0x00, 0xa4}:
		v.selected = bytes.Equal(command[5:5+int(command[4])], fidoApplet)
		v.command, v.rest = nil, nil
		if !v.selected {
			return []byte{0x6a, 0x82}, nil
		}
		return []byte("U2F_V2\x90\x00"), nil
	case [2]byte{0x90, 0x10}, [2]byte{0x80, 0x10}:
		if !v.selected {
			return []byte{0x6d, 0x00}, nil
		}
		v.command = append(v.command, command[5:5+int(command[4])]...)
		if command[0] == 0x90 {
			v.chained++
			return []byte{0x90, 0x00}, nil
		}
		v.rest = v.key.answer(v.command)
		v.command = nil
	case [2]byte{0x80, 0xc0}:
		v.continued++
	default:
		return []byte{0x6d, 0x00}, nil
	}
	n := min(len(v.rest), 256)
	part := bytes.Clone(v.rest[:n])
	if v.rest = v.rest[n:]; len(v.rest) > 0 {
		return append(part, 0x61, byte(min(len(v.rest), 256))), nil // 0 stands for 256
	}
	return append(part, 0x90, 0x00), nil
}

// ReportDescriptor is the one of all security keys, from the text of CTAP.
var ReportDescriptor = []byte{
	0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01,
	0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x81, 0x02,
	0x09, 0x21, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91, 0x02,
	0xc0,
}
