package fido

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"
)

// Commands of CTAP2.
const (
	makeCredential              = 0x01
	getAssertion                = 0x02
	getInfo                     = 0x04
	clientPIN                   = 0x06
	credentialManagement        = 0x0a
	credentialManagementPreview = 0x41

	pinRetries      = 1
	pinKeyAgreement = 2
	pinToken        = 5 // CTAP 2.0
	pinTokenFinger  = 6
	pinTokenPIN     = 9

	mayCreate = 1
	mayLogin  = 2
	mayManage = 4
)

// Status is an error code of the key.
type Status byte

func (s Status) Error() string {
	if err := s.known(); err != nil {
		return err.Error()
	}
	return fmt.Sprintf("the security key reports error 0x%02x", byte(s))
}

func (s Status) Unwrap() error { return s.known() }

// known returns the error that callers and translations know, or nil.
func (s Status) known() error {
	switch s {
	case 0x19:
		return ErrAlreadyExists
	case 0x2d:
		return ErrCancelled
	case 0x2e:
		return ErrNoCredential
	case 0x2f, 0x3a:
		return ErrTimeout
	case 0x31:
		return ErrPIN
	case 0x32:
		return ErrPINBlocked
	case 0x34:
		return ErrPINLocked
	case 0x35:
		return ErrNoPIN
	case 0x2b, 0x2c:
		return ErrNotSupported
	}
	return nil
}

// Info describes a key.
type Info struct {
	Versions  []string        `cbor:"1,keyasint"`
	AAGUID    []byte          `cbor:"3,keyasint"` // of the model
	Options   map[string]bool `cbor:"4,keyasint"`
	Protocols []uint          `cbor:"6,keyasint"` // for the PIN
	Firmware  uint            `cbor:"14,keyasint"`
}

var encoding = func() cbor.EncMode {
	mode, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

// Key is a security key that is plugged in, or close to a phone.
type Key struct {
	Info Info
	c    transport
}

// transport is the way to a key: channel over USB or card over NFC.
type transport interface {
	// call sends a command and waits for the answer, or for the end of the context.
	call(ctx context.Context, data []byte) ([]byte, error)
	close() error
}

func newKey(dev Device, touch func()) (*Key, error) {
	c, err := openChannel(dev)
	if err != nil {
		return nil, err
	}
	c.touch = touch
	return start(c)
}

func start(c transport) (*Key, error) {
	k := &Key{c: c}
	if err := k.call(context.Background(), getInfo, nil, &k.Info); err != nil {
		return nil, err
	}
	return k, nil
}

// Open returns the first key that knows CTAP2. touch is called when it starts to
// wait for a touch, and may be nil.
func Open(touch func()) (*Key, error) {
	paths, err := list()
	if err != nil {
		return nil, err
	}
	err = ErrNoKey
	for _, path := range paths {
		dev, problem := open(path)
		if problem != nil {
			err = problem
			continue
		}
		k, problem := newKey(dev, touch)
		if problem != nil {
			dev.Close()
			err = problem
			continue
		}
		return k, nil
	}
	return nil, err
}

// OpenUSB uses a key that somebody else has found than Open, like the app for Android.
// Close closes it.
func OpenUSB(dev Device, touch func()) (*Key, error) { return newKey(dev, touch) }

func (k *Key) Close() error { return k.c.close() }

func (k *Key) call(ctx context.Context, command byte, request, response any) error {
	message := []byte{command}
	if request != nil {
		data, err := encoding.Marshal(request)
		if err != nil {
			return err
		}
		message = append(message, data...)
	}
	answer, err := k.c.call(ctx, message)
	if err != nil {
		return err
	}
	if len(answer) == 0 {
		return errors.New("empty answer from the security key")
	}
	if answer[0] != 0 {
		return Status(answer[0])
	}
	if response == nil {
		return nil
	}
	return cbor.Unmarshal(answer[1:], response)
}

type coseKey struct {
	Type      int    `cbor:"1,keyasint"`
	Algorithm int    `cbor:"3,keyasint"`
	Curve     int    `cbor:"-1,keyasint"`
	X         []byte `cbor:"-2,keyasint"`
	Y         []byte `cbor:"-3,keyasint"`
}

type pinRequest struct {
	Protocol     uint     `cbor:"1,keyasint,omitempty"`
	Command      uint     `cbor:"2,keyasint"`
	KeyAgreement *coseKey `cbor:"3,keyasint,omitempty"`
	PINHash      []byte   `cbor:"6,keyasint,omitempty"`
	Permissions  uint     `cbor:"9,keyasint,omitempty"`
	RPID         string   `cbor:"10,keyasint,omitempty"`
}

type pinResponse struct {
	KeyAgreement *coseKey `cbor:"1,keyasint"`
	Token        []byte   `cbor:"2,keyasint"`
	Retries      *int     `cbor:"3,keyasint"`
}

// Retries returns how many wrong PINs the key still accepts.
func (k *Key) Retries() (int, error) {
	var resp pinResponse
	if err := k.call(context.Background(), clientPIN, &pinRequest{Protocol: k.protocol(), Command: pinRetries}, &resp); err != nil {
		return 0, err
	}
	if resp.Retries == nil {
		return 0, errors.New("invalid answer from the security key")
	}
	return *resp.Retries, nil
}

// protocol is the first one that both sides know. Keys list the best one first.
func (k *Key) protocol() uint {
	for _, p := range k.Info.Protocols {
		if p == 1 || p == 2 {
			return p
		}
	}
	return 1
}

// NeedsPIN is false if the key checks a finger by itself.
func (k *Key) NeedsPIN() bool { return !(k.Info.Options["uv"] && k.Info.Options["pinUvAuthToken"]) }

// HasPIN reports whether the user has set one.
func (k *Key) HasPIN() bool { return k.Info.Options["clientPin"] }

// secret protects the PIN and the token on their way.
type secret struct {
	protocol uint
	mac, aes []byte
}

func (s *secret) block(encrypt bool, iv, data []byte) ([]byte, error) {
	if len(data) == 0 || len(data)%aes.BlockSize != 0 {
		return nil, errors.New("invalid answer from the security key")
	}
	b, err := aes.NewCipher(s.aes)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	if encrypt {
		cipher.NewCBCEncrypter(b, iv).CryptBlocks(out, data)
	} else {
		cipher.NewCBCDecrypter(b, iv).CryptBlocks(out, data)
	}
	return out, nil
}

func (s *secret) encrypt(data []byte) ([]byte, error) {
	iv := make([]byte, aes.BlockSize)
	if s.protocol == 1 {
		return s.block(true, iv, data)
	}
	rand.Read(iv)
	out, err := s.block(true, iv, data)
	return append(iv, out...), err
}

func (s *secret) decrypt(data []byte) ([]byte, error) {
	if s.protocol == 1 {
		return s.block(false, make([]byte, aes.BlockSize), data)
	}
	if len(data) < aes.BlockSize {
		return nil, errors.New("invalid answer from the security key")
	}
	return s.block(false, data[:aes.BlockSize], data[aes.BlockSize:])
}

func newSecret(protocol uint, private *ecdh.PrivateKey, public *coseKey) (*secret, error) {
	if public == nil || len(public.X) != 32 || len(public.Y) != 32 {
		return nil, errors.New("invalid answer from the security key")
	}
	point, err := ecdh.P256().NewPublicKey(slices.Concat([]byte{4}, public.X, public.Y))
	if err != nil {
		return nil, err
	}
	z, err := private.ECDH(point)
	if err != nil {
		return nil, err
	}
	if protocol == 1 {
		sum := sha256.Sum256(z)
		return &secret{1, sum[:], sum[:]}, nil
	}
	salt := make([]byte, 32)
	mac, err := hkdf.Key(sha256.New, z, salt, "CTAP2 HMAC key", 32)
	if err != nil {
		return nil, err
	}
	key, err := hkdf.Key(sha256.New, z, salt, "CTAP2 AES key", 32)
	return &secret{2, mac, key}, err
}

func publicCOSE(key *ecdh.PublicKey) *coseKey {
	b := key.Bytes()
	return &coseKey{Type: 2, Algorithm: -25, Curve: 1, X: b[1:33], Y: b[33:]}
}

// token shows the key that the user is there. It is good for one command.
type token struct {
	protocol uint
	key      []byte
}

func (t *token) sign(data []byte) []byte {
	h := hmac.New(sha256.New, t.key)
	h.Write(data)
	if t.protocol == 1 {
		return h.Sum(nil)[:16]
	}
	return h.Sum(nil)
}

// verifyUser gets a token with the PIN, or with a finger if the PIN is empty.
func (k *Key) verifyUser(ctx context.Context, pin string, permissions uint, rpID string) (*token, error) {
	if pin == "" && k.NeedsPIN() {
		if !k.HasPIN() {
			return nil, ErrNoPIN
		}
		return nil, ErrPIN
	}
	// Other PINs cannot be right, and the key would count them.
	if pin != "" && (utf8.RuneCountInString(pin) < 4 || len(pin) > 63) {
		return nil, ErrPIN
	}
	if pin != "" && !k.HasPIN() {
		return nil, ErrNoPIN
	}
	protocol := k.protocol()
	var resp pinResponse
	if err := k.call(ctx, clientPIN, &pinRequest{Protocol: protocol, Command: pinKeyAgreement}, &resp); err != nil {
		return nil, err
	}
	private, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	s, err := newSecret(protocol, private, resp.KeyAgreement)
	if err != nil {
		return nil, err
	}
	req := &pinRequest{Protocol: protocol, Command: pinToken, KeyAgreement: publicCOSE(private.PublicKey())}
	if k.Info.Options["pinUvAuthToken"] {
		req.Command, req.Permissions, req.RPID = pinTokenPIN, permissions, rpID
	}
	if pin == "" {
		req.Command = pinTokenFinger
	} else {
		sum := sha256.Sum256([]byte(pin))
		if req.PINHash, err = s.encrypt(sum[:16]); err != nil {
			return nil, err
		}
	}
	resp = pinResponse{}
	if err := k.call(ctx, clientPIN, req, &resp); errors.Is(err, ErrPIN) {
		if left, err := k.Retries(); err == nil {
			return nil, &PINError{left}
		}
		return nil, err
	} else if err != nil {
		return nil, err
	}
	key, err := s.decrypt(resp.Token)
	return &token{protocol, key}, err
}

type descriptor struct {
	ID   []byte `cbor:"id"`
	Type string `cbor:"type"`
}

func descriptors(ids [][]byte) (list []descriptor) {
	for _, id := range ids {
		list = append(list, descriptor{id, "public-key"})
	}
	return list
}

type rpEntity struct {
	ID   string `cbor:"id"`
	Name string `cbor:"name,omitempty"`
}

type userEntity struct {
	ID          []byte `cbor:"id"`
	Name        string `cbor:"name,omitempty"`
	DisplayName string `cbor:"displayName,omitempty"`
}

type parameter struct {
	Algorithm int    `cbor:"alg"`
	Type      string `cbor:"type"`
}

type createRequest struct {
	Hash       []byte          `cbor:"1,keyasint"`
	RP         rpEntity        `cbor:"2,keyasint"`
	User       userEntity      `cbor:"3,keyasint"`
	Parameters []parameter     `cbor:"4,keyasint"`
	Exclude    []descriptor    `cbor:"5,keyasint,omitempty"`
	Options    map[string]bool `cbor:"7,keyasint,omitempty"`
	Auth       []byte          `cbor:"8,keyasint"`
	Protocol   uint            `cbor:"9,keyasint"`
}

type createResponse struct {
	Format    string          `cbor:"1,keyasint"`
	AuthData  []byte          `cbor:"2,keyasint"`
	Statement cbor.RawMessage `cbor:"3,keyasint"`
}

type attestationObject struct {
	Format    string          `cbor:"fmt"`
	Statement cbor.RawMessage `cbor:"attStmt"`
	AuthData  []byte          `cbor:"authData"`
}

// Create sets the key up for later logins.
func (k *Key) Create(ctx context.Context, pin string, c *Creation) (*Attestation, error) {
	t, err := k.verifyUser(ctx, pin, mayCreate, c.RPID)
	if err != nil {
		return nil, err
	}
	data := clientData(typeCreate, c.RPID, c.Challenge)
	hash := sha256.Sum256(data)
	req := &createRequest{
		Hash: hash[:], RP: rpEntity{c.RPID, c.RPName}, User: userEntity{c.UserID, c.UserName, c.UserName},
		Parameters: []parameter{{-7, "public-key"}}, Exclude: descriptors(c.Exclude),
		Auth: t.sign(hash[:]), Protocol: t.protocol,
	}
	if c.Discoverable {
		req.Options = map[string]bool{"rk": true}
	}
	var resp createResponse
	if err := k.call(ctx, makeCredential, req, &resp); err != nil {
		return nil, err
	}
	object, err := encoding.Marshal(attestationObject{resp.Format, resp.Statement, resp.AuthData})
	return &Attestation{data, object}, err
}

type loginRequest struct {
	RPID     string       `cbor:"1,keyasint"`
	Hash     []byte       `cbor:"2,keyasint"`
	Allow    []descriptor `cbor:"3,keyasint,omitempty"`
	Auth     []byte       `cbor:"6,keyasint"`
	Protocol uint         `cbor:"7,keyasint"`
}

type loginResponse struct {
	Credential *descriptor `cbor:"1,keyasint"`
	AuthData   []byte      `cbor:"2,keyasint"`
	Signature  []byte      `cbor:"3,keyasint"`
	User       *userEntity `cbor:"4,keyasint"`
}

// Login signs the challenge.
func (k *Key) Login(ctx context.Context, pin string, r *Request) (*Assertion, error) {
	t, err := k.verifyUser(ctx, pin, mayLogin, r.RPID)
	if err != nil {
		return nil, err
	}
	data := clientData(typeLogin, r.RPID, r.Challenge)
	hash := sha256.Sum256(data)
	var resp loginResponse
	err = k.call(ctx, getAssertion, &loginRequest{
		RPID: r.RPID, Hash: hash[:], Allow: descriptors(r.Allow), Auth: t.sign(hash[:]), Protocol: t.protocol,
	}, &resp)
	if err != nil {
		return nil, err
	}
	a := &Assertion{ClientData: data, AuthData: resp.AuthData, Signature: resp.Signature}
	if resp.Credential != nil {
		a.Credential = resp.Credential.ID
	} else if len(r.Allow) == 1 { // keys may leave it out then
		a.Credential = r.Allow[0]
	}
	if resp.User != nil {
		a.UserID = resp.User.ID
	}
	return a, nil
}

// CanDelete reports whether the key can delete a single credential. Without
// that, a discoverable one stays until the key is reset.
func (k *Key) CanDelete() bool {
	return k.Info.Options["credMgmt"] || k.Info.Options["credentialMgmtPreview"]
}

type deleteParameters struct {
	Credential descriptor `cbor:"2,keyasint"`
}

type manageRequest struct {
	Command    uint            `cbor:"1,keyasint"`
	Parameters cbor.RawMessage `cbor:"2,keyasint"`
	Protocol   uint            `cbor:"3,keyasint"`
	Auth       []byte          `cbor:"4,keyasint"`
}

// Delete removes a discoverable credential from the key.
func (k *Key) Delete(ctx context.Context, pin string, credential []byte) error {
	if !k.CanDelete() {
		return ErrNotSupported
	}
	t, err := k.verifyUser(ctx, pin, mayManage, "")
	if err != nil {
		return err
	}
	parameters, err := encoding.Marshal(deleteParameters{descriptor{credential, "public-key"}})
	if err != nil {
		return err
	}
	const deleteCredential = 6
	command := byte(credentialManagement)
	if !k.Info.Options["credMgmt"] {
		command = credentialManagementPreview
	}
	return k.call(ctx, command, &manageRequest{
		Command: deleteCredential, Parameters: parameters, Protocol: t.protocol,
		Auth: t.sign(append([]byte{deleteCredential}, parameters...)),
	}, nil)
}
