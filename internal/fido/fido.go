// Package fido uses FIDO2 security keys like a YubiKey without a browser.
//
// On Linux and macOS it speaks CTAP2 with the key over USB, on Android also over NFC. On Windows only
// administrators may do that, so there it asks Windows, which has its own
// dialogs for the PIN and the touch. The results are the same as in a browser,
// so a server can verify them as WebAuthn, and a passkey that a browser has put
// on a security key works here too.
package fido

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/fxamacker/cbor/v2"
)

// RPID is the name for which security keys keep the credentials of DualGuard. It
// is no domain, because no browser takes part. Changing it makes all of them
// useless.
const RPID = "dualguard"

var (
	ErrNoKey         = errors.New("there is no security key")
	ErrNoCredential  = errors.New("the security key is not set up for this")
	ErrPIN           = errors.New("the PIN is wrong")
	ErrPINLocked     = errors.New("too many wrong PINs: unplug the security key and plug it in again")
	ErrPINBlocked    = errors.New("the PIN is blocked, only a reset of the security key helps")
	ErrNoPIN         = errors.New("the security key has no PIN yet")
	ErrPermission    = errors.New("no permission to use the security key, try sudo")
	ErrTimeout       = errors.New("nobody has touched the security key")
	ErrCancelled     = errors.New("cancelled")
	ErrNotSupported  = errors.New("the security key does not support this")
	ErrAlreadyExists = errors.New("the security key is already set up for this")
)

// PINError is ErrPIN after the key has counted a wrong PIN.
type PINError struct{ Left int }

func (e *PINError) Error() string { return fmt.Sprintf("the PIN is wrong, tries left: %d", e.Left) }

func (e *PINError) Is(target error) bool { return target == ErrPIN }

// Creation asks for a new credential. The key checks the user with the PIN or a
// finger.
type Creation struct {
	RPID, RPName string
	UserID       []byte
	UserName     string
	Challenge    []byte
	Exclude      [][]byte // credentials, one of which must not be on this key yet
	// Discoverable credentials work without their ID, but take one of the few
	// places on the key.
	Discoverable bool
}

// NewCreation asks for a credential of DualGuard for a profile. It takes no
// place on the key, because the server keeps the ID.
func NewCreation(profile string, exclude [][]byte) *Creation {
	challenge := make([]byte, 32) // nobody needs it, the server asks for no attestation
	rand.Read(challenge)
	id := []byte(profile)
	if len(id) > 64 { // the limit of WebAuthn
		hash := sha256.Sum256(id)
		id = hash[:]
	}
	return &Creation{
		RPID: RPID, RPName: "DualGuard", UserID: id, UserName: profile, Challenge: challenge, Exclude: exclude,
	}
}

// Attestation is a new credential, in the form of WebAuthn.
type Attestation struct {
	ClientData []byte
	Object     []byte
}

// Request asks for a login.
type Request struct {
	RPID      string
	Challenge []byte
	Allow     [][]byte // credentials. Without any, the key looks for a discoverable one.
}

// Assertion is a login, in the form of WebAuthn.
type Assertion struct {
	Credential []byte
	ClientData []byte
	AuthData   []byte
	Signature  []byte
	UserID     []byte // only of discoverable credentials
}

const (
	typeCreate = "webauthn.create"
	typeLogin  = "webauthn.get"
)

// clientData is what the signature covers besides the data of the key.
func clientData(kind, rpID string, challenge []byte) []byte {
	data, _ := json.Marshal(struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}{kind, base64.RawURLEncoding.EncodeToString(challenge), "https://" + rpID, false})
	return data
}

// The beginning of the data from the key: the hash of the RPID, flags and a counter.
const (
	authDataSize   = 32 + 1 + 4
	userPresent    = 0x01
	userVerified   = 0x04
	hasCredential  = 0x40
	credentialSize = 16 + 2 // model and size of the ID, before the ID
)

func checkAuthData(rpID string, data []byte) error {
	sum := sha256.Sum256([]byte(rpID))
	if len(data) < authDataSize || !bytes.Equal(data[:32], sum[:]) {
		return errors.New("invalid data from the security key")
	}
	if data[32]&userPresent == 0 || data[32]&userVerified == 0 {
		return errors.New("the security key has not checked the user")
	}
	return nil
}

// Verify checks a login: the key has a credential for the RPID, has checked the
// PIN or a finger, and signed the challenge.
func Verify(rpID string, key *ecdsa.PublicKey, challenge, authData, signature []byte) error {
	if err := checkAuthData(rpID, authData); err != nil {
		return err
	}
	hash := sha256.Sum256(clientData(typeLogin, rpID, challenge))
	sum := sha256.Sum256(slices.Concat(authData, hash[:]))
	if !ecdsa.VerifyASN1(key, sum[:], signature) {
		return errors.New("wrong signature")
	}
	return nil
}

// Credential returns the ID and the public key of a new credential, as
// SubjectPublicKeyInfo.
func (a *Attestation) Credential(rpID string) (id, publicKey []byte, err error) {
	invalid := errors.New("invalid data from the security key")
	var object struct {
		AuthData []byte `cbor:"authData"`
	}
	if err := cbor.Unmarshal(a.Object, &object); err != nil {
		return nil, nil, err
	}
	if err := checkAuthData(rpID, object.AuthData); err != nil {
		return nil, nil, err
	}
	data := object.AuthData[authDataSize:]
	if object.AuthData[32]&hasCredential == 0 || len(data) < credentialSize {
		return nil, nil, invalid
	}
	size := int(binary.BigEndian.Uint16(data[credentialSize-2:]))
	if data = data[credentialSize:]; size == 0 || len(data) < size {
		return nil, nil, invalid
	}
	id = data[:size]
	var cose coseKey
	if _, err := cbor.UnmarshalFirst(data[size:], &cose); err != nil {
		return nil, nil, err
	}
	if cose.Type != 2 || cose.Algorithm != -7 || cose.Curve != 1 || len(cose.X) != 32 || len(cose.Y) != 32 {
		return nil, nil, invalid
	}
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), slices.Concat([]byte{4}, cose.X, cose.Y))
	if err != nil {
		return nil, nil, err
	}
	publicKey, err = x509.MarshalPKIXPublicKey(key)
	return id, publicKey, err
}
