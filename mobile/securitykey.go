package mobile

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/majes-git/dualguard/internal/biometric"
	"github.com/majes-git/dualguard/internal/client"
	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/fido"
	"github.com/majes-git/dualguard/internal/proto"
)

// USB is a security key that is plugged in.
type USB interface {
	// Write sends a report of 64 bytes.
	Write(report []byte) error
	// Read returns the next report, or nothing if none comes within the milliseconds.
	Read(timeout int) ([]byte, error)
	// Touch is called when the key waits for the user.
	Touch()
}

// NFC is a security key close to the phone.
type NFC interface {
	// Transceive sends a command and returns the answer.
	Transceive(command []byte) ([]byte, error)
}

type usb struct{ port USB }

func (u usb) Write(report []byte) error { return u.port.Write(report) }
func (u usb) Close() error              { return nil } // the app does that

func (u usb) Read(timeout time.Duration) ([]byte, error) {
	report, err := u.port.Read(max(1, int(timeout.Milliseconds())))
	return slices.Clone(report), err
}

// SecurityKey is a FIDO2 key like a YubiKey. The server keeps its credentials, so those
// from a computer work here, too.
type SecurityKey struct {
	key    *fido.Key
	ctx    context.Context
	cancel context.CancelFunc
}

// OpenUSB needs the interface of the key for FIDO.
func OpenUSB(port USB) (*SecurityKey, error) { return opened(fido.OpenUSB(usb{port}, port.Touch)) }

// OpenNFC returns an error if this is something else than a security key.
func OpenNFC(card NFC) (*SecurityKey, error) { return opened(fido.OpenCard(card)) }

func opened(key *fido.Key, err error) (*SecurityKey, error) {
	if err != nil {
		return nil, err
	}
	k := &SecurityKey{key: key}
	k.ctx, k.cancel = context.WithCancel(context.Background())
	return k, nil
}

// Cancel ends Sign and Create.
func (k *SecurityKey) Cancel() { k.cancel() }

// KeyAnswer is what a security key has made, for ConnectKey or RegisterKey.
type KeyAnswer struct {
	// WrongPIN is what to tell the user before the next try, or empty. Then there is
	// nothing else in here.
	WrongPIN string

	credential, authData, signature []byte
	public                          []byte // of a new one
}

// result makes a wrong PIN an answer, because Java only sees the text of an error.
func (a *KeyAnswer) result(err error) (*KeyAnswer, error) {
	if errors.Is(err, fido.ErrPIN) {
		return &KeyAnswer{WrongPIN: err.Error()}, nil
	}
	if err != nil {
		return nil, err
	}
	return a, nil
}

// StartKeyLogin prepares a login with one of the security keys of the user.
func StartKeyLogin(profile string) (*Login, error) { return StartLogin(profile, nil) }

// Sign confirms a login. An empty PIN is for a key that checks a finger.
func (k *SecurityKey) Sign(login *Login, pin string) (*KeyAnswer, error) {
	a := &KeyAnswer{}
	signed, err := k.key.Login(k.ctx, pin, &fido.Request{
		RPID: fido.RPID, Challenge: biometric.SecurityKeyChallenge(login.Message), Allow: login.start.Credentials,
	})
	if err == nil {
		a.credential, a.authData, a.signature = signed.Credential, signed.AuthData, signed.Signature
	}
	return a.result(err)
}

// ConnectKey is Connect with the answer of Sign instead of a code.
func (v *VPN) ConnectKey(profile string, login *Login, answer *KeyAnswer) (string, error) {
	return v.connect(profile, client.Credential{
		Biometric: login.start, KeyID: answer.credential, AuthData: answer.authData, Signature: answer.signature,
	}, "", false)
}

// KnownKeys are the security keys that a user already has.
type KnownKeys struct {
	name        string
	credentials [][]byte
}

// KnownKeys asks the server of a connected profile, before Create.
func (v *VPN) KnownKeys(name string) (*KnownKeys, error) {
	t, err := v.running(name)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	credentials, err := t.SecurityKeys(ctx)
	return &KnownKeys{name, credentials}, err
}

// Create sets a key up that is not known yet. RegisterKey has to follow.
func (k *SecurityKey) Create(known *KnownKeys, pin string) (*KeyAnswer, error) {
	a := &KeyAnswer{}
	created, err := k.key.Create(k.ctx, pin, fido.NewCreation(known.name, known.credentials))
	if err == nil {
		a.credential, a.public, err = created.Credential(fido.RPID)
	}
	return a.result(err)
}

// RegisterKey tells the server about a new key. It needs a new code. After a wrong one,
// the answer is still good. device is the name that the administrator sees.
func (v *VPN) RegisterKey(name, code string, answer *KeyAnswer, device string) error {
	t, err := v.running(name)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return t.RegisterKey(ctx, &proto.Request{
		KeyKind: conf.SecurityKey, Code: strings.ReplaceAll(code, " ", ""), BiometricKey: answer.public, Credential: answer.credential, Device: device,
	})
}
