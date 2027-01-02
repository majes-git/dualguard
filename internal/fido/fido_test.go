package fido

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

const rp = "vpn.example.com"

func random() []byte { b := make([]byte, 32); rand.Read(b); return b }

// verify checks a login like the server does it for passkeys.
func verify(t *testing.T, a *Assertion, challenge, publicKey []byte) error {
	t.Helper()
	var c protocol.CollectedClientData
	if err := json.Unmarshal(a.ClientData, &c); err != nil {
		return err
	}
	if err := c.Verify(protocol.URLEncodedBase64(challenge).String(), protocol.AssertCeremony, []string{"https://" + rp}, nil, nil, protocol.TopOriginAutoVerificationMode, false); err != nil {
		return err
	}
	key, err := webauthncose.ParsePublicKey(publicKey)
	if err != nil {
		return err
	}
	hash := sha256.Sum256(a.ClientData)
	if ok, err := webauthncose.VerifySignature(key, append(bytes.Clone(a.AuthData), hash[:]...), a.Signature); err != nil || !ok {
		return errors.Join(errors.New("wrong signature"), err)
	}
	var data protocol.AuthenticatorData
	if err := data.Unmarshal(a.AuthData); err != nil {
		return err
	}
	if !data.Flags.UserVerified() {
		return errors.New("user not verified")
	}
	return nil
}

func TestKey(t *testing.T) {
	ctx := context.Background()
	for name, f := range map[string]*fakeKey{"protocol 2": newFake(2), "protocol 1": newFake(1), "CTAP 2.0": newFake(1)} {
		t.Run(name, func(t *testing.T) {
			f.shared, f.old = true, name == "CTAP 2.0"
			k, err := newKey(f, nil)
			if err != nil {
				t.Fatal(err)
			}
			touches := 0
			k.c.(*channel).touch = func() { touches++ }
			if k.Info.Firmware != 0x050403 || !k.NeedsPIN() {
				t.Error("info:", k.Info)
			}
			creation := &Creation{RPID: rp, RPName: "DualGuard", UserID: []byte("anna"), UserName: "anna", Challenge: random(), Discoverable: true}
			for _, pin := range []string{"", "1", "654321"} { // only the last one counts
				if _, err := k.Create(ctx, pin, creation); !errors.Is(err, ErrPIN) {
					t.Error("wrong PIN:", err)
				}
			}
			var wrong *PINError
			if _, err := k.Create(ctx, "654321", creation); !errors.As(err, &wrong) || wrong.Left != 6 {
				t.Error("tries left:", err)
			}
			if n, err := k.Retries(); n != 6 || err != nil {
				t.Error("retries:", n, err)
			}
			if _, err := k.Login(ctx, f.pin, &Request{RPID: rp, Challenge: random()}); !errors.Is(err, ErrNoCredential) {
				t.Error("login without credential:", err)
			}
			touches = 0
			a, err := k.Create(ctx, f.pin, creation)
			if err != nil {
				t.Fatal(err)
			}
			if touches != 1 {
				t.Error("touches:", touches)
			}
			var object protocol.AttestationObject
			if err := cbor.Unmarshal(a.Object, &object); err != nil {
				t.Fatal(err)
			}
			if err := object.AuthData.Unmarshal(object.RawAuthData); err != nil {
				t.Fatal(err)
			}
			credential := object.AuthData.AttData
			creation.Exclude = [][]byte{credential.CredentialID}
			if _, err := k.Create(ctx, f.pin, creation); !errors.Is(err, ErrAlreadyExists) || err.Error() != ErrAlreadyExists.Error() {
				t.Error("second creation:", err)
			}
			id, spki, err := a.Credential(rp)
			if err != nil || !bytes.Equal(id, credential.CredentialID) {
				t.Fatal("credential:", err)
			}
			if _, _, err := a.Credential("example.com"); err == nil {
				t.Error("accepted a credential for another service")
			}
			public, err := x509.ParsePKIXPublicKey(spki)
			if err != nil {
				t.Fatal(err)
			}
			for _, allow := range [][][]byte{nil, {random(), credential.CredentialID}} {
				challenge := random()
				l, err := k.Login(ctx, f.pin, &Request{RPID: rp, Challenge: challenge, Allow: allow})
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(l.Credential, credential.CredentialID) || string(l.UserID) != "anna" {
					t.Error("wrong credential")
				}
				if err := verify(t, l, challenge, credential.CredentialPublicKey); err != nil {
					t.Error(err)
				}
				// The same with the check for logins without a browser.
				check := func(rpID string, challenge, authData []byte) error {
					return Verify(rpID, public.(*ecdsa.PublicKey), challenge, authData, l.Signature)
				}
				if err := check(rp, challenge, l.AuthData); err != nil {
					t.Error(err)
				}
				unverified := bytes.Clone(l.AuthData)
				unverified[32] &^= 4
				if check(rp, random(), l.AuthData) == nil || check("example.com", challenge, l.AuthData) == nil ||
					check(rp, challenge, unverified) == nil || check(rp, challenge, nil) == nil {
					t.Error("accepted a wrong login")
				}
				if verify(t, l, random(), credential.CredentialPublicKey) == nil {
					t.Error("accepted another challenge")
				}
			}
			if f.old {
				if err := k.Delete(ctx, f.pin, credential.CredentialID); !errors.Is(err, ErrNotSupported) {
					t.Error(err)
				}
			} else if err := k.Delete(ctx, f.pin, credential.CredentialID); err != nil || len(f.keys) != 0 {
				t.Error("delete:", err)
			}

			f.noTouch = true
			ctx, cancel := context.WithCancel(ctx)
			k.c.(*channel).touch = cancel
			if _, err := k.Create(ctx, f.pin, creation); !errors.Is(err, ErrCancelled) {
				t.Error("cancel:", err)
			}
			f.pin = ""
			k, _ = newKey(f, nil)
			if _, err := k.Login(context.Background(), "123456", &Request{RPID: rp, Challenge: random()}); !errors.Is(err, ErrNoPIN) {
				t.Error("no PIN:", err)
			}
		})
	}
}

func TestCard(t *testing.T) {
	ctx := context.Background()
	v := NewVirtualCard()
	k, err := OpenCard(v)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Login(ctx, "654321", &Request{RPID: rp, Challenge: random()}); !errors.Is(err, ErrPIN) {
		t.Error("wrong PIN:", err)
	}
	// A list that is too long for one command, and an answer that is too long for one.
	a, err := k.Create(ctx, v.key.pin, &Creation{
		RPID: rp, UserID: []byte("anna"), UserName: strings.Repeat("anna", 16), Challenge: random(), Exclude: [][]byte{bytes.Repeat(random(), 7), bytes.Repeat(random(), 7)},
	})
	if err != nil {
		t.Fatal(err)
	}
	id, public, err := a.Credential(rp)
	if err != nil {
		t.Fatal(err)
	}
	if v.chained == 0 || v.continued == 0 {
		t.Errorf("%d commands and %d answers in parts", v.chained, v.continued)
	}
	if k, err = OpenCard(v); err != nil { // the next tap
		t.Fatal(err)
	}
	challenge := random()
	l, err := k.Login(ctx, v.key.pin, &Request{RPID: rp, Challenge: challenge, Allow: [][]byte{id}})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := x509.ParsePKIXPublicKey(public)
	if err := Verify(rp, key.(*ecdsa.PublicKey), challenge, l.AuthData, l.Signature); err != nil {
		t.Error(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := k.Login(cancelled, v.key.pin, &Request{RPID: rp, Challenge: challenge}); !errors.Is(err, ErrCancelled) {
		t.Error("cancel:", err)
	}
	if _, err := OpenCard(otherCard{}); !errors.Is(err, ErrNoFIDO) {
		t.Error("another card:", err)
	}
	if _, err := OpenCard(lostCard{}); !errors.Is(err, errLost) {
		t.Error("no card:", err)
	}
}

// otherCard is like a bank card.
type otherCard struct{}

func (otherCard) Transceive([]byte) ([]byte, error) { return []byte{0x6a, 0x82}, nil }

type lostCard struct{}

var errLost = errors.New("lost")

func (lostCard) Transceive([]byte) ([]byte, error) { return nil, errLost }

func TestNewCreation(t *testing.T) {
	long := strings.Repeat("ü", 48)
	if c := NewCreation(long, nil); len(c.UserID) > 64 || c.UserName != long {
		t.Errorf("got an ID with %d bytes for %q", len(c.UserID), c.UserName)
	}
	if c := NewCreation("anna", nil); string(c.UserID) != "anna" {
		t.Errorf("got the ID %q", c.UserID)
	}
}
