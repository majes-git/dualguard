package biometric

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func yubiKeys(t *testing.T) (keys []*x509.Certificate, proofs []*Attestation) {
	text, err := os.ReadFile("testdata/yubikeys.pem")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		var maker, key *pem.Block
		maker, text = pem.Decode(text)
		key, text = pem.Decode(text)
		c, err := x509.ParseCertificate(key.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, c)
		proofs = append(proofs, &Attestation{Statement: key.Bytes, Chain: maker.Bytes})
	}
	return keys, proofs
}

func TestYubiKeyProof(t *testing.T) {
	keys, proofs := yubiKeys(t)
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	for i, key := range keys {
		if err := yubico.check(proofs[i], key.RawSubjectPublicKeyInfo, now); err != nil {
			t.Errorf("YubiKey %d: %v", i, err)
		}
		if yubico.check(proofs[i], keys[1-i].RawSubjectPublicKeyInfo, now) == nil {
			t.Error("accepted the proof for another key")
		}
		mixed := &Attestation{Statement: proofs[i].Statement, Chain: proofs[1-i].Chain}
		if yubico.check(mixed, key.RawSubjectPublicKeyInfo, now) == nil {
			t.Error("accepted the certificate of another YubiKey")
		}
		// a public certificate of Yubico in place of the one in the YubiKey
		if c := (&Attestation{Statement: proofs[i].Chain, Chain: yubico.roots[i].Raw}); yubico.check(c, mustParse(t, c.Statement).RawSubjectPublicKeyInfo, now) == nil {
			t.Error("accepted the certificate of the YubiKey itself as a key")
		}
	}
	if len(yubico.roots) != 3 || len(yubico.intermediates) != 5 {
		t.Errorf("%d roots, %d intermediates", len(yubico.roots), len(yubico.intermediates))
	}
	for _, c := range yubico.intermediates { // the chain of new YubiKeys
		roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
		roots.AddCert(yubico.roots[2])
		for _, i := range yubico.intermediates {
			intermediates.AddCert(i)
		}
		if _, err := c.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now}); err != nil {
			t.Errorf("%s: %v", c.Subject, err)
		}
	}
}

func mustParse(t *testing.T, data []byte) *x509.Certificate {
	c, err := x509.ParseCertificate(data)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestHardwareKey(t *testing.T) {
	private, _ := wgtypes.GeneratePrivateKey()
	s, err := New(filepath.Join(t.TempDir(), "keys.json"), private)
	if err != nil {
		t.Fatal(err)
	}
	user := private.PublicKey()
	now := time.Now()
	keys, proofs := yubiKeys(t)
	proved, err := s.Check(HardwareKey, keys[0].RawSubjectPublicKeyInfo, nil, proofs[0], now)
	if err != nil || !proved.YubiKey {
		t.Fatalf("%+v, %v", proved, err)
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 3072)
	s.Add(user, proved, "router")
	for _, public := range []any{&ec.PublicKey, &rsaKey.PublicKey} {
		der, _ := x509.MarshalPKIXPublicKey(public)
		s.RequireYubiKey.Store(false)
		key, err := s.Check(HardwareKey, der, nil, nil, now)
		if err != nil || key.YubiKey {
			t.Fatalf("%T without a proof: %+v, %v", public, key, err)
		}
		s.Add(user, key, "router")
		if _, err := s.Challenge(user, der, now); err != nil {
			t.Errorf("%T: %v", public, err)
		}
		s.RequireYubiKey.Store(true)
		if _, err := s.Check(HardwareKey, der, nil, nil, now); !errors.Is(err, ErrNoYubiKey) {
			t.Errorf("%T without a proof, but it is required: %v", public, err)
		}
		if _, err := s.Challenge(user, der, now); !errors.Is(err, ErrNone) {
			t.Errorf("a stored %T without a proof, but it is required: %v", public, err)
		}
	}
	if _, err := s.Challenge(user, keys[0].RawSubjectPublicKeyInfo, now); err != nil {
		t.Errorf("a stored key with a proof: %v", err)
	}
}
