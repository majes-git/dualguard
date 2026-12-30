package biometric

import (
	"bytes"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"time"
)

//go:embed yubico-piv.pem
var yubicoCertificates []byte

// oidYubiKeyPolicy tells when a key needs the PIN and a touch, see
// https://developers.yubico.com/PIV/Introduction/PIV_attestation.html
var oidYubiKeyPolicy = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 41482, 3, 8}

// yubicoRoots prove that a key was made in a YubiKey, which never gives it away.
type yubicoRoots struct{ roots, intermediates []*x509.Certificate }

var yubico = parseYubico(yubicoCertificates)

func parseYubico(text []byte) *yubicoRoots {
	y := &yubicoRoots{}
	for {
		var block *pem.Block
		if block, text = pem.Decode(text); block == nil {
			return y
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			panic(err)
		}
		if !bytes.Equal(c.RawSubject, c.RawIssuer) {
			y.intermediates = append(y.intermediates, c)
			continue
		}
		// The root for U2F allows no certificate in between, but Yubico used it for
		// the PIV certificates of some YubiKeys.
		if c.MaxPathLen == 0 && c.MaxPathLenZero {
			c.MaxPathLen, c.MaxPathLenZero = 1, false
		}
		y.roots = append(y.roots, c)
	}
}

func (y *yubicoRoots) check(a *Attestation, publicKey []byte, now time.Time) error {
	if a == nil || len(a.Statement) == 0 || len(a.Chain) == 0 {
		return errors.New("the hardware key has sent none")
	}
	key, err := x509.ParseCertificate(a.Statement)
	if err != nil {
		return err
	}
	maker, err := x509.ParseCertificate(a.Chain)
	if err != nil {
		return err
	}
	if !bytes.Equal(key.RawSubjectPublicKeyInfo, publicKey) {
		return errors.New("the certificate is about another key")
	}
	if !maker.BasicConstraintsValid { // missing in some YubiKeys 4
		maker.BasicConstraintsValid, maker.IsCA = true, true
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	for _, c := range y.roots {
		roots.AddCert(c)
	}
	for _, c := range append([]*x509.Certificate{maker}, y.intermediates...) {
		intermediates.AddCert(c)
	}
	paths, err := key.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return err
	}
	// The one that signs must be in the YubiKey, and not one of Yubico above it.
	for _, path := range paths {
		if len(path) < 3 || !path[1].Equal(maker) {
			return errors.New("the certificates are for something else")
		}
	}
	for _, e := range key.Extensions {
		if e.Id.Equal(oidYubiKeyPolicy) {
			return nil
		}
	}
	return errors.New("the certificate is not from the PIV function")
}
