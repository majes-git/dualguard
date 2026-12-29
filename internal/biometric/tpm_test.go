package biometric

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// fakeTPM has its own root instead of the one of Microsoft. The format is that
// of a real PC with Windows 11.
type fakeTPM struct {
	t                      *testing.T
	root, issuer, identity *x509.Certificate
	rootKey, identityKey   *rsa.PrivateKey
	key                    *rsa.PrivateKey // of Windows Hello
	now                    time.Time

	// What the tests change.
	attributes uint32
	other      *rsa.PublicKey // that the statement is about, instead of key
	usage      asn1.ObjectIdentifier
	revoked    []x509.RevocationListEntry
	noList     bool
}

func rsaKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func newFakeTPM(t *testing.T) *fakeTPM {
	f := &fakeTPM{t: t, rootKey: rsaKey(t), identityKey: rsaKey(t), key: rsaKey(t), now: time.Now(), attributes: 0x60472, usage: oidTPMIdentity}
	f.issue()
	return f
}

func (f *fakeTPM) issue() {
	issuerKey := rsaKey(f.t)
	sign := func(template, parent *x509.Certificate, public *rsa.PublicKey, key *rsa.PrivateKey) *x509.Certificate {
		template.NotBefore, template.NotAfter = f.now.Add(-time.Hour), f.now.AddDate(1, 0, 0)
		data, err := x509.CreateCertificate(rand.Reader, template, parent, public, key)
		if err != nil {
			f.t.Fatal(err)
		}
		c, err := x509.ParseCertificate(data)
		if err != nil {
			f.t.Fatal(err)
		}
		return c
	}
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Root"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{1},
	}
	f.root = sign(root, root, &f.rootKey.PublicKey, f.rootKey)
	f.issuer = sign(&x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Issuer"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, UnknownExtKeyUsage: []asn1.ObjectIdentifier{oidTPMIdentity}, SubjectKeyId: []byte{2},
	}, f.root, &issuerKey.PublicKey, f.rootKey)
	// Only the critical alternative name describes the TPM.
	model, err := asn1.Marshal(pkix.Name{CommonName: "model"}.ToRDNSequence())
	if err != nil {
		f.t.Fatal(err)
	}
	directory := must(asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: model}))
	f.identity = sign(&x509.Certificate{
		SerialNumber: big.NewInt(3), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{f.usage},
		ExtraExtensions: []pkix.Extension{{Id: oidAltName, Critical: true, Value: must(asn1.Marshal(asn1.RawValue{
			Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: directory,
		}))}},
	}, f.issuer, &f.identityKey.PublicKey, issuerKey)
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func (f *fakeTPM) chain() []byte {
	element := func(class, tag int, parts ...[]byte) []byte {
		var content []byte
		for _, part := range parts {
			content = append(content, part...)
		}
		return must(asn1.Marshal(asn1.RawValue{Class: class, Tag: tag, IsCompound: true, Bytes: content}))
	}
	parts := [][]byte{
		must(asn1.Marshal(1)), element(asn1.ClassUniversal, asn1.TagSet), element(asn1.ClassUniversal, asn1.TagSequence, must(asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}))),
		element(asn1.ClassContextSpecific, 0, f.identity.Raw, f.issuer.Raw, f.root.Raw),
	}
	if !f.noList {
		list := must(x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number: big.NewInt(1), ThisUpdate: f.now.Add(-time.Hour), NextUpdate: f.now.Add(time.Hour), RevokedCertificateEntries: f.revoked,
		}, f.root, f.rootKey))
		parts = append(parts, element(asn1.ClassContextSpecific, 1, list))
	}
	signed := element(asn1.ClassUniversal, asn1.TagSequence, append(parts, element(asn1.ClassUniversal, asn1.TagSet))...)
	return element(asn1.ClassUniversal, asn1.TagSequence, must(asn1.Marshal(oidSignedData)), element(asn1.ClassContextSpecific, 0, signed))
}

func (f *fakeTPM) attest() *Attestation {
	big16 := func(n int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(n)) }
	sized := func(b []byte) []byte { return append(big16(len(b)), b...) }
	join := func(parts ...[]byte) (all []byte) {
		for _, part := range parts {
			all = append(all, part...)
		}
		return all
	}
	little := func(numbers ...int) (all []byte) {
		for _, n := range numbers {
			all = binary.LittleEndian.AppendUint32(all, uint32(n))
		}
		return all
	}
	key := &f.key.PublicKey
	if f.other != nil {
		key = f.other
	}
	public := join(big16(algRSA), big16(algSHA256), binary.BigEndian.AppendUint32(nil, f.attributes), sized(make([]byte, 32)),
		big16(algNull), big16(algNull), big16(2048), make([]byte, 4), sized(key.N.Bytes()))
	sum := sha256.Sum256(public)
	name := join(big16(algSHA256), sum[:])
	certified := join([]byte("\xffTCG"), big16(0x8017), sized(make([]byte, 34)), sized(nil), make([]byte, 25), sized(name), sized(make([]byte, 34)))
	hash := sha1.Sum(certified)
	signature := must(rsa.SignPKCS1v15(rand.Reader, f.identityKey, crypto.SHA1, hash[:]))
	blob := join([]byte("PCPM"), little(56, 2, 3, len(public)+2, 224), make([]byte, 56-24), sized(public), make([]byte, 224))
	statement := join([]byte("KADS"), little(2, 24, len(certified), len(signature), len(blob)), certified, signature, blob)
	return &Attestation{
		Statement: join([]byte("KAST"), little(1, 2, 28, 0, len(statement), 0), statement),
		Chain:     f.chain(),
	}
}

func TestTPM(t *testing.T) {
	good := newFakeTPM(t)
	public := must(x509.MarshalPKIXPublicKey(&good.key.PublicKey))
	stranger := rsaKey(t)
	for _, test := range []struct {
		name, want string // part of the error
		change     func(*fakeTPM)
		later      func(*Attestation)
		root       *x509.Certificate
		now        time.Time
	}{
		{name: "right"},
		{name: "another root", root: tpmRoot, want: "unknown authority"},
		{name: "expired", now: good.now.AddDate(2, 0, 0), want: "expired"},
		{name: "key that can leave the TPM", change: func(f *fakeTPM) { f.attributes &^= 1 << 1 }, want: "not bound"},
		{name: "imported key", change: func(f *fakeTPM) { f.attributes &^= 1 << 5 }, want: "not bound"},
		{name: "another key", change: func(f *fakeTPM) { f.other = &stranger.PublicKey }, want: "another key"},
		{name: "signature of another TPM", change: func(f *fakeTPM) { f.identityKey = stranger }, want: "wrong signature"},
		{name: "revoked", change: func(f *fakeTPM) {
			f.revoked = []x509.RevocationListEntry{{SerialNumber: big.NewInt(2), RevocationTime: f.now}}
		}, want: "revoked"},
		{name: "without revocation list", change: func(f *fakeTPM) { f.noList = true }, want: "revocation list"},
		{name: "old revocation list", now: good.now.Add(2 * time.Hour), want: "revocation list"},
		{name: "certificate for something else", change: func(f *fakeTPM) {
			f.usage = asn1.ObjectIdentifier{2, 23, 133, 8, 1}
			f.issue()
		}, want: "something else"},
		{name: "no statement", later: func(a *Attestation) { a.Statement = nil }, want: "none"},
		{name: "no chain", later: func(a *Attestation) { a.Chain = nil }, want: "none"},
		{name: "not a chain", later: func(a *Attestation) { a.Chain = []byte("chain") }, want: "certificates"},
		{name: "changed", later: func(a *Attestation) { a.Statement[28+24+20]++ }, want: "wrong signature"},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := *good
			f.t = t
			if test.change != nil {
				test.change(&f)
			}
			a := f.attest()
			if test.later != nil {
				test.later(a)
			}
			root, now := f.root, test.now
			if test.root != nil {
				root = test.root
			}
			if now.IsZero() {
				now = f.now
			}
			err := a.check(public, root, now)
			if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
				t.Errorf("%v, want %q", err, test.want)
			}
		})
	}

	// A client can send anything.
	whole := good.attest()
	for n := range whole.Statement[:28+24+141+256+56+314] {
		if err := (&Attestation{whole.Statement[:n], whole.Chain}).check(public, good.root, good.now); err == nil {
			t.Fatalf("accepted the first %d bytes", n)
		}
	}
	for n := 0; n < len(whole.Chain); n += 7 {
		if err := (&Attestation{whole.Statement, whole.Chain[:n]}).check(public, good.root, good.now); err == nil {
			t.Fatalf("accepted the first %d bytes of the chain", n)
		}
	}
}

func FuzzStatement(f *testing.F) {
	f.Add([]byte("KAST\x01\x00\x00\x00\x02\x00\x00\x00\x1c\x00\x00\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		certified, _, public, _ := parseStatement(data)
		certifiedName(certified)
		certifiedName(data)
		parsePublicArea(public)
		parsePublicArea(data)
	})
}

func TestWindowsHello(t *testing.T) {
	f := newFakeTPM(t)
	public := must(x509.MarshalPKIXPublicKey(&f.key.PublicKey))
	s, err := New(filepath.Join(t.TempDir(), "biometrics.json"), wgtypes.Key{1})
	if err != nil {
		t.Fatal(err)
	}
	s.root = f.root
	s.RequireTPM.Store(true)
	user := wgtypes.Key{2}
	if _, err := s.Check(WindowsHello, public, nil, nil, f.now); !errors.Is(err, ErrNoTPM) {
		t.Errorf("without a proof: %v", err)
	}
	if _, err := s.Check(TouchID, public, nil, f.attest(), f.now); !errors.Is(err, ErrBadKey) {
		t.Errorf("as Touch ID: %v", err)
	}
	proved, err := s.Check(WindowsHello, public, nil, f.attest(), f.now)
	if err != nil || !proved.TPM {
		t.Fatalf("%+v, %v", proved, err)
	}
	login := func() error {
		challenge, err := s.Challenge(user, public, f.now)
		if err != nil {
			return err
		}
		hash := sha256.Sum256(challenge)
		return s.Verify(user, public, challenge, challenge, must(rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, hash[:])), f.now)
	}
	if _, err := s.Add(user, proved, "PC"); err != nil {
		t.Fatal(err)
	}
	if err := login(); err != nil {
		t.Error(err)
	}

	s.RequireTPM.Store(false)
	unproved, err := s.Check(WindowsHello, public, nil, nil, f.now)
	if err != nil || unproved.TPM {
		t.Fatalf("%+v, %v", unproved, err)
	}
	if _, err := s.Add(user, unproved, "PC"); err != nil {
		t.Fatal(err)
	}
	if err := login(); err != nil {
		t.Errorf("without a proof: %v", err)
	}
	s.RequireTPM.Store(true)
	if err := login(); !errors.Is(err, ErrNone) {
		t.Errorf("after the server requires a proof again: %v", err)
	}
}
