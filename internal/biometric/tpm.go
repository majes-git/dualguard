package biometric

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	_ "crypto/sha1" // the TPM identities of Windows sign with it
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"
)

// Attestation shows that a key was made in a TPM and cannot leave it. Windows
// Hello returns both parts. The TPM signs the statement with an identity key, for
// which Microsoft has issued a certificate after a look at the TPM. That says
// nothing about how the computer asks the user.
type Attestation struct {
	Statement []byte // KeyAttestationStatement, see MS-WCCE 2.2.2.5
	Chain     []byte // PKCS #7 with the certificates and the revocation list of the root
}

//go:embed microsoft-tpm-root-2014.pem
var microsoftRoot []byte

var tpmRoot = func() *x509.Certificate {
	block, _ := pem.Decode(microsoftRoot)
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		panic(err)
	}
	return root
}()

var (
	oidSignedData  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidTPMIdentity = asn1.ObjectIdentifier{2, 23, 133, 8, 3} // tcg-kp-AIKCertificate
	oidAltName     = asn1.ObjectIdentifier{2, 5, 29, 17}
)

var errShort = errors.New("it is too short")

// check verifies that the TPM has made this key, and that the key stays there.
func (a *Attestation) check(publicKey []byte, root *x509.Certificate, now time.Time) error {
	if a == nil || len(a.Statement) == 0 || len(a.Chain) == 0 {
		return errors.New("the computer has sent none")
	}
	identity, err := tpmIdentity(a.Chain, root, now)
	if err != nil {
		return fmt.Errorf("certificates: %w", err)
	}
	certified, signature, public, err := parseStatement(a.Statement)
	if err != nil {
		return fmt.Errorf("statement: %w", err)
	}
	if !signedBy(identity, certified, signature) {
		return errors.New("statement: wrong signature")
	}
	name, err := certifiedName(certified)
	if err != nil {
		return fmt.Errorf("statement: %w", err)
	}
	// The name has the algorithm of the hash in front.
	if sum := sha256.Sum256(public); !bytes.Equal(name, append([]byte{0, algSHA256}, sum[:]...)) {
		return errors.New("the statement is about another key")
	}
	key, err := parsePublicArea(public)
	if err != nil {
		return fmt.Errorf("key: %w", err)
	}
	registered, err := x509.ParsePKIXPublicKey(publicKey)
	if err != nil {
		return err
	}
	if !key.Equal(registered) {
		return errors.New("the statement is about another key")
	}
	return nil
}

// tpmIdentity returns the key of the TPM that signs statements.
func tpmIdentity(chain []byte, root *x509.Certificate, now time.Time) (*rsa.PublicKey, error) {
	certificates, lists, err := parsePKCS7(chain)
	if err != nil {
		return nil, err
	}
	var leaf *x509.Certificate
	intermediates := x509.NewCertPool()
	for _, c := range certificates {
		if c.IsCA {
			intermediates.AddCert(c)
		} else if leaf != nil {
			return nil, errors.New("more than one TPM")
		} else {
			leaf = c
		}
	}
	if leaf == nil {
		return nil, errors.New("the one of the TPM is missing")
	}
	// The name of a TPM is no name of a computer, so the library does not know it.
	leaf.UnhandledCriticalExtensions = slices.DeleteFunc(leaf.UnhandledCriticalExtensions, oidAltName.Equal)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	paths, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, err
	}
	key, ok := leaf.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("unknown kind of TPM key: %T", leaf.PublicKey)
	}
	err = errors.New("they are for something else")
	for _, path := range paths {
		if len(path) != 3 || !forTPM(path[0]) || !forTPM(path[1]) {
			continue
		}
		if err = notRevoked(path[1], lists, root, now); err == nil {
			return key, nil
		}
	}
	return nil, err
}

func forTPM(c *x509.Certificate) bool {
	return slices.ContainsFunc(c.UnknownExtKeyUsage, oidTPMIdentity.Equal)
}

// notRevoked needs the list of the root, which Windows sends along. Microsoft
// has withdrawn the issuers for many TPMs, for example with weak keys. There is
// no such list for single TPMs.
func notRevoked(c *x509.Certificate, lists []*x509.RevocationList, root *x509.Certificate, now time.Time) error {
	err := errors.New("a current revocation list is missing")
	for _, list := range lists {
		if list.CheckSignatureFrom(root) != nil || now.Before(list.ThisUpdate.Add(-time.Hour)) || now.After(list.NextUpdate) {
			continue
		}
		if slices.ContainsFunc(list.RevokedCertificateEntries, func(e x509.RevocationListEntry) bool { return e.SerialNumber.Cmp(c.SerialNumber) == 0 }) {
			return errors.New("Microsoft has revoked the issuer for this TPM")
		}
		err = nil
	}
	return err
}

func parsePKCS7(data []byte) (certificates []*x509.Certificate, lists []*x509.RevocationList, err error) {
	var outer struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue
	}
	if rest, err := asn1.Unmarshal(data, &outer); err != nil {
		return nil, nil, err
	} else if len(rest) > 0 || !outer.Type.Equal(oidSignedData) {
		return nil, nil, errors.New("no PKCS #7")
	}
	var signed asn1.RawValue
	if _, err := asn1.Unmarshal(outer.Content.Bytes, &signed); err != nil {
		return nil, nil, err
	}
	elements := func(data []byte) (list []asn1.RawValue, err error) {
		for len(data) > 0 {
			var element asn1.RawValue
			if data, err = asn1.Unmarshal(data, &element); err != nil {
				return nil, err
			}
			list = append(list, element)
		}
		return list, nil
	}
	parts, err := elements(signed.Bytes)
	if err != nil {
		return nil, nil, err
	}
	for _, part := range parts {
		if part.Class != asn1.ClassContextSpecific {
			continue
		}
		values, err := elements(part.Bytes)
		if err != nil {
			return nil, nil, err
		}
		for _, value := range values {
			switch part.Tag {
			case 0:
				c, err := x509.ParseCertificate(value.FullBytes)
				if err != nil {
					return nil, nil, err
				}
				certificates = append(certificates, c)
			case 1:
				list, err := x509.ParseRevocationList(value.FullBytes)
				if err != nil {
					return nil, nil, err
				}
				lists = append(lists, list)
			}
		}
	}
	return certificates, lists, nil
}

// The TPM only signs what it has built itself, so the weakness of SHA-1 against
// collisions does not help an attacker.
func signedBy(key *rsa.PublicKey, data, signature []byte) bool {
	for _, hash := range []crypto.Hash{crypto.SHA256, crypto.SHA1} {
		h := hash.New()
		h.Write(data)
		if rsa.VerifyPKCS1v15(key, hash, h.Sum(nil), signature) == nil {
			return true
		}
	}
	return false
}

// reader takes values from the front of data. After an error all of them are
// empty.
type reader struct {
	data []byte
	err  error
}

func (r *reader) bytes(n uint32) []byte {
	if r.err != nil || uint64(n) > uint64(len(r.data)) {
		r.err = errShort
		return nil
	}
	b := r.data[:n]
	r.data = r.data[n:]
	return b
}

func (r *reader) number(order binary.ByteOrder, n uint32) uint32 {
	b := r.bytes(n)
	switch {
	case r.err != nil:
		return 0
	case n == 2:
		return uint32(order.Uint16(b))
	}
	return order.Uint32(b)
}

func (r *reader) little() uint32 { return r.number(binary.LittleEndian, 4) } // Windows
func (r *reader) big16() uint32  { return r.number(binary.BigEndian, 2) }    // TPM
func (r *reader) big32() uint32  { return r.number(binary.BigEndian, 4) }
func (r *reader) sized() []byte  { return r.bytes(r.big16()) }

// parseStatement returns what the TPM has signed, the signature, and the public
// area of the key.
func parseStatement(data []byte) (certified, signature, public []byte, err error) {
	r := &reader{data: data}
	header := func(magic string, version uint32) (sizes [3]uint32) {
		start := len(r.data)
		if string(r.bytes(4)) != magic || r.little() != version {
			r.err = errors.Join(r.err, errors.New("unknown format"))
		}
		if version == 1 && r.little() != 2 { // of the platform: TPM 2.0
			r.err = errors.Join(r.err, errors.New("not from a TPM 2.0"))
		}
		size := r.little()
		for i := range sizes {
			sizes[i] = r.little()
		}
		if used := uint32(start - len(r.data)); r.err == nil && size >= used {
			r.bytes(size - used)
		} else {
			r.err = errors.Join(r.err, errShort)
		}
		return sizes
	}
	sizes := header("KAST", 1)
	r.bytes(sizes[0])
	r.data = r.bytes(sizes[1])
	sizes = header("KADS", 2) // the second number is the platform here
	certified, signature = r.bytes(sizes[0]), r.bytes(sizes[1])

	// The key as the TPM software of Windows stores it.
	r.data = r.bytes(sizes[2])
	blob := r.data
	if string(r.bytes(4)) != "PCPM" {
		return nil, nil, nil, errors.Join(r.err, errors.New("unknown format of the key"))
	}
	size := r.little()
	r.bytes(8) // type and flags
	publicSize := r.little()
	r = &reader{data: blob, err: r.err}
	r.bytes(size)
	r.data = r.bytes(publicSize)
	public = r.sized()
	return certified, signature, public, r.err
}

const algRSA, algSHA256, algNull = 0x01, 0x0b, 0x10

// certifiedName reads the name of the key from a TPMS_ATTEST.
func certifiedName(data []byte) ([]byte, error) {
	r := &reader{data: data}
	if string(r.bytes(4)) != "\xffTCG" || r.big16() != 0x8017 { // TPM_GENERATED, TPM_ST_ATTEST_CERTIFY
		return nil, errors.New("it does not certify a key")
	}
	r.sized()   // signer
	r.sized()   // extra data
	r.bytes(17) // clock
	r.bytes(8)  // firmware
	name := r.sized()
	return name, r.err
}

// parsePublicArea reads a TPMT_PUBLIC with an RSA key.
func parsePublicArea(data []byte) (*rsa.PublicKey, error) {
	r := &reader{data: data}
	if r.big16() != algRSA || r.big16() != algSHA256 {
		return nil, errors.New("unknown algorithm")
	}
	// It was made in this TPM and cannot leave it.
	const fixedTPM, fixedParent, sensitiveDataOrigin = 1 << 1, 1 << 4, 1 << 5
	const fixed = fixedTPM | fixedParent | sensitiveDataOrigin
	if r.big32()&fixed != fixed {
		return nil, errors.New("it is not bound to the TPM")
	}
	r.sized() // policy
	if r.big16() != algNull {
		return nil, errors.New("it is no key for signatures")
	}
	if r.big16() != algNull {
		r.bytes(2) // hash of the scheme
	}
	r.bytes(2) // size
	exponent := r.big32()
	if exponent == 0 {
		exponent = 65537
	}
	modulus := r.sized()
	if r.err != nil {
		return nil, r.err
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: int(exponent)}, nil
}
