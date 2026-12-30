package hwkey

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

const TPM = "tpm"

// tpmHandle is where the TPM keeps the key, also without power. Handles up to 0x817fffff
// belong to the owner of the computer, and this one is far away from the common ones.
const tpmHandle = tpm2.TPMHandle(0x81006447)

// tpm is a TPM 2.0. The key is a primary key of the owner, so it needs no file, and it
// has no password: Whoever is root on this computer can use it, but not copy it.
type tpm struct{ transport.TPMCloser }

var tpmTemplate = tpm2.TPMTPublic{
	Type:    tpm2.TPMAlgECC,
	NameAlg: tpm2.TPMAlgSHA256,
	ObjectAttributes: tpm2.TPMAObject{
		FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true, // cannot leave the TPM
		UserWithAuth: true, NoDA: true, SignEncrypt: true,
	},
	Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
		CurveID: tpm2.TPMECCNistP256,
		Scheme: tpm2.TPMTECCScheme{
			Scheme:  tpm2.TPMAlgECDSA,
			Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
		},
	}),
}

// name has the manufacturer, for example "TPM 2.0 (INTC)".
func (t *tpm) name() (string, error) {
	answer, err := tpm2.GetCapability{Capability: tpm2.TPMCapTPMProperties, Property: uint32(tpm2.TPMPTManufacturer), PropertyCount: 1}.Execute(t)
	if err != nil {
		return "", err
	}
	properties, err := answer.CapabilityData.Data.TPMProperties()
	if err != nil {
		return "", err
	}
	if len(properties.TPMProperty) == 0 || properties.TPMProperty[0].Property != tpm2.TPMPTManufacturer {
		return "TPM 2.0", nil
	}
	v := properties.TPMProperty[0].Value
	maker := strings.TrimSpace(strings.Trim(string([]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), "\x00"))
	return "TPM 2.0 (" + maker + ")", nil
}

// tpmKey is the one at tpmHandle.
type tpmKey struct {
	t      *tpm
	name   tpm2.TPM2BName
	public *ecdsa.PublicKey
}

// read returns the key at tpmHandle. It is nil if somebody else has put it there.
func (t *tpm) read() (*tpmKey, *tpm2.TPM2BName, error) {
	answer, err := tpm2.ReadPublic{ObjectHandle: tpmHandle}.Execute(t)
	if errors.Is(err, tpm2.TPMRCHandle) {
		return nil, nil, ErrNoKey
	} else if err != nil {
		return nil, nil, err
	}
	public, err := answer.OutPublic.Contents()
	if err != nil {
		return nil, nil, err
	}
	want := tpmTemplate
	want.Unique = public.Unique
	if !bytes.Equal(tpm2.Marshal(want), tpm2.Marshal(*public)) {
		return nil, &answer.Name, nil
	}
	point, err := public.Unique.ECC()
	if err != nil {
		return nil, nil, err
	}
	key := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(point.X.Buffer), Y: new(big.Int).SetBytes(point.Y.Buffer)}
	return &tpmKey{t, answer.Name, key}, &answer.Name, nil
}

func (t *tpm) Key() (crypto.Signer, error) {
	key, _, err := t.read()
	if err != nil {
		return nil, err
	}
	if key == nil {
		return nil, ErrOccupied
	}
	return key, nil
}

func (t *tpm) Generate(_ context.Context, o Options) (crypto.Signer, error) {
	_, old, err := t.read()
	if err != nil && !errors.Is(err, ErrNoKey) {
		return nil, err
	}
	if old != nil && !o.Replace {
		return nil, ErrOccupied
	}
	// The same input would lead to the same key again.
	random := make([]byte, 64)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}
	template := tpmTemplate
	template.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{X: tpm2.TPM2BECCParameter{Buffer: random[:32]}, Y: tpm2.TPM2BECCParameter{Buffer: random[32:]}})
	made, err := tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(template)}.Execute(t)
	if err != nil {
		return nil, tpmError(err)
	}
	defer tpm2.FlushContext{FlushHandle: made.ObjectHandle}.Execute(t)
	if old != nil {
		if _, err := (tpm2.EvictControl{Auth: tpm2.TPMRHOwner, ObjectHandle: &tpm2.NamedHandle{Handle: tpmHandle, Name: *old}, PersistentHandle: tpmHandle}).Execute(t); err != nil {
			return nil, tpmError(err)
		}
	}
	if _, err := (tpm2.EvictControl{Auth: tpm2.TPMRHOwner, ObjectHandle: &tpm2.NamedHandle{Handle: made.ObjectHandle, Name: made.Name}, PersistentHandle: tpmHandle}).Execute(t); err != nil {
		return nil, tpmError(err)
	}
	return t.Key()
}

func tpmError(err error) error {
	switch {
	case errors.Is(err, tpm2.TPMRCBadAuth), errors.Is(err, tpm2.TPMRCAuthFail):
		return errors.New("another system has set an owner password in the TPM, clear the TPM in the setup of the BIOS")
	case errors.Is(err, tpm2.TPMRCHierarchy):
		return errors.New("the TPM is turned off in the setup of the BIOS")
	}
	return fmt.Errorf("the TPM reports an error: %w", err)
}

// Attestation is empty: The server knows no manufacturers of TPMs for these keys.
func (t *tpm) Attestation() ([][]byte, error) { return nil, nil }

func (k *tpmKey) Public() crypto.PublicKey { return k.public }

func (k *tpmKey) Sign(_ io.Reader, hash []byte, o crypto.SignerOpts) ([]byte, error) {
	if o.HashFunc() != crypto.SHA256 || len(hash) != 32 {
		return nil, errors.New("the TPM signs only SHA-256")
	}
	answer, err := tpm2.Sign{
		KeyHandle:  tpm2.NamedHandle{Handle: tpmHandle, Name: k.name},
		Digest:     tpm2.TPM2BDigest{Buffer: hash},
		InScheme:   tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
	}.Execute(k.t)
	if err != nil {
		return nil, tpmError(err)
	}
	s, err := answer.Signature.Signature.ECDSA()
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(s.SignatureR.Buffer), new(big.Int).SetBytes(s.SignatureS.Buffer)})
}
