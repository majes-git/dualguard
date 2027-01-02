// Package biometric keeps the public keys that confirm a login without a browser:
// those of computers with their own biometrics, which are Macs with Touch ID and
// Windows PCs with Windows Hello, those of security keys like a YubiKey, and those
// of hardware that is always plugged in and signs without a person.
//
// The private key never leaves the security chip of the computer or the security
// key, which only signs after a check of the user. The server sends a challenge, and the signature
// covers it together with the keys of the new session. So a signature is of no
// use for anybody else, not even a second time.
package biometric

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/fido"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	// ChallengeTimeout is the time that the user has for the finger.
	ChallengeTimeout = 5 * time.Minute
	maxClockSkew     = 30 * time.Second // between the servers of a pair
	maxKeys          = 16               // of one user
	maxName          = 64
	maxCredential    = 1023 // of WebAuthn

	// TouchID is a kind of key. Its private key is in the Secure Enclave.
	TouchID = conf.TouchID
	// WindowsHello keys are usually in the TPM, but Windows can also keep them in
	// software. So the server wants an Attestation.
	WindowsHello = conf.WindowsHello
	// Android keys are in the secure hardware of a phone, which checks a finger or a face.
	Android = conf.Android
	// SecurityKey is a FIDO2 key, which works at any computer. It has a PIN or
	// checks a finger. See package fido.
	SecurityKey = conf.SecurityKey
	// HardwareKey keys do not check a user. See package hwkey.
	HardwareKey = conf.HardwareKey
)

// Kinds are those that the server accepts. The algorithm follows from the key.
var Kinds = []string{TouchID, WindowsHello, Android, SecurityKey, HardwareKey}

var (
	ErrNone      = errors.New("the user has no such key for biometrics")
	ErrBadKey    = errors.New("invalid key")
	ErrNoTPM     = errors.New("no valid proof from the TPM")
	ErrNoYubiKey = errors.New("no valid proof from a YubiKey")
)

// Key belongs to one account on one computer.
type Key struct {
	Kind      string    `json:"kind"`
	PublicKey []byte    `json:"public_key"` // SubjectPublicKeyInfo, which names the algorithm
	Name      string    `json:"name"`       // of the computer
	Added     time.Time `json:"added"`
	TPM       bool      `json:"tpm,omitempty"` // WindowsHello: the TPM has proved that it has the key
	// HardwareKey: the proof is valid that it is in a YubiKey.
	YubiKey bool `json:"yubikey,omitempty"`
	// SecurityKey: the ID by which the security key finds its private key.
	Credential []byte `json:"credential,omitempty"`
}

// ID is short enough to type it.
func (k *Key) ID() string {
	sum := sha256.Sum256(k.PublicKey)
	return hex.EncodeToString(sum[:4])
}

// Info describes a key for the administrator.
type Info struct {
	ID      string    `json:"id"`
	Kind    string    `json:"kind"`
	Name    string    `json:"name"`
	Added   time.Time `json:"added"`
	TPM     bool      `json:"tpm,omitempty"`     // proved for a key of WindowsHello
	YubiKey bool      `json:"yubikey,omitempty"` // proved for a HardwareKey
}

func (k *Key) info() Info {
	return Info{ID: k.ID(), Kind: k.Kind, Name: k.Name, Added: k.Added, TPM: k.TPM, YubiKey: k.YubiKey}
}

type Service struct {
	Changed func() // called when a key was added or removed, may be nil. Set it before the first use.

	// RequireTPM refuses keys of WindowsHello without a proof, also those that are
	// already here.
	RequireTPM atomic.Bool
	// RequireYubiKey does the same for HardwareKey.
	RequireYubiKey atomic.Bool

	file   string
	secret []byte // for the challenges
	root   *x509.Certificate
	yubico *yubicoRoots

	mu sync.Mutex
	// keys by the public key of the user in base64, so that a new user with an
	// old name does not inherit them
	keys map[string][]Key
}

// New loads the keys from a file. Servers with the same private key accept the
// challenges of each other.
func New(file string, privateKey wgtypes.Key) (*Service, error) {
	secret, err := hkdf.Key(sha256.New, privateKey[:], nil, "dualguard v1 biometric challenge", sha256.Size)
	if err != nil {
		return nil, err
	}
	s := &Service{file: file, secret: secret, root: tpmRoot, yubico: yubico, keys: map[string][]Key{}}
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	} else if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &s.keys); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return s, nil
}

// save writes the keys. The caller holds the lock.
func (s *Service) save() error {
	data, err := json.MarshalIndent(s.keys, "", "  ")
	if err != nil {
		return err
	}
	return conf.WriteFile(s.file, data)
}

func (s *Service) saveChange() error {
	err := s.save()
	if s.Changed != nil { // after saving, because the other server gets the file
		s.Changed()
	}
	return err
}

// SetUsers forgets the keys of users that no longer exist.
func (s *Service) SetUsers(users []*conf.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	known := map[string]bool{}
	for _, u := range users {
		known[u.PublicKey.String()] = true
	}
	before := len(s.keys)
	for id := range s.keys {
		if !known[id] {
			delete(s.keys, id)
		}
	}
	if len(s.keys) == before {
		return nil
	}
	return s.save()
}

// List returns the keys of a user.
func (s *Service) List(user wgtypes.Key) []Info {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := []Info{}
	for _, k := range s.keys[user.String()] {
		list = append(list, k.info())
	}
	return list
}

// KindsOf returns the kinds of the keys that a user has.
func (s *Service) KindsOf(user wgtypes.Key) (kinds []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.keys[user.String()] {
		if !slices.Contains(kinds, k.Kind) {
			kinds = append(kinds, k.Kind)
		}
	}
	return kinds
}

// Check returns a new key if the server accepts it. The attestation is only for
// WindowsHello and HardwareKey and may be nil. The credential is only for a SecurityKey.
func (s *Service) Check(kind string, publicKey, credential []byte, attestation *Attestation, now time.Time) (*Key, error) {
	if !valid(kind, publicKey) || (kind == SecurityKey) != (len(credential) > 0) || len(credential) > maxCredential {
		return nil, ErrBadKey
	}
	key := &Key{Kind: kind, PublicKey: slices.Clone(publicKey), Credential: slices.Clone(credential), Added: now.UTC().Truncate(time.Second)}
	if kind == WindowsHello {
		err := attestation.check(publicKey, s.root, now)
		if err != nil && s.RequireTPM.Load() {
			return nil, fmt.Errorf("%w: %w", ErrNoTPM, err)
		}
		key.TPM = err == nil
	}
	if kind == HardwareKey {
		err := s.yubico.check(attestation, publicKey, now)
		if err != nil && s.RequireYubiKey.Load() {
			return nil, fmt.Errorf("%w: %w", ErrNoYubiKey, err)
		}
		key.YubiKey = err == nil
	}
	return key, nil
}

// Add lets a computer log in as the user, with a key from Check. With too many of
// them the oldest one goes.
func (s *Service) Add(user wgtypes.Key, checked *Key, name string) (*Info, error) {
	key := *checked
	key.Name = cleanName(name)
	s.mu.Lock()
	defer s.mu.Unlock()
	keys := slices.DeleteFunc(slices.Clone(s.keys[user.String()]), func(k Key) bool { return string(k.PublicKey) == string(key.PublicKey) })
	keys = append(keys, key)
	s.keys[user.String()] = keys[max(0, len(keys)-maxKeys):]
	info := key.info()
	return &info, s.saveChange()
}

// cleanName makes a name from a client safe for logs and terminals.
func cleanName(name string) string {
	name = strings.TrimSpace(strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(name, "")))
	if runes := []rune(name); len(runes) > maxName {
		name = string(runes[:maxName])
	}
	if name == "" {
		return "?"
	}
	return name
}

// Remove deletes one key of a user, or all of them if the ID is empty.
func (s *Service) Remove(user wgtypes.Key, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.keys[user.String()]
	keys := slices.DeleteFunc(slices.Clone(old), func(k Key) bool { return id == "" || k.ID() == id })
	if len(keys) == len(old) {
		return ErrNone
	}
	if s.keys[user.String()] = keys; len(keys) == 0 {
		delete(s.keys, user.String())
	}
	return s.saveChange()
}

// Update replaces all keys by the result of a function, which gets them by the
// public key of the user.
func (s *Service) Update(change func(map[string]json.RawMessage) map[string]json.RawMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := map[string]json.RawMessage{}
	for id, k := range s.keys {
		data, err := json.Marshal(k)
		if err != nil {
			return err
		}
		old[id] = data
	}
	next := change(old)
	changed := len(next) != len(old)
	keys := map[string][]Key{}
	for id, data := range next {
		var k []Key
		if err := json.Unmarshal(data, &k); err != nil {
			return err
		}
		keys[id] = k
		changed = changed || string(old[id]) != string(data)
	}
	if !changed {
		return nil
	}
	s.keys = keys
	return s.save()
}

// Kind returns the kind of a key, or nothing if the user does not have it.
func (s *Service) Kind(user wgtypes.Key, publicKey []byte) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.keys[user.String()] {
		if string(k.PublicKey) == string(publicKey) {
			return k.Kind
		}
	}
	return ""
}

func (s *Service) knows(user wgtypes.Key, publicKey []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(s.keys[user.String()], func(k Key) bool {
		return k.Kind != SecurityKey && string(k.PublicKey) == string(publicKey) && (k.Kind != WindowsHello || k.TPM || !s.RequireTPM.Load()) &&
			(k.Kind != HardwareKey || k.YubiKey || !s.RequireYubiKey.Load())
	})
}

// Challenge starts a login.
func (s *Service) Challenge(user wgtypes.Key, publicKey []byte, now time.Time) ([]byte, error) {
	if !s.knows(user, publicKey) {
		return nil, ErrNone
	}
	return s.challenge(user, now), nil
}

// ChallengeSecurityKey starts a login with one of the security keys of the user.
func (s *Service) ChallengeSecurityKey(user wgtypes.Key, now time.Time) (challenge []byte, credentials [][]byte, err error) {
	if credentials = s.Credentials(user); len(credentials) == 0 {
		return nil, nil, ErrNone
	}
	return s.challenge(user, now), credentials, nil
}

// Credentials returns the IDs of the security keys of a user.
func (s *Service) Credentials(user wgtypes.Key) (ids [][]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.keys[user.String()] {
		if k.Kind == SecurityKey {
			ids = append(ids, k.Credential)
		}
	}
	return ids
}

// challenge carries its time and a MAC, so there is nothing to remember, and the
// other server of a pair can check it.
func (s *Service) challenge(user wgtypes.Key, now time.Time) []byte {
	c := binary.BigEndian.AppendUint64(nil, uint64(now.Unix()))
	random := make([]byte, 16)
	rand.Read(random)
	c = append(c, random...)
	return append(c, s.mac(user, c)...)
}

func (s *Service) mac(user wgtypes.Key, data []byte) []byte {
	h := hmac.New(sha256.New, s.secret)
	h.Write(user[:])
	h.Write(data)
	return h.Sum(nil)
}

// Verify checks the signature of a message that contains the challenge.
func (s *Service) Verify(user wgtypes.Key, publicKey, challenge, message, signature []byte, now time.Time) error {
	if !s.knows(user, publicKey) {
		return ErrNone
	}
	if err := s.checkChallenge(user, challenge, now); err != nil {
		return err
	}
	key, err := x509.ParsePKIXPublicKey(publicKey)
	if err != nil {
		return err
	}
	hash := sha256.Sum256(message)
	ok := false
	switch key := key.(type) {
	case *ecdsa.PublicKey:
		ok = ecdsa.VerifyASN1(key, hash[:], signature)
	case *rsa.PublicKey:
		ok = rsa.VerifyPKCS1v15(key, crypto.SHA256, hash[:], signature) == nil
	}
	if !ok {
		return errors.New("wrong signature")
	}
	return nil
}

// VerifySecurityKey does the same for a security key, which signs its own data
// together with SecurityKeyChallenge of the message.
func (s *Service) VerifySecurityKey(user wgtypes.Key, credential, challenge, message, authData, signature []byte, now time.Time) error {
	s.mu.Lock()
	keys := s.keys[user.String()]
	i := slices.IndexFunc(keys, func(k Key) bool {
		return k.Kind == SecurityKey && string(k.Credential) == string(credential)
	})
	var public []byte
	if i >= 0 {
		public = keys[i].PublicKey
	}
	s.mu.Unlock()
	if i < 0 {
		return ErrNone
	}
	if err := s.checkChallenge(user, challenge, now); err != nil {
		return err
	}
	key, err := x509.ParsePKIXPublicKey(public)
	if err != nil {
		return err
	}
	ec, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return ErrBadKey
	}
	return fido.Verify(fido.RPID, ec, SecurityKeyChallenge(message), authData, signature)
}

// SecurityKeyChallenge is what a security key gets instead of the message.
func SecurityKeyChallenge(message []byte) []byte {
	sum := sha256.Sum256(message)
	return sum[:]
}

func (s *Service) checkChallenge(user wgtypes.Key, challenge []byte, now time.Time) error {
	const data = 8 + 16
	if len(challenge) != data+sha256.Size || !hmac.Equal(s.mac(user, challenge[:data]), challenge[data:]) {
		return errors.New("invalid challenge")
	}
	if age := now.Sub(time.Unix(int64(binary.BigEndian.Uint64(challenge)), 0)); age > ChallengeTimeout || age < -maxClockSkew {
		return errors.New("the challenge has expired")
	}
	return nil
}

// valid reports whether this kind of computer has such keys.
func valid(kind string, publicKey []byte) bool {
	key, err := x509.ParsePKIXPublicKey(publicKey)
	if err != nil {
		return false
	}
	switch key := key.(type) {
	case *ecdsa.PublicKey:
		return key.Curve == elliptic.P256() && (kind == TouchID || kind == Android || kind == SecurityKey || kind == HardwareKey)
	case *rsa.PublicKey:
		return key.N.BitLen() >= 2048 && key.N.BitLen() <= 4096 && (kind == WindowsHello || kind == HardwareKey)
	}
	return false
}
