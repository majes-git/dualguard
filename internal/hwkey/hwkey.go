// Package hwkey uses private keys in hardware that is always there, such as a YubiKey
// or TPM in a router. They sign without a touch or a PIN, so that a computer without
// a person can log in. This proves that the hardware is there, but not who uses it.
//
// Each kind of hardware is a Driver. Nothing here needs cgo or other programs.
package hwkey

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
)

var (
	ErrNoKey      = errors.New("the hardware key is not set up yet")
	ErrNoDevice   = errors.New("no hardware key is plugged in")
	ErrOccupied   = errors.New("there is already another key in this place of the hardware key, it has to be replaced explicitly")
	ErrManagement = errors.New("the hardware key does not accept the management key")
)

// Device is one that is plugged in.
type Device struct {
	Kind   string `json:"kind"`             // of the driver
	Serial string `json:"serial,omitempty"` // empty if the device does not tell it
	Name   string `json:"name"`             // for people, with the version
	Ready  bool   `json:"ready"`            // has a key for logins
	// Error explains why the device cannot be used, for example because another
	// program has opened it.
	Error string `json:"error,omitempty"`
	// Warning is what the user has to confirm before Generate, may be empty.
	Warning string `json:"warning,omitempty"`

	Path string `json:"-"` // for Driver.Open
}

// ID names a device in the settings.
func (d *Device) ID() string { return strings.TrimSuffix(d.Kind+":"+d.Serial, ":") }

// Options are for Generate.
type Options struct {
	Replace       bool   // a key that is already there
	ManagementKey []byte // of PIV, nil for the one from the factory
}

// Token is an open device. Nobody else can use it until Close.
type Token interface {
	// Key returns the key for logins, or ErrNoKey. It signs a SHA-256 hash. The server
	// accepts ECDSA with P-256, and RSA with 2048 to 4096 bits and PKCS #1 v1.5.
	Key() (crypto.Signer, error)
	// Generate makes a new key inside the device.
	Generate(context.Context, Options) (crypto.Signer, error)
	// Attestation proves that the key was made in the device and works without a
	// person: the certificate of the key and those that lead to the manufacturer, or
	// nothing if the device cannot do this.
	Attestation() ([][]byte, error)
	Close() error
}

// Driver knows one kind of hardware.
type Driver interface {
	Kind() string
	List() ([]Device, error) // without an error if there is none
	Open(path string) (Token, error)
}

var (
	drivers []Driver
	// One at a time, because opening a device excludes everybody else.
	mu sync.Mutex
)

// List returns all devices that are plugged in.
func List() []Device {
	mu.Lock()
	defer mu.Unlock()
	return list()
}

func list() []Device {
	all := []Device{}
	for _, d := range drivers {
		found, err := d.List()
		if err != nil {
			found = append(found, Device{Kind: d.Kind(), Name: d.Kind(), Error: err.Error()})
		}
		all = append(all, found...)
	}
	return all
}

// use opens a device. Without an ID it is the first one, but one with a key goes first.
func use(id string, f func(Token) error) (*Device, error) {
	mu.Lock()
	defer mu.Unlock()
	devices := list()
	usable := slices.DeleteFunc(slices.Clone(devices), func(d Device) bool { return d.Error != "" || id != "" && d.ID() != id })
	if len(usable) == 0 {
		kind, _, _ := strings.Cut(id, ":")
		for _, d := range devices {
			if d.Error != "" && (id == "" || d.Kind == kind) {
				return nil, fmt.Errorf("%s: %s", d.Name, d.Error)
			}
		}
		return nil, ErrNoDevice
	}
	device := usable[max(0, slices.IndexFunc(usable, func(d Device) bool { return d.Ready }))]
	driver := drivers[slices.IndexFunc(drivers, func(d Driver) bool { return d.Kind() == device.Kind })]
	token, err := driver.Open(device.Path)
	if err != nil {
		return nil, err
	}
	defer token.Close()
	return &device, f(token)
}

// Public is the public part of a key for the server.
type Public struct {
	Device      Device
	Key         []byte   // SubjectPublicKeyInfo
	Attestation [][]byte // see Token
}

// Find returns the key of a device. The ID may be empty.
func Find(id string) (*Public, error) {
	p := &Public{}
	device, err := use(id, func(t Token) error {
		key, err := t.Key()
		if err != nil {
			return err
		}
		return p.fill(t, key)
	})
	if err != nil {
		return nil, err
	}
	p.Device = *device
	return p, nil
}

// Generate makes a new key in a device.
func Generate(ctx context.Context, id string, o Options) (*Public, error) {
	p := &Public{}
	device, err := use(id, func(t Token) error {
		key, err := t.Generate(ctx, o)
		if err != nil {
			return err
		}
		return p.fill(t, key)
	})
	if err != nil {
		return nil, err
	}
	p.Device, p.Device.Ready = *device, true
	return p, nil
}

func (p *Public) fill(t Token, key crypto.Signer) (err error) {
	if p.Key, err = x509.MarshalPKIXPublicKey(key.Public()); err != nil {
		return err
	}
	p.Attestation, err = t.Attestation()
	return err
}

// Sign signs the SHA-256 hash of a message with this key.
func (p *Public) Sign(message []byte) (signature []byte, err error) {
	hash := sha256.Sum256(message)
	_, err = use(p.Device.ID(), func(t Token) error {
		key, err := t.Key()
		if err != nil {
			return err
		}
		if public, err := x509.MarshalPKIXPublicKey(key.Public()); err != nil || string(public) != string(p.Key) {
			return errors.New("the hardware key was exchanged")
		}
		signature, err = key.Sign(rand.Reader, hash[:], crypto.SHA256)
		return err
	})
	return signature, err
}
