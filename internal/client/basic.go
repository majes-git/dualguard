package client

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"

	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/proto"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// FetchSettings returns what a profile without a second factor needs for its tunnel.
// The server has admitted this device already, so nothing ends and nothing is renewed.
func FetchSettings(ctx context.Context, p *conf.Profile) (*Session, error) {
	resp, way, err := loginRequest(ctx, p, &proto.Request{Type: proto.TypeSettings})
	if err != nil {
		return nil, err
	}
	if resp.Session == nil || !resp.Session.ValidSettings() {
		return nil, errInvalid
	}
	s, err := newSession(ctx, p, resp.Session, way, p.PrivateKey)
	if err != nil {
		return nil, err
	}
	s.PresharedKey = p.PresharedKey
	s.stored = &storedSettings{Settings: *resp.Session, Server: way.LoginEndpoint.Addr()}
	return s, nil
}

// storedSettings let a device connect while the login port does not answer.
type storedSettings struct {
	Settings proto.Session `json:"settings"` // as the server has sent them
	Server   netip.Addr    `json:"server"`   // the address that worked
}

func (s *storedSettings) text() string {
	b, err := json.Marshal(s)
	if err != nil {
		return ""
	}
	return string(b)
}

// same ignores the address, because a tunnel looks it up again anyway.
func (s *storedSettings) same(other *storedSettings) bool {
	a, err := json.Marshal(s.Settings)
	b, err2 := json.Marshal(other.Settings)
	return err == nil && err2 == nil && bytes.Equal(a, b)
}

func parseSettings(text string) *storedSettings {
	s := &storedSettings{}
	if json.Unmarshal([]byte(text), s) != nil || !s.Settings.ValidSettings() {
		return nil
	}
	return s
}

// useSettings is FetchSettings without asking the server.
func useSettings(ctx context.Context, p *conf.Profile, stored *storedSettings) (*Session, error) {
	lookup, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	servers, err := resolve(lookup, p.Endpoint)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	way := &path{
		LoginKey: p.PrivateKey, LoginPSK: p.PresharedKey, ServerKey: p.ServerKey, FallbackURL: p.Fallback,
		LoginEndpoint: sameFamily(servers, stored.Server),
	}
	s, err := newSession(ctx, p, &stored.Settings, way, p.PrivateKey)
	if err != nil {
		return nil, err
	}
	s.PresharedKey, s.stored = p.PresharedKey, stored
	return s, nil
}

// Import exchanges a one-time code for a profile. The keys are made here, and the
// private one never leaves this computer.
func Import(ctx context.Context, code *conf.Import) (*conf.Profile, error) {
	private, preshared, err := proto.ImportKeys(code.Code)
	if err != nil {
		return nil, err
	}
	p := &conf.Profile{Name: code.Name, ServerKey: code.ServerKey, Endpoint: code.Endpoint, Fallback: code.Fallback}
	if p.PrivateKey, err = wgtypes.GeneratePrivateKey(); err != nil {
		return nil, err
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}
	public, encapsulationKey := p.PrivateKey.PublicKey(), dk.EncapsulationKey().Bytes()
	req := &proto.Request{Type: proto.TypeImport, PublicKey: public[:], EncapsulationKey: encapsulationKey}
	once := *p
	once.PrivateKey, once.PresharedKey = private, preshared
	resp, _, err := loginRequest(ctx, &once, req)
	if errors.Is(err, errUnknownName) {
		return nil, err // says nothing about the code
	}
	if errors.Is(err, ErrUnreachable) && ctx.Err() == nil {
		// The code may be used up, but the server repeats its answer.
		resp, _, err = loginRequest(ctx, &once, req)
	}
	if errors.Is(err, ErrUnreachable) {
		return nil, fmt.Errorf("%w, or the one-time code is not valid anymore", err)
	}
	if err != nil {
		return nil, err
	}
	secret, err := dk.Decapsulate(resp.Ciphertext)
	if err != nil {
		return nil, errInvalid
	}
	p.Basic = resp.Basic
	p.PresharedKey, err = proto.ImportedKey(secret, public, p.ServerKey, private.PublicKey(), encapsulationKey, resp.Ciphertext)
	return p, err
}

// importCode stores the profile for a one-time code. An existing profile with the name
// stays, because the code would be lost for nothing.
func (m *Manager) importCode(code *conf.Import, name string) (string, error) {
	if name != "" {
		code.Name = name
	}
	first := code.Name
	for i := 2; m.exists(code.Name) && name == ""; i++ {
		code.Name = conf.NumberedName(first, i)
	}
	if _, err := m.path(code.Name); err != nil {
		return "", err
	}
	if m.exists(code.Name) {
		return "", fmt.Errorf("a profile named %q already exists", code.Name)
	}
	p, err := Import(withSteps(context.Background(), m.steps(code.Name)), code)
	if err != nil {
		return "", err
	}
	return p.Name, m.add(p)
}
