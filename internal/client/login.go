// Package client logs in to a server and manages the tunnel on this computer.
package client

import (
	"context"
	"crypto/mlkem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/majes-git/dualguard/internal/biometric"
	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/proto"
	"github.com/majes-git/dualguard/internal/relay"
	"github.com/majes-git/dualguard/internal/wg"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	connectTimeout = 12 * time.Second
	// The server answers over UDP in this time, or TLS gets its chance.
	udpTimeout      = 4 * time.Second
	fallbackTimeout = 15 * time.Second

	// ErrClock replaces proto.ErrWrongCode if the clock of the server and the
	// one of this computer differ by maxClockSkew or more.
	ErrClock     = "clock"
	maxClockSkew = 30 * time.Second
)

// ErrUnreachable means that the login tunnel did not come up.
var ErrUnreachable = errors.New("the server does not respond")

var errNoHandshake = fmt.Errorf("%w", ErrUnreachable)

// ServerError is an error that the server reported.
type ServerError struct {
	Code       string // see package proto, or ErrClock
	RetryAfter int    // seconds
	Forbidden  bool   // the administrator does not allow this second factor
}

func loginError(resp *proto.Response, now time.Time) *ServerError {
	e := &ServerError{Code: resp.Error, RetryAfter: resp.RetryAfter, Forbidden: resp.Forbidden}
	if e.Code == proto.ErrWrongCode && resp.Time != 0 && now.Sub(time.Unix(resp.Time, 0)).Abs() >= maxClockSkew {
		e.Code = ErrClock
	}
	return e
}

func (e *ServerError) Error() string {
	if e.Forbidden {
		return "the administrator does not allow this second factor for this profile"
	}
	switch e.Code {
	case proto.ErrWrongCode:
		return "the code is wrong"
	case ErrClock:
		return "the server refused the code, and its clock differs from the one of this computer: check the time on the server"
	case proto.ErrCodeReused:
		return "the code was already used, wait for the next one"
	case proto.ErrLocked:
		return fmt.Sprintf("too many wrong codes, try again in %v", time.Duration(e.RetryAfter)*time.Second)
	case proto.ErrNoPasskey:
		return "the server has no passkey for this profile, or does not support them"
	case proto.ErrNoBiometric:
		return "the server does not know the biometrics of this computer for this profile"
	case proto.ErrNoSecurityKey:
		return "the server does not know this security key for this profile"
	case proto.ErrNoTPM:
		return "the server did not accept the proof from the TPM of this computer"
	case proto.ErrNoCode:
		return "this profile needs a passkey instead of a code"
	case proto.ErrNoSession:
		return "the session has ended"
	case proto.ErrVersion:
		return "client and server versions do not match"
	}
	return "the server refused the request (" + e.Code + ")"
}

// Session is a session on the server together with its secrets.
type Session struct {
	proto.Session
	Server       netip.Addr // address of the server on the Internet
	PrivateKey   wgtypes.Key
	ServerKey    wgtypes.Key
	PresharedKey wgtypes.Key
	Expires      time.Time
	LocalNetwork bool // see conf.Profile
	Path         path // to the server
	ownMetric    bool // the profile replaces the one from the server
}

// customize applies the settings with which a user replaces those from the
// server.
func (s *Session) customize(p *conf.Profile) {
	if len(p.Routes) > 0 {
		s.Routes = p.Routes
	}
	if p.NoDNS || len(p.DNS) > 0 {
		s.DNS = p.DNS
	}
	if p.NoMetric || p.Metric != 0 {
		s.Metric, s.ownMetric = p.Metric, true
	}
	s.LocalNetwork = p.LocalNetwork
}

// Endpoint is the endpoint of the data tunnel with UDP.
func (s *Session) Endpoint() netip.AddrPort { return netip.AddrPortFrom(s.Server, s.Port) }

// AllowedIPs returns everything that goes through the tunnel.
func (s *Session) AllowedIPs() []netip.Prefix {
	routes := append([]netip.Prefix(nil), s.Routes...)
	for _, r := range routes {
		if r.Contains(s.Service) {
			return routes
		}
	}
	return append(routes, netip.PrefixFrom(s.Service, s.Service.BitLen()))
}

func resolve(ctx context.Context, endpoint string) (netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return netip.AddrPort{}, err
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if _, err := netip.ParseAddr(host); err != nil {
		stepsOf(ctx).info("DNS: %s has the address %s", host, strings.Join(texts(addrs), ", "))
	}
	best := addrs[0].Unmap()
	for _, a := range addrs {
		if a = a.Unmap(); a.Is4() { // works in more networks
			best = a
			break
		}
	}
	return netip.ParseAddrPort(net.JoinHostPort(best.String(), port))
}

// loginRequest sends one request through a new login tunnel. It uses TLS if the
// server does not answer over UDP. The request leaves only after a handshake,
// so a code is never sent twice.
func loginRequest(ctx context.Context, p *conf.Profile, req *proto.Request) (*proto.Response, *path, error) {
	timeout := connectTimeout
	if p.Fallback != "" {
		timeout += fallbackTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	way := &path{LoginKey: p.PrivateKey, LoginPSK: p.PresharedKey, ServerKey: p.ServerKey, FallbackURL: p.Fallback}
	var err error
	if way.LoginEndpoint, err = resolve(ctx, p.Endpoint); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	if p.Fallback == "" {
		stepsOf(ctx).info("contacting the server at %s", way.LoginEndpoint)
		resp, err := way.login(ctx, way.LoginEndpoint, req, connectTimeout)
		return resp, way, err
	}
	stepsOf(ctx).info("contacting the server at %s", way.LoginEndpoint)
	resp, err := way.login(ctx, way.LoginEndpoint, req, udpTimeout)
	if !errors.Is(err, errNoHandshake) {
		return resp, way, err
	}
	if resp, err = way.loginOverTLS(ctx, req); err == nil || !errors.Is(err, ErrUnreachable) {
		way.TLS = true
		return resp, way, err
	}
	stepsOf(ctx).warn("%v", err)
	resp, err = way.login(ctx, way.LoginEndpoint, req, connectTimeout) // maybe it was only slow
	return resp, way, err
}

func (w *path) loginOverTLS(ctx context.Context, req *proto.Request) (*proto.Response, error) {
	if err := w.resolveFallback(ctx); err != nil {
		return nil, fmt.Errorf("%w over TLS: %v", ErrUnreachable, err)
	}
	stepsOf(ctx).warn("no answer over UDP, trying TLS to %s", w.FallbackAddress)
	r, err := relay.Dial(ctx, w.FallbackURL, w.FallbackAddress, w.ServerKey, relay.Login, nil)
	if err != nil {
		return nil, fmt.Errorf("%w over TLS: %v", ErrUnreachable, err)
	}
	defer r.Close()
	return w.login(ctx, r.Endpoint(), req, connectTimeout)
}

// loginTunnel starts a handshake with the login port.
func (w *path) loginTunnel(endpoint netip.AddrPort, prepare func(*wg.Netstack) error) (*wg.Netstack, error) {
	tunnel, err := wg.NewNetstack(proto.LoginAddr(w.LoginKey.PublicKey()), proto.LoginMTU, w.LoginKey, 0)
	if err != nil {
		return nil, err
	}
	if prepare != nil {
		err = prepare(tunnel)
	}
	if err == nil {
		err = tunnel.SetPeer(&wg.Peer{
			PublicKey: w.ServerKey, PresharedKey: w.LoginPSK, Endpoint: endpoint, Keepalive: keepalive,
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(proto.LoginServerAddr, 128)},
		})
	}
	if err != nil {
		tunnel.Close()
		return nil, err
	}
	return tunnel, nil
}

func (w *path) login(ctx context.Context, endpoint netip.AddrPort, req *proto.Request, timeout time.Duration) (*proto.Response, error) {
	tunnel, err := w.loginTunnel(endpoint, nil)
	if err != nil {
		return nil, err
	}
	defer tunnel.Close()
	if !tunnel.WaitForHandshake(ctx, timeout) {
		return nil, errNoHandshake
	}
	stepsOf(ctx).info("key exchange with the login port of the server is complete")
	conn, err := tunnel.Dial(ctx, netip.AddrPortFrom(proto.LoginServerAddr, proto.Port))
	if err != nil {
		return nil, ErrUnreachable
	}
	resp, err := proto.Do(conn, req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	if resp.Error != "" {
		return nil, loginError(resp, time.Now())
	}
	return resp, nil
}

// Credential is the second factor: a TOTP code, the proof from the browser that
// a passkey was verified, or a signature after the computer has checked the user.
type Credential struct {
	Code      string
	Proof     []byte
	Biometric *BiometricLogin
	Signature []byte // of Biometric
	KeyID     []byte // of the security key that has signed, if it was one
	AuthData  []byte // what this key has signed besides
}

// report logs the kind of the second factor.
func (c Credential) report(s steps, system string) {
	switch {
	case c.Biometric != nil && len(c.KeyID) > 0:
		s.info("login with a security key")
	case c.Biometric != nil && system == "darwin":
		s.info("login with Touch ID")
	case c.Biometric != nil && system == "windows":
		s.info("login with Windows Hello")
	case c.Biometric != nil:
		s.info("login with the biometrics of this computer")
	case len(c.Proof) > 0:
		s.info("login with a passkey")
	case c.Code != "":
		s.info("login with a code from the authenticator app (TOTP)")
	}
}

// loginKeys are the keys of a new session.
type loginKeys struct {
	private wgtypes.Key
	dk      *mlkem.DecapsulationKey1024
}

func newLoginKeys() (*loginKeys, error) {
	private, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.GenerateKey1024()
	return &loginKeys{private, dk}, err
}

// BiometricLogin waits for a signature. That covers the keys of the session, so
// they exist already.
type BiometricLogin struct {
	Message     []byte   // to be signed
	Credentials [][]byte // the security keys that can do that
	key         []byte
	challenge   []byte
	keys        *loginKeys
}

// StartBiometricLogin asks the server whether it knows a key of this computer.
// Without one, it asks for the security keys of the user.
func StartBiometricLogin(ctx context.Context, p *conf.Profile, key []byte) (*BiometricLogin, error) {
	req, unknown := &proto.Request{Type: proto.TypeBiometric, BiometricKey: key}, proto.ErrNoBiometric
	if len(key) == 0 {
		req.KeyKind, unknown = biometric.SecurityKey, proto.ErrNoSecurityKey
	}
	resp, _, err := loginRequest(ctx, p, req)
	if err != nil {
		var refused *ServerError
		if errors.As(err, &refused) && (refused.Code == proto.ErrBadRequest || refused.Code == proto.ErrNoBiometric) { // older server
			refused.Code = unknown
		}
		return nil, err
	}
	if len(resp.Challenge) == 0 || len(key) == 0 && len(resp.Credentials) == 0 {
		return nil, errors.New("invalid response from the server")
	}
	keys, err := newLoginKeys()
	if err != nil {
		return nil, err
	}
	return &BiometricLogin{
		key: key, challenge: resp.Challenge, keys: keys, Credentials: resp.Credentials,
		Message: proto.BiometricMessage(resp.Challenge, p.ServerKey, p.PrivateKey.PublicKey(), keys.private.PublicKey(), keys.dk.EncapsulationKey().Bytes()),
	}, nil
}

// Login sends the second factor and returns the new session.
func Login(ctx context.Context, p *conf.Profile, credential Credential) (*Session, error) {
	req := &proto.Request{Type: proto.TypeLogin, Code: credential.Code, Proof: credential.Proof}
	var keys *loginKeys
	var err error
	if b := credential.Biometric; b != nil {
		keys, req.BiometricKey, req.Challenge, req.Signature = b.keys, b.key, b.challenge, credential.Signature
		req.Credential, req.AuthData = credential.KeyID, credential.AuthData
	} else if keys, err = newLoginKeys(); err != nil {
		return nil, err
	}
	public := keys.private.PublicKey()
	req.PublicKey, req.EncapsulationKey = public[:], keys.dk.EncapsulationKey().Bytes()
	resp, way, err := loginRequest(ctx, p, req)
	if err != nil {
		return nil, err
	}
	if resp.Session == nil || !resp.Session.Valid() {
		return nil, errors.New("invalid response from the server")
	}
	s := &Session{
		Session: *resp.Session, Server: way.LoginEndpoint.Addr(), PrivateKey: keys.private, Path: *way,
		Expires: time.Now().Add(time.Duration(resp.Session.Lifetime) * time.Second),
	}
	s.customize(p)
	s.Path.Endpoint = s.Endpoint()
	s.Path.update(ctx, p, s.Fallback)
	if s.ServerKey, err = proto.Key(s.PublicKey); err != nil {
		return nil, err
	}
	s.PresharedKey, err = s.derive(keys.dk, resp.Ciphertext)
	return s, err
}

func (s *Session) derive(dk *mlkem.DecapsulationKey1024, ciphertext []byte) (psk wgtypes.Key, err error) {
	secret, err := dk.Decapsulate(ciphertext)
	if err != nil {
		return psk, err
	}
	return proto.PresharedKey(secret, s.PrivateKey.PublicKey(), s.ServerKey, dk.EncapsulationKey().Bytes(), ciphertext, s.Token)
}

// request sends a request through the data tunnel.
func (s *Session) request(ctx context.Context, req *proto.Request) (*proto.Response, error) {
	req.Token = s.Token
	d := net.Dialer{Timeout: proto.Timeout}
	conn, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(s.Service, proto.Port).String())
	if err != nil {
		return nil, err
	}
	resp, err := proto.Do(conn, req)
	if err == nil && resp.Error != "" {
		err = loginError(resp, time.Now())
	}
	return resp, err
}

// Renew agrees on a new pre-shared key. Set PresharedKey to it once it is in use.
func (s *Session) Renew(ctx context.Context) (wgtypes.Key, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return wgtypes.Key{}, err
	}
	resp, err := s.request(ctx, &proto.Request{
		Type: proto.TypeRenew, EncapsulationKey: dk.EncapsulationKey().Bytes(), KeyHash: proto.KeyHash(s.PresharedKey),
	})
	if err != nil {
		return wgtypes.Key{}, err
	}
	return s.derive(dk, resp.Ciphertext)
}

// Register returns the address of a page that adds a passkey.
func (s *Session) Register(ctx context.Context, code string) (string, error) {
	if !s.Session.Register {
		return "", errors.New("the server does not let this profile add a passkey, ask your administrator for a link")
	}
	resp, err := s.request(ctx, &proto.Request{Type: proto.TypeRegister, Code: code})
	if err != nil {
		return "", err
	}
	return checkPage(resp.URL)
}

// SecurityKeys returns the credentials of those that the user already has.
func (s *Session) SecurityKeys(ctx context.Context) ([][]byte, error) {
	if !slices.Contains(s.Biometrics, biometric.SecurityKey) {
		return nil, errNoSecurityKeys
	}
	resp, err := s.request(ctx, &proto.Request{Type: proto.TypeSecurityKeys})
	if err != nil {
		return nil, err
	}
	return resp.Credentials, nil
}

var errNoSecurityKeys = errors.New("the server does not let this profile log in with a security key")

// RegisterBiometric adds a key of this computer or a security key for later logins.
func (s *Session) RegisterBiometric(ctx context.Context, req *proto.Request) error {
	if !slices.Contains(s.Biometrics, req.KeyKind) {
		if req.KeyKind == biometric.SecurityKey {
			return errNoSecurityKeys
		}
		return errors.New("the server does not let this profile log in with the biometrics of this computer")
	}
	req.Type = proto.TypeRegisterBiometric
	_, err := s.request(ctx, req)
	return err
}

// Reset waits for the signature that confirms the removal of the keys.
type Reset struct {
	Message     []byte   // to be signed
	Credentials [][]byte // the security keys that can do that
	key         []byte
	challenge   []byte
}

var errNoReset = errors.New("the server does not let this profile reset its second factor, ask your administrator")

// errOldServer appears if one of two servers is older than the one of the login.
var errOldServer = errors.New("the server that answers now is too old to reset the second factor, all servers need the same version")

// requestReset sends a request that older servers answer with ErrBadRequest.
func (s *Session) requestReset(ctx context.Context, req *proto.Request) (*proto.Response, error) {
	resp, err := s.request(ctx, req)
	var refused *ServerError
	if errors.As(err, &refused) && refused.Code == proto.ErrBadRequest {
		return nil, errOldServer
	}
	return resp, err
}

// StartReset prepares the confirmation with a key of this computer, or without one
// with a security key.
func (s *Session) StartReset(ctx context.Context, key []byte) (*Reset, error) {
	if !s.Session.Reset {
		return nil, errNoReset
	}
	req := &proto.Request{Type: proto.TypeBiometric, BiometricKey: key}
	if len(key) == 0 {
		req.KeyKind = biometric.SecurityKey
	}
	resp, err := s.requestReset(ctx, req)
	if err != nil {
		return nil, err
	}
	if len(resp.Challenge) == 0 || len(key) == 0 && len(resp.Credentials) == 0 {
		return nil, errors.New("invalid response from the server")
	}
	return &Reset{
		key: key, challenge: resp.Challenge, Credentials: resp.Credentials,
		Message: proto.ResetMessage(resp.Challenge, s.Path.ServerKey, s.Path.LoginKey.PublicKey(), s.Token),
	}, nil
}

// ResetWithCode removes all biometric keys and security keys of the user.
func (s *Session) ResetWithCode(ctx context.Context, code string) error {
	return s.reset(ctx, &proto.Request{Code: code})
}

// ResetWithSignature does the same. A security key also has an ID and its own data.
func (s *Session) ResetWithSignature(ctx context.Context, r *Reset, signature, keyID, authData []byte) error {
	return s.reset(ctx, &proto.Request{
		BiometricKey: r.key, Challenge: r.challenge, Signature: signature, Credential: keyID, AuthData: authData,
	})
}

func (s *Session) reset(ctx context.Context, req *proto.Request) error {
	if !s.Session.Reset {
		return errNoReset
	}
	req.Type = proto.TypeReset
	_, err := s.requestReset(ctx, req)
	return err
}

// Logout ends the session on the server.
func (s *Session) Logout(ctx context.Context) error {
	_, err := s.request(ctx, &proto.Request{Type: proto.TypeLogout})
	return err
}
