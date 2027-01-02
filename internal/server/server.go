// Package server is the VPN server: it lets users log in and gives them a
// WireGuard session.
package server

import (
	"bytes"
	"cmp"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/majes-git/dualguard/internal/biometric"
	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/passkey"
	"github.com/majes-git/dualguard/internal/proto"
	"github.com/majes-git/dualguard/internal/relay"
	"github.com/majes-git/dualguard/internal/totp"
	"github.com/majes-git/dualguard/internal/wg"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const maxConnections = 64

var (
	ErrNoWebURL     = errors.New("passkeys need WebURL in the configuration and a restart of the server")
	ErrNotConnected = errors.New("not connected")
	ErrForbidden    = errors.New("this second factor is forbidden for the user")
	ErrDevice       = errors.New("this is a device without a login and a second factor. It stays admitted until you disable or remove it")
	ErrNotImported  = errors.New("the profile is not imported yet, and that replaces the keys of the user")
)

type user struct {
	*conf.User
	verifier *totp.Verifier
	session  *session  // of a device it exists all the time
	busy     bool      // a request is in progress
	imported *imported // only these keys of a one-time code are left, or nil
}

type session struct {
	token        []byte
	publicKey    wgtypes.Key
	presharedKey wgtypes.Key
	previousKey  wgtypes.Key    // what the client has if the answer to its renewal was lost, or zero
	usePrevious  bool           // the device has previousKey at the moment
	traffic      uint64         // at the last call of tryKeys
	outdated     time.Time      // last handshake here before the client was with the other server
	endpoint     netip.AddrPort // of the client, may be outdated
	started      time.Time
	expires      time.Time
	updated      time.Time

	received, sent uint64    // at the last sign of the client, only in a pair
	handshake      time.Time // the last one at that time
	silent         time.Time // since when it does not answer, or zero

	watcher *watcher // the client waits for the end of the session, or nil
}

type Server struct {
	Relay *relay.Server // may be nil; only used to show where clients are

	mu                    sync.Mutex
	conf                  *conf.Server
	users                 map[wgtypes.Key]*user // without the disabled ones
	disabled              []*conf.User
	forbid                []string // second factors for all users without an exception
	dev                   wg.Device
	login                 *wg.Netstack
	file                  string // for the sessions, may be empty
	closing               bool
	leaving               int              // peers that still get to know the end of their session
	answered              time.Time        // last answer to a client
	checked               time.Time        // last look at the endpoints
	keysTried             time.Time        // last call of tryKeys
	privateKey, publicKey wgtypes.Key      // of dev
	passkeys              *passkey.Service // may be nil
	biometrics            *biometric.Service
	ended                 map[wgtypes.Key]time.Time // users whose last session has ended
	peerStats             map[wgtypes.Key]PeerStats // of the other server of a pair
	peerSeen              time.Time
	onChange              func()                                          // may be nil
	onImport              func(code, client, preshared wgtypes.Key) error // may be nil
	imported              map[wgtypes.Key]*imported                       // by the public key of the code
	slots                 chan struct{}
	closed                chan struct{}
}

// New starts serving on an interface that has its addresses but no
// WireGuard configuration yet. Without passkeys, users need TOTP codes. The
// sessions continue after a restart if there is a file for them.
func New(c *conf.Server, dev wg.Device, passkeys *passkey.Service, biometrics *biometric.Service, sessions string) (*Server, error) {
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	state := loadState(sessions, c)
	if state != nil {
		key = state.PrivateKey
	} else if c.TunnelKey != (wgtypes.Key{}) {
		key = c.TunnelKey
	}
	if err := dev.Configure(key, c.Port, 0); err != nil {
		return nil, err
	}
	login, err := wg.NewNetstack([]netip.Addr{proto.LoginServerAddr}, proto.LoginMTU, c.PrivateKey, c.LoginPort)
	if err != nil {
		return nil, fmt.Errorf("login port: %w", err)
	}
	biometrics.RequireTPM.Store(c.RequireTPM)
	biometrics.RequireYubiKey.Store(c.RequireYubiKey)
	s := &Server{
		passkeys: passkeys, biometrics: biometrics, conf: c, dev: dev, login: login, file: sessions,
		privateKey: key, publicKey: key.PublicKey(),
		users: map[wgtypes.Key]*user{}, slots: make(chan struct{}, maxConnections),
		closed: make(chan struct{}), ended: map[wgtypes.Key]time.Time{}, keysTried: time.Now(),
		imported: map[wgtypes.Key]*imported{},
	}
	l, err := login.Listen(proto.Port)
	if err == nil {
		err = s.setUsers(c)
	}
	if err != nil {
		login.Close()
		return nil, err
	}
	if state != nil {
		s.resume(state, time.Now())
	}
	go s.serve(l, s.userByLoginAddr, true)
	return s, nil
}

// ServeTunnel answers the requests of connected users. The
// listener must be bound to an address of the data interface.
func (s *Server) ServeTunnel(l net.Listener) { s.serve(l, s.userByAddr, false) }

// Close stops the server, but the sessions continue in the next one.
func (s *Server) Close() {
	s.drain()
	close(s.closed)
	s.login.Close()
}

// Expire ends the sessions that have reached their lifetime. Call it often.
func (s *Server) Expire(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		if u.session != nil && !u.Device() && !now.Before(u.session.expires) {
			s.endSession(u, expired)
		}
	}
	if s.onChange != nil {
		s.letGo(now)
	}
	if now.Sub(s.keysTried) >= tryKeyTime {
		s.keysTried = now
		s.tryKeys(now)
	}
	if now.Sub(s.checked) >= endpointInterval {
		s.checked = now
		if s.updateEndpoints() {
			s.save()
		}
	}
}

func (s *Server) endSession(u *user, reason string) {
	if u.session == nil {
		return
	}
	s.dismiss(u, reason)
	if !u.Device() {
		s.ended[u.PublicKey] = s.after(u.session.updated)
	}
	u.session = nil
	s.save()
	s.change()
	log.Printf("%s: session ended (%s)", u.Name, reason)
}

// Reload applies a new list of users. Sessions of unchanged users continue.
func (s *Server) Reload(c *conf.Server) error {
	if err := s.setTunnelKey(c.TunnelKey); err != nil {
		return err
	}
	s.biometrics.RequireTPM.Store(c.RequireTPM)
	s.biometrics.RequireYubiKey.Store(c.RequireYubiKey)
	return s.setUsers(c)
}

// setTunnelKey changes the key of the data tunnel. The first WireGuard device
// keeps the one that is in use, so this only ends sessions if somebody replaces
// the key in the configuration.
func (s *Server) setTunnelKey(key wgtypes.Key) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if key == (wgtypes.Key{}) || key == s.privateKey {
		return nil
	}
	for _, u := range s.users {
		s.endSession(u, newTunnelKey)
	}
	if err := s.dev.Configure(key, s.conf.Port, 0); err != nil {
		return err
	}
	s.privateKey, s.publicKey = key, key.PublicKey()
	return nil
}

func (s *Server) setUsers(c *conf.Server) error {
	users := c.Users
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Equal(s.forbid, c.Forbid) {
		log.Printf("forbidden second factors: %s", cmp.Or(strings.Join(c.Forbid, ", "), "none"))
	}
	s.forbid = c.Forbid
	for _, name := range c.LockedOut() {
		log.Printf("%s: cannot log in, because passkeys are forbidden and there is no TOTP", name)
	}
	next := map[wgtypes.Key]*user{}
	var disabled []*conf.User
	for _, cu := range users {
		if cu.Disabled { // like a removed user, but the passkeys and biometric keys stay
			disabled = append(disabled, cu)
			continue
		}
		u := &user{User: cu, verifier: totp.NewVerifier(cu.TOTP)}
		if old := s.users[cu.PublicKey]; old != nil && old.same(cu) {
			u = old
			u.User = cu // what is forbidden may differ
		} else if old != nil {
			s.endSession(old, userChanged)
		}
		next[cu.PublicKey] = u
	}
	people := slices.DeleteFunc(slices.Clone(users), func(u *conf.User) bool { return u.Device() || !u.ImportUntil.IsZero() })
	if err := s.biometrics.SetUsers(people); err != nil {
		return fmt.Errorf("biometrics: %w", err)
	}
	if s.passkeys != nil {
		if err := s.passkeys.SetUsers(people); err != nil {
			return fmt.Errorf("passkeys: %w", err)
		}
		for _, u := range people {
			if u.Forbids(conf.Passkey, s.forbid) { // links that are already open
				s.passkeys.Cancel(u.PublicKey)
			}
		}
	}
	for key, old := range s.users {
		if next[key] == nil {
			reason := userRemoved
			if slices.ContainsFunc(disabled, func(u *conf.User) bool { return u.PublicKey == key }) {
				reason = userDisabled
			}
			s.endSession(old, reason)
			if s.imported[key] != nil { // the answer is on its way
				continue
			}
			if err := s.login.RemovePeer(key); err != nil {
				return err
			}
		}
	}
	s.users, s.disabled = next, disabled
	for key, u := range next {
		if u.Device() && u.ImportUntil.IsZero() {
			if err := s.admit(u); err != nil {
				return err
			}
		}
		if u.WireGuard { // can never log in
			if err := s.login.RemovePeer(key); err != nil { // of an earlier kind of user
				return err
			}
			continue
		}
		addr := proto.LoginAddr(key)
		if err := s.login.SetPeer(&wg.Peer{
			PublicKey: key, PresharedKey: u.PresharedKey,
			AllowedIPs: []netip.Prefix{netip.PrefixFrom(addr, addr.BitLen())},
		}); err != nil {
			return err
		}
	}
	return nil
}

// admit lets a device into the data tunnel. The caller holds the lock.
func (s *Server) admit(u *user) error {
	if u.session != nil {
		return nil
	}
	device := &session{publicKey: u.PublicKey, presharedKey: u.PresharedKey}
	if err := s.dev.SetPeer(device.peer(u, 0)); err != nil {
		return fmt.Errorf("%s: %w", u.Name, err)
	}
	u.session = device
	return nil
}

func (u *user) same(c *conf.User) bool {
	if u.Mode() != c.Mode() || !u.ImportUntil.Equal(c.ImportUntil) || u.Name != c.Name || u.PresharedKey != c.PresharedKey || string(u.TOTP) != string(c.TOTP) || len(u.Addresses) != len(c.Addresses) {
		return false
	}
	for i := range u.Addresses {
		if u.Addresses[i] != c.Addresses[i] {
			return false
		}
	}
	return true
}

func (s *Server) userByLoginAddr(a netip.Addr) *user {
	for key, u := range s.users {
		if !u.WireGuard && proto.LoginAddr(key) == a {
			return u
		}
	}
	for key, done := range s.imported {
		if proto.LoginAddr(key) == a {
			return &user{User: &conf.User{PublicKey: key}, imported: done}
		}
	}
	return nil
}

func (s *Server) userByAddr(a netip.Addr) *user {
	for _, u := range s.users {
		if u.Device() { // asks only through the login tunnel
			continue
		}
		for _, p := range u.Addresses {
			if p.Addr() == a {
				return u
			}
		}
	}
	return nil
}

func (s *Server) serve(l net.Listener, lookup func(netip.Addr) *user, loginTunnel bool) {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-s.closed: // the network stack of the login tunnel has its own error
				return
			case <-time.After(time.Second):
			}
			log.Printf("accept: %v", err)
			continue
		}
		select {
		case s.slots <- struct{}{}:
			go func() {
				defer func() { <-s.slots }()
				s.handle(c, lookup, loginTunnel)
			}()
		default:
			c.Close()
		}
	}
}

// handle serves one request. WireGuard has authenticated the source address
// of the connection in both tunnels.
func (s *Server) handle(c net.Conn, lookup func(netip.Addr) *user, loginTunnel bool) {
	keep := false
	defer func() {
		if !keep {
			c.Close()
		}
	}()
	c.SetDeadline(time.Now().Add(proto.Timeout))
	remote, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return
	}
	s.mu.Lock()
	u := lookup(remote.Addr().Unmap())
	if u == nil || u.busy || s.closing {
		s.mu.Unlock()
		return
	}
	u.busy = true
	s.mu.Unlock()

	var req proto.Request
	var resp *proto.Response
	if err = proto.ReadMessage(c, &req); err == nil && req.Type == proto.TypeWatch && !loginTunnel {
		resp, keep = s.watch(u, &req, c)
	} else if err == nil && loginTunnel && (req.Type == proto.TypeImport || u.imported != nil) {
		resp = s.importProfile(u, &req, time.Now())
	} else if err == nil {
		resp = s.answer(u, &req, loginTunnel)
	}
	// Before the answer, because the client may send its next request right after it.
	s.mu.Lock()
	u.busy, s.answered = false, time.Now()
	s.mu.Unlock()
	if resp != nil {
		proto.WriteMessage(c, resp)
	}
}

func (s *Server) answer(u *user, req *proto.Request, loginTunnel bool) *proto.Response {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.users[u.PublicKey] != u { // removed or changed in the meantime
		return &proto.Response{Error: proto.ErrNoSession}
	}
	if req.Version != proto.Version {
		return &proto.Response{Error: proto.ErrVersion}
	}
	switch {
	case u.Basic && req.Type == proto.TypeSettings && u.ImportUntil.IsZero():
		return &proto.Response{Session: s.settings(u)}
	case u.Basic || !u.ImportUntil.IsZero():
		return &proto.Response{Error: proto.ErrBadRequest}
	case req.Type == proto.TypeLogin && loginTunnel:
		return s.logIn(u, req, time.Now())
	case req.Type == proto.TypePasskey && loginTunnel:
		if refused := s.refuse(u, conf.Passkey, "login"); refused != nil {
			return refused
		}
		if s.passkeys == nil {
			return &proto.Response{Error: proto.ErrNoPasskey}
		}
		url, err := s.passkeys.StartLogin(u.User, req.Callback)
		if errors.Is(err, passkey.ErrNone) {
			return &proto.Response{Error: proto.ErrNoPasskey}
		} else if err != nil {
			return &proto.Response{Error: proto.ErrBadRequest}
		}
		return &proto.Response{URL: url}
	case req.Type == proto.TypeBiometric && !loginTunnel && !u.owns(req.Token):
		return &proto.Response{Error: proto.ErrNoSession}
	case req.Type == proto.TypeBiometric && req.KeyKind == biometric.SecurityKey:
		if refused := s.refuse(u, conf.SecurityKey, "challenge"); refused != nil {
			return refused
		}
		challenge, credentials, err := s.biometrics.ChallengeSecurityKey(u.PublicKey, time.Now())
		if err != nil {
			return &proto.Response{Error: proto.ErrNoSecurityKey}
		}
		return &proto.Response{Challenge: challenge, Credentials: credentials}
	case req.Type == proto.TypeSecurityKeys && !loginTunnel:
		if !u.owns(req.Token) {
			return &proto.Response{Error: proto.ErrNoSession}
		}
		if refused := s.refuse(u, conf.SecurityKey, "new security key"); refused != nil {
			return refused
		}
		return &proto.Response{Credentials: s.biometrics.Credentials(u.PublicKey)}
	case req.Type == proto.TypeBiometric:
		if refused := s.refuse(u, s.biometrics.Kind(u.PublicKey, req.BiometricKey), "challenge"); refused != nil {
			return refused
		}
		challenge, err := s.biometrics.Challenge(u.PublicKey, req.BiometricKey, time.Now())
		if err != nil {
			return &proto.Response{Error: proto.ErrNoBiometric}
		}
		return &proto.Response{Challenge: challenge}
	case req.Type == proto.TypeRegisterBiometric && !loginTunnel:
		return s.registerBiometric(u, req, time.Now())
	case req.Type == proto.TypeReset && !loginTunnel:
		return s.reset(u, req, time.Now())
	case req.Type == proto.TypeRegister && !loginTunnel:
		return s.register(u, req, time.Now())
	case req.Type == proto.TypeRenew && !loginTunnel:
		if !u.owns(req.Token) {
			return &proto.Response{Error: proto.ErrNoSession}
		}
		psk, ciphertext, err := s.encapsulate(req.EncapsulationKey, u.session.publicKey, u.session.token)
		if err != nil {
			return &proto.Response{Error: proto.ErrBadRequest}
		}
		if err := s.dev.SetPresharedKey(u.session.publicKey, psk); err != nil {
			log.Printf("%s: renewing key: %v", u.Name, err)
			return &proto.Response{Error: proto.ErrServerFault}
		}
		n := u.session
		if n.previousKey == (wgtypes.Key{}) || !bytes.Equal(req.KeyHash, proto.KeyHash(n.previousKey)) {
			n.previousKey = n.presharedKey
		}
		n.presharedKey, n.usePrevious, n.updated = psk, false, s.after(n.updated)
		s.save()
		s.change()
		return &proto.Response{Ciphertext: ciphertext}
	case req.Type == proto.TypeCheck && loginTunnel:
		if !u.owns(req.Token) {
			return &proto.Response{Error: proto.ErrNoSession}
		}
		return &proto.Response{}
	case req.Type == proto.TypeLogout:
		if u.owns(req.Token) {
			// let the response leave through the tunnel first
			ended := u.session
			time.AfterFunc(500*time.Millisecond, func() {
				s.mu.Lock()
				defer s.mu.Unlock()
				if u.session == ended {
					s.endSession(u, loggedOut)
				}
			})
		}
		return &proto.Response{}
	}
	return &proto.Response{Error: proto.ErrBadRequest}
}

func (u *user) owns(token []byte) bool {
	return u.session != nil && time.Now().Before(u.session.expires) &&
		subtle.ConstantTimeCompare(u.session.token, token) == 1
}

// refuse returns nil if the user may use a second factor. The caller holds the
// lock.
func (s *Server) refuse(u *user, factor, purpose string) *proto.Response {
	if !u.Forbids(factor, s.forbid) {
		return nil
	}
	log.Printf("%s: %s refused: %s is forbidden", u.Name, purpose, factor)
	code := proto.ErrNoBiometric
	switch factor {
	case conf.Passkey:
		code = proto.ErrNoPasskey
	case conf.SecurityKey:
		code = proto.ErrNoSecurityKey
	}
	return &proto.Response{Error: code, Forbidden: true}
}

// checkCode uses up a TOTP code. It returns nil if the code is right.
func (u *user) checkCode(code string, now time.Time, purpose string) *proto.Response {
	if u.TOTP == nil {
		return &proto.Response{Error: proto.ErrNoCode}
	}
	err := u.verifier.Verify(code, now)
	if err == nil {
		return nil
	}
	log.Printf("%s: %s refused: %v", u.Name, purpose, err)
	var locked *totp.LockedError
	switch {
	case errors.As(err, &locked):
		return &proto.Response{Error: proto.ErrLocked, RetryAfter: int(locked.RetryAfter.Seconds()) + 1}
	case errors.Is(err, totp.ErrReused):
		return &proto.Response{Error: proto.ErrCodeReused}
	}
	if offset, found := u.verifier.FindOffset(code, now); found {
		log.Printf("%s: the code is right for a clock that differs by %v, check the time of this server and of the authenticator", u.Name, offset)
	}
	return &proto.Response{Error: proto.ErrWrongCode, Time: now.Unix()}
}

// register lets a connected user add a passkey. A new code makes sure that it
// is the user and not somebody else at an unlocked computer.
func (s *Server) register(u *user, req *proto.Request, now time.Time) *proto.Response {
	if !u.owns(req.Token) {
		return &proto.Response{Error: proto.ErrNoSession}
	}
	if s.passkeys == nil {
		return &proto.Response{Error: proto.ErrNoPasskey}
	}
	if refused := s.refuse(u, conf.Passkey, "new passkey"); refused != nil {
		return refused
	}
	if refused := u.checkCode(req.Code, now, "new passkey"); refused != nil {
		return refused
	}
	log.Printf("%s: may add a passkey", u.Name)
	return &proto.Response{URL: s.passkeys.Register(u.User, passkey.RegistrationTimeout)}
}

// registerBiometric does the same for a key that this computer uses
// without a browser.
func (s *Server) registerBiometric(u *user, req *proto.Request, now time.Time) *proto.Response {
	if !u.owns(req.Token) {
		return &proto.Response{Error: proto.ErrNoSession}
	}
	// Before it uses up the code.
	if refused := s.refuse(u, req.KeyKind, "new biometric key"); refused != nil {
		return refused
	}
	key, err := s.biometrics.Check(req.KeyKind, req.BiometricKey, req.Credential, &biometric.Attestation{Statement: req.Attestation, Chain: req.AttestationChain}, now)
	if errors.Is(err, biometric.ErrNoTPM) {
		log.Printf("%s: new biometric key refused: %v", u.Name, err)
		return &proto.Response{Error: proto.ErrNoTPM}
	} else if errors.Is(err, biometric.ErrNoYubiKey) {
		log.Printf("%s: new hardware key refused: %v", u.Name, err)
		return &proto.Response{Error: proto.ErrNoYubiKey}
	} else if err != nil {
		return &proto.Response{Error: proto.ErrBadRequest}
	}
	if refused := u.checkCode(req.Code, now, "new biometric key"); refused != nil {
		return refused
	}
	added, err := s.biometrics.Add(u.PublicKey, key, req.Device)
	if err != nil {
		log.Printf("%s: new biometric key: %v", u.Name, err)
		return &proto.Response{Error: proto.ErrServerFault}
	}
	log.Printf("%s: added the %s key %s of %q", u.Name, added.Kind, added.ID, added.Name)
	return &proto.Response{}
}

// reset removes the biometric keys and the security keys of a connected user. One of
// them or a new code confirms it. Without TOTP the user could not log in anymore,
// or not set up new ones.
func (s *Server) reset(u *user, req *proto.Request, now time.Time) *proto.Response {
	if !u.owns(req.Token) {
		return &proto.Response{Error: proto.ErrNoSession}
	}
	if u.TOTP == nil {
		return &proto.Response{Error: proto.ErrNoCode}
	}
	var refused *proto.Response
	if len(req.Signature) > 0 {
		message := proto.ResetMessage(req.Challenge, s.conf.PrivateKey.PublicKey(), u.PublicKey, req.Token)
		refused = s.checkSignature(u, req, message, now, "reset of the second factor")
	} else {
		refused = u.checkCode(req.Code, now, "reset of the second factor")
	}
	if refused != nil {
		return refused
	}
	// The administrator may have removed the keys since the login.
	if err := s.biometrics.Remove(u.PublicKey, ""); err != nil && !errors.Is(err, biometric.ErrNone) {
		log.Printf("%s: reset of the second factor: %v", u.Name, err)
		return &proto.Response{Error: proto.ErrServerFault}
	}
	log.Printf("%s: removed all own biometric keys and security keys", u.Name)
	return &proto.Response{}
}

// checkSignature returns nil if a key of the user has signed the message and its
// kind is allowed.
func (s *Server) checkSignature(u *user, req *proto.Request, message []byte, now time.Time, purpose string) *proto.Response {
	factor := conf.SecurityKey
	if len(req.Credential) == 0 {
		factor = s.biometrics.Kind(u.PublicKey, req.BiometricKey)
	}
	if refused := s.refuse(u, factor, purpose); refused != nil {
		return refused
	}
	if len(req.Credential) > 0 {
		if err := s.biometrics.VerifySecurityKey(u.PublicKey, req.Credential, req.Challenge, message, req.AuthData, req.Signature, now); err != nil {
			log.Printf("%s: %s with a security key refused: %v", u.Name, purpose, err)
			return &proto.Response{Error: proto.ErrNoSecurityKey}
		}
	} else if err := s.biometrics.Verify(u.PublicKey, req.BiometricKey, req.Challenge, message, req.Signature, now); err != nil {
		log.Printf("%s: %s with biometrics refused: %v", u.Name, purpose, err)
		return &proto.Response{Error: proto.ErrNoBiometric}
	}
	return nil
}

func (s *Server) logIn(u *user, req *proto.Request, now time.Time) *proto.Response {
	// Check everything else first, so that a broken request does not use up
	// the code.
	clientKey, err := proto.Key(req.PublicKey)
	if err != nil {
		return &proto.Response{Error: proto.ErrBadRequest}
	}
	token := make([]byte, 32)
	rand.Read(token)
	psk, ciphertext, err := s.encapsulate(req.EncapsulationKey, clientKey, token)
	if err != nil {
		return &proto.Response{Error: proto.ErrBadRequest}
	}
	for _, other := range s.users {
		if other.session != nil && other.session.publicKey == clientKey {
			return &proto.Response{Error: proto.ErrBadRequest}
		}
	}

	if len(req.Proof) > 0 {
		if refused := s.refuse(u, conf.Passkey, "login"); refused != nil {
			return refused
		}
		if s.passkeys == nil || !s.passkeys.Redeem(u.PublicKey, req.Proof) {
			log.Printf("%s: login refused: invalid proof of the passkey", u.Name)
			return &proto.Response{Error: proto.ErrNoPasskey}
		}
	} else if len(req.Signature) > 0 {
		message := proto.BiometricMessage(req.Challenge, s.conf.PrivateKey.PublicKey(), u.PublicKey, clientKey, req.EncapsulationKey)
		if refused := s.checkSignature(u, req, message, now, "login"); refused != nil {
			return refused
		}
	} else if refused := u.checkCode(req.Code, now, "login"); refused != nil {
		return refused
	}

	s.endSession(u, newLogin)
	if err := s.dev.SetPeer(&wg.Peer{PublicKey: clientKey, PresharedKey: psk, AllowedIPs: u.Addresses}); err != nil {
		log.Printf("%s: adding peer: %v", u.Name, err)
		return &proto.Response{Error: proto.ErrServerFault}
	}
	u.session = &session{
		token: token, publicKey: clientKey, presharedKey: psk, started: now, expires: now.Add(s.conf.Lifetime),
		updated: s.after(s.ended[u.PublicKey]),
	}
	delete(s.ended, u.PublicKey)
	s.save()
	s.change()
	log.Printf("%s: logged in, session ends %s", u.Name, u.session.expires.Format(time.DateTime))
	resp := &proto.Response{
		Ciphertext: ciphertext,
		Session: &proto.Session{
			Token: token, PublicKey: s.publicKey[:], Port: s.conf.Port,
			Service: s.conf.Addresses[0].Addr(), Addresses: u.Addresses,
			Routes: s.conf.Routes, DNS: s.conf.DNS, DNSDomains: s.conf.DNSDomains, MTU: s.conf.MTU,
			Commands: s.conf.ClientCommands, Metric: s.conf.ClientMetric,
			Lifetime: int(s.conf.Lifetime.Seconds()), RenewEvery: int(s.conf.KeyRenewal.Seconds()),
			Register: s.passkeys != nil && u.TOTP != nil && !u.Forbids(conf.Passkey, s.forbid), Fallback: s.conf.FallbackURL(),
		},
	}
	if u.TOTP != nil {
		for _, kind := range biometric.Kinds {
			if !u.Forbids(kind, s.forbid) {
				resp.Session.Biometrics = append(resp.Session.Biometrics, kind)
			}
		}
		resp.Session.Reset, resp.Session.Keys = true, s.biometrics.KindsOf(u.PublicKey)
	}
	return resp
}

func (s *Server) encapsulate(encapsulationKey []byte, clientKey wgtypes.Key, token []byte) (psk wgtypes.Key, ciphertext []byte, err error) {
	ek, err := mlkem.NewEncapsulationKey1024(encapsulationKey)
	if err != nil {
		return psk, nil, err
	}
	secret, ciphertext := ek.Encapsulate()
	psk, err = proto.PresharedKey(secret, clientKey, s.publicKey, encapsulationKey, ciphertext, token)
	return psk, ciphertext, err
}

// UserStatus describes a user for the administrator.
type UserStatus struct {
	Name          string
	Address       string    // all of them, separated by commas
	WireGuard     bool      // a device without a login
	Basic         bool      // the same with DualGuard instead of the common app
	ImportUntil   time.Time // zero if the user has a profile
	Disabled      bool
	TOTP          bool
	Passkeys      int
	Biometrics    []biometric.Info // keys that can log in without a browser
	LoggedIn      bool             // has a session, never true for a device
	Connected     bool             // was there a moment ago, by the last handshake
	Expires       time.Time
	Endpoint      string
	LastHandshake time.Time
	Rx, Tx        uint64
}

// WireGuard renews the handshake every two minutes while there is traffic, which
// includes the keepalives of the client, and gives up on old keys after three.
const connectedTimeout = 200 * time.Second

func statusOf(u *conf.User) UserStatus {
	return UserStatus{
		Name: u.Name, Address: addressText(u.Addresses), TOTP: u.TOTP != nil,
		WireGuard: u.WireGuard, Basic: u.Basic, ImportUntil: u.ImportUntil, Disabled: u.Disabled,
	}
}

func (s *Server) Status() ([]UserStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stats, err := s.dev.Stats()
	if err != nil {
		return nil, err
	}
	var list []UserStatus
	for _, u := range s.users {
		st := statusOf(u.User)
		if s.passkeys != nil && !u.Device() {
			st.Passkeys = s.passkeys.Count(u.PublicKey)
		}
		if !u.Device() {
			st.Biometrics = s.biometrics.List(u.PublicKey)
		}
		if u.session != nil {
			peer := stats[u.session.publicKey]
			st.LoggedIn, st.Expires = !u.Device(), u.session.expires
			st.LastHandshake, st.Rx, st.Tx = peer.LastHandshake, peer.Rx, peer.Tx
			if other, ok := s.peerStats[u.PublicKey]; ok && time.Since(s.peerSeen) < peerTimeout {
				st.Rx, st.Tx = st.Rx+other.Rx, st.Tx+other.Tx
				if other.LastHandshake.After(peer.LastHandshake) {
					st.LastHandshake, st.Endpoint, peer = other.LastHandshake, other.Endpoint, wg.Stats{}
				}
			}
			st.Connected = time.Since(st.LastHandshake) < connectedTimeout
			if peer.Endpoint.IsValid() {
				st.Endpoint = peer.Endpoint.String()
				if s.Relay != nil {
					st.Endpoint = s.Relay.Endpoint(peer.Endpoint)
				}
			}
		}
		list = append(list, st)
	}
	for _, u := range s.disabled {
		st := statusOf(u)
		if s.passkeys != nil && !u.Device() {
			st.Passkeys = s.passkeys.Count(u.PublicKey)
		}
		if !u.Device() {
			st.Biometrics = s.biometrics.List(u.PublicKey)
		}
		list = append(list, st)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return list, nil
}

// Passkey changes the passkeys of a user. It returns the address of the page
// that adds one, or deletes all of them.
func (s *Server) Passkey(name string, remove bool) (string, error) {
	if s.passkeys == nil {
		return "", ErrNoWebURL
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.person(name)
	if err != nil {
		return "", err
	}
	if remove {
		return "", s.passkeys.Remove(u.PublicKey)
	}
	if u.Forbids(conf.Passkey, s.forbid) {
		return "", fmt.Errorf("user %q: %w: passkey", name, ErrForbidden)
	}
	return s.passkeys.Register(u, passkey.AdminRegistrationTimeout), nil
}

// RemoveBiometric deletes such a key of a user, or all of them if the ID is empty.
func (s *Server) RemoveBiometric(name, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.person(name)
	if err != nil {
		return err
	}
	return s.biometrics.Remove(u.PublicKey, id)
}

// person finds a user who can log in, also a disabled one. The caller holds the
// lock.
func (s *Server) person(name string) (*conf.User, error) {
	users := slices.Clone(s.disabled)
	for _, u := range s.users {
		users = append(users, u.User)
	}
	for _, u := range users {
		if u.Name != name {
			continue
		}
		if u.Device() {
			return nil, fmt.Errorf("user %q: %w", name, ErrDevice)
		}
		if !u.ImportUntil.IsZero() {
			return nil, fmt.Errorf("user %q: %w", name, ErrNotImported)
		}
		return u, nil
	}
	return nil, fmt.Errorf("user %q: %w", name, conf.ErrNotFound)
}

// Kick ends the session of a user.
func (s *Server) Kick(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		if u.Name == name {
			if u.Device() {
				return fmt.Errorf("user %q: %w", name, ErrDevice)
			}
			if u.session == nil {
				return fmt.Errorf("user %q: %w", name, ErrNotConnected)
			}
			s.endSession(u, endedByAdmin)
			return nil
		}
	}
	if slices.ContainsFunc(s.disabled, func(u *conf.User) bool { return u.Name == name }) {
		return fmt.Errorf("user %q: %w", name, ErrNotConnected)
	}
	return fmt.Errorf("user %q: %w", name, conf.ErrNotFound)
}

func addressText(addresses []netip.Prefix) string {
	var all []string
	for _, a := range addresses {
		all = append(all, a.Addr().String())
	}
	return strings.Join(all, ", ")
}
