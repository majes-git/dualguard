package client

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/proto"
	"github.com/majes-git/dualguard/internal/wg"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Dialer opens a TCP connection through a tunnel.
type Dialer func(ctx context.Context, to netip.AddrPort) (net.Conn, error)

// External is a tunnel whose interface somebody else sets up than the Manager, like the
// apps for smartphones.
type External struct {
	Addresses  []netip.Prefix
	Routes     []netip.Prefix // without the address of Service, if it is not in a route
	DNS        []netip.Addr
	DNSDomains []string // empty if DNS gets all names
	MTU        int
	Expires    time.Time      // zero without a login
	Service    netip.AddrPort // for requests through the tunnel, invalid without a login
	Fallback   string         // see conf.Profile, the server may have changed it
	Settings   string         // of a device for its next Prepare, if the server has sent them now

	profile *conf.Profile
	stored  *storedSettings // nil with a login
	config  *tunnelConfig
	session *Session      // nil without a login
	quiet   []wgtypes.Key // see wireGuardConfig
	device  wg.Device
	way     *pathRunner
	started time.Time
	psk     atomic.Value // wgtypes.Key in use
}

// PresharedKey is the current one of a session. It changes regularly.
func (e *External) PresharedKey() wgtypes.Key { k, _ := e.psk.Load().(wgtypes.Key); return k }

// Prepare contacts the server. The credential is only for a profile with a second factor.
// With the Settings of an earlier tunnel, a device does not need the login port. Then
// Refresh should follow.
func Prepare(ctx context.Context, p *conf.Profile, credential Credential, settings string) (*External, error) {
	e := &External{Fallback: p.Fallback, profile: p}
	var s *Session
	var err error
	switch {
	case p.WireGuard != nil:
		e.config, e.quiet, err = wireGuardConfig(ctx, p)
	case p.Basic:
		if stored := parseSettings(settings); stored != nil {
			s, err = useSettings(ctx, p, stored)
		} else if s, err = FetchSettings(ctx, p); err == nil {
			e.Settings = s.stored.text()
		}
		if err == nil {
			e.stored = s.stored
		}
	default:
		if s, err = Login(ctx, p, credential); err == nil {
			e.session, e.Expires, e.Service = s, s.Expires, netip.AddrPortFrom(s.Service, proto.Port)
		}
	}
	if err != nil {
		return nil, err
	}
	if s != nil {
		e.config = s.config()
		if !p.NoFallback {
			e.Fallback = s.Fallback
		}
	}
	c := e.config
	e.Addresses, e.Routes, e.DNS, e.DNSDomains, e.MTU = c.Addresses, c.AllowedIPs(), c.DNS, c.splitDNS(), c.mtu()
	if e.session != nil {
		e.Routes = slices.DeleteFunc(e.Routes, func(r netip.Prefix) bool {
			return r.IsSingleIP() && r.Addr() == s.Service && !slices.Contains(s.Routes, r)
		})
	}
	return e, nil
}

// Endpoints are the addresses of the servers.
func (e *External) Endpoints() []string {
	var all []string
	for _, p := range e.config.Peers {
		if p.Endpoint.IsValid() {
			all = append(all, p.Endpoint.String())
		}
	}
	return all
}

// Start configures the WireGuard device. It changes between UDP and TLS until ctx is
// done. dial is for the requests to Service.
func (e *External) Start(ctx context.Context, device wg.Device, dial Dialer) error {
	e.device, e.started = device, time.Now()
	c := e.config
	first := c.Peers[0]
	if c.Path != nil {
		copied := *first
		first = &copied
		e.way, first.Endpoint = c.Path.start(ctx)
	}
	if e.session != nil {
		e.session.dial = dial
		e.psk.Store(e.session.PresharedKey)
	}
	err := device.SetPeer(first)
	for _, p := range c.Peers[1:] {
		err = cmp.Or(err, device.SetPeer(p))
	}
	if err = cmp.Or(err, device.Configure(c.PrivateKey, c.ListenPort, 0)); err != nil {
		e.way.close()
		return err
	}
	if e.way != nil {
		go e.way.run(ctx, &externalEndpoint{device, first.PublicKey})
	}
	return nil
}

type externalEndpoint struct {
	device wg.Device
	peer   wgtypes.Key
}

func (e *externalEndpoint) Stats() (wg.Stats, error) { return deviceStats(e.device) }
func (e *externalEndpoint) setEndpoint(a netip.AddrPort) error {
	return e.device.SetEndpoint(e.peer, a, keepalive)
}

// Stats adds up all peers.
func (e *External) Stats() (wg.Stats, error) { return deviceStats(e.device) }

// UsesTLS tells from the statistics whether UDP is blocked.
func (e *External) UsesTLS(stats wg.Stats) bool {
	return e.config.Path != nil && e.config.Path.usesTLS(stats.Endpoint)
}

// Works reports whether the server answers. A new tunnel gets some time for that.
func (e *External) Works(stats wg.Stats, now time.Time) (works, starting bool) {
	if stats.LastHandshake.IsZero() {
		grace := handshakeGrace
		if e.config.Path != nil {
			grace += fallbackTimeout
		}
		return false, now.Sub(e.started) < grace
	}
	// Without a keepalive, there is no handshake as long as nobody sends anything.
	return len(e.quiet) > 0 || now.Round(0).Sub(stats.LastHandshake) < staleAfter, false
}

// Refresh asks the server for the settings of a device again. It returns them if they
// have changed, or else an empty text.
func (e *External) Refresh(ctx context.Context) (string, error) {
	if e.stored == nil {
		return "", nil
	}
	s, err := FetchSettings(ctx, e.profile)
	if err != nil || s.stored.same(e.stored) {
		return "", err
	}
	return s.stored.text(), nil
}

const externalInterval = 5 * time.Second

// ErrExpired means that the session has reached its end.
var ErrExpired = errors.New("the session has expired")

// Watch returns the reason when a new login is necessary, or nil if ctx is done. It
// renews the key meanwhile. The device stays, so that nothing leaks.
func (e *External) Watch(ctx context.Context) error {
	tick := time.NewTicker(externalInterval)
	defer tick.Stop()
	s := e.session
	if s == nil {
		for len(e.quiet) > 0 {
			if stats, err := e.Stats(); err == nil && !stats.LastHandshake.IsZero() {
				for _, peer := range e.quiet {
					e.device.SetKeepalive(peer, 0)
				}
				break
			}
			select {
			case <-ctx.Done():
				return nil
			case <-tick.C:
			}
		}
		<-ctx.Done()
		return nil
	}
	outer := ctx
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ended := make(chan *ServerError, 1)
	go func() { ended <- s.waitForEnd(ctx, nil) }()
	interval := time.Duration(s.RenewEvery) * time.Second
	// A phone that sleeps stops the other clock.
	renewAt, checkAt := time.Now().Round(0).Add(interval), time.Now().Round(0).Add(staleAfter)
	for {
		select {
		case <-outer.Done():
			return nil
		case reason := <-ended:
			if reason != nil {
				return reason
			}
			ended = nil // the server does not tell
			continue
		case <-tick.C:
		}
		now := time.Now().Round(0)
		if !now.Before(s.Expires.Round(0)) {
			return ErrExpired
		}
		stats, err := e.Stats()
		if err != nil {
			continue
		}
		if now.Sub(stats.LastHandshake) >= staleAfter {
			if now.Before(checkAt) {
				continue
			}
			checkAt = now.Add(time.Minute)
			if err := s.Path.checkSession(ctx, s.Token); noSession(err) {
				return err
			}
			continue
		}
		if now.Before(renewAt) {
			continue
		}
		psk, err := s.Renew(ctx)
		if err == nil {
			err = e.device.SetPresharedKey(s.ServerKey, psk)
		}
		switch {
		case err == nil:
			s.PresharedKey, renewAt = psk, now.Add(interval)
			e.psk.Store(psk)
		case noSession(err):
			return err
		default: // the server may already use the new key
			renewAt = now.Add(externalInterval)
		}
	}
}

func noSession(err error) bool {
	var refused *ServerError
	return errors.As(err, &refused) && refused.Code == proto.ErrNoSession
}

// CanAddPasskey reports whether PasskeyPage works.
func (e *External) CanAddPasskey() bool { return e.session != nil && e.session.Session.Register }

// PasskeyPage returns the address of a page that adds a passkey. It needs a code that was
// not used yet.
func (e *External) PasskeyPage(ctx context.Context, code string) (string, error) {
	if e.session == nil {
		return "", errors.New("this profile has no second factor")
	}
	return e.session.Register(ctx, code)
}

// BrowserLogin is a login with a passkey on a page of the server.
type BrowserLogin struct {
	URL   string // the page to open
	login *browserLogin
}

// StartBrowserLogin waits for the browser from now on, see Wait.
func StartBrowserLogin(ctx context.Context, p *conf.Profile) (*BrowserLogin, error) {
	b, err := startBrowserLogin(ctx, p)
	if err != nil {
		return nil, err
	}
	return &BrowserLogin{b.url, b}, nil
}

// Wait returns what Prepare needs as soon as the user has confirmed the login.
func (b *BrowserLogin) Wait(ctx context.Context) (Credential, error) {
	ctx, cancel := context.WithTimeout(ctx, browserTimeout)
	defer cancel()
	proof, err := b.login.wait(ctx)
	if errors.Is(err, context.DeadlineExceeded) {
		err = errors.New("the login in the browser took too long")
	}
	return Credential{Proof: proof}, err
}

// CanRegister reports whether the user can add a key of this kind, see package biometric.
func (e *External) CanRegister(kind string) bool {
	return e.session != nil && slices.Contains(e.session.Biometrics, kind)
}

// Register adds a key for later logins. It needs a code that was not used yet.
func (e *External) Register(ctx context.Context, kind, code string, key []byte, device string) error {
	return e.RegisterKey(ctx, &proto.Request{KeyKind: kind, Code: code, BiometricKey: key, Device: device})
}

// RegisterKey is Register for a key of any kind.
func (e *External) RegisterKey(ctx context.Context, req *proto.Request) error {
	if e.session == nil {
		return errors.New("this profile has no second factor")
	}
	return e.session.RegisterBiometric(ctx, req)
}

// SecurityKeys returns the credentials of those that the user already has.
func (e *External) SecurityKeys(ctx context.Context) ([][]byte, error) {
	if e.session == nil {
		return nil, errors.New("this profile has no second factor")
	}
	return e.session.SecurityKeys(ctx)
}

// Logout ends the session on the server, if there is one.
func (e *External) Logout(ctx context.Context) error {
	if e.session == nil {
		return nil
	}
	return e.session.Logout(ctx)
}

// Mode returns the one of conf.ModeWireGuard, conf.ModeBasic and conf.ModeStrong that a
// profile has.
func Mode(p *conf.Profile) string {
	switch {
	case p.WireGuard != nil:
		return conf.ModeWireGuard
	case p.Basic:
		return conf.ModeBasic
	}
	return conf.ModeStrong
}

// Servers are the addresses of the servers in a profile.
func Servers(p *conf.Profile) string {
	if p.WireGuard == nil {
		return p.Endpoint
	}
	var all []string
	for _, peer := range p.WireGuard.Peers {
		if peer.Endpoint != "" {
			all = append(all, peer.Endpoint)
		}
	}
	return strings.Join(all, ", ")
}
