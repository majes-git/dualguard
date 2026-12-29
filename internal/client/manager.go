package client

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/ipc"
	"github.com/majes-git/dualguard/internal/lang"
	"github.com/majes-git/dualguard/internal/proto"
	"github.com/majes-git/dualguard/internal/wg"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	keepalive = 25 * time.Second
	// A session key lives for three minutes at most, so without a handshake
	// for that long nothing gets through.
	staleAfter = 190 * time.Second
	// Time for the first handshake, and for a new one after sleep.
	handshakeGrace = 20 * time.Second

	profileExt = ".dualguard"
)

// tunnel is the data tunnel on this operating system. While it exists, it
// keeps the traffic for the VPN from leaving outside of it, even if the
// server is not reachable.
type tunnel interface {
	Stats() (wg.Stats, error)          // of all peers together
	SetPresharedKey(wgtypes.Key) error // of the server of a Session
	SetKeepalive(peer wgtypes.Key, interval time.Duration) error
	Name() string // of the network interface
	Close() error
}

// Manager owns the profiles and the one tunnel that can be active.
type Manager struct {
	dir string

	op sync.Mutex // held while connecting or disconnecting

	mu       sync.Mutex
	state    string
	name     string        // profile of the tunnel
	session  *Session      // nil with a WireGuard profile
	config   *tunnelConfig // of the tunnel
	tunnel   tunnel
	hooks    *hooks // of the tunnel
	stop     context.CancelFunc
	stopPath context.CancelFunc // later than stop, because the logout still needs it
	notice   *ipc.Error         // why a login is required or has failed
	loginURL string             // page for the browser
	waiting  *waitingLogin      // for a signature, may be nil
	checked  time.Time
	badSince time.Time
}

// waitingLogin is a login that needs a signature from the user interface.
type waitingLogin struct {
	profile string
	login   *BiometricLogin
}

func NewManager(dir string) (*Manager, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	cleanUp()
	m := &Manager{dir: dir, state: ipc.Disconnected}
	m.createCommandsFile()
	return m, nil
}

func (m *Manager) profiles() []string {
	files, _ := filepath.Glob(filepath.Join(m.dir, "*"+profileExt))
	names := []string{}
	for _, f := range files {
		names = append(names, strings.TrimSuffix(filepath.Base(f), profileExt))
	}
	sort.Strings(names)
	return names
}

func (m *Manager) path(name string) (string, error) {
	return filepath.Join(m.dir, name+profileExt), conf.CheckName(name)
}

// Handle answers a request of a user interface.
func (m *Manager) Handle(req *ipc.Request) *ipc.Response {
	var err error
	var profile, message []byte
	var page, name string
	var credentials [][]byte
	var ignored []string
	switch req.Command {
	case ipc.CmdStatus:
	case ipc.CmdImport:
		name, ignored, err = m.importProfile(req)
	case ipc.CmdProfile:
		var p *conf.Profile
		if p, err = m.load(req.Name); err == nil {
			profile = p.FormatEditable()
		}
	case ipc.CmdEdit:
		err = m.edit(req.Name, req.Profile)
	case ipc.CmdRemove:
		err = m.remove(req.Name)
	case ipc.CmdConnect:
		credential := Credential{Code: cleanCode(req.Code)}
		if len(req.Signature) > 0 {
			credential, err = m.signed(req)
		}
		if err == nil {
			err = m.connect(req.Name, credential)
		}
	case ipc.CmdBiometric:
		message, credentials, err = m.startBiometricLogin(req.Name, req.Key)
	case ipc.CmdSecurityKeys:
		credentials, err = m.securityKeys()
	case ipc.CmdRegisterBiometric:
		err = m.registerBiometric(req)
	case ipc.CmdPasskey:
		err = m.connectWithBrowser(req.Name)
	case ipc.CmdRegister:
		page, err = m.register(cleanCode(req.Code))
	case ipc.CmdLocal:
		err = m.allowLocalNetwork(req.Name, req.Allow)
	case ipc.CmdDisconnect:
		m.op.Lock()
		m.disconnect(true)
		m.op.Unlock()
	default:
		err = errors.New("unknown command")
	}
	st := m.status()
	st.Notice = translate(req.Lang, st.Notice)
	return &ipc.Response{
		Error: translate(req.Lang, toIPC(err)), Status: st, Profile: lang.TranslateComments(req.Lang, string(profile)),
		URL: page, Name: name, Ignored: ignored, Message: message, Credentials: credentials,
	}
}

// translate returns a copy, because the log and other users of the service may
// need another language.
func translate(language string, e *ipc.Error) *ipc.Error {
	if e == nil {
		return nil
	}
	translated := *e
	translated.Message = lang.Translate(language, e.Message)
	return &translated
}

func cleanCode(code string) string { return strings.ReplaceAll(code, " ", "") }

func toIPC(err error) *ipc.Error {
	if err == nil {
		return nil
	}
	var server *ServerError
	switch {
	case errors.As(err, &server):
		return &ipc.Error{Code: server.Code, Message: err.Error(), RetryAfter: server.RetryAfter}
	case errors.Is(err, ErrUnreachable):
		return &ipc.Error{Code: ipc.ErrUnreachable, Message: err.Error()}
	}
	return &ipc.Error{Code: ipc.ErrOther, Message: err.Error()}
}

func (m *Manager) importProfile(req *ipc.Request) (name string, ignored []string, err error) {
	p, ignored, err := conf.ParseImported([]byte(req.Profile))
	if err != nil {
		return "", nil, err
	}
	if req.Name != "" {
		p.Name = req.Name
	} else if p.Name == "" {
		// Many WireGuard configurations are called wg0.conf.
		first := conf.NameFromFile(req.File)
		p.Name = first
		for i := 2; m.exists(p.Name); i++ {
			p.Name = fmt.Sprintf("%s-%d", first, i)
		}
	}
	return p.Name, ignored, m.add(p)
}

func (m *Manager) exists(name string) bool {
	_, err := os.Stat(filepath.Join(m.dir, name+profileExt))
	return err == nil
}

// add stores a new profile.
func (m *Manager) add(p *conf.Profile) error {
	path, err := m.path(p.Name)
	if err != nil {
		return err
	}
	if m.exists(p.Name) {
		return fmt.Errorf("a profile named %q already exists", p.Name)
	}
	return conf.WriteFile(path, p.Format())
}

func (m *Manager) load(name string) (*conf.Profile, error) {
	path, err := m.path(name)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, noProfile(name)
	}
	return conf.ParseProfile(data)
}

func noProfile(name string) error { return fmt.Errorf("there is no profile %q", name) }

// edit replaces a profile. A connected tunnel keeps its settings until the
// next login.
func (m *Manager) edit(name, text string) error {
	m.op.Lock()
	defer m.op.Unlock()
	old, err := m.load(name)
	if err != nil {
		return err
	}
	p, err := conf.ParseEdited([]byte(text), old)
	if err != nil {
		return err
	}
	if p.Name == name {
		return conf.WriteFile(filepath.Join(m.dir, name+profileExt), p.Format())
	}
	if err := m.add(p); err != nil {
		return err
	}
	m.set(func() {
		if m.name == name {
			m.name = p.Name
		}
	})
	return os.Remove(filepath.Join(m.dir, name+profileExt))
}

// allowLocalNetwork changes a profile and also its tunnel, if that is active.
func (m *Manager) allowLocalNetwork(name string, allow bool) error {
	m.op.Lock()
	defer m.op.Unlock()
	p, err := m.load(name)
	if err != nil {
		return err
	}
	p.LocalNetwork = allow
	if err := conf.WriteFile(filepath.Join(m.dir, name+profileExt), p.Format()); err != nil {
		return err
	}
	m.mu.Lock()
	t, active := m.tunnel, m.name == name
	m.mu.Unlock()
	if t, ok := t.(interface{ allowLocalNetwork(bool) error }); ok && active {
		return t.allowLocalNetwork(allow)
	}
	return nil
}

func (m *Manager) remove(name string) error {
	path, err := m.path(name)
	if err != nil {
		return err
	}
	m.op.Lock()
	defer m.op.Unlock()
	m.mu.Lock()
	active := m.state != ipc.Disconnected && m.name == name
	m.mu.Unlock()
	if active {
		m.disconnect(true)
	}
	if err = os.Remove(path); os.IsNotExist(err) {
		return noProfile(name)
	}
	return err
}

func (m *Manager) connect(name string, credential Credential) error {
	p, err := m.load(name)
	if err != nil {
		return err
	}
	if !m.op.TryLock() {
		return errors.New("another operation is in progress")
	}
	defer m.op.Unlock()

	// An old tunnel would carry the login traffic, so it has to go first.
	m.disconnect(true)
	return m.establish(p, name, credential)
}

// connectWithBrowser starts a login with a passkey. The result shows up in the
// status. Disconnecting cancels it.
func (m *Manager) connectWithBrowser(name string) error {
	p, err := m.load(name)
	if err != nil {
		return err
	}
	if !m.op.TryLock() {
		return errors.New("another operation is in progress")
	}
	defer m.op.Unlock()
	if p.WireGuard != nil {
		return errors.New("a WireGuard server knows no passkeys, connect without one")
	}
	m.disconnect(true)
	m.set(func() { m.state, m.name = ipc.Connecting, name })
	login, err := startBrowserLogin(context.Background(), p)
	if err != nil {
		m.set(func() { m.state = ipc.Disconnected })
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), browserTimeout)
	m.set(func() { m.state, m.loginURL, m.stop = ipc.Browser, login.url, cancel })
	go func() {
		defer cancel()
		proof, err := login.wait(ctx)
		m.op.Lock()
		defer m.op.Unlock()
		if errors.Is(ctx.Err(), context.Canceled) {
			return // by the user
		}
		m.set(func() { m.loginURL, m.stop = "", nil })
		failure := &ipc.Error{Code: ipc.ErrTimeout, Message: "the login in the browser took too long"}
		if err == nil {
			if err = m.establish(p, name, Credential{Proof: proof}); err == nil {
				return
			}
			failure = toIPC(err)
		}
		log.Printf("%s: login with passkey: %s", name, failure.Message)
		m.set(func() { m.state, m.notice = ipc.Disconnected, failure })
	}()
	return nil
}

// startBiometricLogin returns what the user interface has to sign for a login.
// Without a key it is one of the security keys that it returns as well.
func (m *Manager) startBiometricLogin(name string, key []byte) (message []byte, credentials [][]byte, err error) {
	p, err := m.load(name)
	if err != nil {
		return nil, nil, err
	}
	if !m.op.TryLock() {
		return nil, nil, errors.New("another operation is in progress")
	}
	defer m.op.Unlock()
	if p.WireGuard != nil {
		return nil, nil, errors.New("a WireGuard server knows no biometrics, connect without them")
	}
	m.disconnect(true)
	m.set(func() { m.state, m.name = ipc.Connecting, name })
	defer m.set(func() { m.state = ipc.Disconnected })
	login, err := StartBiometricLogin(context.Background(), p, key)
	if err != nil {
		return nil, nil, err
	}
	m.set(func() { m.waiting = &waitingLogin{name, login} })
	return login.Message, login.Credentials, nil
}

// signed returns the credential for the login that waits. A signature works only
// once.
func (m *Manager) signed(req *ipc.Request) (credential Credential, err error) {
	m.set(func() {
		if m.waiting == nil || m.waiting.profile != req.Name {
			err = errors.New("no login waits for this signature")
			return
		}
		credential = Credential{Biometric: m.waiting.login, Signature: req.Signature, KeyID: req.Credential, AuthData: req.AuthData}
		m.waiting = nil
	})
	return credential, err
}

// loggedIn returns the session of the connected profile.
func (m *Manager) loggedIn() (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state != ipc.Connected {
		return nil, errors.New("connect with a code first")
	}
	if m.session == nil {
		return nil, errors.New("a WireGuard server knows no biometrics, connect without them")
	}
	return m.session, nil
}

func (m *Manager) securityKeys() ([][]byte, error) {
	session, err := m.loggedIn()
	if err != nil {
		return nil, err
	}
	return session.SecurityKeys(context.Background())
}

func (m *Manager) registerBiometric(req *ipc.Request) error {
	session, err := m.loggedIn()
	if err != nil {
		return err
	}
	return session.RegisterBiometric(context.Background(), &proto.Request{
		Code: cleanCode(req.Code), KeyKind: req.KeyKind, BiometricKey: req.Key, Credential: req.Credential, Device: req.Device,
		Attestation: req.Attestation, AttestationChain: req.AttestationChain,
	})
}

// register asks the server through the tunnel for a page that adds a passkey.
func (m *Manager) register(code string) (string, error) {
	m.mu.Lock()
	session, connected := m.session, m.state == ipc.Connected
	m.mu.Unlock()
	if !connected {
		return "", errors.New("connect with a code first")
	}
	if session == nil {
		return "", errors.New("a WireGuard server knows no passkeys")
	}
	return session.Register(context.Background(), code)
}

// establish logs in, unless the server is a common WireGuard server, and sets
// up the tunnel. The caller holds m.op.
func (m *Manager) establish(p *conf.Profile, name string, credential Credential) error {
	m.set(func() { m.state, m.name = ipc.Connecting, name })
	fail := func(err error) error {
		m.set(func() { m.state = ipc.Disconnected })
		return err
	}
	// Before the login, because a code works only once.
	hooks, err := m.loadHooks(name)
	if err != nil {
		return fail(err)
	}
	var session *Session
	var config *tunnelConfig
	var quiet []wgtypes.Key
	if p.WireGuard != nil {
		config, quiet, err = wireGuardConfig(context.Background(), p)
	} else if session, err = Login(context.Background(), p, credential); err == nil {
		config = session.config()
	}
	if err != nil {
		return fail(err)
	}
	if session != nil && !session.Commands {
		hooks.forbid(name)
	}
	if err := hooks.preUp(); err != nil {
		hooks.afterDown()
		return fail(err)
	}
	grace := handshakeGrace
	pathCtx, stopPath := context.WithCancel(context.Background())
	var way *pathRunner
	if session != nil {
		if !p.NoFallback && p.Fallback != session.Fallback {
			p.Fallback = session.Fallback
			if err := conf.WriteFile(filepath.Join(m.dir, name+profileExt), p.Format()); err != nil {
				log.Printf("%s: %v", name, err)
			}
		}
		if session.Path.FallbackURL != "" {
			grace += fallbackTimeout
			if runtime.GOOS != "windows" { // there RunTunnelService does it
				way, config.Peers[0].Endpoint = session.Path.start(pathCtx)
			}
		}
	}
	t, err := newTunnel(config)
	if err != nil {
		way.close()
		stopPath()
		hooks.afterDown()
		return fail(fmt.Errorf("setting up the tunnel: %w", err))
	}
	if d, ok := t.(endpointSetter); ok && way != nil {
		go way.run(pathCtx, d)
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.set(func() {
		m.tunnel, m.session, m.config, m.hooks, m.stop, m.stopPath = t, session, config, hooks, cancel, stopPath
		m.checked, m.badSince = time.Now(), time.Time{}
	})
	if session != nil {
		log.Printf("%s: tunnel is up, session ends %s", name, session.Expires.Format(time.DateTime))
	} else {
		log.Printf("%s: tunnel is up", name)
	}

	// Report success only if the tunnel really works. Without a server there
	// is nothing to wait for.
	for deadline := time.Now().Add(grace); len(config.servers()) > 0; time.Sleep(100 * time.Millisecond) {
		if stats, err := t.Stats(); err == nil && !stats.LastHandshake.IsZero() {
			break
		}
		if time.Now().After(deadline) {
			m.disconnect(false)
			return fmt.Errorf("%w: no handshake with %s", ErrUnreachable, endpoints(config))
		}
	}
	for _, peer := range quiet {
		if err := t.SetKeepalive(peer, 0); err != nil {
			log.Printf("turning off the keepalive: %v", err)
		}
	}
	err = hooks.afterUp(t.Name())
	m.set(func() { m.state = ipc.Connected })
	if err != nil {
		m.disconnect(true)
		return err
	}
	if session != nil {
		go m.watch(ctx, session, t)
	} else {
		go m.watchWireGuard(ctx, t)
	}
	return nil
}

func endpoints(c *tunnelConfig) string {
	var all []string
	for _, p := range c.Peers {
		if p.Endpoint.IsValid() {
			all = append(all, p.Endpoint.String())
		}
	}
	return strings.Join(all, ", ")
}

func (m *Manager) set(f func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f()
}

// disconnect removes the tunnel. The caller holds m.op.
func (m *Manager) disconnect(logout bool) {
	var t tunnel
	var s *Session
	var h *hooks
	stopPath := func() {}
	defer func() { stopPath() }()
	m.set(func() {
		if m.stopPath != nil {
			stopPath, m.stopPath = m.stopPath, nil
		}
		t, s, h = m.tunnel, m.session, m.hooks
		if m.stop != nil {
			m.stop()
		}
		logout = logout && s != nil && m.state == ipc.Connected
		m.state, m.notice, m.loginURL, m.stop, m.waiting = ipc.Disconnected, nil, "", nil, nil
		m.tunnel, m.session, m.config, m.hooks = nil, nil, nil, nil
	})
	if t == nil {
		return
	}
	h.beforeDown()
	if logout {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if err := s.Logout(ctx); err != nil {
			log.Printf("logout: %v", err)
		}
		cancel()
	}
	if err := t.Close(); err != nil {
		log.Printf("removing the tunnel: %v", err)
	}
	log.Print("tunnel is down")
	h.afterDown()
}

// Close removes the tunnel when the service stops.
func (m *Manager) Close() {
	m.op.Lock()
	defer m.op.Unlock()
	m.disconnect(true)
}

// watch renews the key and notices when a new login is required. In that case
// the tunnel stays, so that nothing leaks until the user decides.
func (m *Manager) watch(ctx context.Context, s *Session, t tunnel) {
	interval := time.Duration(s.RenewEvery) * time.Second
	renewAt := time.Now().Add(interval)
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		now := time.Now()
		if !now.Round(0).Before(s.Expires.Round(0)) {
			m.requireLogin(ctx, &ipc.Error{Code: ipc.ErrExpired, Message: "the session has expired"})
			return
		}
		stats, err := t.Stats()
		if err != nil {
			m.requireLogin(ctx, toIPC(err))
			return
		}
		fresh := now.Round(0).Sub(stats.LastHandshake) < staleAfter
		alive := m.checkAlive(ctx, fresh, ipc.LoginRequired, now)
		if !alive || now.Before(renewAt) {
			continue
		}
		psk, err := s.Renew(ctx)
		if err == nil {
			err = t.SetPresharedKey(psk)
		}
		var refused *ServerError
		if errors.As(err, &refused) && refused.Code == proto.ErrNoSession {
			m.requireLogin(ctx, toIPC(err))
			return
		}
		renewAt = time.Now().Add(interval)
		if err == nil {
			s.PresharedKey = psk
		} else {
			// The server may already use the new key, so try again soon.
			renewAt = time.Now().Add(5 * time.Second)
			if ctx.Err() == nil {
				log.Printf("renewing the key: %v", err)
			}
		}
	}
}

// watchWireGuard notices when a common WireGuard server does not answer. The
// tunnel stays, so that nothing leaks.
func (m *Manager) watchWireGuard(ctx context.Context, t tunnel) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	var idle idleCheck
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		now := time.Now()
		stats, err := t.Stats()
		if err != nil {
			m.interrupt(ctx, ipc.Interrupted, toIPC(err))
			return
		}
		m.checkAlive(ctx, !idle.waiting(stats, now), ipc.Interrupted, now)
	}
}

// checkAlive updates the state, which becomes bad if there was no fresh
// handshake for a while.
func (m *Manager) checkAlive(ctx context.Context, fresh bool, bad string, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx.Err() != nil {
		return false
	}
	slept := now.Round(0).Sub(m.checked.Round(0)) > 10*time.Second
	m.checked = now
	if fresh {
		m.badSince = time.Time{}
		m.state, m.notice = ipc.Connected, nil
		return true
	}
	if m.badSince.IsZero() || slept {
		m.badSince = now
	}
	if now.Sub(m.badSince) > handshakeGrace {
		// WireGuard keeps trying, so this ends by itself if the network
		// comes back. If the server lost the session, only a login helps.
		m.state = bad
		m.notice = &ipc.Error{Code: ipc.ErrInterrupted, Message: "the connection is interrupted"}
	}
	return false
}

func (m *Manager) requireLogin(ctx context.Context, reason *ipc.Error) {
	m.interrupt(ctx, ipc.LoginRequired, reason)
}

func (m *Manager) interrupt(ctx context.Context, state string, reason *ipc.Error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx.Err() == nil {
		log.Printf("%s: %s", strings.ReplaceAll(state, "_", " "), reason.Message)
		m.state, m.notice = state, reason
	}
}

func (m *Manager) status() *ipc.Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := &ipc.Status{State: m.state, Profiles: m.profiles(), Notice: m.notice, LoginURL: m.loginURL}
	if m.state != ipc.Disconnected {
		st.Active = m.name
	}
	for _, name := range st.Profiles {
		p, err := m.load(name)
		if err != nil {
			continue
		}
		if p.LocalNetwork {
			st.LocalNetwork = append(st.LocalNetwork, name)
		}
		if p.WireGuard != nil {
			st.WireGuard = append(st.WireGuard, name)
		}
	}
	if c := m.config; c != nil {
		st.Server = endpoints(c)
		st.Addresses, st.Routes, st.DNS = texts(c.Addresses), texts(c.AllowedIPs()), texts(c.DNS)
		st.KeyExchange = "X25519"
		if c.Peers[0].PresharedKey != (wgtypes.Key{}) {
			st.KeyExchange += " + PSK"
		}
		if s := m.session; s != nil {
			st.Expires = s.Expires.Unix()
			st.Register = s.Session.Register && m.state == ipc.Connected
			if m.state == ipc.Connected {
				st.Biometrics = s.Biometrics
			}
			st.KeyExchange = proto.KeyExchange
			st.Routes = texts(s.Routes)
		}
		if stats, err := m.tunnel.Stats(); err == nil {
			if s := m.session; s != nil && s.Path.usesTLS(stats.Endpoint) {
				st.Server = s.Path.FallbackAddress.String() + " (TLS)"
			}
			st.Rx, st.Tx = stats.Rx, stats.Tx
			if !stats.LastHandshake.IsZero() {
				st.LastHandshake = stats.LastHandshake.Unix()
			}
		}
	}
	return st
}

func texts[T fmt.Stringer](items []T) []string {
	list := []string{}
	for _, item := range items {
		list = append(list, item.String())
	}
	return list
}

func deviceStats(dev wg.Device) (wg.Stats, error) {
	peers, err := dev.Stats()
	if err == nil && len(peers) == 0 {
		err = errors.New("the tunnel has lost its peer")
	}
	return total(peers), err
}
