package client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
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

	profileExt = ".dgconf"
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
	reset    *waitingReset      // the same for the removal of the keys
	checked  time.Time
	badSince time.Time
	counted  bool // the history has the connection, but not its end

	export  exportPermission
	journal *journal
	history *history

	onDemand     *onDemand
	hardware     *hardware
	stopOnDemand context.CancelFunc // and hardware
}

// waitingLogin is a login that needs a signature from the user interface.
type waitingLogin struct {
	profile string
	login   *BiometricLogin
}

// waitingReset belongs to one session.
type waitingReset struct {
	session *Session
	reset   *Reset
}

func NewManager(dir string) (*Manager, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	cleanUp()
	m := &Manager{dir: dir, state: ipc.Disconnected, journal: newJournal()}
	m.history = loadHistory(m.historyPath())
	m.createCommandsFile()
	m.onDemand = loadOnDemand(m.onDemandPath())
	m.hardware = loadHardware(m.hardwarePath())
	var ctx context.Context
	ctx, m.stopOnDemand = context.WithCancel(context.Background())
	go m.runOnDemand(ctx)
	go m.runHardware(ctx)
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
	return filepath.Join(m.dir, name+profileExt), conf.CheckProfileName(name)
}

// Handle answers a request of a user interface.
func (m *Manager) Handle(req *ipc.Request) *ipc.Response {
	var err error
	var profile, message []byte
	var page, name string
	var credentials [][]byte
	var ignored []string
	var entries []ipc.LogEntry
	var names []string
	var archive []byte
	var skipped int
	var hardware *ipc.Hardware
	req.Name = conf.ProfileName(req.Name)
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
		if req.Mode == ipc.WithHardware {
			err = m.connectWithHardware(req.Name, req.Hardware)
		} else if err == nil {
			err = m.connect(req.Name, credential)
		}
	case ipc.CmdBiometric:
		message, credentials, err = m.startBiometricLogin(req.Name, req.Key)
	case ipc.CmdSecurityKeys:
		credentials, err = m.securityKeys()
	case ipc.CmdRegisterBiometric:
		err = m.registerBiometric(req)
	case ipc.CmdStartReset:
		message, credentials, err = m.startReset(req.Key)
	case ipc.CmdReset:
		err = m.resetSecondFactor(req)
	case ipc.CmdPasskey:
		err = m.connectWithBrowser(req.Name)
	case ipc.CmdRegister:
		page, err = m.register(cleanCode(req.Code))
	case ipc.CmdLocal:
		err = m.allowLocalNetwork(req.Name, req.Allow)
	case ipc.CmdDisconnect:
		m.hardware.yield(true)
		m.op.Lock()
		m.disconnect(true, "disconnecting")
		m.onDemand.stayQuiet()
		m.op.Unlock()
	case ipc.CmdHardware:
		hardware = m.hardwareStatus(req.Lang)
	case ipc.CmdSetHardware:
		err = m.setHardware(req.Name, req.Hardware)
	case ipc.CmdGenerateHardware:
		err = m.generateHardware(req)
	case ipc.CmdRegisterHardware:
		err = m.registerHardware(req)
	case ipc.CmdOnDemand:
		err = m.setOnDemand(req.Name, req.Mode, req.Allow)
	case ipc.CmdTrust:
		err = m.trust(req.Network, req.Name, req.Mode, req.Allow)
	case ipc.CmdAllowExport:
		err = m.allowExport(req)
	case ipc.CmdExport:
		archive, err = m.exportProfiles(req)
	case ipc.CmdImportArchive:
		names, ignored, skipped, err = m.importArchive(req)
	case ipc.CmdLog:
		entries = m.journal.after(req.After, req.Admin, req.Lang)
	default:
		err = errors.New("unknown command")
	}
	switch req.Command {
	case ipc.CmdConnect, ipc.CmdBiometric, ipc.CmdPasskey:
		if err != nil {
			profile := req.Name
			if conf.CheckProfileName(profile) != nil {
				profile = ""
			}
			var refused *ServerError
			if errors.As(err, &refused) && (refused.Code == proto.ErrNoBiometric || refused.Code == proto.ErrNoSecurityKey) {
				m.steps(profile).info("%s", err.Error()) // there are other ways to log in
			} else {
				m.steps(profile).fail(err)
			}
		}
	}
	st := m.status()
	st.Notice = translate(req.Lang, st.Notice)
	return &ipc.Response{
		Error: translate(req.Lang, toIPC(err)), Status: st, Profile: lang.TranslateComments(req.Lang, string(profile)),
		URL: page, Name: name, Ignored: ignored, Message: message, Credentials: credentials, Log: entries,
		Names: names, Skipped: skipped, Archive: archive, Hardware: hardware,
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
	var known *ipc.Error
	switch {
	case errors.As(err, &known):
		return known
	case errors.As(err, &server):
		return &ipc.Error{Code: server.Code, Message: err.Error(), RetryAfter: server.RetryAfter, Forbidden: server.Forbidden}
	case errors.Is(err, ErrUnreachable):
		return &ipc.Error{Code: ipc.ErrUnreachable, Message: err.Error()}
	}
	return &ipc.Error{Code: ipc.ErrOther, Message: err.Error()}
}

func (m *Manager) importProfile(req *ipc.Request) (name string, ignored []string, err error) {
	if code, err := conf.ParseImport([]byte(req.Profile)); err != nil {
		return "", nil, err
	} else if code != nil {
		name, err = m.importCode(code, req.Name)
		return name, nil, err
	}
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
			p.Name = conf.NumberedName(first, i)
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
	m.history.rename(name, p.Name)
	m.onDemand.rename(name, p.Name)
	m.hardware.rename(name, p.Name)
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

func (m *Manager) removeFile(name string) error {
	return os.Remove(filepath.Join(m.dir, name+profileExt))
}

func (m *Manager) remove(name string) error {
	if _, err := m.path(name); err != nil {
		return err
	}
	m.op.Lock()
	defer m.op.Unlock()
	m.mu.Lock()
	active := m.state != ipc.Disconnected && m.name == name
	m.mu.Unlock()
	if active {
		m.disconnect(true, "disconnecting")
	}
	err := m.removeFile(name)
	if os.IsNotExist(err) {
		return noProfile(name)
	}
	m.history.remove(name)
	m.onDemand.rename(name, "")
	m.hardware.rename(name, "")
	return err
}

func (m *Manager) connect(name string, credential Credential) error {
	p, err := m.load(name)
	if err != nil {
		return err
	}
	m.hardware.yield(false)
	if !m.lock() {
		return errBusy
	}
	defer m.op.Unlock()

	// An old tunnel would carry the login traffic, so it has to go first.
	m.disconnect(true, newLogin)
	m.onDemand.connects(name, false)
	return m.establish(p, name, credential)
}

var errNoLogin = errors.New("this profile has no second factor, connect without one")

// connectWithBrowser starts a login with a passkey. The result shows up in the
// status. Disconnecting cancels it.
func (m *Manager) connectWithBrowser(name string) error {
	p, err := m.load(name)
	if err != nil {
		return err
	}
	if !m.lock() {
		return errBusy
	}
	defer m.op.Unlock()
	if p.NoLogin() {
		return errNoLogin
	}
	m.hardware.yield(false)
	m.disconnect(true, newLogin)
	m.onDemand.connects(name, false)
	m.set(func() { m.state, m.name = ipc.Connecting, name })
	login, err := startBrowserLogin(withSteps(context.Background(), m.steps(name)), p)
	if err != nil {
		m.set(func() { m.state = ipc.Disconnected })
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), browserTimeout)
	m.set(func() { m.state, m.loginURL, m.stop = ipc.Browser, login.url, cancel })
	m.steps(name).info("waiting for the login with a passkey in the browser")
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
		m.steps(name).fail(failure)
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
	if !m.lock() {
		return nil, nil, errBusy
	}
	defer m.op.Unlock()
	if p.NoLogin() {
		return nil, nil, errNoLogin
	}
	m.disconnect(true, newLogin)
	m.set(func() { m.state, m.name = ipc.Connecting, name })
	defer m.set(func() { m.state = ipc.Disconnected })
	login, err := StartBiometricLogin(withSteps(context.Background(), m.steps(name)), p, key)
	if err != nil {
		return nil, nil, err
	}
	m.set(func() { m.waiting = &waitingLogin{name, login} })
	m.steps(name).info("waiting for the confirmation at this computer")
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
		return nil, errNoLogin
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
	err = session.RegisterBiometric(context.Background(), &proto.Request{
		Code: cleanCode(req.Code), KeyKind: req.KeyKind, BiometricKey: req.Key, Credential: req.Credential, Device: req.Device,
		Attestation: req.Attestation, AttestationChain: req.AttestationChain,
	})
	if err == nil {
		m.set(func() {
			if !slices.Contains(session.Keys, req.KeyKind) {
				session.Keys = append(slices.Clone(session.Keys), req.KeyKind)
			}
		})
	}
	return err
}

// startReset returns what the user interface has to sign to remove the keys, as
// startBiometricLogin does for a login.
func (m *Manager) startReset(key []byte) (message []byte, credentials [][]byte, err error) {
	session, err := m.loggedIn()
	if err != nil {
		return nil, nil, err
	}
	reset, err := session.StartReset(context.Background(), key)
	if err != nil {
		return nil, nil, err
	}
	m.set(func() { m.reset = &waitingReset{session, reset} })
	return reset.Message, reset.Credentials, nil
}

// resetSecondFactor removes the biometric keys and security keys of the user, after
// a signature or a new code.
func (m *Manager) resetSecondFactor(req *ipc.Request) error {
	session, err := m.loggedIn()
	if err != nil {
		return err
	}
	if len(req.Signature) > 0 {
		var waiting *waitingReset
		m.set(func() { waiting, m.reset = m.reset, nil })
		if waiting == nil || waiting.session != session {
			return errors.New("no reset waits for this signature")
		}
		err = session.ResetWithSignature(context.Background(), waiting.reset, req.Signature, req.Credential, req.AuthData)
	} else {
		err = session.ResetWithCode(context.Background(), cleanCode(req.Code))
	}
	if err != nil {
		return err
	}
	m.set(func() { session.Keys = nil })
	m.activeSteps().info("Touch ID, Windows Hello and security keys are removed from the server for this profile")
	return nil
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
		return "", errNoLogin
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
	steps := m.steps(name)
	ctx := withSteps(context.Background(), steps)
	// Before the login, because a code works only once.
	hooks, err := m.loadHooks(name)
	if err != nil {
		return fail(err)
	}
	var session *Session
	var config *tunnelConfig
	var quiet []wgtypes.Key
	if p.WireGuard != nil {
		config, quiet, err = wireGuardConfig(ctx, p)
	} else if p.Basic {
		if session, err = FetchSettings(ctx, p); err == nil {
			config = session.config()
		}
	} else {
		credential.report(steps, runtime.GOOS)
		if session, err = Login(ctx, p, credential); err == nil {
			config = session.config()
			steps.info("the server has accepted the login, the session ends at %s", session.Expires.Format("2006-01-02 15:04"))
		}
	}
	if err != nil {
		return fail(err)
	}
	if session != nil && !session.Commands {
		hooks.forbid()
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
				steps.warn("%v", err)
			}
		}
		if session.Path.FallbackURL != "" {
			grace += fallbackTimeout
			if runtime.GOOS != "windows" { // there RunTunnelService does it
				way, config.Peers[0].Endpoint = session.Path.start(pathCtx)
			}
		}
	}
	if p.Basic {
		session = nil // there is no login that could end
	}
	config.steps = steps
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
	watchCtx, cancel := context.WithCancel(context.Background())
	m.set(func() {
		m.tunnel, m.session, m.config, m.hooks, m.stop, m.stopPath = t, session, config, hooks, cancel, stopPath
		m.checked, m.badSince = time.Now(), time.Time{}
	})
	steps.info("the tunnel is up: interface %s, networks %s", t.Name(), strings.Join(texts(config.AllowedIPs()), ", "))
	if len(config.DNS) > 0 {
		steps.info("DNS servers of the VPN: %s", strings.Join(texts(config.DNS), ", "))
		if domains := config.splitDNS(); len(domains) > 0 {
			steps.info("only names in these domains go there: %s", strings.Join(domains, ", "))
		} else if len(config.DNSDomains) > 0 && config.fullTunnel() {
			steps.info("DNSDomains has no effect, because all traffic goes through the VPN")
		}
	}

	// Report success only if the tunnel really works. Without a server there
	// is nothing to wait for.
	for deadline := time.Now().Add(grace); len(config.servers()) > 0; time.Sleep(100 * time.Millisecond) {
		if stats, err := t.Stats(); err == nil && !stats.LastHandshake.IsZero() {
			steps.info("key exchange with the server is complete: %s", keyExchange(config, session))
			break
		}
		if time.Now().After(deadline) {
			m.disconnect(false, noAnswer)
			return fmt.Errorf("%w: no handshake with %s", ErrUnreachable, endpoints(config))
		}
	}
	for _, peer := range quiet {
		if err := t.SetKeepalive(peer, 0); err != nil {
			steps.warn("turning off the keepalive: %v", err)
		}
	}
	err = hooks.afterUp(t.Name())
	m.set(func() { m.state = ipc.Connected })
	if err != nil {
		m.disconnect(true, "disconnecting, because a command has failed")
		return err
	}
	m.set(func() { m.counted = true })
	m.history.connected(name)
	steps.info("connected")
	if session != nil {
		go m.watch(watchCtx, session, t)
	} else {
		go m.watchWireGuard(watchCtx, t)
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

// Reasons for disconnect.
const (
	newLogin = "disconnecting, because a new login starts"
	noAnswer = "disconnecting, because the server does not answer"
)

// disconnect removes the tunnel, if there is one, and logs the reason. The
// caller holds m.op.
func (m *Manager) disconnect(logout bool, reason string) {
	name, canceled := "", false
	var t tunnel
	var s *Session
	var h *hooks
	stopPath := func() {}
	defer func() { stopPath() }()
	m.set(func() {
		if m.stopPath != nil {
			stopPath, m.stopPath = m.stopPath, nil
		}
		name, t, s, h = m.name, m.tunnel, m.session, m.hooks
		canceled = m.state == ipc.Browser
		if m.stop != nil {
			m.stop()
		}
		logout = logout && s != nil && m.state == ipc.Connected
		m.state, m.notice, m.loginURL, m.stop, m.waiting, m.reset = ipc.Disconnected, nil, "", nil, nil, nil
		m.tunnel, m.session, m.config, m.hooks = nil, nil, nil, nil
	})
	steps := m.steps(name)
	if canceled {
		steps.info("the login was canceled")
	}
	if t == nil {
		return
	}
	defer m.countEnd(name)
	steps.info("%s", reason)
	h.beforeDown()
	if logout {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if err := s.Logout(ctx); err != nil {
			steps.warn("logout: %v", err)
		}
		cancel()
	}
	if err := t.Close(); err != nil {
		steps.warn("removing the tunnel: %v", err)
	}
	steps.info("the tunnel is down")
	h.afterDown()
}

// countEnd remembers the end of a connection once.
func (m *Manager) countEnd(name string) {
	counted := false
	m.set(func() { counted, m.counted = m.counted, false })
	if counted {
		m.history.disconnected(name)
	}
}

// Close removes the tunnel when the service stops.
func (m *Manager) Close() {
	m.stopOnDemand()
	m.hardware.yield(true)
	m.op.Lock()
	defer m.op.Unlock()
	m.disconnect(true, "disconnecting, because the service stops")
}

// watch renews the key and notices when a new login is required. In that case
// the tunnel stays, so that nothing leaks until the user decides.
func (m *Manager) watch(connection context.Context, s *Session, t tunnel) {
	ctx, cancel := context.WithCancel(connection)
	defer cancel()
	go func() {
		if ended := s.waitForEnd(ctx, t); ended != nil && ctx.Err() == nil {
			cancel() // before the new state, which nothing here may change anymore
			m.requireLogin(connection, toIPC(ended))
		}
	}()
	interval := time.Duration(s.RenewEvery) * time.Second
	renewAt := time.Now().Add(interval)
	tls := s.Path.TLS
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
		if now := s.Path.usesTLS(stats.Endpoint); now != tls && stats.Endpoint.IsValid() {
			if tls = now; tls {
				m.activeSteps().warn("UDP is blocked, using TLS to %s", s.Path.FallbackAddress)
			} else {
				m.activeSteps().info("UDP works again")
			}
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
				m.activeSteps().warn("renewing the key: %v", err)
			}
		}
	}
}

// watchWireGuard notices when a server without a login does not answer. The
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
		if m.state != ipc.Connected {
			m.steps(m.name).info("the connection works again")
		}
		m.state, m.notice = ipc.Connected, nil
		return true
	}
	if m.badSince.IsZero() || slept {
		m.badSince = now
	}
	if now.Sub(m.badSince) > handshakeGrace {
		// WireGuard keeps trying, so this ends by itself if the network
		// comes back. If the server lost the session, only a login helps.
		if m.state == ipc.Connected {
			m.steps(m.name).warn("the connection is interrupted")
		}
		m.state = bad
		m.notice = &ipc.Error{Code: ipc.ErrInterrupted, Message: "the connection is interrupted"}
	}
	return false
}

func (m *Manager) requireLogin(ctx context.Context, reason *ipc.Error) {
	m.interrupt(ctx, ipc.LoginRequired, reason)
}

func (m *Manager) interrupt(ctx context.Context, state string, reason *ipc.Error) {
	name := ""
	m.set(func() {
		if ctx.Err() == nil {
			name, m.state, m.notice = m.name, state, reason
		}
	})
	if name != "" {
		m.steps(name).warn("disconnected automatically: %s", reason.Message)
		m.countEnd(name)
	}
}

// activeSteps is for the profile of the tunnel, which may get a new name.
func (m *Manager) activeSteps() steps {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.steps(m.name)
}

func (m *Manager) status() *ipc.Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := &ipc.Status{State: m.state, Profiles: m.profiles(), Notice: m.notice, LoginURL: m.loginURL, LastLog: m.journal.lastID(), OnDemand: m.onDemand.status()}
	if m.state != ipc.Disconnected {
		st.Active = m.name
	}
	for _, name := range st.Profiles {
		p, err := m.load(name)
		if err != nil {
			continue
		}
		st.Details = append(st.Details, details(name, p, m.history.of(name)))
		if p.LocalNetwork {
			st.LocalNetwork = append(st.LocalNetwork, name)
		}
		if p.NoLogin() {
			st.WireGuard = append(st.WireGuard, name)
		}
	}
	if c := m.config; c != nil {
		st.Server = endpoints(c)
		st.Addresses, st.Routes, st.DNS = texts(c.Addresses), texts(c.AllowedIPs()), texts(c.DNS)
		st.DNSDomains = c.splitDNS()
		st.KeyExchange = keyExchange(c, m.session)
		if s := m.session; s != nil {
			st.Expires = s.Expires.Unix()
			st.Register = s.Session.Register && m.state == ipc.Connected
			if m.state == ipc.Connected {
				st.Biometrics = s.Biometrics
				if s.Session.Reset {
					st.Keys = s.Keys
				}
			}
			st.Routes = texts(s.Routes)
		}
		if stats, err := m.tunnel.Stats(); err == nil {
			if p := c.Path; p != nil && p.usesTLS(stats.Endpoint) {
				st.Server = p.FallbackAddress.String() + " (TLS)"
			}
			st.Rx, st.Tx = stats.Rx, stats.Tx
			if !stats.LastHandshake.IsZero() {
				st.LastHandshake = stats.LastHandshake.Unix()
			}
		}
	}
	return st
}

func keyExchange(c *tunnelConfig, s *Session) string {
	switch {
	case s != nil:
		return proto.KeyExchange
	case c.Peers[0].PresharedKey != (wgtypes.Key{}):
		return "X25519 + PSK"
	}
	return "X25519"
}

func details(name string, p *conf.Profile, last connectionTimes) *ipc.Details {
	d := &ipc.Details{
		Name: name, PublicKey: p.PrivateKey.PublicKey().String(), Connected: last.Connected, Disconnected: last.Disconnected,
	}
	if p.WireGuard == nil {
		d.Endpoint, d.ServerKeys = p.Endpoint, []string{p.ServerKey.String()}
		return d
	}
	var servers []string
	for _, peer := range p.WireGuard.Peers {
		d.ServerKeys = append(d.ServerKeys, peer.PublicKey.String())
		if peer.Endpoint != "" {
			servers = append(servers, peer.Endpoint)
		}
	}
	d.Endpoint = strings.Join(servers, ", ")
	return d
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
