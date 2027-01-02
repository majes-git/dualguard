// Package mobile is the core of the apps for smartphones. gomobile makes a library for
// Java, Kotlin and Swift from it, so its API has only simple types. Lists are strings
// with one item per line, and everything with more parts is JSON.
package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/majes-git/dualguard/internal/client"
	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/lang"
	"github.com/majes-git/dualguard/internal/mux"
	"github.com/majes-git/dualguard/internal/proto"
	"github.com/majes-git/dualguard/internal/wg"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	timeout       = 60 * time.Second // also for a second address of the server and TLS
	logoutTimeout = 3 * time.Second
)

// Resolver sends a DNS query to the servers of the network below the VPN and returns
// the answer.
type Resolver interface {
	Query(query []byte) ([]byte, error)
}

// Listener gets what the app has to tell the user.
type Listener interface {
	// LoginRequired means that the session of a tunnel has ended. The tunnel stays and
	// blocks its networks until Connect or Disconnect.
	LoginRequired(name, reason string)
	// SettingsChanged has what the app stores for the next ConnectStored. With apply,
	// the tunnel still uses the old settings, until Apply.
	SettingsChanged(name, settings string, apply bool)
}

// Translate returns an error in the language with this code, if it is known.
func Translate(language, message string) string { return lang.Translate(language, message) }

// ImportProfile returns the profile for the text of a file or a QR code. It exchanges a
// one-time code for the keys of this device, which works only once. file is the name of
// the file, if there is one, because a WireGuard configuration has no name inside. A name
// in the list taken gets a number.
func ImportProfile(text, file, taken string) (string, error) {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(text)), "otpauth:") {
		return "", errors.New("this is the QR code for the authenticator app, scan the other one here")
	}
	code, err := conf.ParseImport([]byte(text))
	if err != nil {
		return "", err
	}
	if code != nil {
		code.Name = free(code.Name, taken)
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		p, err := client.Import(ctx, code)
		if err != nil {
			return "", err
		}
		return string(p.Format()), nil
	}
	p, _, err := conf.ParseImported([]byte(text))
	if err != nil {
		return "", err
	}
	if p.Name == "" {
		p.Name = conf.NameFromFile(file)
	}
	p.Name = free(p.Name, taken)
	if err := conf.CheckProfileName(p.Name); err != nil {
		return "", err
	}
	return string(p.Format()), nil
}

func free(name, taken string) string {
	all := strings.Split(taken, "\n")
	first := name
	for i := 2; slices.ContainsFunc(all, func(t string) bool { return strings.EqualFold(t, name) }); i++ {
		name = conf.NumberedName(first, i)
	}
	return name
}

// Rename returns the profile with another name.
func Rename(profile, name string) (string, error) {
	p, err := conf.ParseProfile([]byte(profile))
	if err != nil {
		return "", err
	}
	p.Name = conf.ProfileName(strings.TrimSpace(name))
	if err := conf.CheckProfileName(p.Name); err != nil {
		return "", err
	}
	return string(p.Format()), nil
}

// info is for the list of the profiles.
type info struct {
	Name   string `json:"name"`
	Mode   string `json:"mode"` // wireguard, basic or strong
	Server string `json:"server"`
	Key    string `json:"key"` // public, stays the same under another name
}

// Info returns the parts of a profile that the app shows.
func Info(profile string) (string, error) {
	p, err := conf.ParseProfile([]byte(profile))
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(info{p.Name, client.Mode(p), client.Servers(p), p.PrivateKey.PublicKey().String()})
	return string(b), err
}

// VPN is the one VPN of the system with all tunnels in it. After Connect and
// Disconnect, the app creates an interface with Settings and passes it to SetDevice.
type VPN struct {
	listener Listener
	mu       sync.Mutex
	mux      *mux.Mux
	tunnels  []*tunnel
	abort    context.CancelFunc // ends the Connect that is running
}

type tunnel struct {
	*client.External
	name      string
	mode      string
	addresses []netip.Addr
	device    wg.Device
	ctx       context.Context // until stop
	stop      context.CancelFunc
	ended     error // why it needs a new login, under VPN.mu
}

func (t *tunnel) close() {
	t.stop()
	t.device.Close()
}

// NewVPN starts without a tunnel.
func NewVPN(system Resolver, listener Listener) (*VPN, error) {
	m, err := mux.New(func(ctx context.Context, query []byte) ([]byte, error) {
		// The app has a timeout of its own, but do not rely on it.
		type result struct {
			answer []byte
			err    error
		}
		done := make(chan result, 1)
		go func() {
			answer, err := system.Query(query)
			done <- result{answer, err}
		}()
		select {
		case r := <-done:
			return r.answer, r.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	if err != nil {
		return nil, err
	}
	return &VPN{mux: m, listener: listener}, nil
}

// Connect adds the tunnel of a profile to those that run already. code is for a profile
// with a second factor. The result is the profile to store if the server has changed it,
// or else empty.
func (v *VPN) Connect(profile, code string) (string, error) {
	return v.connect(profile, client.Credential{Code: strings.ReplaceAll(code, " ", "")}, "", false)
}

// ConnectStored is Connect for a profile without a second factor. With settings from
// Listener.SettingsChanged, it works while the login port of the server does not answer.
func (v *VPN) ConnectStored(profile, settings string) (string, error) {
	return v.connect(profile, client.Credential{}, settings, false)
}

// Apply replaces a tunnel by one with other settings. Like after Connect, the app then
// needs a new interface.
func (v *VPN) Apply(profile, settings string) (string, error) {
	return v.connect(profile, client.Credential{}, settings, true)
}

// Login waits for the signature of a key in this device.
type Login struct {
	// Refused is why the server does not take this key, or empty. Then the user needs
	// a code. Unknown means that it will never take this key again.
	Refused string
	Unknown bool
	// Message is what the key has to sign, with ECDSA and SHA-256.
	Message []byte
	start   *client.BiometricLogin
}

// StartLogin prepares a login with a key, which is a SubjectPublicKeyInfo.
func StartLogin(profile string, key []byte) (*Login, error) {
	p, err := conf.ParseProfile([]byte(profile))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	// Java may use the array again.
	b, err := client.StartBiometricLogin(ctx, p, slices.Clone(key))
	var refused *client.ServerError
	if errors.As(err, &refused) && (refused.Code == proto.ErrNoBiometric || refused.Code == proto.ErrNoSecurityKey) {
		return &Login{Refused: err.Error(), Unknown: !refused.Forbidden}, nil
	}
	if err != nil {
		return nil, err
	}
	return &Login{Message: b.Message, start: b}, nil
}

// ConnectSigned is Connect with a signature instead of a code.
func (v *VPN) ConnectSigned(profile string, login *Login, signature []byte) (string, error) {
	return v.connect(profile, client.Credential{Biometric: login.start, Signature: slices.Clone(signature)}, "", false)
}

// Passkey is a login on a page of the server in the browser.
type Passkey struct {
	URL        string // the page to open
	login      *client.BrowserLogin
	credential client.Credential
	ctx        context.Context
	cancel     context.CancelFunc
}

// StartPasskey prepares a login with a passkey.
func StartPasskey(profile string) (*Passkey, error) {
	p, err := conf.ParseProfile([]byte(profile))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	b, err := client.StartBrowserLogin(ctx, p)
	if err != nil {
		return nil, err
	}
	k := &Passkey{URL: b.URL, login: b}
	k.ctx, k.cancel = context.WithCancel(context.Background())
	return k, nil
}

// Await returns after the user has confirmed the login in the browser, with an error if
// that did not work, or false after Cancel. Call it once.
func (k *Passkey) Await() (bool, error) {
	defer k.cancel()
	var err error
	k.credential, err = k.login.Wait(k.ctx)
	if errors.Is(err, context.Canceled) {
		return false, nil
	}
	return err == nil, err
}

// Cancel ends Await.
func (k *Passkey) Cancel() { k.cancel() }

// ConnectPasskey is Connect after Await instead of with a code.
func (v *VPN) ConnectPasskey(profile string, passkey *Passkey) (string, error) {
	return v.connect(profile, passkey.credential, "", false)
}

// PasskeyPage returns the address of a page that adds a passkey to a connected profile.
// It needs a new code.
func (v *VPN) PasskeyPage(name, code string) (string, error) {
	t, err := v.running(name)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return t.PasskeyPage(ctx, strings.ReplaceAll(code, " ", ""))
}

func (v *VPN) running(name string) (*tunnel, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	t := v.find(name)
	if t == nil {
		return nil, fmt.Errorf("%s is not connected", name)
	}
	return t, nil
}

// Register adds a key of this device for later logins to the profile, which has to be
// connected. It needs a new code. device is the name that the administrator sees.
func (v *VPN) Register(name, code string, key []byte, device string) error {
	t, err := v.running(name)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return t.Register(ctx, conf.Android, strings.ReplaceAll(code, " ", ""), slices.Clone(key), device)
}

func (v *VPN) connect(profile string, credential client.Credential, settings string, replace bool) (string, error) {
	p, err := conf.ParseProfile([]byte(profile))
	if err != nil {
		return "", err
	}
	if v.connected(p.Name) != replace {
		if replace {
			return "", fmt.Errorf("%s is not connected", p.Name)
		}
		return "", fmt.Errorf("%s is connected already", p.Name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	v.mu.Lock()
	v.abort = cancel
	v.mu.Unlock()
	e, err := client.Prepare(ctx, p, credential, settings)
	if err != nil {
		return "", err
	}
	t := &tunnel{External: e, name: p.Name, mode: client.Mode(p)}
	for _, a := range e.Addresses {
		t.addresses = append(t.addresses, a.Addr())
	}
	if err := v.add(t, replace); err != nil {
		return "", err
	}
	if e.Settings != "" {
		v.listener.SettingsChanged(p.Name, e.Settings, false)
	}
	if p.Basic {
		go v.refresh(t, e.Settings != "" || replace)
	}
	if p.Fallback != e.Fallback {
		p.Fallback = e.Fallback
		return string(p.Format()), nil
	}
	return "", nil
}

// Abort ends a Connect that still waits for the server.
func (v *VPN) Abort() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.abort != nil {
		v.abort()
	}
}

func (v *VPN) connected(name string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	t := v.find(name)
	return t != nil && t.ended == nil
}

const (
	refreshEvery = 24 * time.Hour
	refreshRetry = 15 * time.Minute
)

// refresh asks for changed settings now, unless they are fresh, and once a day.
func (v *VPN) refresh(t *tunnel, fresh bool) {
	next := time.Now().Round(0) // a phone that sleeps stops the other clock
	if fresh {
		next = next.Add(refreshEvery)
	}
	for {
		if now := time.Now().Round(0); !now.Before(next) {
			ctx, cancel := context.WithTimeout(t.ctx, timeout)
			settings, err := t.Refresh(ctx)
			cancel()
			if t.ctx.Err() != nil {
				return
			}
			next = now.Add(refreshEvery)
			if err != nil {
				next = now.Add(refreshRetry)
			} else if settings != "" {
				v.listener.SettingsChanged(t.name, settings, true)
				return // Apply makes another tunnel
			}
		}
		select {
		case <-t.ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}

// add starts a tunnel. It replaces one with the same name whose session has ended, or any
// with replace.
func (v *VPN) add(t *tunnel, replace bool) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	old := v.find(t.name)
	if old != nil && old.ended == nil && !replace {
		return fmt.Errorf("%s is connected already", t.name)
	}
	for _, o := range v.tunnels {
		if o != old {
			if err := conflict(t, o); err != nil {
				return err
			}
		}
	}
	in, err := v.mux.Add(mux.Config{
		Addresses: t.addresses, Routes: t.Routes, MTU: t.MTU, DNS: t.DNS, Domains: t.DNSDomains, Service: t.Service,
	})
	if err != nil {
		return err
	}
	t.device = wg.NewWithTUN(t.name, in)
	t.ctx, t.stop = context.WithCancel(context.Background())
	if err := t.Start(t.ctx, t.device, in.Dial); err != nil {
		t.close()
		return err
	}
	if old == nil && replace { // disconnected meanwhile
		t.close()
		return fmt.Errorf("%s is not connected", t.name)
	}
	if old != nil {
		v.tunnels[slices.Index(v.tunnels, old)] = t
		old.close()
	} else {
		v.tunnels = append(v.tunnels, t)
	}
	go func() {
		ended := t.Watch(t.ctx)
		if ended == nil {
			return
		}
		v.mu.Lock()
		t.ended = ended
		current := slices.Contains(v.tunnels, t)
		v.mu.Unlock()
		if current {
			v.listener.LoginRequired(t.name, ended.Error())
		}
	}()
	return nil
}

// conflict returns an error if two tunnels want the same. Otherwise, the longest route
// and the longest domain win.
func conflict(t, other *tunnel) error {
	for _, r := range t.Routes {
		if slices.Contains(other.Routes, r) {
			return fmt.Errorf("%s and %s both want the network %s, disconnect one of them", t.name, other.name, r)
		}
	}
	if len(t.DNS) == 0 || len(other.DNS) == 0 {
		return nil
	}
	if len(t.DNSDomains) == 0 && len(other.DNSDomains) == 0 {
		return fmt.Errorf("%s and %s both have DNS servers for all names, disconnect one of them", t.name, other.name)
	}
	for _, d := range t.DNSDomains {
		if slices.ContainsFunc(other.DNSDomains, func(o string) bool { return strings.EqualFold(o, d) }) {
			return fmt.Errorf("%s and %s both have DNS servers for %s, disconnect one of them", t.name, other.name, d)
		}
	}
	return nil
}

// find needs the lock.
func (v *VPN) find(name string) *tunnel {
	for _, t := range v.tunnels {
		if t.name == name {
			return t
		}
	}
	return nil
}

// Disconnect ends one tunnel and its session. The others go on.
func (v *VPN) Disconnect(name string) error {
	v.mu.Lock()
	t := v.find(name)
	ended := t != nil && t.ended != nil
	v.tunnels = slices.DeleteFunc(v.tunnels, func(o *tunnel) bool { return o == t })
	v.mu.Unlock()
	if t == nil {
		return fmt.Errorf("%s is not connected", name)
	}
	t.end(!ended)
	return nil
}

func (t *tunnel) end(logout bool) {
	if logout {
		ctx, cancel := context.WithTimeout(context.Background(), logoutTimeout)
		defer cancel()
		t.Logout(ctx) // without it, the session ends by itself
	}
	t.close()
}

// Close ends everything.
func (v *VPN) Close() {
	v.mu.Lock()
	tunnels := v.tunnels
	v.tunnels = nil
	v.mu.Unlock()
	var wait sync.WaitGroup
	for _, t := range tunnels {
		wait.Go(func() { t.end(true) })
	}
	wait.Wait()
	v.mux.Close()
}

// NetworkChanged tells the servers the new address of this device.
func (v *VPN) NetworkChanged() {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, t := range v.tunnels {
		wg.Refresh(t.device)
	}
}

// Settings is what the interface of the system needs.
type Settings struct {
	Addresses string // with prefix lengths
	Routes    string
	DNS       string
	MTU       int
	// Full means that a tunnel takes all traffic. Otherwise, the system has to let
	// IPv4 and IPv6 pass beside the VPN.
	Full bool
}

// Settings returns nil without a tunnel.
func (v *VPN) Settings() *Settings {
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.tunnels) == 0 {
		return nil
	}
	s := &Settings{DNS: mux.DNS.String(), MTU: v.tunnels[0].MTU}
	addresses := []netip.Prefix{netip.PrefixFrom(mux.Address4, 32)}
	routes := []netip.Prefix{netip.PrefixFrom(mux.DNS, 32)}
	for _, t := range v.tunnels {
		s.MTU = min(s.MTU, t.MTU)
		for _, a := range t.addresses {
			if six := netip.PrefixFrom(mux.Address6, 128); a.Is6() && !slices.Contains(addresses, six) {
				addresses = append(addresses, six)
			}
		}
		for _, r := range t.Routes {
			s.Full = s.Full || r.Bits() == 0
			if !slices.Contains(routes, r.Masked()) {
				routes = append(routes, r.Masked())
			}
		}
	}
	s.Addresses, s.Routes = lines(addresses), lines(routes)
	return s
}

func lines(prefixes []netip.Prefix) string {
	return strings.Join(texts(prefixes), "\n")
}

// SetDevice takes over the file descriptor of a new interface. Connections through
// the tunnels survive that.
func (v *VPN) SetDevice(fd int) error {
	d, err := openTUN(fd)
	if err != nil {
		return err
	}
	v.setDevice(d)
	return nil
}

func (v *VPN) setDevice(d tun.Device) { v.mux.SetDevice(d) }

// status describes one tunnel.
type status struct {
	Name      string   `json:"name"`
	State     string   `json:"state"`            // connecting, connected, interrupted or login
	Reason    string   `json:"reason,omitempty"` // for login
	Handshake int64    `json:"handshake"`        // Unix time, 0 if there was none
	Expires   int64    `json:"expires"`          // Unix time, 0 for never
	Received  uint64   `json:"received"`
	Sent      uint64   `json:"sent"`
	TLS       bool     `json:"tls"` // because UDP is blocked
	Servers   []string `json:"servers"`
	Addresses []string `json:"addresses"`
	Routes    []string `json:"routes"`
	DNS       []string `json:"dns"`
	Domains   []string `json:"domains"`
	CanAddKey bool     `json:"can_add_key"` // see Register
	// CanAddPasskey is for PasskeyPage.
	CanAddPasskey bool `json:"can_add_passkey"`
	// CanAddSecurityKey is for RegisterKey.
	CanAddSecurityKey bool `json:"can_add_security_key"`
}

// Status returns a list of all tunnels.
func (v *VPN) Status() (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	all := []status{}
	for _, t := range v.tunnels {
		stats, _ := t.Stats() // empty while the tunnel closes
		s := status{
			Name: t.name, State: "connected", Received: stats.Rx, Sent: stats.Tx, TLS: t.UsesTLS(stats),
			Servers: t.Endpoints(), Addresses: texts(t.addresses), Routes: texts(t.Routes), DNS: texts(t.DNS),
			Domains: append([]string{}, t.DNSDomains...), CanAddKey: t.CanRegister(conf.Android), CanAddPasskey: t.CanAddPasskey(),
			CanAddSecurityKey: t.CanRegister(conf.SecurityKey),
		}
		if !stats.LastHandshake.IsZero() {
			s.Handshake = stats.LastHandshake.Unix()
		}
		if !t.Expires.IsZero() {
			s.Expires = t.Expires.Unix()
		}
		switch works, starting := t.Works(stats, time.Now()); {
		case t.ended != nil:
			s.State, s.Reason = "login", t.ended.Error()
		case starting:
			s.State = "connecting"
		case !works:
			s.State = "interrupted"
		}
		all = append(all, s)
	}
	b, err := json.Marshal(all)
	return string(b), err
}

func texts[T fmt.Stringer](items []T) []string {
	all := []string{}
	for _, item := range items {
		all = append(all, item.String())
	}
	return all
}
