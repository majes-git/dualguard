// Package mobile is the core of the apps for smartphones. gomobile makes a library for
// Java, Kotlin and Swift from it, so its API has only simple types. Lists are strings
// with one item per line.
//
// This is a prototype for the modes WireGuard and Basic. There is no second factor, no
// VPN over TLS and no reaction to a new network yet.
package mobile

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/majes-git/dualguard/internal/client"
	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/mux"
	"github.com/majes-git/dualguard/internal/wg"
	"golang.zx2c4.com/wireguard/tun"
)

const timeout = 30 * time.Second

// Resolver sends a DNS query to the servers of the network below the VPN and returns
// the answer.
type Resolver interface {
	Query(query []byte) ([]byte, error)
}

// ImportProfile returns the profile for the text of a file or a QR code. It exchanges a
// one-time code for the keys of this device, which works only once.
func ImportProfile(text, name string) (string, error) {
	code, err := conf.ParseImport([]byte(text))
	if err != nil {
		return "", err
	}
	if code != nil {
		if name != "" {
			code.Name = name
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		p, err := client.Import(ctx, code)
		if err != nil {
			return "", err
		}
		return string(p.Format()), nil
	}
	p, err := conf.ParseProfile([]byte(text))
	if err != nil {
		return "", err
	}
	if name != "" {
		p.Name = name
	}
	if err := conf.CheckProfileName(p.Name); err != nil {
		return "", err
	}
	return string(p.Format()), nil
}

// Name returns the name in a profile.
func Name(profile string) (string, error) {
	p, err := conf.ParseProfile([]byte(profile))
	if err != nil {
		return "", err
	}
	return p.Name, nil
}

// VPN is the one VPN of the system with all tunnels in it. After Connect and
// Disconnect, the app creates an interface with Settings and passes it to SetDevice.
type VPN struct {
	mu      sync.Mutex
	mux     *mux.Mux
	tunnels []*tunnel
}

type tunnel struct {
	name      string
	addresses []netip.Addr
	routes    []netip.Prefix
	mtu       int
	device    wg.Device
}

// NewVPN starts without a tunnel.
func NewVPN(system Resolver) (*VPN, error) {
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
	return &VPN{mux: m}, nil
}

// Connect adds the tunnel of a profile to those that run already.
func (v *VPN) Connect(profile string) error {
	p, err := conf.ParseProfile([]byte(profile))
	if err != nil {
		return err
	}
	if v.find(p.Name) != nil {
		return fmt.Errorf("%s is connected already", p.Name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c, err := client.Prepare(ctx, p)
	if err != nil {
		return err
	}
	t := &tunnel{name: p.Name, mtu: c.MTU}
	for _, a := range c.Addresses {
		t.addresses = append(t.addresses, a.Addr())
	}
	for _, peer := range c.Peers {
		t.routes = append(t.routes, peer.AllowedIPs...)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if slices.ContainsFunc(v.tunnels, func(o *tunnel) bool { return o.name == t.name }) {
		return fmt.Errorf("%s is connected already", p.Name)
	}
	t.device = wg.NewWithTUN(t.name, v.mux.Add(mux.Config{
		Addresses: t.addresses, Routes: t.routes, MTU: t.mtu, DNS: c.DNS, Domains: c.DNSDomains,
	}))
	for _, peer := range c.Peers {
		if err := t.device.SetPeer(peer); err != nil {
			t.device.Close()
			return err
		}
	}
	if err := t.device.Configure(c.PrivateKey, c.ListenPort, 0); err != nil {
		t.device.Close()
		return err
	}
	v.tunnels = append(v.tunnels, t)
	return nil
}

func (v *VPN) find(name string) *tunnel {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, t := range v.tunnels {
		if t.name == name {
			return t
		}
	}
	return nil
}

// Disconnect ends one tunnel. The others go on.
func (v *VPN) Disconnect(name string) error {
	t := v.find(name)
	if t == nil {
		return fmt.Errorf("%s is not connected", name)
	}
	v.mu.Lock()
	v.tunnels = slices.DeleteFunc(v.tunnels, func(o *tunnel) bool { return o == t })
	v.mu.Unlock()
	return t.device.Close()
}

// Close ends everything.
func (v *VPN) Close() {
	v.mu.Lock()
	tunnels := v.tunnels
	v.tunnels = nil
	v.mu.Unlock()
	for _, t := range tunnels {
		t.device.Close()
	}
	v.mux.Close()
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
	s := &Settings{DNS: mux.DNS.String(), MTU: v.tunnels[0].mtu}
	addresses := []netip.Prefix{netip.PrefixFrom(mux.Address4, 32)}
	routes := []netip.Prefix{netip.PrefixFrom(mux.DNS, 32)}
	for _, t := range v.tunnels {
		s.MTU = min(s.MTU, t.mtu)
		for _, a := range t.addresses {
			if six := netip.PrefixFrom(mux.Address6, 128); a.Is6() && !slices.Contains(addresses, six) {
				addresses = append(addresses, six)
			}
		}
		for _, r := range t.routes {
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
	var all []string
	for _, p := range prefixes {
		all = append(all, p.String())
	}
	return strings.Join(all, "\n")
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

// Status has one line for each tunnel: name, seconds since the last handshake or -1,
// received and sent bytes.
func (v *VPN) Status() (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	var all []string
	var failed error
	for _, t := range v.tunnels {
		peers, err := t.device.Stats()
		failed = errors.Join(failed, err)
		age, rx, tx := -1, uint64(0), uint64(0)
		for _, s := range peers {
			rx, tx = rx+s.Rx, tx+s.Tx
			if s.LastHandshake.IsZero() {
				continue
			}
			if since := max(0, int(time.Since(s.LastHandshake).Seconds())); age < 0 || since < age {
				age = since
			}
		}
		all = append(all, fmt.Sprintf("%s\t%d\t%d\t%d", t.name, age, rx, tx))
	}
	return strings.Join(all, "\n"), failed
}
