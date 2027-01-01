// Package mux runs several tunnels behind one network interface. Android and iOS allow
// only one VPN at a time, so the system sees one interface with one address, and this
// package distributes the packets.
//
// The interface keeps its address while tunnels come and go, so that connections through
// the others survive. Each packet gets the address that the device has in its tunnel.
package mux

import (
	"errors"
	"log"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// Addresses of the interface and of the DNS server behind it. No server on the Internet
// has these: 198.18.0.0/15 is for tests (RFC 2544), and the others are random unique
// local addresses.
var (
	Address4 = netip.MustParseAddr("198.18.53.1")
	Address6 = netip.MustParseAddr("fd6b:91c4:2e07::1")
	DNS      = netip.MustParseAddr("198.18.53.2")
	dns6     = netip.MustParseAddr("fd6b:91c4:2e07::2") // only for queries to servers with IPv6
)

const (
	offset    = 16 // room for the headers of Linux and WireGuard
	queueSize = 256
	maxPacket = 65535
	// The DNS server remembers that long which answers are its own.
	flowTimeout = time.Minute
	// Android assigns a new interface to its network a moment after the app gets it. If
	// the old one with the same address ends before, it also ends all connections.
	handover = 5 * time.Second
)

// flow is a connection of the DNS server to another one in a tunnel. Its packets have
// the same address as those of the device.
type flow struct {
	proto  byte
	server netip.Addr
	port   uint16
}

// Mux connects tunnels with the interface.
type Mux struct {
	mu      sync.RWMutex
	device  tun.Device   // nil while there is none
	old     []tun.Device // wait for their end
	tunnels []*Tunnel
	dns     *dnsServer
}

// New starts the DNS server. system answers the names that belong to no tunnel.
func New(system Resolver) (*Mux, error) {
	m := &Mux{}
	var err error
	m.dns, err = newDNSServer(m, system)
	return m, err
}

// SetDevice replaces the interface. The old one is closed a bit later.
func (m *Mux) SetDevice(d tun.Device) {
	m.mu.Lock()
	old := m.device
	m.device = d
	if old != nil {
		m.old = append(m.old, old)
		time.AfterFunc(handover, func() { m.retire(old) })
	}
	m.mu.Unlock()
	if d != nil {
		go m.readDevice(d)
	}
}

// retire closes an old interface once.
func (m *Mux) retire(d tun.Device) {
	m.mu.Lock()
	i := slices.Index(m.old, d)
	if i >= 0 {
		m.old = slices.Delete(m.old, i, i+1)
	}
	m.mu.Unlock()
	if i >= 0 {
		d.Close()
	}
}

// Close also closes the interface, but not the WireGuard devices of the tunnels.
func (m *Mux) Close() {
	m.mu.Lock()
	all := m.old
	if m.device != nil {
		all = append(all, m.device)
	}
	m.device, m.old = nil, nil
	m.mu.Unlock()
	for _, d := range all {
		d.Close()
	}
	m.dns.close()
}

func (m *Mux) readDevice(d tun.Device) {
	bufs, sizes := make([][]byte, d.BatchSize()), make([]int, d.BatchSize())
	for i := range bufs {
		bufs[i] = make([]byte, offset+maxPacket)
	}
	for {
		n, err := d.Read(bufs, sizes, offset)
		for i := range n {
			m.fromDevice(bufs[i][offset : offset+sizes[i]])
		}
		if errors.Is(err, tun.ErrTooManySegments) {
			continue
		}
		if err != nil {
			if !errors.Is(err, os.ErrClosed) {
				log.Printf("reading from the interface: %v", err)
			}
			return
		}
	}
}

func (m *Mux) fromDevice(b []byte) {
	p, ok := parse(b)
	if !ok {
		return
	}
	if p.dst == DNS {
		m.dns.write(b)
		return
	}
	if t := m.route(p.dst); t != nil {
		t.send(&p)
	}
}

// route returns the tunnel with the longest matching route. The first one wins if
// several have the same.
func (m *Mux) route(dst netip.Addr) (best *Tunnel) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	bits := -1
	for _, t := range m.tunnels {
		for _, r := range t.routes {
			if r.Bits() > bits && r.Contains(dst) {
				best, bits = t, r.Bits()
			}
		}
	}
	return best
}

// toDevice drops the packet if there is no interface at the moment.
func (m *Mux) toDevice(buf []byte) error {
	m.mu.RLock()
	d := m.device
	m.mu.RUnlock()
	if d == nil {
		return nil
	}
	_, err := d.Write([][]byte{buf}, offset)
	if errors.Is(err, os.ErrClosed) {
		return nil // replaced in this moment
	}
	return err
}

// Config is what the mux has to know about a tunnel.
type Config struct {
	Addresses []netip.Addr // of this device in the tunnel
	Routes    []netip.Prefix
	MTU       int
	DNS       []netip.Addr
	Domains   []string // names for DNS, or nothing for all names
	// Service is only for Dial, so the apps of the device do not reach it.
	Service netip.AddrPort
}

// Tunnel is the interface of one WireGuard device.
type Tunnel struct {
	mux     *Mux
	address [2]netip.Addr // IPv4 and IPv6, invalid if the tunnel has none
	routes  []netip.Prefix
	mtu     int
	dns     []netip.Addr
	domains []string
	service netip.AddrPort
	local   *localStack // for Dial, nil without a service

	queue  chan []byte
	events chan tun.Event
	done   chan struct{}
	once   sync.Once

	flowMu sync.Mutex
	flows  map[flow]time.Time
}

// Add starts to send packets to a new tunnel. Close on the result ends that.
func (m *Mux) Add(c Config) (*Tunnel, error) {
	t := &Tunnel{
		mux: m, routes: c.Routes, mtu: c.MTU, dns: c.DNS, domains: c.Domains, service: c.Service,
		queue: make(chan []byte, queueSize), events: make(chan tun.Event, 1), done: make(chan struct{}),
		flows: make(map[flow]time.Time),
	}
	for _, a := range c.Addresses {
		if i := family(a); !t.address[i].IsValid() {
			t.address[i] = a
		}
	}
	if c.Service.IsValid() {
		var err error
		if t.local, err = newLocalStack(t, t.address[family(c.Service.Addr())]); err != nil {
			return nil, err
		}
	}
	t.events <- tun.EventUp
	m.mu.Lock()
	m.tunnels = append(m.tunnels, t)
	m.mu.Unlock()
	return t, nil
}

func family(a netip.Addr) int {
	if a.Is4() {
		return 0
	}
	return 1
}

// send gives a packet the address of this tunnel and hands a copy to WireGuard.
func (t *Tunnel) send(p *packet) {
	a := t.address[family(p.dst)]
	if !a.IsValid() {
		return
	}
	p.setSource(a)
	select {
	case t.queue <- slices.Clone(p.data):
	default: // WireGuard is too slow, as with a full queue in the system
	}
}

// sendDNS sends a packet of the DNS server and remembers where the answer belongs.
func (t *Tunnel) sendDNS(p *packet) {
	if port, _ := p.ports(); port != 0 {
		now := time.Now()
		t.flowMu.Lock()
		for f, used := range t.flows {
			if now.Sub(used) > flowTimeout {
				delete(t.flows, f)
			}
		}
		t.flows[flow{p.proto, p.dst, port}] = now
		t.flowMu.Unlock()
	}
	t.send(p)
}

func (t *Tunnel) forDNS(p *packet) bool {
	from, to := p.ports()
	if from != dnsPort {
		return false
	}
	t.flowMu.Lock()
	defer t.flowMu.Unlock()
	used, ok := t.flows[flow{p.proto, p.src, to}]
	return ok && time.Since(used) < flowTimeout
}

// Read implements tun.Device for WireGuard.
func (t *Tunnel) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case b := <-t.queue:
		sizes[0] = copy(bufs[0][offset:], b)
		return 1, nil
	case <-t.done:
		return 0, os.ErrClosed
	}
}

// Write implements tun.Device for packets that WireGuard has decrypted.
func (t *Tunnel) Write(bufs [][]byte, from int) (int, error) {
	for _, b := range bufs {
		p, ok := parse(b[from:])
		if !ok || p.dst != t.address[family(p.dst)] {
			continue
		}
		if t.local != nil && t.forLocal(&p) {
			t.local.tun.Write([][]byte{p.data}, 0)
			continue
		}
		if t.forDNS(&p) {
			p.setDestination(pick(p.dst, DNS, dns6))
			t.mux.dns.write(p.data)
			continue
		}
		p.setDestination(pick(p.dst, Address4, Address6))
		if from != offset {
			b = append(make([]byte, offset, offset+len(p.data)), p.data...)
		}
		if err := t.mux.toDevice(b); err != nil {
			return 0, err
		}
	}
	return len(bufs), nil
}

func pick(like, v4, v6 netip.Addr) netip.Addr {
	if like.Is4() {
		return v4
	}
	return v6
}

func (t *Tunnel) File() *os.File           { return nil }
func (t *Tunnel) MTU() (int, error)        { return t.mtu, nil }
func (t *Tunnel) Name() (string, error)    { return "mux", nil }
func (t *Tunnel) Events() <-chan tun.Event { return t.events }
func (t *Tunnel) BatchSize() int           { return 1 }

// Close is what WireGuard calls at the end.
func (t *Tunnel) Close() error {
	t.once.Do(func() {
		t.mux.mu.Lock()
		t.mux.tunnels = slices.DeleteFunc(t.mux.tunnels, func(o *Tunnel) bool { return o == t })
		t.mux.mu.Unlock()
		if t.local != nil {
			t.local.tun.Close()
		}
		close(t.done)
		close(t.events)
	})
	return nil
}
