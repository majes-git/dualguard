// Package wg controls WireGuard devices: the implementation in the Linux
// kernel, wireguard-go with a network interface, and wireguard-go with a
// network stack inside this process.
package wg

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type Peer struct {
	PublicKey    wgtypes.Key
	PresharedKey wgtypes.Key
	Endpoint     netip.AddrPort // optional
	AllowedIPs   []netip.Prefix
	Keepalive    time.Duration
}

type Stats struct {
	Endpoint      netip.AddrPort
	LastHandshake time.Time // zero if there was none
	Rx, Tx        uint64
}

// Device is a WireGuard device with an interface in the operating system.
type Device interface {
	Name() string
	// Kind names the implementation.
	Kind() string
	Configure(privateKey wgtypes.Key, listenPort uint16, fwmark int) error
	// SetPeer adds or replaces a peer.
	SetPeer(*Peer) error
	// SetPresharedKey changes the key for the next handshake of a peer. The
	// current session stays usable.
	SetPresharedKey(peer, psk wgtypes.Key) error
	// SetKeepalive changes the interval of a peer, 0 turns it off.
	SetKeepalive(peer wgtypes.Key, interval time.Duration) error
	RemovePeer(wgtypes.Key) error
	// SetEndpoint moves a peer and tells it at once with a keepalive.
	SetEndpoint(peer wgtypes.Key, endpoint netip.AddrPort, keepalive time.Duration) error
	Stats() (map[wgtypes.Key]Stats, error)
	Close() error
}

type userspace struct {
	name string
	dev  *device.Device
}

func logger(name string) *device.Logger {
	return &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf:   func(format string, args ...any) { log.Printf(name+": "+format, args...) },
	}
}

// NewUserspace creates an interface that is served by wireguard-go.
func NewUserspace(name string, mtu int) (Device, error) {
	t, err := tun.CreateTUN(name, mtu)
	if err != nil {
		return nil, fmt.Errorf("creating interface %s: %w", name, err)
	}
	if real, err := t.Name(); err == nil {
		name = real
	}
	return &userspace{name, device.NewDevice(t, conn.NewDefaultBind(), logger(name))}, nil
}

// NewWithTUN serves an interface that somebody else has created. Close closes it.
func NewWithTUN(name string, t tun.Device) Device {
	return &userspace{name, device.NewDevice(t, conn.NewDefaultBind(), logger(name))}
}

// Refresh tells the servers a new address at once after a change of the network. It does
// nothing for other devices than those of NewWithTUN and NewUserspace.
func Refresh(d Device) error {
	u, ok := d.(*userspace)
	if !ok {
		return nil
	}
	err := u.dev.BindUpdate() // with new sockets
	u.dev.SendKeepalivesToPeersWithCurrentKeypair()
	return err
}

func (u *userspace) Name() string { return u.name }
func (u *userspace) Kind() string { return "wireguard-go" }
func (u *userspace) Close() error { u.dev.Close(); return nil }

func (u *userspace) Configure(privateKey wgtypes.Key, listenPort uint16, fwmark int) error {
	if err := u.dev.IpcSet(interfaceConfig(privateKey, listenPort, fwmark)); err != nil {
		return err
	}
	return u.dev.Up()
}

func interfaceConfig(privateKey wgtypes.Key, listenPort uint16, fwmark int) string {
	s := fmt.Sprintf("private_key=%x\nlisten_port=%d\n", privateKey[:], listenPort)
	if fwmark != 0 {
		s += fmt.Sprintf("fwmark=%d\n", fwmark)
	}
	return s
}

func (p *Peer) uapi() string {
	var b strings.Builder
	fmt.Fprintf(&b, "public_key=%x\npreshared_key=%x\nreplace_allowed_ips=true\n", p.PublicKey[:], p.PresharedKey[:])
	fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", int(p.Keepalive.Seconds()))
	if p.Endpoint.IsValid() {
		fmt.Fprintf(&b, "endpoint=%s\n", p.Endpoint)
	}
	for _, a := range p.AllowedIPs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", a)
	}
	return b.String()
}

func (u *userspace) SetPeer(p *Peer) error { return u.dev.IpcSet(p.uapi()) }

func (u *userspace) SetPresharedKey(peer, psk wgtypes.Key) error {
	return u.dev.IpcSet(fmt.Sprintf("public_key=%x\nupdate_only=true\npreshared_key=%x\n", peer[:], psk[:]))
}

func (u *userspace) SetEndpoint(peer wgtypes.Key, endpoint netip.AddrPort, keepalive time.Duration) error {
	config := fmt.Sprintf("public_key=%x\nupdate_only=true\nendpoint=%s\npersistent_keepalive_interval=", peer[:], endpoint)
	if err := u.dev.IpcSet(config + "0\n"); err != nil {
		return err
	}
	// Switching keepalives on sends the first one.
	return u.dev.IpcSet(config + fmt.Sprintf("%d\n", int(keepalive.Seconds())))
}

func (u *userspace) SetKeepalive(peer wgtypes.Key, interval time.Duration) error {
	return u.dev.IpcSet(fmt.Sprintf("public_key=%x\nupdate_only=true\npersistent_keepalive_interval=%d\n", peer[:], int(interval.Seconds())))
}

func (u *userspace) RemovePeer(peer wgtypes.Key) error {
	return u.dev.IpcSet(fmt.Sprintf("public_key=%x\nremove=true\n", peer[:]))
}

func (u *userspace) Stats() (map[wgtypes.Key]Stats, error) {
	text, err := u.dev.IpcGet()
	if err != nil {
		return nil, err
	}
	stats := map[wgtypes.Key]Stats{}
	var peer wgtypes.Key
	for sc := bufio.NewScanner(strings.NewReader(text)); sc.Scan(); {
		key, value, _ := strings.Cut(sc.Text(), "=")
		s := stats[peer]
		switch key {
		case "public_key":
			b, err := hex.DecodeString(value)
			if err != nil {
				return nil, err
			}
			if peer, err = wgtypes.NewKey(b); err != nil {
				return nil, err
			}
			stats[peer] = Stats{}
			continue
		case "endpoint":
			s.Endpoint, _ = netip.ParseAddrPort(value)
		case "last_handshake_time_sec":
			if n, _ := strconv.ParseInt(value, 10, 64); n > 0 {
				s.LastHandshake = time.Unix(n, 0)
			}
		case "rx_bytes":
			s.Rx, _ = strconv.ParseUint(value, 10, 64)
		case "tx_bytes":
			s.Tx, _ = strconv.ParseUint(value, 10, 64)
		default:
			continue
		}
		stats[peer] = s
	}
	return stats, nil
}

// Netstack is a WireGuard device whose traffic never reaches the operating
// system. Only this process can use it.
type Netstack struct {
	dev  *device.Device
	net  *netstack.Net
	bind conn.Bind
}

func NewNetstack(addrs []netip.Addr, mtu int, privateKey wgtypes.Key, listenPort uint16) (*Netstack, error) {
	t, n, err := netstack.CreateNetTUN(addrs, nil, mtu)
	if err != nil {
		return nil, err
	}
	// On Windows, the default bind stops to receive at some point after a peer
	// has closed its socket.
	bind := conn.NewStdNetBind()
	d := device.NewDevice(t, bind, logger("login"))
	if err = d.IpcSet(interfaceConfig(privateKey, listenPort, 0)); err == nil {
		err = d.Up()
	}
	if err != nil {
		d.Close()
		return nil, err
	}
	return &Netstack{d, n, bind}, nil
}

func (n *Netstack) SetPeer(p *Peer) error { return n.dev.IpcSet(p.uapi()) }

// SetFwmark marks the encrypted packets on Linux.
func (n *Netstack) SetFwmark(mark int) error { return n.dev.IpcSet(fmt.Sprintf("fwmark=%d\n", mark)) }

// Bind returns the socket for the encrypted packets.
func (n *Netstack) Bind() conn.Bind { return n.bind }

// WaitForHandshake reports whether the peer answers in time.
func (n *Netstack) WaitForHandshake(ctx context.Context, timeout time.Duration) bool {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		stats, err := n.Device().Stats()
		if err != nil {
			return false
		}
		for _, s := range stats {
			if !s.LastHandshake.IsZero() {
				return true
			}
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (n *Netstack) RemovePeer(peer wgtypes.Key) error {
	return n.dev.IpcSet(fmt.Sprintf("public_key=%x\nremove=true\n", peer[:]))
}

func (n *Netstack) Listen(port uint16) (net.Listener, error) {
	return n.net.ListenTCPAddrPort(netip.AddrPortFrom(netip.Addr{}, port))
}

// ListenPacket is for UDP.
func (n *Netstack) ListenPacket(port uint16) (net.PacketConn, error) {
	return n.net.ListenUDPAddrPort(netip.AddrPortFrom(netip.Addr{}, port))
}

func (n *Netstack) Dial(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	return n.net.DialContextTCPAddrPort(ctx, addr)
}

// Device returns n as the data device of a server. Tests use this to run
// without privileges.
func (n *Netstack) Device() Device { return &userspace{"netstack", n.dev} }

func (n *Netstack) Close() { n.dev.Close() }

var errNoKernel = errors.New("the kernel does not support WireGuard")
