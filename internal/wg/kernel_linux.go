package wg

import (
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type kernel struct {
	name string
	ctrl *wgctrl.Client
}

// New creates an interface. It prefers the kernel and falls back to
// wireguard-go.
func New(name string, mtu int, forceUserspace bool) (Device, error) {
	if !forceUserspace {
		if d, err := newKernel(name, mtu); err != errNoKernel {
			return d, err
		}
	}
	return NewUserspace(name, mtu)
}

func newKernel(name string, mtu int) (Device, error) {
	// BusyBox takes "mtu" here for the name of the interface.
	out, err := exec.Command("ip", "link", "add", name, "type", "wireguard").CombinedOutput()
	if err != nil {
		// The second one is from iproute2, or from BusyBox with musl as "Not supported".
		if text := strings.ToLower(string(out)); strings.Contains(text, "unknown device type") || strings.Contains(text, "not supported") {
			return nil, errNoKernel
		}
		return nil, fmt.Errorf("creating interface %s: %v: %s", name, err, strings.TrimSpace(string(out)))
	}
	ctrl, err := wgctrl.New()
	if err == nil {
		if out, e := exec.Command("ip", "link", "set", name, "mtu", fmt.Sprint(mtu)).CombinedOutput(); e != nil {
			ctrl.Close()
			err = fmt.Errorf("setting the MTU of interface %s: %v: %s", name, e, strings.TrimSpace(string(out)))
		}
	}
	if err != nil {
		exec.Command("ip", "link", "del", name).Run()
		return nil, err
	}
	return &kernel{name, ctrl}, nil
}

func (k *kernel) Name() string { return k.name }
func (k *kernel) Kind() string { return "kernel" }

func (k *kernel) Close() error {
	k.ctrl.Close()
	return exec.Command("ip", "link", "del", k.name).Run()
}

func (k *kernel) Configure(privateKey wgtypes.Key, listenPort uint16, fwmark int) error {
	port := int(listenPort)
	return k.ctrl.ConfigureDevice(k.name, wgtypes.Config{PrivateKey: &privateKey, ListenPort: &port, FirewallMark: &fwmark})
}

func (k *kernel) peer(p wgtypes.PeerConfig) error {
	return k.ctrl.ConfigureDevice(k.name, wgtypes.Config{Peers: []wgtypes.PeerConfig{p}})
}

func (k *kernel) SetPeer(p *Peer) error {
	c := wgtypes.PeerConfig{
		PublicKey: p.PublicKey, PresharedKey: &p.PresharedKey,
		PersistentKeepaliveInterval: &p.Keepalive, ReplaceAllowedIPs: true,
	}
	if p.Endpoint.IsValid() {
		c.Endpoint = net.UDPAddrFromAddrPort(p.Endpoint)
	}
	for _, a := range p.AllowedIPs {
		c.AllowedIPs = append(c.AllowedIPs, net.IPNet{
			IP: a.Addr().AsSlice(), Mask: net.CIDRMask(a.Bits(), a.Addr().BitLen()),
		})
	}
	return k.peer(c)
}

func (k *kernel) SetPresharedKey(peer, psk wgtypes.Key) error {
	return k.peer(wgtypes.PeerConfig{PublicKey: peer, UpdateOnly: true, PresharedKey: &psk})
}

func (k *kernel) SetEndpoint(peer wgtypes.Key, endpoint netip.AddrPort, keepalive time.Duration) error {
	off := time.Duration(0)
	c := wgtypes.PeerConfig{
		PublicKey: peer, UpdateOnly: true, Endpoint: net.UDPAddrFromAddrPort(endpoint), PersistentKeepaliveInterval: &off,
	}
	if err := k.peer(c); err != nil {
		return err
	}
	c.PersistentKeepaliveInterval = &keepalive // sends the first one
	return k.peer(c)
}

func (k *kernel) SetKeepalive(peer wgtypes.Key, interval time.Duration) error {
	return k.peer(wgtypes.PeerConfig{PublicKey: peer, UpdateOnly: true, PersistentKeepaliveInterval: &interval})
}

func (k *kernel) RemovePeer(peer wgtypes.Key) error {
	return k.peer(wgtypes.PeerConfig{PublicKey: peer, Remove: true})
}

func (k *kernel) Stats() (map[wgtypes.Key]Stats, error) {
	d, err := k.ctrl.Device(k.name)
	if err != nil {
		return nil, err
	}
	stats := map[wgtypes.Key]Stats{}
	for _, p := range d.Peers {
		s := Stats{Rx: uint64(p.ReceiveBytes), Tx: uint64(p.TransmitBytes)}
		if p.LastHandshakeTime.Unix() > 0 {
			s.LastHandshake = p.LastHandshakeTime
		}
		if p.Endpoint != nil {
			s.Endpoint = unmap(p.Endpoint.AddrPort())
		}
		stats[p.PublicKey] = s
	}
	return stats, nil
}

func unmap(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}
