package mux

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// localStack makes connections from this process through one tunnel. The system cannot
// do that, because the app itself is outside of the VPN. Two servers can have the same
// address, so each tunnel has its own stack.
type localStack struct {
	tun tun.Device
	net *netstack.Net
}

func newLocalStack(t *Tunnel, address netip.Addr) (*localStack, error) {
	if !address.IsValid() {
		return nil, errors.New("the tunnel has no address for the service")
	}
	d, n, err := netstack.CreateNetTUN([]netip.Addr{address}, nil, t.mtu)
	if err != nil {
		return nil, err
	}
	go func() {
		buf, sizes := make([]byte, maxPacket), make([]int, 1)
		for {
			if _, err := d.Read([][]byte{buf}, sizes, 0); err != nil {
				return
			}
			if p, ok := parse(buf[:sizes[0]]); ok {
				t.send(&p)
			}
		}
	}()
	return &localStack{d, n}, nil
}

// Dial connects to the service of the tunnel.
func (t *Tunnel) Dial(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	if t.local == nil || to != t.service {
		return nil, errors.New("this tunnel has no such service")
	}
	return t.local.net.DialContextTCPAddrPort(ctx, to)
}

func (t *Tunnel) forLocal(p *packet) bool {
	from, _ := p.ports()
	return p.proto == protoTCP && p.src == t.service.Addr() && from == t.service.Port()
}
