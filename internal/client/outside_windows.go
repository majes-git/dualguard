package client

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"syscall"

	"github.com/majes-git/dualguard/internal/relay"
	"github.com/majes-git/dualguard/internal/wg"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/windows/driver"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// On Windows, sockets for the server are bound to the interface that would
// lead there without the tunnel. The filters of the official client let them
// pass, because they belong to the process of the tunnel service.

const (
	ipUnicastIf   = 31 // IP_UNICAST_IF
	ipv6UnicastIf = 31 // IPV6_UNICAST_IF
)

func outsideInterface(server netip.Addr) (uint32, error) {
	family := winipcfg.AddressFamily(windows.AF_INET)
	if server.Is6() {
		family = windows.AF_INET6
	}
	var tunnel winipcfg.LUID
	if adapter, err := driver.OpenAdapter(tunnelName); err == nil {
		tunnel = adapter.LUID()
		adapter.Close()
	}
	routes, err := winipcfg.GetIPForwardTable2(family)
	if err != nil {
		return 0, err
	}
	index, bits, metric := uint32(0), -1, uint64(0)
	for i := range routes {
		r := &routes[i]
		prefix := r.DestinationPrefix.Prefix()
		if r.InterfaceLUID == tunnel || prefix.Bits() < bits || !prefix.Contains(server) {
			continue
		}
		if row, err := r.InterfaceLUID.Interface(); err != nil || row.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		ip, err := r.InterfaceLUID.IPInterface(family)
		if err != nil {
			continue
		}
		if m := uint64(r.Metric) + uint64(ip.Metric); prefix.Bits() > bits || m < metric {
			index, bits, metric = r.InterfaceIndex, prefix.Bits(), m
		}
	}
	if bits < 0 {
		return 0, errors.New("no route to the server")
	}
	return index, nil
}

func outsideTunnel(server netip.Addr) relay.Control {
	return func(_, _ string, c syscall.RawConn) error {
		index, err := outsideInterface(server)
		if err != nil {
			return err
		}
		if err2 := c.Control(func(fd uintptr) {
			if server.Is4() { // in network byte order
				var b [4]byte
				binary.BigEndian.PutUint32(b[:], index)
				err = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIf, int(binary.NativeEndian.Uint32(b[:])))
			} else {
				err = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, ipv6UnicastIf, int(index))
			}
		}); err2 != nil {
			return err2
		}
		return err
	}
}

func leaveTunnel(n *wg.Netstack, server netip.Addr) error {
	index, err := outsideInterface(server)
	if err != nil {
		return err
	}
	b, ok := n.Bind().(conn.BindSocketToInterface)
	if !ok {
		return errors.New("the socket cannot be bound to an interface")
	}
	if server.Is4() {
		return b.BindSocketToInterface4(index, false)
	}
	return b.BindSocketToInterface6(index, false)
}
