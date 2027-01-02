//go:build !android

package client

import (
	"net/netip"
	"syscall"

	"github.com/majes-git/dualguard/internal/relay"
	"github.com/majes-git/dualguard/internal/wg"
	"golang.org/x/sys/unix"
)

// The functions here keep connections to the server out of the tunnel. On
// Linux, the routing rules make an exception for the mark.

func outsideTunnel(netip.Addr) relay.Control {
	return func(_, _ string, c syscall.RawConn) error {
		var err error
		if err2 := c.Control(func(fd uintptr) {
			err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, fwmark)
		}); err2 != nil {
			return err2
		}
		return err
	}
}

func leaveTunnel(n *wg.Netstack, _ netip.Addr) error { return n.SetFwmark(fwmark) }
