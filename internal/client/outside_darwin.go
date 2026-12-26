package client

import (
	"net/netip"

	"github.com/majes-git/dualguard/internal/relay"
	"github.com/majes-git/dualguard/internal/wg"
)

// On macOS, routes keep connections to the server out of the tunnel, see
// updateServerRoute.

func outsideTunnel(netip.Addr) relay.Control { return nil }

func leaveTunnel(*wg.Netstack, netip.Addr) error { return nil }
