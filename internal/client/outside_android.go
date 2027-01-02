package client

import (
	"net/netip"

	"github.com/majes-git/dualguard/internal/relay"
	"github.com/majes-git/dualguard/internal/wg"
)

// The app keeps itself out of its VPN, and may not set a mark.

func outsideTunnel(netip.Addr) relay.Control { return nil }

func leaveTunnel(*wg.Netstack, netip.Addr) error { return nil }
