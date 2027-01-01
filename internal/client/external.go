package client

import (
	"context"
	"errors"
	"net/netip"

	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/wg"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// External is a tunnel that somebody else sets up than the Manager, like the apps for
// smartphones.
type External struct {
	PrivateKey wgtypes.Key
	ListenPort uint16
	Addresses  []netip.Prefix
	DNS        []netip.Addr
	DNSDomains []string // empty if DNS gets all names
	MTU        int
	Peers      []*wg.Peer
}

// Prepare returns the tunnel for a profile without a second factor. In the mode Basic
// it asks the server for the settings.
func Prepare(ctx context.Context, p *conf.Profile) (*External, error) {
	var c *tunnelConfig
	switch {
	case p.WireGuard != nil:
		var err error
		if c, _, err = wireGuardConfig(ctx, p); err != nil {
			return nil, err
		}
	case p.Basic:
		s, err := FetchSettings(ctx, p)
		if err != nil {
			return nil, err
		}
		c = s.config()
	default:
		return nil, errors.New("this profile needs a second factor, which is not possible yet")
	}
	return &External{
		PrivateKey: c.PrivateKey, ListenPort: c.ListenPort, Addresses: c.Addresses,
		DNS: c.DNS, DNSDomains: c.splitDNS(), MTU: c.mtu(), Peers: c.Peers,
	}, nil
}
