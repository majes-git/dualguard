package client

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/wg"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// tunnelConfig is what the operating system needs to set up a tunnel, either
// for a Session or for a common WireGuard server.
type tunnelConfig struct {
	PrivateKey    wgtypes.Key
	ListenPort    uint16 // 0 for a random one
	Addresses     []netip.Prefix
	DNS           []netip.Addr
	SearchDomains []string
	DNSDomains    []string // see splitDNS
	MTU           int      // 0 for the default
	LocalNetwork  bool     // see conf.Profile
	Metric        int      // see conf.Profile
	ServerMetric  bool     // Metric comes from the server, not from the profile
	Peers         []*wg.Peer
	Path          *path // nil if there is only UDP
	steps         steps // for problems that do not stop the connection
}

// AllowedIPs returns everything that goes through the tunnel.
func (c *tunnelConfig) AllowedIPs() []netip.Prefix {
	var all []netip.Prefix
	for _, p := range c.Peers {
		for _, a := range p.AllowedIPs {
			if !slices.Contains(all, a) {
				all = append(all, a)
			}
		}
	}
	return all
}

// fullTunnel reports whether the tunnel has a default route.
func (c *tunnelConfig) fullTunnel() bool {
	return slices.ContainsFunc(c.AllowedIPs(), func(p netip.Prefix) bool { return p.Bits() == 0 })
}

// splitDNS returns the domains whose names go to the DNS servers of the VPN, or
// nothing if these get all names. That is always so with a full tunnel, because
// Windows blocks the other servers there.
func (c *tunnelConfig) splitDNS() []string {
	if len(c.DNS) == 0 || len(c.DNSDomains) == 0 || c.fullTunnel() {
		return nil
	}
	domains := slices.Clone(c.DNSDomains)
	for _, d := range c.SearchDomains { // these complete short names
		if d = strings.ToLower(strings.TrimSuffix(d, ".")); !slices.Contains(domains, d) {
			domains = append(domains, d)
		}
	}
	return domains
}

// servers returns the addresses that receive the encrypted packets. These must
// not go into the tunnel.
func (c *tunnelConfig) servers() []netip.Addr {
	var endpoints []netip.AddrPort
	if c.Path != nil {
		endpoints = append(endpoints, c.Path.Endpoint, c.Path.FallbackAddress)
	} else {
		for _, p := range c.Peers {
			endpoints = append(endpoints, p.Endpoint)
		}
	}
	var all []netip.Addr
	for _, e := range endpoints {
		if a := e.Addr(); a.IsValid() && !slices.Contains(all, a) {
			all = append(all, a)
		}
	}
	return all
}

// reportMetric logs the metric that Windows uses for the tunnel, and who has
// chosen it.
func (c *tunnelConfig) reportMetric(metric string) {
	switch {
	case c.Metric == 0:
		c.steps.info("the metric of the tunnel is %s, chosen automatically", metric)
	case c.ServerMetric:
		c.steps.info("the metric of the tunnel is %s, set by the server", metric)
	default:
		c.steps.info("the metric of the tunnel is %s, set in the profile", metric)
	}
}

// mtu returns the size for systems without a default.
func (c *tunnelConfig) mtu() int {
	if c.MTU == 0 {
		return conf.DefaultMTU
	}
	return c.MTU
}

func (s *Session) config() *tunnelConfig {
	c := &tunnelConfig{
		PrivateKey: s.PrivateKey, Addresses: s.Addresses, DNS: s.DNS, DNSDomains: s.DNSDomains,
		MTU: s.MTU, LocalNetwork: s.LocalNetwork,
		Metric: s.Metric, ServerMetric: !s.ownMetric,
		Peers: []*wg.Peer{{
			PublicKey: s.ServerKey, PresharedKey: s.PresharedKey, Endpoint: s.Endpoint(),
			AllowedIPs: s.AllowedIPs(), Keepalive: keepalive,
		}},
	}
	if s.Path.FallbackURL != "" {
		c.Path = &s.Path
	}
	return c
}

// wireGuardConfig looks up the servers of a WireGuard profile. All of them get
// a keepalive, because that starts the handshake which proves that the server
// answers. The peers in quiet have none in the profile, so it has to be turned
// off afterwards.
func wireGuardConfig(ctx context.Context, p *conf.Profile) (c *tunnelConfig, quiet []wgtypes.Key, err error) {
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	w := p.WireGuard
	c = &tunnelConfig{
		PrivateKey: p.PrivateKey, ListenPort: w.ListenPort, Addresses: w.Addresses, DNS: w.DNS,
		SearchDomains: w.SearchDomains, DNSDomains: p.DNSDomains, MTU: w.MTU, LocalNetwork: p.LocalNetwork, Metric: p.Metric,
	}
	for _, from := range w.Peers {
		peer := &wg.Peer{
			PublicKey: from.PublicKey, PresharedKey: from.PresharedKey,
			AllowedIPs: from.AllowedIPs, Keepalive: from.Keepalive,
		}
		if from.Endpoint != "" {
			servers, err := resolve(ctx, from.Endpoint)
			if err != nil {
				return nil, nil, fmt.Errorf("%w: %v", ErrUnreachable, err)
			}
			peer.Endpoint = servers[0]
			if peer.Keepalive == 0 {
				peer.Keepalive = keepalive
				quiet = append(quiet, peer.PublicKey)
			}
		}
		c.Peers = append(c.Peers, peer)
	}
	return c, quiet, nil
}

// total adds up the statistics of all peers. The tunnel works if one of them
// answers.
func total(peers map[wgtypes.Key]wg.Stats) wg.Stats {
	var sum wg.Stats
	for _, s := range peers {
		sum.Rx += s.Rx
		sum.Tx += s.Tx
		if s.LastHandshake.After(sum.LastHandshake) {
			sum.LastHandshake = s.LastHandshake
		}
		if len(peers) == 1 {
			sum.Endpoint = s.Endpoint
		}
	}
	return sum
}

// idleCheck tells a WireGuard tunnel without traffic, whose handshake may be
// old, from one whose packets get no answer.
type idleCheck struct {
	stale bool
	tx    uint64 // when the handshake became stale
}

// waiting reports whether something was sent since the handshake is stale.
func (i *idleCheck) waiting(stats wg.Stats, now time.Time) bool {
	if now.Round(0).Sub(stats.LastHandshake) < staleAfter {
		*i = idleCheck{}
		return false
	}
	if !i.stale {
		*i = idleCheck{true, stats.Tx}
	}
	return stats.Tx > i.tx
}

// routesOf returns the networks of a peer for Windows. With a metric, another
// default route could win over the one of the tunnel, and the filters would then
// block everything. Two halves always win. The default route stays beside them,
// because it turns the filters on.
func (c *tunnelConfig) routesOf(p *wg.Peer) []netip.Prefix {
	routes := slices.Clone(p.AllowedIPs)
	if c.Metric == 0 {
		return routes
	}
	all := c.AllowedIPs()
	for _, r := range p.AllowedIPs {
		if r.Bits() != 0 {
			continue
		}
		halves := []string{"0.0.0.0/1", "128.0.0.0/1"}
		if r.Addr().Is6() {
			halves = []string{"::/1", "8000::/1"}
		}
		for _, half := range halves {
			if h := netip.MustParsePrefix(half); !slices.Contains(all, h) {
				routes = append(routes, h)
			}
		}
	}
	return routes
}
