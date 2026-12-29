package client

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"net/url"
	"time"

	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/relay"
	"github.com/majes-git/dualguard/internal/wg"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	pathInterval = time.Second
	// If packets leave and nothing comes back for this long, the way to the
	// server is blocked: WireGuard answers everything within ten seconds.
	stallTime = 15 * time.Second
	// WireGuard repeats the first handshake after five seconds.
	firstHandshake = 6 * time.Second
	probeTimeout   = 6 * time.Second
	// While TLS is in use, look for UDP this often.
	returnInterval = 5 * time.Minute

	// Sizes in WireGuard packets.
	keepaliveSize = 32
	handshakeSize = 148
)

// path is the way to the server: UDP, or TLS where UDP is blocked. The
// tunnel service on Windows gets it as JSON.
type path struct {
	Endpoint      netip.AddrPort // of the data tunnel over UDP
	LoginEndpoint netip.AddrPort
	LoginKey      wgtypes.Key
	LoginPSK      wgtypes.Key
	ServerKey     wgtypes.Key // of the login tunnel

	FallbackURL     string // empty without TLS
	FallbackAddress netip.AddrPort
	TLS             bool // UDP did not work for the login
}

// endpointSetter is a data tunnel that can change between UDP and TLS.
type endpointSetter interface {
	Stats() (wg.Stats, error)
	setEndpoint(netip.AddrPort) error
}

// resolveFallback returns the addresses for TLS, like resolve.
func (w *path) resolveFallback(ctx context.Context) ([]netip.AddrPort, error) {
	u, err := url.Parse(w.FallbackURL)
	if err != nil {
		return nil, err
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return resolve(ctx, net.JoinHostPort(u.Hostname(), port))
}

// update takes over the address that the server has sent.
func (w *path) update(ctx context.Context, p *conf.Profile, address string) {
	if p.NoFallback || address != "" && conf.CheckFallback(address) != nil {
		address = ""
	}
	if w.TLS && address == "" { // it just worked
		return
	}
	if address != w.FallbackURL && !w.TLS {
		w.FallbackURL, w.FallbackAddress = address, netip.AddrPort{}
	}
	if w.FallbackURL == "" || w.FallbackAddress.IsValid() {
		return
	}
	// This has to happen before the tunnel exists, which may take over DNS.
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	servers, err := w.resolveFallback(ctx)
	if err != nil {
		stepsOf(ctx).warn("the VPN over TLS is not available: %v", err)
		w.FallbackURL = ""
		return
	}
	w.FallbackAddress = sameFamily(servers, w.LoginEndpoint.Addr())
}

// usesTLS tells from the endpoint of the tunnel whether TLS is in use.
func (w *path) usesTLS(endpoint netip.AddrPort) bool {
	return w.FallbackURL != "" && endpoint.IsValid() && endpoint.Addr().IsLoopback() && endpoint != w.Endpoint
}

// probe reports whether the server answers over UDP. It uses the login port,
// because WireGuard allows only one tunnel with the key of the session.
func (w *path) probe(ctx context.Context) bool {
	tunnel, err := w.loginTunnel(w.LoginEndpoint, func(n *wg.Netstack) error { return leaveTunnel(n, w.LoginEndpoint.Addr()) })
	if err != nil {
		log.Printf("looking for UDP: %v", err)
		return false
	}
	defer tunnel.Close()
	return tunnel.WaitForHandshake(ctx, probeTimeout)
}

// start prepares the way before the tunnel exists. If the login needed TLS,
// the first handshake already uses it, and the result is the endpoint for it.
func (w *path) start(ctx context.Context) (*pathRunner, netip.AddrPort) {
	r := &pathRunner{path: w}
	if w.TLS && r.useTLS(ctx) {
		return r, r.relay.Endpoint()
	}
	return r, w.Endpoint
}

func (r *pathRunner) close() {
	if r != nil && r.relay != nil {
		r.relay.Close()
	}
}

// run changes between UDP and TLS while the tunnel exists.
func (r *pathRunner) run(ctx context.Context, t endpointSetter) {
	r.tunnel = t
	defer r.close()
	if r.TLS && r.relay == nil {
		r.useTLS(ctx)
	}
	r.reset(time.Now())
	tick := time.NewTicker(pathInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			r.check(ctx, time.Now())
		}
	}
}

type pathRunner struct {
	*path
	tunnel endpointSetter // nil before it exists
	relay  *relay.Client  // nil while UDP is in use

	checked    time.Time
	progress   time.Time // when the last packet came
	rx, tx     uint64    // at that time
	waitUntil  time.Time // no other attempt before
	delay      time.Duration
	returnedAt time.Time // from TLS to UDP
	stay       bool      // UDP only works for the login, so keep TLS
	nextProbe  time.Time
	connection int // of the relay
}

func (r *pathRunner) reset(now time.Time) {
	r.checked, r.progress = now, now
	if stats, err := r.tunnel.Stats(); err == nil {
		r.rx, r.tx = stats.Rx, stats.Tx
	}
}

// stalled reports whether packets leave but none come back. Keepalives get no
// answer, so they do not count.
func (r *pathRunner) stalled(stats wg.Stats, now time.Time) bool {
	silence := now.Sub(r.progress)
	if stats.LastHandshake.IsZero() {
		return silence >= firstHandshake
	}
	keepalives := uint64(silence/keepalive) + 2
	return silence >= stallTime && stats.Tx-r.tx >= keepalives*keepaliveSize+2*handshakeSize
}

func (r *pathRunner) check(ctx context.Context, now time.Time) {
	stats, err := r.tunnel.Stats()
	if err != nil { // on Windows, the tunnel is not ready at first
		r.checked, r.progress = now, now
		return
	}
	slept := now.Round(0).Sub(r.checked.Round(0)) > 30*time.Second
	r.checked = now
	if stats.Rx == r.rx+handshakeSize {
		// The server asks for a new key. If only the packets to the server are
		// blocked, this is all that arrives.
		r.rx = stats.Rx
	}
	if stats.Rx != r.rx || stats.Tx < r.tx || slept {
		r.progress, r.rx, r.tx = now, stats.Rx, stats.Tx
		if !slept {
			r.delay = 0
		}
	}
	if r.relay != nil {
		r.checkReturn(ctx, now, slept)
		return
	}
	if !r.stalled(stats, now) || now.Before(r.waitUntil) {
		return
	}
	switch {
	case stats.LastHandshake.IsZero(), !r.returnedAt.IsZero() && now.Sub(r.returnedAt) < time.Minute:
		r.stay = true // the login port answered, but this one does not
	case r.probe(ctx):
		r.postpone(5 * time.Minute) // TLS would not help, the session may have ended
		return
	}
	if ctx.Err() == nil && !r.useTLS(ctx) {
		r.postpone(30 * time.Second)
	}
}

func (r *pathRunner) postpone(limit time.Duration) {
	r.delay = min(max(2*r.delay, 2*time.Second), limit)
	r.waitUntil = time.Now().Add(r.delay)
}

func (r *pathRunner) useTLS(ctx context.Context) bool {
	c, err := relay.Dial(ctx, r.FallbackURL, r.FallbackAddress, r.ServerKey, relay.Data, outsideTunnel(r.FallbackAddress.Addr()))
	if err == nil && r.tunnel != nil {
		if err = r.waitAndSet(ctx, c.Endpoint()); err != nil {
			c.Close()
		}
	}
	if err != nil {
		if r.delay == 0 && ctx.Err() == nil {
			log.Printf("the VPN over TLS does not work: %v", err)
		}
		return false
	}
	log.Printf("UDP is blocked, using TLS to %s", r.FallbackAddress)
	r.relay, r.connection, r.nextProbe = c, c.Connections(), time.Now().Add(returnInterval)
	return true
}

// waitAndSet waits for the tunnel, which on Windows starts at the same time.
func (r *pathRunner) waitAndSet(ctx context.Context, endpoint netip.AddrPort) error {
	for {
		err := r.tunnel.setEndpoint(endpoint)
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("changing the endpoint: %w", err)
		case <-time.After(100 * time.Millisecond):
		}
		if _, err := r.tunnel.Stats(); err == nil {
			return r.tunnel.setEndpoint(endpoint)
		}
	}
}

// checkReturn goes back to UDP as soon as it works. A new connection of the
// relay can mean that the computer is in another network. It can also mean that
// the server has started again, which needs a moment for its handshakes.
func (r *pathRunner) checkReturn(ctx context.Context, now time.Time, slept bool) {
	if r.stay {
		return
	}
	if n := r.relay.Connections(); n != r.connection {
		r.connection, r.nextProbe = n, now.Add(10*time.Second)
	}
	if !slept && now.Before(r.nextProbe) &&
		(r.relay.Connected() || r.nextProbe.Sub(now) < 30*time.Second) {
		return
	}
	if r.probe(ctx) && ctx.Err() == nil {
		if err := r.tunnel.setEndpoint(r.Endpoint); err != nil {
			log.Printf("changing the endpoint: %v", err)
		} else {
			log.Print("UDP works again")
			r.relay.Close()
			r.relay, r.returnedAt = nil, time.Now()
			r.reset(time.Now())
			return
		}
	}
	r.nextProbe = time.Now().Add(returnInterval)
	if !r.relay.Connected() {
		r.nextProbe = time.Now().Add(15 * time.Second)
	}
}
