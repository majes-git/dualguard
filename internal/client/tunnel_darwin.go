package client

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/majes-git/dualguard/internal/wg"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	plannedDevice = "" // the system chooses it

	dnsKey = "State:/Network/Service/dualguard/DNS"
	// routeFile remembers the routes to the servers. They are the only change
	// that outlives a killed service.
	routeFile = "/var/run/dualguard.route"
)

type darwinTunnel struct {
	dev     wg.Device
	peer    wgtypes.Key // the only one of a Session
	servers []netip.Addr
	stop    chan struct{}
	done    sync.WaitGroup
}

func run(stdin string, args ...string) error {
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin = strings.NewReader(stdin)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func cleanUp() {
	run("remove "+dnsKey+"\n", "scutil")
	if b, err := os.ReadFile(routeFile); err == nil {
		for _, server := range strings.Fields(string(b)) {
			if a, err := netip.ParseAddr(server); err == nil {
				run("", "route", "-q", "-n", "delete", family(a), a.String())
			}
		}
		os.Remove(routeFile)
	}
}

func family(a netip.Addr) string {
	if a.Is4() {
		return "-inet"
	}
	return "-inet6"
}

func newTunnel(c *tunnelConfig) (_ tunnel, err error) {
	dev, err := wg.NewUserspace("utun", c.mtu())
	if err != nil {
		return nil, err
	}
	t := &darwinTunnel{dev: dev, peer: c.Peers[0].PublicKey, servers: c.servers(), stop: make(chan struct{})}
	defer func() {
		if err != nil {
			t.Close()
		}
	}()
	name := dev.Name()
	for _, a := range c.Addresses {
		if a.Addr().Is4() {
			err = run("", "ifconfig", name, "inet", a.String(), a.Addr().String(), "alias")
		} else {
			if err := run("", "ifconfig", name, "inet6", a.String(), "alias"); err != nil {
				log.Printf("IPv6 is not available: %v", err)
			}
		}
		if err != nil {
			return nil, err
		}
	}
	if err = run("", "ifconfig", name, "up"); err != nil {
		return nil, err
	}

	// The encrypted packets need their own route before everything else goes
	// into the tunnel.
	if err = os.WriteFile(routeFile, []byte(strings.Join(texts(t.servers), "\n")), 0o600); err != nil {
		return nil, err
	}
	if err = t.updateServerRoutes(); err != nil {
		return nil, err
	}
	if err = dev.Configure(c.PrivateKey, c.ListenPort, 0); err != nil {
		return nil, err
	}
	for _, r := range c.AllowedIPs() {
		// Two halves win over the default route without replacing it.
		parts := []string{r.String()}
		if r.Bits() == 0 && r.Addr().Is4() {
			parts = []string{"0.0.0.0/1", "128.0.0.0/1"}
		} else if r.Bits() == 0 {
			parts = []string{"::/1", "8000::/1"}
		}
		for _, p := range parts {
			if err = run("", "route", "-q", "-n", "add", family(r.Addr()), p, "-interface", name); err != nil {
				if r.Addr().Is4() {
					return nil, err
				}
				c.steps.warn("IPv6 is not available: %v", err)
				err = nil
			}
		}
	}
	// Without a peer nothing was sent so far. So the first handshake proves
	// that the encrypted packets find their way with all routes in place.
	for _, p := range c.Peers {
		if err = dev.SetPeer(p); err != nil {
			return nil, err
		}
	}
	if len(c.DNS) > 0 {
		if err := setDNS(c); err != nil {
			c.steps.warn("DNS servers of the VPN are not in use: %v", err)
			c.DNS = nil // for the status
		}
	}
	t.done.Add(1)
	go func() {
		defer t.done.Done()
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		lastProblem := ""
		for {
			select {
			case <-t.stop:
				return
			case <-tick.C:
			}
			problem := ""
			if err := t.updateServerRoutes(); err != nil {
				problem = err.Error()
			}
			if problem != lastProblem && problem != "" {
				log.Print(problem)
			}
			lastProblem = problem
		}
	}()
	return t, nil
}

// setDNS makes the servers answer all queries, like the WireGuard app does, or
// only those for splitDNS.
func setDNS(c *tunnelConfig) error {
	search := ""
	if len(c.SearchDomains) > 0 {
		search = "\nd.add SearchDomains * " + strings.Join(c.SearchDomains, " ")
	}
	// Without the last setting, macOS also completes short names with the domains.
	match := `""`
	if domains := c.splitDNS(); len(domains) > 0 {
		match = strings.Join(domains, " ") + "\nd.add SupplementalMatchDomainsNoSearch # 1"
	}
	return run("d.init\nd.add ServerAddresses * "+strings.Join(texts(c.DNS), " ")+search+
		"\nd.add SupplementalMatchDomains * "+match+"\nd.add SupplementalMatchOrder # 1\nset "+dnsKey+"\n", "scutil")
}

// updateServerRoutes makes sure that the encrypted packets do not go into the
// tunnel. The network may change at any time, and macOS removes routes when an
// interface goes down.
func (t *darwinTunnel) updateServerRoutes() error {
	var errs []error
	for _, server := range t.servers {
		errs = append(errs, updateServerRoute(server))
	}
	return errors.Join(errs...)
}

func updateServerRoute(server netip.Addr) error {
	if server.IsLoopback() { // in tests
		return nil
	}
	out, err := exec.Command("netstat", "-nr", "-f", strings.TrimPrefix(family(server), "-")).Output()
	if err != nil {
		return fmt.Errorf("reading the routes: %w", err)
	}
	table := parseRoutes(string(out))
	remove := []string{"route", "-q", "-n", "delete", family(server), server.String()}
	if isLocal(server) {
		// The route of the local network is more specific than the halves of a
		// default route. Only one from another network is in the way.
		if hasHostRoute(table, server.String(), "") {
			return run("", remove...)
		}
		return nil
	}
	via := defaultRoute(table)
	if via == nil { // offline: do not send the packets into the tunnel
		via = []string{"-gateway", "127.0.0.1", "-blackhole"}
		if server.Is6() {
			via[1] = "::1"
		}
	}
	if hasHostRoute(table, server.String(), via[1]) {
		return nil
	}
	run("", remove...)
	add := append([]string{"route", "-q", "-n", "add", family(server), server.String()}, via...)
	if err := run("", add...); err != nil {
		return fmt.Errorf("route to the server: %w", err)
	}
	log.Printf("route to the server %s: %s", server, strings.Join(via, " "))
	return nil
}

// isLocal reports whether the server is in a network of this computer, where a
// detour over the router might not work.
func isLocal(server netip.Addr) bool {
	interfaces, _ := net.Interfaces()
	for _, i := range interfaces {
		if i.Flags&net.FlagUp == 0 || i.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Contains(server) {
				return true
			}
		}
	}
	return false
}

func (t *darwinTunnel) Stats() (wg.Stats, error) { return deviceStats(t.dev) }

func (t *darwinTunnel) SetPresharedKey(psk wgtypes.Key) error {
	return t.dev.SetPresharedKey(t.peer, psk)
}

func (t *darwinTunnel) setEndpoint(e netip.AddrPort) error {
	return t.dev.SetEndpoint(t.peer, e, keepalive)
}

func (t *darwinTunnel) SetKeepalive(peer wgtypes.Key, interval time.Duration) error {
	return t.dev.SetKeepalive(peer, interval)
}

func (t *darwinTunnel) Name() string { return t.dev.Name() }

func (t *darwinTunnel) Close() error {
	close(t.stop)
	t.done.Wait()
	err := t.dev.Close() // removes the interface and its routes
	cleanUp()
	return err
}
