package client

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/majes-git/dualguard/internal/wg"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	interfaceName = "dg1" // a server on the same computer has dg0
	plannedDevice = interfaceName
	fwmark        = 0x77673266 // also the number of the routing table
)

type linuxTunnel struct {
	dev  wg.Device
	peer wgtypes.Key // the only one of a Session
	undo []func()
}

func run(stdin string, args ...string) error {
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin = strings.NewReader(stdin)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// cleanUp removes what a killed service has left behind.
func cleanUp() {
	exec.Command("ip", "link", "del", interfaceName).Run()
	removeRules()
	if openWrt {
		removeOpenWrtDNS()
	}
}

func removeRules() {
	for _, family := range []string{"-4", "-6"} {
		if openWrt {
			for _, rule := range openWrtRules() {
				for run("", append([]string{"ip", family, "rule", "del"}, rule...)...) == nil {
				}
			}
			continue
		}
		for run("", "ip", family, "rule", "del", "not", "fwmark", fmt.Sprint(fwmark), "table", fmt.Sprint(fwmark)) == nil {
		}
		for run("", "ip", family, "rule", "del", "table", "main", "suppress_prefixlength", "0") == nil {
		}
	}
	exec.Command("nft", "delete", "table", "inet", interfaceName).Run()
}

func newTunnel(c *tunnelConfig) (_ tunnel, err error) {
	dev, err := wg.New(interfaceName, c.mtu(), os.Getenv("DUALGUARD_USERSPACE") != "")
	if err != nil {
		return nil, err
	}
	t := &linuxTunnel{dev: dev, peer: c.Peers[0].PublicKey}
	defer func() {
		if err != nil {
			t.Close()
		}
	}()
	log.Printf("interface %s uses %s", dev.Name(), dev.Kind())
	if err = dev.Configure(c.PrivateKey, c.ListenPort, fwmark); err != nil {
		return nil, err
	}
	for _, a := range c.Addresses {
		if err = run("", "ip", "address", "add", a.String(), "dev", interfaceName); err != nil {
			if a.Addr().Is4() {
				return nil, err
			}
			c.steps.warn("IPv6 is not available: %v", err)
			err = nil
		}
	}
	if err = run("", "ip", "link", "set", interfaceName, "up"); err != nil {
		return nil, err
	}
	for _, v4 := range []bool{true, false} {
		if err = t.addRoutes(c, v4); err != nil {
			if v4 {
				return nil, err
			}
			c.steps.warn("IPv6 is not available: %v", err)
			err = nil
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
		if err := t.setDNS(c); err != nil {
			c.steps.warn("DNS servers of the VPN are not in use: %v", err)
			c.DNS = nil // for the status
		}
	}
	return t, nil
}

// addRoutes works like wg-quick: A default route goes to its own table, which
// is used by everything except the encrypted packets themselves. The same is
// done for every other route to a server.
func (t *linuxTunnel) addRoutes(c *tunnelConfig, v4 bool) error {
	family := "-6"
	if v4 {
		family = "-4"
	}
	table := fmt.Sprint(fwmark)
	if openWrt {
		table = openWrtTable
	}
	needsTable := false
	for _, r := range c.AllowedIPs() {
		if r.Addr().Is4() != v4 {
			continue
		}
		route := []string{"ip", family, "route", "replace", r.String(), "dev", interfaceName}
		if r.Bits() == 0 || slices.ContainsFunc(c.servers(), r.Contains) {
			needsTable = true
			route = append(route, "table", table)
		} else if slices.ContainsFunc(c.Addresses, func(a netip.Prefix) bool { return a.Bits() <= r.Bits() && a.Contains(r.Addr()) }) {
			continue // the route of this address also selects the right source
		}
		if err := run("", route...); err != nil {
			return err
		}
	}
	if !needsTable {
		return nil
	}
	if v4 {
		if len(t.undo) == 0 {
			t.undo = append(t.undo, removeRules)
		}
		os.WriteFile("/proc/sys/net/ipv4/conf/all/src_valid_mark", []byte("1"), 0)
	} else {
		t.undo = append(t.undo, removeRules)
	}
	rules := [][]string{{"not", "fwmark", table, "table", table}, {"table", "main", "suppress_prefixlength", "0"}}
	if openWrt {
		rules = openWrtRules()
	}
	for _, rule := range rules {
		if err := run("", append([]string{"ip", family, "rule", "add"}, rule...)...); err != nil {
			return err
		}
	}
	if v4 {
		return t.addFirewall(c)
	}
	return nil
}

// addFirewall drops packets for the tunnel address that arrive on other
// interfaces, and marks replies so that the reverse path filter accepts them.
func (t *linuxTunnel) addFirewall(c *tunnelConfig) error {
	if _, err := exec.LookPath("nft"); err != nil {
		c.steps.warn("nft is not installed, continuing without the anti-spoofing rules")
		return nil
	}
	var drop strings.Builder
	for _, a := range c.Addresses {
		family := "ip"
		if a.Addr().Is6() {
			family = "ip6"
		}
		fmt.Fprintf(&drop, "    iifname != \"%s\" %s daddr %s fib saddr type != local drop\n", interfaceName, family, a.Addr())
	}
	return run(fmt.Sprintf(`table inet %s {
  chain preraw {
    type filter hook prerouting priority raw; policy accept;
%s  }
  chain premangle {
    type filter hook prerouting priority mangle; policy accept;
    meta l4proto udp meta mark set ct mark
    meta l4proto tcp ct mark %d meta mark set ct mark
  }
  chain postmangle {
    type filter hook postrouting priority mangle; policy accept;
    meta l4proto { tcp, udp } meta mark %d ct mark set meta mark
  }
}
`, interfaceName, drop.String(), fwmark, fwmark), "nft", "-f", "-")
}

func (t *linuxTunnel) setDNS(c *tunnelConfig) error {
	if openWrt {
		return t.setOpenWrtDNS(c)
	}
	servers := texts(c.DNS)
	if _, err := os.Stat("/run/systemd/resolve/resolv.conf"); err == nil {
		// resolved forgets the settings together with the interface.
		routing := []string{"~."}
		if domains := c.splitDNS(); len(domains) > 0 {
			routing = nil
			for _, d := range domains {
				routing = append(routing, "~"+d)
			}
		}
		// The servers come last, so that they never get other names.
		domains := append(append([]string{"resolvectl", "domain", interfaceName}, routing...), c.SearchDomains...)
		if err := run("", domains...); err != nil {
			return err
		}
		if routing[0] != "~." {
			// systemd before 240 lacks this, but does the same because of the domains.
			run("", "resolvectl", "default-route", interfaceName, "false")
		}
		return run("", append([]string{"resolvectl", "dns", interfaceName}, servers...)...)
	}
	if _, err := exec.LookPath("resolvconf"); err != nil {
		return errors.New("neither systemd-resolved nor resolvconf is available")
	}
	if len(c.splitDNS()) > 0 {
		c.steps.warn("all names go to the DNS servers of the VPN, because DNSDomains needs systemd-resolved")
		c.DNSDomains = nil // for the status
	}
	var text strings.Builder
	for _, server := range servers {
		fmt.Fprintf(&text, "nameserver %s\n", server)
	}
	if len(c.SearchDomains) > 0 {
		fmt.Fprintf(&text, "search %s\n", strings.Join(c.SearchDomains, " "))
	}
	t.undo = append(t.undo, func() { run("", "resolvconf", "-d", interfaceName, "-f") })
	return run(text.String(), "resolvconf", "-a", interfaceName, "-m", "0", "-x")
}

func (t *linuxTunnel) Stats() (wg.Stats, error) { return deviceStats(t.dev) }

func (t *linuxTunnel) SetPresharedKey(psk wgtypes.Key) error {
	return t.dev.SetPresharedKey(t.peer, psk)
}

func (t *linuxTunnel) setEndpoint(e netip.AddrPort) error {
	return t.dev.SetEndpoint(t.peer, e, keepalive)
}

func (t *linuxTunnel) SetKeepalive(peer wgtypes.Key, interval time.Duration) error {
	return t.dev.SetKeepalive(peer, interval)
}

func (t *linuxTunnel) Name() string { return interfaceName }

func (t *linuxTunnel) Close() error {
	for _, f := range t.undo {
		f()
	}
	return t.dev.Close()
}
