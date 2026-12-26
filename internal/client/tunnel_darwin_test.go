package client

import (
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/majes-git/dualguard/internal/wg"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// TestFullTunnel changes the routes and DNS servers of this computer for a
// moment. No server is needed.
func TestFullTunnel(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	output := func(args ...string) string {
		out, _ := exec.Command(args[0], args[1:]...).CombinedOutput()
		return string(out)
	}
	usesTunnel := func(address string) bool {
		return strings.Contains(output("route", "-n", "get", address), "interface: utun")
	}
	const other, dns = "198.51.100.1", "10.99.0.53"
	router := strings.TrimSpace(output("sh", "-c", "route -n get default | awk '/gateway:/ {print $2}'"))
	// Both answer DNS queries, which stand in for the encrypted packets. The
	// first one is on the Internet, the second one in the local network.
	for _, test := range []struct {
		server   string
		otherVPN bool
	}{{"1.1.1.1", false}, {router, false}, {"1.1.1.1", true}} {
		server := test.server
		if test.otherVPN {
			device := strings.TrimSpace(output("sh", "-c", "route -n get default | awk '/interface:/ {print $2}'"))
			vpn, err := wg.NewUserspace("utun", 1420)
			if err != nil {
				t.Fatal(err)
			}
			output("ifconfig", vpn.Name(), "inet", "10.98.0.2", "10.98.0.2", "up")
			output("route", "-n", "delete", "default")
			output("route", "-n", "add", "-ifscope", device, "default", router)
			output("route", "-n", "add", "default", "-interface", vpn.Name())
			defer func() {
				output("route", "-n", "delete", "default")
				vpn.Close()
				output("route", "-n", "delete", "-ifscope", device, "default")
				output("route", "-n", "add", "default", router)
			}()
		}
		reachable := func() bool {
			return strings.Contains(output("dig", "+time=2", "+tries=2", "@"+server, "example.com"), "NOERROR")
		}
		if !test.otherVPN && !reachable() {
			t.Errorf("%s does not answer even without the tunnel", server)
			continue
		}
		key, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		s := &Session{Server: netip.MustParseAddr(server), PrivateKey: key, ServerKey: key.PublicKey()}
		s.Port, s.MTU = 51820, 1420
		s.Service = netip.MustParseAddr("10.99.0.1")
		s.Addresses = []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")}
		s.Routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
		s.DNS = []netip.Addr{netip.MustParseAddr(dns)}
		tun, err := newTunnel(s.config())
		if err != nil {
			t.Fatal(err)
		}
		t.Log(output("netstat", "-nr", "-f", "inet"))
		check := func(when string) {
			if !usesTunnel(other) {
				t.Error(when, "traffic bypasses the tunnel:", output("route", "-n", "get", other))
			}
			if usesTunnel(server) || !reachable() {
				t.Error(when, "encrypted packets do not reach", server, output("route", "-n", "get", server))
			}
		}
		check("at first")
		time.Sleep(5 * time.Second)
		check("later")
		output("route", "-n", "delete", "-inet", server) // like after a change of the network
		time.Sleep(3 * time.Second)
		check("after the route was lost")
		if out := output("scutil", "--dns"); !strings.Contains(out, dns) {
			t.Error("DNS server is not in use:", out)
		}
		if err := tun.Close(); err != nil {
			t.Error(err)
		}
		if strings.Contains(output("scutil", "--dns"), dns) || !test.otherVPN && (usesTunnel(other) || !reachable()) {
			t.Error("settings remain after closing the tunnel:", output("netstat", "-nr"), output("scutil", "--dns"))
		}
	}
}
