package conf

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func testKey(t *testing.T) wgtypes.Key {
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestBasicSettings(t *testing.T) {
	server := fmt.Sprintf("[Server]\nPrivateKey = %s\nTunnelKey = %s\nRoutes = 0.0.0.0/0\nDNS = 10.0.0.53\nDNSDomains = corp.example.com\n", testKey(t), testKey(t))
	for _, test := range []struct{ settings, routes, dns, domains string }{
		{"", "[0.0.0.0/0]", "[10.0.0.53]", "[corp.example.com]"},
		{"BasicAllow = 10.20.0.15, 10.20.1.7/24", "[10.20.0.15/32 10.20.1.0/24 10.0.0.53/32]", "[10.0.0.53]", "[corp.example.com]"},
		{"BasicAllow = 10.20.0.15\nBasicRoutes = 10.20.0.0/16\nBasicDNS = 10.20.0.53\nBasicDNSDomains = mail.example.com", "[10.20.0.0/16]", "[10.20.0.53]", "[mail.example.com]"},
		{"BasicAllow = 10.20.0.15\nBasicDNS = none\nBasicDNSDomains = all", "[10.20.0.15/32]", "[]", "[]"},
	} {
		c, err := ParseServer([]byte(server + "Address = 10.99.0.1/24\n" + test.settings))
		if err != nil {
			t.Fatal(err)
		}
		again, err := ParseServer(c.Format(true))
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []*Server{c, again} {
			routes, dns, domains := c.ForDevices()
			if fmt.Sprint(routes) != test.routes || fmt.Sprint(dns) != test.dns || fmt.Sprint(domains) != test.domains {
				t.Errorf("%q: %v %v %v", test.settings, routes, dns, domains)
			}
		}
	}

	basic, strong, app := &User{Name: "basic", Basic: true}, &User{Name: "strong"}, &User{Name: "app", WireGuard: true}
	for _, test := range []struct {
		settings      string
		user          *User
		items, result string
	}{
		{"Address = 10.99.0.1/24", basic, "auto", "[10.99.0.2/32]"},
		{"Address = 10.99.0.1/24, fd00::1/64\nBasicAddress = 10.99.1.0/24", basic, "auto", "[10.99.1.1/32]"},
		{"Address = 10.99.0.1/24, fd00::1/64\nBasicAddress = 10.99.1.0/24", basic, "10.99.0.7", "[10.99.0.7/32]"},
		{"Address = 10.99.0.1/24, fd00::1/64\nBasicAddress = 10.99.1.0/24", app, "auto", "[10.99.1.1/32]"},
		{"Address = 10.99.0.1/24\nBasicAddress = 10.99.0.0/25", strong, "auto", "[10.99.0.128/32]"},
		{"Address = 10.99.0.1/24\nBasicAddress = 10.99.0.0/25", basic, "auto", "[10.99.0.2/32]"},
		{"Address = 10.99.0.1/24\nBasicAddress = 10.99.0.0/16", strong, "auto", ""},
		{"Address = 10.99.0.1/32\nBasicAddress = 10.99.1.0/24", basic, "auto", "[10.99.1.1/32]"},
	} {
		c, err := ParseServer([]byte(server + test.settings))
		if err != nil {
			t.Fatal(err)
		}
		got, err := c.Assign(test.user, strings.Split(test.items, ","))
		if (err != nil) != (test.result == "") || err == nil && fmt.Sprint(got) != test.result {
			t.Errorf("%s, %s %s: %v, %v", test.settings, test.user.Name, test.items, got, err)
		}
	}

	// Only devices without a second factor may be outside of Address.
	user := func(extra string) string {
		return fmt.Sprintf("Address = 10.99.0.1/24\nBasicAddress = 10.99.1.0/24\n[User]\nName = a\nPublicKey = %s\nPresharedKey = %s\nAddress = 10.99.1.5\n%s\n",
			testKey(t).PublicKey(), testKey(t), extra)
	}
	for _, mode := range []string{"Basic = yes", "WireGuard = yes"} {
		c, err := ParseServer([]byte(server + user(mode)))
		if err != nil || !slices.Equal(c.HostRoutes(), []netip.Prefix{netip.MustParsePrefix("10.99.1.5/32")}) {
			t.Errorf("a device in BasicAddress with %s: %v", mode, err)
		}
	}
	for _, extra := range []string{"", "Basic = yes\nWireGuard = yes", "Basic = yes\nTOTP = JBSWY3DPEHPK3PXP"} {
		if _, err := ParseServer([]byte(server + user(extra))); err == nil {
			t.Errorf("%q is accepted", extra)
		}
	}
	if _, err := ParseServer([]byte(server + "Address = 10.99.0.1/24\nBasicAddress = 10.99.1.1")); err == nil {
		t.Error("BasicAddress without a network is accepted")
	}
}

// The file for the WireGuard app has the settings from the time when it was made.
func TestWireGuardSettings(t *testing.T) {
	server := fmt.Sprintf("[Server]\nPrivateKey = %s\nTunnelKey = %s\nEndpoint = vpn.example.com\nAddress = 10.99.0.1/24\nRoutes = 10.0.0.0/16\nDNS = 10.0.0.53\n", testKey(t), testKey(t))
	for _, test := range []struct{ settings, routes, dns string }{
		{"", "[10.0.0.0/16 10.99.0.1/32]", "[10.0.0.53]"},
		{"BasicDNS = 10.20.0.53", "[10.0.0.0/16 10.20.0.53/32 10.99.0.1/32]", "[10.20.0.53]"},
		{"BasicAllow = 10.20.0.15", "[10.20.0.15/32 10.0.0.53/32]", "[10.0.0.53]"},
		{"BasicAllow = 10.20.0.15\nBasicRoutes = 10.20.0.0/24\nBasicDNS = none", "[10.20.0.0/24]", "[]"},
	} {
		c, err := ParseServer([]byte(server + test.settings))
		if err != nil {
			t.Fatal(err)
		}
		data, err := c.DeviceProfile(&User{Name: "app", WireGuard: true, Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.1.1/32")}, PresharedKey: testKey(t)}, testKey(t))
		if err != nil {
			t.Fatal(err)
		}
		p, err := ParseProfile(data)
		if err != nil {
			t.Fatal(err)
		}
		if routes := p.WireGuard.Peers[0].AllowedIPs; fmt.Sprint(routes) != test.routes || fmt.Sprint(p.WireGuard.DNS) != test.dns {
			t.Errorf("%q: %v %v", test.settings, routes, p.WireGuard.DNS)
		}
	}
}

func TestImport(t *testing.T) {
	code := &Import{
		Name: "max-phone", Code: bytes.Repeat([]byte{0xfb}, 32), ServerKey: testKey(t), Endpoint: "vpn.example.com:51821",
		Fallback: "https://vpn.example.com", Expires: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC),
	}
	got, err := ParseImport(code.Format())
	if err != nil || fmt.Sprint(got) != fmt.Sprint(code) {
		t.Errorf("got %+v, %v", got, err)
	}
	if got, err := ParseImport([]byte("[Profile]\nName = x\n")); got != nil || err != nil {
		t.Errorf("a profile: %+v, %v", got, err)
	}
	if _, err := ParseImport(bytes.Replace(code.Format(), []byte("Code = "), []byte("Code = !"), 1)); err == nil {
		t.Error("a broken code is accepted")
	}

	p := &Profile{Name: "x", PrivateKey: testKey(t), PresharedKey: testKey(t), ServerKey: testKey(t), Endpoint: "a:1", Basic: true}
	for _, data := range [][]byte{p.Format(), p.FormatEditable()} {
		if again, err := ParseEdited(data, p); err != nil || !again.Basic || again.PrivateKey != p.PrivateKey {
			t.Errorf("profile: %+v, %v", again, err)
		}
	}
}
