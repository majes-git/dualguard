package conf

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/majes-git/dualguard/internal/totp"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func newUser(name, addr string) string {
	k, _ := wgtypes.GenerateKey()
	return FormatUser(&User{Name: name, PublicKey: k, PresharedKey: k,
		Addresses: []netip.Prefix{netip.MustParsePrefix(addr)}}, totp.NewSecret())
}

func TestServer(t *testing.T) {
	k, _ := wgtypes.GeneratePrivateKey()
	head := "# comment\n[Server]\nPrivateKey = " + k.String() + "\nAddress = 10.9.0.1/29\nRoutes = 0.0.0.0/0, ::/0\n"
	text := head + newUser("alice", "10.9.0.2/32") + newUser("bob", "10.9.0.3/32")
	c, err := ParseServer([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Users) != 2 || c.Users[1].Name != "bob" || c.Port != DefaultPort || c.Lifetime != DefaultLifetime {
		t.Errorf("unexpected config: %+v", c)
	}
	if a, err := c.Assign(&User{Name: "new"}, []string{"auto"}); err != nil || join(a) != "10.9.0.4/32" {
		t.Errorf("Assign = %v, %v", a, err)
	}

	changed, err := SetUserKey([]byte(text), "alice", "TOTP", "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := ParseServer(changed); err != nil || reflect.DeepEqual(n.Users[0].TOTP, c.Users[0].TOTP) || !reflect.DeepEqual(n.Users[1], c.Users[1]) {
		t.Errorf("after SetUserKey: %+v, %v", n, err)
	}

	removed, err := RemoveUser([]byte(text), "alice")
	if err != nil {
		t.Fatal(err)
	}
	if c, err = ParseServer(removed); err != nil || len(c.Users) != 1 || c.Users[0].Name != "bob" || !strings.HasPrefix(string(removed), "# comment") {
		t.Errorf("after RemoveUser: %+v, %v", c, err)
	}

	for name, bad := range map[string]string{
		"duplicate name":    text + newUser("bob", "10.9.0.5/32"),
		"duplicate address": text + newUser("carol", "10.9.0.3/32"),
		"server address":    text + newUser("carol", "10.9.0.1/32"),
		"network":           text + newUser("carol", "10.9.0.0/29"),
		"unknown key":       head + "Foo = bar\n",
		"path in name":      text + newUser("../carol", "10.9.0.5/32"),
	} {
		if _, err := ParseServer([]byte(bad)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestProfile(t *testing.T) {
	k, _ := wgtypes.GeneratePrivateKey()
	p := Profile{Name: "alice", PrivateKey: k, PresharedKey: k, ServerKey: k, Endpoint: "vpn.example.com:51821"}
	got, err := ParseProfile(p.Format())
	if err != nil || !reflect.DeepEqual(got, &p) {
		t.Errorf("got %+v, %v", got, err)
	}

	p.Routes, p.NoDNS, p.LocalNetwork, p.Metric = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, true, true, 100
	p.DNSDomains = []string{"corp.example", "lan"}
	text := string(p.FormatEditable())
	if strings.Count(text, k.String()) != 1 { // only the server key
		t.Errorf("the editor shows secrets:\n%s", text)
	}
	if got, err = ParseEdited([]byte(text), &p); err != nil || !reflect.DeepEqual(got, &p) {
		t.Errorf("edited: got %+v, %v", got, err)
	}
	if _, err := ParseProfile([]byte(text)); err == nil {
		t.Error("a new profile with hidden secrets: no error")
	}

	if got, err = ParseEdited([]byte(strings.Replace(text, "Metric = 100", "Metric = auto", 1)), &p); err != nil || got.Metric != 0 || !got.NoMetric || !strings.Contains(string(got.Format()), "\nMetric = auto\n") {
		t.Errorf("Metric = auto: got %+v, %v", got, err)
	}
	for _, line := range []string{"Metric = 0", "Metric = x", "PostUp = touch /tmp/x"} {
		if _, err := ParseEdited([]byte(strings.Replace(text, "Metric = 100", line, 1)), &p); err == nil {
			t.Errorf("%s: no error", line)
		} else if strings.HasPrefix(line, "PostUp") && !strings.Contains(err.Error(), "commands.conf") {
			t.Errorf("%s: %v", line, err)
		}
	}

	p.German = true
	if got, err := ParseProfile(p.Format()); err != nil || !reflect.DeepEqual(got, &p) || !strings.Contains(string(got.FormatEditable()), "ersetzen") {
		t.Errorf("German comments: got %+v, %v", got, err)
	}

	p.Endpoint = "vpn.example.com"
	if _, err := ParseProfile(p.Format()); err == nil {
		t.Error("endpoint without port: no error")
	}
}

func TestLocalSettings(t *testing.T) {
	k, _ := wgtypes.GeneratePrivateKey()
	text := "[Server]\nPrivateKey = " + k.String() + "\nAddress = 10.9.0.1/29\nRoutes = 0.0.0.0/0\nPostUp = one\n" + FormatToken("tool", "secret", RoleUsers)
	local := "[Server]\nPostUp = two\nAPIListen = 127.0.0.1:8444\nAPITLS = off\n[Sync]\nFrom = https://vpn1.example.com:8444\nToken = abc\n"
	c, err := ParseServerWithLocal([]byte(text), []byte(local))
	if err != nil {
		t.Fatal(err)
	}
	if c.PostUp != "two" || c.PrivateKey != k || c.APIListen != "127.0.0.1:8444" || len(c.Tokens) != 1 || c.Tokens[0].Role != RoleUsers {
		t.Errorf("unexpected config: %+v", c)
	}
	if s, err := ParseSync([]byte(local)); err != nil || *s != (Sync{"https://vpn1.example.com:8444", "abc"}) {
		t.Errorf("ParseSync = %v, %v", s, err)
	}
	for _, bad := range []string{
		"[Server]\nAPIListen = :8444\nAPITLS = off\n", // the token would travel in the clear
		"[Server]\nAPIListen = :8444\n",               // no certificate
		"[Sync]\nFrom = http://vpn1.example.com:8444\nToken = abc\n",
		"[User]\nName = eve\n",
	} {
		if _, err := ParseServerWithLocal([]byte(text), []byte(bad)); err == nil {
			t.Errorf("accepted:\n%s", bad)
		}
	}
}

func TestAdmin(t *testing.T) {
	server, _ := wgtypes.GeneratePrivateKey()
	private, _ := wgtypes.GeneratePrivateKey()
	u := &User{Name: "alice", PublicKey: private.PublicKey(), PrivateKey: private, Addresses: []netip.Prefix{netip.MustParsePrefix("10.9.0.2/32")}}
	text := "[Server]\nPrivateKey = " + server.String() + "\nAddress = 10.9.0.1/29\nRoutes = 0.0.0.0/0\n" + FormatUser(u, "")
	data, secret := []byte(text), "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	for _, password := range []string{"first password", "second password"} {
		var err error
		if data, err = SetAdmin(data, HashPassword(password), secret); err != nil {
			t.Fatal(err)
		}
		c, err := ParseServer(data)
		if err != nil {
			t.Fatal(err)
		}
		if !CheckPassword(c.Admin.Password, password) || CheckPassword(c.Admin.Password, "other password") || c.Users[0].PrivateKey != private {
			t.Errorf("after SetAdmin: %+v", c)
		}
	}
	if bad, err := SetAdmin(data, "plain", secret); err != nil || !fails(bad) {
		t.Error("accepted a password without hash")
	}
	if !fails([]byte(strings.Replace(text, "Routes", "UIListen = :8445\nUITLS = off\nRoutes", 1))) {
		t.Error("accepted the UI without TLS on all addresses")
	}
	other, _ := wgtypes.GeneratePrivateKey()
	if !fails([]byte(strings.Replace(text, private.String(), other.String(), 1))) {
		t.Error("accepted the private key of somebody else")
	}
	if data, err := RemoveAdmin(data); err != nil || string(data) != strings.Replace(text, "PrivateKey = "+private.String()+"\n", "", 1) {
		t.Errorf("after RemoveAdmin: %v\n%s", err, data)
	}
}

func fails(data []byte) bool {
	_, err := ParseServer(data)
	return err != nil
}

func TestWireGuard(t *testing.T) {
	private, _ := wgtypes.GeneratePrivateKey()
	psk, _ := wgtypes.GenerateKey()
	peer1, peer2 := psk.PublicKey(), private.PublicKey()
	text := "\ufeff# from a router\r\n[Interface]\r\nPrivateKey = " + private.String() + `
Address = 10.8.0.2/24
Address = fd00::2/64
DNS = 10.8.0.1, example.com
MTU = 1380
FwMark = 0x1
PostUp = iptables -A FORWARD -i %i -j ACCEPT # comment
PostUp = touch /tmp/x
PreDown = echo a, b

[Peer]
PublicKey = ` + peer1.String() + `
PresharedKey = ` + psk.String() + `
Endpoint = [2001:db8::1]:51820
AllowedIPs = 0.0.0.0/0
AllowedIPs = ::/0
PersistentKeepalive = 15

[Peer]
PublicKey = ` + peer2.String() + `
AllowedIPs = 10.9.0.7/24
PersistentKeepalive = off
`
	p, ignored, err := ParseImported([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(ignored, " ") != "FwMark PostUp PreDown" {
		t.Errorf("ignored: %v", ignored)
	}
	want := &WireGuard{
		Addresses:     []netip.Prefix{netip.MustParsePrefix("10.8.0.2/24"), netip.MustParsePrefix("fd00::2/64")},
		DNS:           []netip.Addr{netip.MustParseAddr("10.8.0.1")},
		SearchDomains: []string{"example.com"}, MTU: 1380,
		Peers: []*WireGuardPeer{
			{PublicKey: peer1, PresharedKey: psk, Endpoint: "[2001:db8::1]:51820", Keepalive: 15 * time.Second,
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}},
			{PublicKey: peer2, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")}},
		},
	}
	if p.PrivateKey != private || !reflect.DeepEqual(p.WireGuard, want) {
		t.Errorf("got %+v", p.WireGuard)
	}

	p.Name, p.LocalNetwork, p.Metric, p.DNSDomains = "office", true, 100, []string{"corp.example"}
	stored := string(p.Format())
	if got, err := ParseProfile([]byte(stored)); err != nil || !reflect.DeepEqual(got, p) {
		t.Errorf("stored: got %+v, %v", got, err)
	}
	if strings.Contains(stored, "iptables") {
		t.Errorf("a command was stored:\n%s", stored)
	}
	edited := string(p.FormatEditable())
	if strings.Contains(edited, private.String()) || strings.Contains(edited, psk.String()) {
		t.Errorf("the editor shows secrets:\n%s", edited)
	}
	if got, err := ParseEdited([]byte(edited), p); err != nil || !reflect.DeepEqual(got, p) {
		t.Errorf("edited: got %+v, %v", got, err)
	}
	other, _ := wgtypes.GenerateKey()
	for name, bad := range map[string]string{
		"command":             strings.Replace(edited, "[Peer]", "PostUp = touch /tmp/x\n[Peer]", 1),
		"no name":             strings.Replace(edited, "Name = office", "", 1),
		"hidden key of other": strings.Replace(edited, peer1.String(), other.String(), 1),
		"peer twice":          strings.Replace(edited, peer2.String(), peer1.String(), 1),
		"unknown key":         strings.Replace(edited, "[Peer]", "Jc = 4\n[Peer]", 1),
		"table":               strings.Replace(edited, "[Peer]", "Table = off\n[Peer]", 1),
		"no peer":             edited[:strings.Index(edited, "[Peer]")],
	} {
		if _, err := ParseEdited([]byte(bad), p); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := ParseProfile([]byte(edited)); err == nil {
		t.Error("a new profile with hidden secrets: no error")
	}
}

func TestNameFromFile(t *testing.T) {
	for file, want := range map[string]string{
		"wg0.conf":                        "wg0",
		"/tmp/Büro (1).conf":              "Büro -1",
		`C:\Users\max\office.berlin.conf`: "office.berlin",
		"...":                             "wireguard",
		"":                                "wireguard",
		strings.Repeat("a", 60) + ".conf": strings.Repeat("a", 40),
		strings.Repeat("ü", 60) + ".conf": strings.Repeat("ü", 40),
		"Bu\u0308ro  Berlin.conf":         "Büro Berlin", // from macOS
	} {
		if got := NameFromFile(file); got != want {
			t.Errorf("%q: %q, want %q", file, got, want)
		}
	}
}

func TestProfileName(t *testing.T) {
	for _, good := range []string{"a", "max@office_1.x-", "Computer Zentrum Strausberg", "Büro - Süd", "Straße 7", "Київ", "東京", strings.Repeat("ü", 48)} {
		if err := CheckProfileName(good); err != nil {
			t.Error(err)
		}
	}
	for _, bad := range []string{"", " a", "a ", "a  b", ".a", "-a", "a/b", `a\b`, "a:b", "a&b", "a\tb", "a\nb", "a#b", "a]", "a\u00a0b", "a\u202eb", "a\xff", strings.Repeat("ü", 49)} {
		if CheckProfileName(bad) == nil {
			t.Errorf("%q: no error", bad)
		}
	}
	for _, bad := range []string{"a b", "ü"} {
		if CheckName(bad) == nil {
			t.Errorf("%q on the server: no error", bad)
		}
	}
	if got, want := NumberedName(strings.Repeat("ü", 43)+" bcde", 12), strings.Repeat("ü", 43)+"-12"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestFallback(t *testing.T) {
	k, _ := wgtypes.GeneratePrivateKey()
	head := "[Server]\nPrivateKey = " + k.String() + "\nAddress = 10.9.0.1/29\nRoutes = 0.0.0.0/0\n"
	for text, want := range map[string]string{
		"Endpoint = vpn.example.com\n":                                                   "",
		"Endpoint = vpn.example.com\nFallback = yes\n":                                   "https://vpn.example.com",
		"Endpoint = 2001:db8::1\nFallback = yes\nWebListen = :8443\n":                    "https://[2001:db8::1]:8443",
		"Endpoint = 203.0.113.1\nFallback = yes\nWebURL = https://vpn.example.com\n":     "https://vpn.example.com",
		"Endpoint = vpn.example.com\nFallback = yes\nWebListen = :8443\nWebTLS = off\n":  "https://vpn.example.com",
		"Endpoint = vpn.example.com\nFallback = yes\nWebListen = :8446\nWebPort = 443\n": "https://vpn.example.com",
	} {
		c, err := ParseServer([]byte(head + text))
		if err != nil || c.FallbackURL() != want {
			t.Errorf("%q: %v, %v", text, c, err)
		}
		if want != "" && CheckFallback(want) != nil {
			t.Errorf("clients refuse %s", want)
		}
	}
	if _, err := ParseServer([]byte(head + "Fallback = yes\n")); err == nil {
		t.Error("a fallback without an address: no error")
	}

	p := Profile{Name: "alice", PrivateKey: k, PresharedKey: k, ServerKey: k, Endpoint: "vpn.example.com:51821", Fallback: "https://vpn.example.com"}
	if got, err := ParseProfile(p.Format()); err != nil || !reflect.DeepEqual(got, &p) {
		t.Errorf("got %+v, %v", got, err)
	}
	p.Fallback, p.NoFallback = "", true
	if got, err := ParseProfile(p.Format()); err != nil || !reflect.DeepEqual(got, &p) {
		t.Errorf("off: got %+v, %v", got, err)
	}
	for _, bad := range []string{"http://vpn.example.com", "vpn.example.com", "https://vpn.example.com/path", "https://"} {
		p.Fallback, p.NoFallback = bad, false
		if _, err := ParseProfile(p.Format()); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestDevice(t *testing.T) {
	server, _ := wgtypes.GeneratePrivateKey()
	tunnel, _ := wgtypes.GeneratePrivateKey()
	private, _ := wgtypes.GeneratePrivateKey()
	psk, _ := wgtypes.GenerateKey()
	u := &User{Name: "phone", PublicKey: private.PublicKey(), PresharedKey: psk, WireGuard: true,
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.9.0.2/32")}}
	text := []byte("[Server]\nPrivateKey = " + server.String() + "\nEndpoint = 2001:db8::1\nAddress = 10.9.0.1/29\nRoutes = 192.168.0.0/16\nDNS = 10.9.0.1\n")
	if !fails(append(text, FormatUser(u, "")...)) {
		t.Error("accepted a device without TunnelKey")
	}
	if same, err := SetServerKey(text, "TunnelKey", server.String()); err != nil || !fails(same) {
		t.Error("accepted the key of the login tunnel as TunnelKey")
	}
	text, err := SetServerKey(text, "TunnelKey", tunnel.String())
	if err != nil {
		t.Fatal(err)
	}
	if !fails(append(text, FormatUser(u, totp.NewSecret())...)) {
		t.Error("accepted a device with TOTP")
	}
	c, err := ParseServer(append(text, FormatUser(u, "")...))
	if err != nil || !reflect.DeepEqual(c.Users[0], u) {
		t.Fatalf("got %+v, %v", c, err)
	}
	profile, err := c.DeviceProfile(u, private)
	want := `[Interface]
PrivateKey = ` + private.String() + `
Address = 10.9.0.2/32
DNS = 10.9.0.1
MTU = 1420

[Peer]
PublicKey = ` + tunnel.PublicKey().String() + `
PresharedKey = ` + psk.String() + `
AllowedIPs = 192.168.0.0/16, 10.9.0.1/32
Endpoint = [2001:db8::1]:51820
`
	if err != nil || string(profile) != want {
		t.Errorf("profile: %v\n%s", err, profile)
	}
	if got := DeviceFile("max@phone-of-the-office"); got != "max-phone-of-th.conf" {
		t.Errorf("DeviceFile = %q", got)
	}
}

func TestDomains(t *testing.T) {
	for in, want := range map[string]string{
		"Corp.Example": "corp.example", "~corp.example": "corp.example", "*.corp.example": "corp.example",
		".corp.example.": "corp.example", "lan": "lan",
		"~.": "", ".": "", "a..b": "", "corp example": "", "a/b": "", "10.in-addr.arpa\n": "", "büro.de": "", strings.Repeat("a.", 130) + "de": "",
	} {
		if got, err := parseDomain(in); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: got %q, %v", in, got, err)
		}
	}
	k, _ := wgtypes.GeneratePrivateKey()
	p := Profile{Name: "alice", PrivateKey: k, PresharedKey: k, ServerKey: k, Endpoint: "vpn.example.com:51821", NoDNSDomains: true}
	if got, err := ParseProfile(p.Format()); err != nil || !reflect.DeepEqual(got, &p) {
		t.Errorf("all: got %+v, %v", got, err)
	}
}

func TestAssign(t *testing.T) {
	const manual = "10.9.0.1/32, fd00::1/128"
	for _, test := range []struct{ networks, others, own, items, want string }{
		{"10.9.0.1/29, fd00::1/64", "", "", "auto", "10.9.0.2/32, fd00::2/128"},
		{"fd00::1/64, 10.9.0.1/29", "10.9.0.2, fd00::2", "", "auto", "10.9.0.3/32, fd00::3/128"},
		{"10.9.0.1/29, fd00::1/64", "10.9.0.2", "", "auto", "10.9.0.3/32, fd00::2/128"}, // from before IPv6
		{"fd00::1/64", "", "", "auto", "fd00::2/128"},
		{"10.9.0.1/30, 10.9.1.1/30", "10.9.0.2", "", "auto", "10.9.1.2/32"},
		{"10.9.0.1/30, fd00::1/64", "10.9.0.2", "", "auto", ""},
		// Networks, and auto for the other version.
		{"10.9.0.1/16, fd00::1/64", "10.9.2.1", "", "10.9.2.0/24", "10.9.2.2/32"},
		{"10.9.0.1/16, fd00::1/64", "", "", "10.9.0.0/24, AUTO", "10.9.0.2/32, fd00::2/128"},
		{"10.9.0.1/16, fd00::1/64", "", "", "auto, 10.9.2.7", "10.9.2.7/32, fd00::2/128"},
		{manual, "10.9.2.1", "", "10.9.2.0/24, fd00:2::/64", "10.9.2.2/32, fd00:2::1/128"},
		{manual, "10.9.2.1", "", "10.9.2.0/30, 10.9.2.2", ""}, // the second one takes the last address
		{manual, "", "", "10.9.2.7/32", "10.9.2.7/32"},
		{manual, "", "", "auto", ""},
		{"10.9.0.1/32, fd00::1/64", "", "", "10.9.2.7, auto", "10.9.2.7/32, fd00::2/128"},
		// Users keep what fits.
		{"10.9.0.1/16, fd00::1/64", "10.9.2.1", "10.9.2.9, fd00::9", "10.9.2.0/24, auto", "10.9.2.9/32, fd00::9/128"},
		{"10.9.0.1/16, fd00::1/64", "10.9.2.1", "10.9.2.9, fd00::9", "10.9.3.0/24", "10.9.3.1/32"},
		// Mistakes.
		{manual, "", "", "", ""},
		{manual, "", "", "10.9.2.5/24", ""},
		{manual, "", "", "10.9.2", ""},
		{manual, "10.9.2.1", "", "10.9.2.1", ""},
		{manual, "", "", "10.9.0.1", ""},
	} {
		c := &Server{}
		if err := list(&c.Addresses, address)(test.networks); err != nil {
			t.Fatal(err)
		}
		other, u := &User{Name: "other"}, &User{Name: "own"}
		for user, addresses := range map[*User]string{other: test.others, u: test.own} {
			if err := list(&user.Addresses, address)(addresses); err != nil {
				t.Fatal(err)
			}
		}
		c.Users = []*User{other, u}
		items := strings.FieldsFunc(test.items, func(r rune) bool { return r == ',' })
		if got, err := c.Assign(u, items); join(got) != test.want || (err != nil) != (test.want == "") {
			t.Errorf("%+v: got %v, %v", test, got, err)
		}
	}
}

func TestAddressesOutside(t *testing.T) {
	k, _ := wgtypes.GeneratePrivateKey()
	for _, test := range []struct {
		networks, user string
		good           bool
		routes         string
	}{
		{"10.9.0.1/24", "10.9.0.2", true, ""},
		{"10.9.0.1/24", "10.9.1.2", false, ""},
		{"10.9.0.1/32", "10.9.1.2", true, "10.9.1.2/32"},
		{"10.9.0.1/32", "10.9.0.1", false, ""},
		{"10.9.0.1/32", "224.0.0.1", false, ""},
		{"10.9.0.1/32, fd00::1/64", "fd00:1::2", false, ""},
		{"10.9.0.1/24, 10.8.0.1/32", "10.9.0.2", true, ""},
	} {
		c, err := ParseServer([]byte("[Server]\nPrivateKey = " + k.String() + "\nAddress = " + test.networks + "\nRoutes = 0.0.0.0/0\n" + newUser("a", test.user+"/"+map[bool]string{true: "128", false: "32"}[strings.Contains(test.user, ":")])))
		if (err == nil) != test.good || err == nil && join(c.HostRoutes()) != test.routes {
			t.Errorf("%+v: %v", test, err)
		}
	}
}

func TestCheckService(t *testing.T) {
	c := &Server{}
	list(&c.Addresses, address)("10.9.0.1/29, fd00::1/64")
	for addresses, good := range map[string]bool{"10.9.0.2": true, "fd00::2, 10.9.0.2": true, "fd00::2": false} {
		u := &User{}
		list(&u.Addresses, address)(addresses)
		if err := c.CheckService(u); (err == nil) != good {
			t.Errorf("%s: %v", addresses, err)
		}
		u.WireGuard = true
		if err := c.CheckService(u); err != nil {
			t.Errorf("device with %s: %v", addresses, err)
		}
	}
}

func TestForbiddenFactors(t *testing.T) {
	const server = "[Server]\nPrivateKey = " + "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=" + "\nAddress = 10.99.0.1/24\nRoutes = 10.0.0.0/8\n"
	const user = "[User]\nName = anna\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nPresharedKey = TrMvSoP4jYQlY6RIzBgbssQqY3vxI2Pi+y71lOWWXX0=\nAddress = 10.99.0.2\n"
	for _, test := range []struct{ server, user, want string }{
		{"", "", ""},
		{"Forbid2FA = passkey, Touch_ID", "", "passkey touch_id"},
		{"Forbid2FA = passkey, touch_id", "Allow2FA = passkey", "touch_id"},
		{"Forbid2FA = passkey", "Forbid2FA = security_key\nAllow2FA = passkey", "security_key"},
		{"", "Forbid2FA = windows_hello", "windows_hello"},
		{"Forbid2FA =", "Allow2FA =", ""},
		{"Forbid2FA = totp", "", "error"},
		{"Forbid2FA = nose", "", "error"},
		{"", "Forbid2FA = passkey\nAllow2FA = passkey", "error"},
	} {
		c, err := ParseServer([]byte(server + test.server + "\n" + user + test.user + "\n"))
		got := "error"
		if err == nil {
			got = strings.Join(c.Users[0].Forbidden(c.Forbid), " ")
			if locked := len(c.LockedOut()) > 0; locked != strings.Contains(got, Passkey) { // there is no TOTP
				t.Errorf("%+v: locked out: %v", test, locked)
			}
		}
		if got != test.want {
			t.Errorf("%+v: %q, %v", test, got, err)
		}
	}
	for text, forbidden := range map[string]bool{"": true, "Allow2FA = hardware_key": false, "Allow2FA = passkey": true} {
		c, err := ParseServer([]byte(server + user + text + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		if got := c.Users[0].Forbids(HardwareKey, c.Forbid); got != forbidden {
			t.Errorf("%q: hardware keys are forbidden: %v", text, got)
		}
	}
}
