package mobile

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/majes-git/dualguard/internal/biometric"
	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/fido"
	"github.com/majes-git/dualguard/internal/mux"
	"github.com/majes-git/dualguard/internal/proto"
	"github.com/majes-git/dualguard/internal/server"
	"github.com/majes-git/dualguard/internal/totp"
	"github.com/majes-git/dualguard/internal/wg"
	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const webText = "%s sees %s"

// network is a WireGuard server with a web server on port 80 that tells the addresses,
// an echo server on port 7, and a DNS server on port 53 that answers every name with its
// own address. It gives the same address to the phone as every other one.
func network(t *testing.T, name, server string, domain string) (profile string) {
	t.Helper()
	private, phone := newKey(t), newKey(t)
	addr := netip.MustParseAddr(server)
	six := netip.MustParseAddr("fd00:" + fmt.Sprint(addr.As4()[1]) + "::53")
	probe, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	probe.Close()
	n, err := wg.NewNetstack([]netip.Addr{addr, six}, 1420, private, uint16(port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)
	err = n.SetPeer(&wg.Peer{PublicKey: phone.PublicKey(), AllowedIPs: []netip.Prefix{
		netip.MustParsePrefix("10.99.0.2/32"), netip.MustParsePrefix("fd00:99::2/128"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	serve := func(port uint16, handle func(net.Conn)) {
		l, err := n.Listen(port)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() { defer c.Close(); handle(c) }()
			}
		}()
	}
	serve(80, func(c net.Conn) { fmt.Fprintf(c, webText, name, host(c.RemoteAddr())) })
	serve(7, func(c net.Conn) { io.Copy(c, c) })
	serve(53, func(c net.Conn) {
		b := make([]byte, 2)
		io.ReadFull(c, b)
		q := make([]byte, int(b[0])<<8|int(b[1]))
		io.ReadFull(c, q)
		a := reply(q, addr, false)
		c.Write(append([]byte{byte(len(a) >> 8), byte(len(a))}, a...))
	})
	udp, err := n.ListenPacket(53)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := udp.ReadFrom(b)
			if err != nil {
				return
			}
			udp.WriteTo(reply(b[:n], addr, bytes.Contains(b[:n], []byte("large"))), from)
		}
	}()
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.99.0.2/32, fd00:99::2/128\nDNS = %s\nDNSDomains = %s\n"+
		"[Peer]\nPublicKey = %s\nAllowedIPs = %s/24, %s/64\nEndpoint = 127.0.0.1:%d\n",
		phone, server, domain, private.PublicKey(), addr, six, port)
}

func newKey(t *testing.T) wgtypes.Key {
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func host(a net.Addr) string { return netip.MustParseAddrPort(a.String()).Addr().String() }

func reply(query []byte, a netip.Addr, truncated bool) []byte {
	var m dnsmessage.Message
	if m.Unpack(query) != nil {
		return nil
	}
	m.Response, m.Truncated, m.Additionals = true, truncated, nil
	if !truncated {
		m.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
			Body:   &dnsmessage.AResource{A: a.As4()},
		}}
	}
	b, _ := m.Pack()
	return b
}

// system stands for the DNS servers of the network below the VPN.
type system struct{}

func (system) Query(q []byte) ([]byte, error) {
	if bytes.Contains(q, []byte("broken")) {
		return nil, errors.New("offline")
	}
	return reply(q, netip.MustParseAddr("192.0.2.1"), false), nil
}

// phone is the operating system with its apps.
func phone(t *testing.T, v *VPN) *netstack.Net {
	t.Helper()
	d, n, err := netstack.CreateNetTUN([]netip.Addr{mux.Address4, mux.Address6}, []netip.Addr{mux.DNS}, v.Settings().MTU)
	if err != nil {
		t.Fatal(err)
	}
	v.setDevice(d)
	return n
}

func get(t *testing.T, n *netstack.Net, address, want string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := n.DialContext(ctx, "tcp", address)
	if err != nil {
		t.Errorf("%s: %v", address, err)
		return
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if got, err := io.ReadAll(c); err != nil || string(got) != want {
		t.Errorf("%s: %q, %v, want %q", address, got, err, want)
	}
}

func lookup(t *testing.T, n *netstack.Net, name, want string) {
	t.Helper()
	got, err := n.LookupHost(name)
	if text := strings.Join(got, " "); err != nil && want != "" || text != want {
		t.Errorf("%s: %q, %v, want %q", name, text, err, want)
	}
}

func TestTwoTunnels(t *testing.T) {
	a := network(t, "a", "10.1.0.53", "a.example")
	b := network(t, "b", "10.2.0.53", "b.example, special.a.example")
	v, err := NewVPN(system{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	connect := func(text, name string) {
		t.Helper()
		p, err := ImportProfile(text, name+".conf", "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.Connect(p, ""); err != nil {
			t.Fatal(err)
		}
	}
	connect(a, "a")
	n := phone(t, v)
	get(t, n, "10.1.0.53:80", "a sees 10.99.0.2")
	lookup(t, n, "b.example", "192.0.2.1") // nobody is responsible yet

	connect(b, "b")
	if s := v.Settings(); s.Full || !strings.Contains(s.Routes, "10.1.0.0/24") || !strings.Contains(s.Routes, "10.2.0.0/24") {
		t.Errorf("settings: %+v", s)
	}
	get(t, n, "10.1.0.53:80", "a sees 10.99.0.2")
	get(t, n, "10.2.0.53:80", "b sees 10.99.0.2")
	get(t, n, "[fd00:1::53]:80", "a sees fd00:99::2")
	get(t, n, "[fd00:2::53]:80", "b sees fd00:99::2")

	for name, want := range map[string]string{
		"a.example": "10.1.0.53", "www.A.example": "10.1.0.53", "www.b.example": "10.2.0.53",
		"x.special.a.example": "10.2.0.53", "nota.example": "192.0.2.1", "www.example.com": "192.0.2.1",
		"large.b.example": "10.2.0.53", // with TCP
		"broken.example":  "",
	} {
		lookup(t, n, name, want)
	}
	if status, err := v.Status(); err != nil || strings.Count(status, `"state":"connected"`) != 2 {
		t.Errorf("status: %q, %v", status, err)
	}

	// A connection through one tunnel does not notice what happens to the other.
	c, err := n.Dial("tcp", "10.1.0.53:7")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	echo := func(text string) {
		t.Helper()
		got := make([]byte, len(text))
		if _, err := c.Write([]byte(text)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, got); err != nil || string(got) != text {
			t.Fatalf("%.10q, %v", got, err)
		}
	}
	echo("before")
	if err := v.Disconnect("b"); err != nil {
		t.Fatal(err)
	}
	echo("after")
	echo(strings.Repeat("large packets ", 20000))
	lookup(t, n, "www.b.example", "192.0.2.1")
	get(t, n, "10.1.0.53:80", "a sees 10.99.0.2")

	if _, err := ImportProfile("[User]\nName = x\n", "", ""); err == nil {
		t.Error("an incomplete profile is accepted")
	}
}

func TestImport(t *testing.T) {
	text := network(t, "a", "10.1.0.53", "a.example")
	for _, test := range []struct{ text, file, taken, want string }{
		{text, "Büro Süd.conf", "", "Büro Süd"},
		{text, "office.conf", "home\noffice", "office-2"},
		{text, "", "", "wireguard"},
	} {
		p, err := ImportProfile(test.text, test.file, test.taken)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := Info(p); err != nil || !strings.Contains(got, `"name":"`+test.want+`","mode":"wireguard","server":"127.0.0.1:`) {
			t.Errorf("%s, %v, want %s", got, err, test.want)
		}
		if p, err = Rename(p, " new "); err != nil {
			t.Fatal(err)
		}
		if got, _ := Info(p); !strings.Contains(got, `"name":"new"`) {
			t.Error(got)
		}
	}
	if _, err := ImportProfile("otpauth://totp/VPN:max?secret=ABC", "", ""); err == nil || !strings.Contains(Translate("de", err.Error()), "Authenticator-App") {
		t.Errorf("QR code for the authenticator app: %v", err)
	}
}

func TestConflicts(t *testing.T) {
	a := network(t, "a", "10.1.0.53", "a.example")
	v, err := NewVPN(system{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	connect := func(text, name string) error {
		p, err := ImportProfile(text, name, "")
		if err != nil {
			t.Fatal(err)
		}
		_, err = v.Connect(p, "")
		return err
	}
	if err := connect(a, "a"); err != nil {
		t.Fatal(err)
	}
	for change, want := range map[string]string{
		"": "a und b wollen beide das Netz 10.1.0.0/24, trenne eines davon",
		"AllowedIPs = 10.1.0.0/25\nDNSDomains = A.example": "a und b haben beide DNS-Server für a.example, trenne eines davon",
		"AllowedIPs = 10.1.0.0/25\nDNSDomains = x.example": "",
	} {
		b := a
		if change != "" {
			routes, domain, _ := strings.Cut(change, "\n")
			b = regexp.MustCompile("AllowedIPs = .*").ReplaceAllString(b, routes)
			b = regexp.MustCompile("DNSDomains = .*").ReplaceAllString(b, domain)
		}
		got := ""
		if err := connect(b, "b"); err != nil {
			got = Translate("de", err.Error())
		}
		if want = strings.Replace(want, "a und b", "b und a", 1); got != want {
			t.Errorf("%q: got %q, want %q", change, got, want)
		}
		v.Disconnect("b")
	}
}

// strong starts a real server. All of them have the same addresses.
func strong(t *testing.T, name string, port uint16, route string) (*server.Server, string, func() string) {
	t.Helper()
	private, user, psk := newKey(t), newKey(t), newKey(t)
	secret, step := []byte("12345678901234567890"), time.Duration(0)
	c := &conf.Server{
		PrivateKey: private, Port: port, LoginPort: port + 1, MTU: 1420, Lifetime: time.Hour, KeyRenewal: 6 * time.Second,
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.1/24")}, Routes: []netip.Prefix{netip.MustParsePrefix(route)},
		Users: []*conf.User{{
			Name: name, PublicKey: user.PublicKey(), PresharedKey: psk, TOTP: secret,
			Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")},
		}},
	}
	p := &conf.Profile{Name: name, PrivateKey: user, PresharedKey: psk, ServerKey: private.PublicKey(), Endpoint: fmt.Sprintf("127.0.0.1:%d", port+1)}
	return serve(t, c), string(p.Format()), func() string { // the server accepts one from the future, but none twice
		defer func() { step += 30 * time.Second }()
		return totp.Code(secret, time.Now().Add(step))
	}
}

func serve(t *testing.T, c *conf.Server) *server.Server {
	t.Helper()
	data, err := wg.NewNetstack([]netip.Addr{netip.MustParseAddr("10.99.0.1")}, 1420, newKey(t), 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(data.Close)
	keys, err := biometric.New(filepath.Join(t.TempDir(), "keys"), c.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	s, err := server.New(c, data.Device(), nil, keys, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	l, err := data.Listen(proto.Port)
	if err != nil {
		t.Fatal(err)
	}
	go s.ServeTunnel(l)
	return s
}

type listener chan string

func (l listener) LoginRequired(name, reason string) { l <- name + ": " + reason }

func (l listener) SettingsChanged(name, settings string, apply bool) {
	l <- settings
	l <- fmt.Sprint(name, " ", apply)
}

// A device connects with the settings from the last time, also if the login port does not
// answer, and notices new ones.
func TestStoredSettings(t *testing.T) {
	private, phone, psk := newKey(t), newKey(t), newKey(t)
	c := conf.Server{
		PrivateKey: private, Port: 42430, LoginPort: 42431, MTU: 1420, Lifetime: time.Hour, KeyRenewal: time.Minute,
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.1/24")}, Routes: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24")},
		Users: []*conf.User{{
			Name: "a", Basic: true, PublicKey: phone.PublicKey(), PresharedKey: psk,
			Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")},
		}},
	}
	s := serve(t, &c)
	profile := func(port int) string {
		p := &conf.Profile{Name: "a", Basic: true, PrivateKey: phone, PresharedKey: psk, ServerKey: private.PublicKey(), Endpoint: fmt.Sprintf("127.0.0.1:%d", port)}
		return string(p.Format())
	}
	told := make(listener, 4)
	v, err := NewVPN(system{}, told)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	next := func() string {
		t.Helper()
		select {
		case text := <-told:
			return text
		case <-time.After(10 * time.Second):
			t.Fatal("no new settings")
			return ""
		}
	}
	if _, err := v.ConnectStored(profile(42431), "damaged"); err != nil {
		t.Fatal(err)
	}
	stored := next()
	if got := next(); got != "a false" {
		t.Error(got)
	}
	v.Disconnect("a")

	if _, err := v.ConnectStored(profile(42439), stored); err != nil { // nobody is there
		t.Fatal(err)
	}
	for i := 0; ; i++ {
		if text, _ := v.Status(); strings.Contains(text, `"state":"connected"`) {
			break
		} else if i == 100 {
			t.Fatal("no connection without the login port: " + text)
		}
		time.Sleep(100 * time.Millisecond)
	}
	v.Disconnect("a")

	changed, user := c, *c.Users[0]
	user.Addresses = []netip.Prefix{netip.MustParsePrefix("10.99.0.7/32")}
	changed.Users = []*conf.User{&user}
	if err := s.Reload(&changed); err != nil {
		t.Fatal(err)
	}
	if _, err := v.ConnectStored(profile(42431), stored); err != nil {
		t.Fatal(err)
	}
	stored = next()
	if got := next(); got != "a true" {
		t.Error(got)
	}
	if _, err := v.Apply(profile(42431), stored); err != nil {
		t.Fatal(err)
	}
	if text, _ := v.Status(); !strings.Contains(text, "10.99.0.7") || strings.Contains(text, "10.99.0.2") {
		t.Errorf("status: %s", text)
	}
	v.Disconnect("a")
	if _, err := v.Apply(profile(42431), stored); err == nil {
		t.Error("new settings have connected the profile again")
	}
}

func TestStrong(t *testing.T) {
	first, a, codeA := strong(t, "a", 42410, "10.1.0.0/24")
	second, b, codeB := strong(t, "b", 42420, "10.2.0.0/24")
	ended := make(listener, 4)
	v, err := NewVPN(system{}, ended)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	states := func() string {
		text, err := v.Status()
		if err != nil {
			t.Fatal(err)
		}
		var all []status
		if err := json.Unmarshal([]byte(text), &all); err != nil {
			t.Fatal(err)
		}
		var short []string
		for _, s := range all {
			short = append(short, s.Name+" "+s.State)
		}
		return strings.Join(short, ", ")
	}
	wait := func(what string, done func() bool) {
		t.Helper()
		for range 200 {
			if done() {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("%s: %s", what, states())
	}
	if _, err := v.Connect(a, "000000"); err == nil || err.Error() != "the code is wrong" {
		t.Errorf("wrong code: %v", err)
	}
	for profile, code := range map[string]string{a: codeA(), b: codeB()} {
		if _, err := v.Connect(profile, code); err != nil {
			t.Fatal(err)
		}
	}
	if s := v.Settings(); strings.Contains(s.Routes, "10.99.0.1") {
		t.Errorf("the system sees the address of the server: %s", s.Routes)
	}
	key := func(name string) wgtypes.Key { return v.find(name).External.PresharedKey() }
	oldA, oldB := key("a"), key("b")
	wait("both renew their keys, although their servers have the same address", func() bool { return key("a") != oldA && key("b") != oldB })
	v.NetworkChanged()

	if err := second.Kick("b"); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-ended:
		if got != "b: the administrator has ended the session" {
			t.Error(got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the app does not notice the end of the session")
	}
	if got := strings.Split(states(), ", "); !slices.Contains(got, "a connected") || !slices.Contains(got, "b login") {
		t.Errorf("states: %v", got)
	}
	if s := v.Settings(); !strings.Contains(s.Routes, "10.2.0.0/24") {
		t.Error("the network is open after the end of the session")
	}
	if _, err := v.Connect(b, "000000"); err == nil || !strings.Contains(states(), "b login") {
		t.Errorf("after a wrong code: %v, %s", err, states())
	}
	if _, err := v.Connect(b, codeB()); err != nil {
		t.Fatal(err)
	}
	wait("login again", func() bool { return strings.Count(states(), " connected") == 2 })

	key2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, _ := x509.MarshalPKIXPublicKey(&key2.PublicKey)
	if l, err := StartLogin(a, public); err != nil || !l.Unknown || l.Refused == "" {
		t.Errorf("login with an unknown key: %+v, %v", l, err)
	}
	if text, _ := v.Status(); strings.Count(text, `"can_add_key":true`) != 2 {
		t.Errorf("the app cannot add a key: %s", text)
	}
	if err := v.Register("a", "000000", public, "Phone"); err == nil || err.Error() != "the code is wrong" {
		t.Errorf("a key with a wrong code: %v", err)
	}
	if err := v.Register("a", codeA(), public, "Phone"); err != nil {
		t.Fatal(err)
	}

	if err := v.Disconnect("a"); err != nil {
		t.Fatal(err)
	}
	wait("logout", func() bool {
		users, err := first.Status()
		return err == nil && !users[0].Connected
	})
	if got := states(); got != "b connected" || len(ended) > 0 {
		t.Errorf("states: %s", got)
	}

	login, err := StartLogin(a, public)
	if err != nil || login.Refused != "" {
		t.Fatalf("login with a key: %+v, %v", login, err)
	}
	if _, err := v.ConnectSigned(a, login, []byte("wrong")); err == nil {
		t.Error("a wrong signature is enough")
	}
	hash := sha256.Sum256(login.Message)
	signature, _ := ecdsa.SignASN1(rand.Reader, key2, hash[:])
	if _, err := v.ConnectSigned(a, login, signature); err != nil {
		t.Fatal(err)
	}
	wait("login with a key", func() bool { return strings.Count(states(), " connected") == 2 })
}

// port connects the app with a security key in software.
type port struct {
	send    func([]byte)
	reports chan []byte
	touches int
}

func (p *port) Write(report []byte) error { p.send(report); return nil }
func (p *port) Touch()                    { p.touches++ }

func (p *port) Read(timeout int) ([]byte, error) {
	select {
	case r := <-p.reports:
		return r, nil
	case <-time.After(time.Duration(timeout) * time.Millisecond):
		return nil, nil
	}
}

func TestSecurityKey(t *testing.T) {
	p := &port{reports: make(chan []byte, 100)}
	p.send = fido.Plug(func(r []byte) { p.reports <- r })
	plugged, err := OpenUSB(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("USB", func(t *testing.T) { testSecurityKey(t, 42440, plugged) })
	if p.touches == 0 {
		t.Error("nobody says that the key needs a touch")
	}
	near, err := OpenNFC(fido.NewVirtualCard())
	if err != nil {
		t.Fatal(err)
	}
	t.Run("NFC", func(t *testing.T) { testSecurityKey(t, 42450, near) })
}

func testSecurityKey(t *testing.T, number uint16, k *SecurityKey) {
	_, profile, code := strong(t, "a", number, "10.1.0.0/24")
	v, err := NewVPN(system{}, make(listener, 4))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	if l, err := StartKeyLogin(profile); err != nil || l.Refused == "" {
		t.Errorf("login without a security key: %+v, %v", l, err)
	}
	if _, err := v.Connect(profile, code()); err != nil {
		t.Fatal(err)
	}
	if text, _ := v.Status(); !strings.Contains(text, `"can_add_security_key":true`) {
		t.Errorf("the app cannot add a security key: %s", text)
	}
	// The server takes one request of a user at a time, and the new tunnel sends one, too.
	known, err := v.KnownKeys("a")
	for i := 0; err != nil && i < 20; i++ {
		time.Sleep(50 * time.Millisecond)
		known, err = v.KnownKeys("a")
	}
	if err != nil {
		t.Fatal(err)
	}
	const pin = "123456"
	if answer, err := k.Create(known, "654321"); err != nil || answer.WrongPIN != "the PIN is wrong, tries left: 7" {
		t.Errorf("wrong PIN: %+v, %v", answer, err)
	}
	answer, err := k.Create(known, pin)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.RegisterKey("a", "000000", answer, "Phone"); err == nil || err.Error() != "the code is wrong" {
		t.Errorf("a security key with a wrong code: %v", err)
	}
	if err := v.RegisterKey("a", code(), answer, "Phone"); err != nil {
		t.Fatal(err)
	}
	if known, err = v.KnownKeys("a"); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Create(known, pin); !errors.Is(err, fido.ErrAlreadyExists) {
		t.Errorf("the same key again: %v", err)
	}
	if err := v.Disconnect("a"); err != nil {
		t.Fatal(err)
	}
	login, err := StartKeyLogin(profile)
	if err != nil || login.Refused != "" {
		t.Fatalf("login with a security key: %+v, %v", login, err)
	}
	if answer, err = k.Sign(login, pin); err != nil {
		t.Fatal(err)
	}
	if _, err := v.ConnectKey(profile, login, answer); err != nil {
		t.Fatal(err)
	}
	k.Cancel()
	if _, err := k.Sign(login, pin); !errors.Is(err, fido.ErrCancelled) {
		t.Errorf("after the cancel: %v", err)
	}
}
