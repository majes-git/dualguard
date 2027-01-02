package mobile

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/majes-git/dualguard/internal/mux"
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
	v, err := NewVPN(system{})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	connect := func(text, name string) {
		t.Helper()
		p, err := ImportProfile(text, name)
		if err != nil {
			t.Fatal(err)
		}
		if err := v.Connect(p); err != nil {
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
	if status, err := v.Status(); err != nil || strings.Count(status, "\n") != 1 || strings.Contains(status, "\t-1\t") {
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

	if _, err := ImportProfile("[User]\nName = x\n", ""); err == nil {
		t.Error("an incomplete profile is accepted")
	}
}
