package relay

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func listen(t *testing.T) *net.UDPConn {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(20 * time.Second))
	return c
}

func port(c *net.UDPConn) uint16 { return c.LocalAddr().(*net.UDPAddr).AddrPort().Port() }

func TestRelay(t *testing.T) {
	key, err := wgtypes.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	login, data, client := listen(t), listen(t), listen(t)
	s := NewServer(key, port(login), port(data), false)
	web := httptest.NewUnstartedServer(s.Handler(http.NotFoundHandler()))
	web.EnableHTTP2 = true // like the server for passkeys
	web.StartTLS()
	defer web.Close()
	address := netip.MustParseAddrPort(web.Listener.Addr().String())

	c, err := Dial(context.Background(), "https://vpn.example.com", address, key, Data, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	buffer := make([]byte, maxPacket)
	// exchange sends large packets in both directions and returns where the
	// server has seen the client.
	exchange := func() netip.AddrPort {
		t.Helper()
		request, answer := strings.Repeat("a", 9000), strings.Repeat("b", 9000)
		client.WriteToUDPAddrPort([]byte(request), c.Endpoint())
		n, from, err := data.ReadFromUDPAddrPort(buffer)
		if err != nil || string(buffer[:n]) != request {
			t.Fatalf("to the server: %d bytes, %v", n, err)
		}
		data.WriteToUDPAddrPort([]byte(answer), from)
		if n, _, err = client.ReadFromUDPAddrPort(buffer); err != nil || string(buffer[:n]) != answer {
			t.Fatalf("to the client: %d bytes, %v", n, err)
		}
		return from
	}
	from := exchange()
	if got := s.Endpoint(from); !strings.HasSuffix(got, " (TLS)") || strings.HasPrefix(got, from.Addr().String()+":") {
		t.Errorf("the client is shown as %s", got)
	}

	web.CloseClientConnections()
	s.mu.Lock()
	for _, l := range s.links { // hijacked, so the web server does not know it
		l.cancel()
	}
	s.mu.Unlock()
	for deadline := time.Now().Add(10 * time.Second); c.Connections() < 2 || !c.Connected(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the client does not connect again")
		}
	}
	if again := exchange(); again != from {
		t.Errorf("WireGuard sees the client at %s and then at %s", from, again)
	}

	other, _ := wgtypes.GenerateKey()
	if c, err := Dial(context.Background(), "https://vpn.example.com", address, other, Data, nil); err == nil {
		c.Close()
		t.Error("the relay works without the key of the server")
	}
	s.Close()
	if c, err := Dial(context.Background(), "https://vpn.example.com", address, key, Login, nil); err == nil {
		defer c.Close()
		time.Sleep(200 * time.Millisecond)
		if len(s.links) != 0 {
			t.Error("a closed relay accepts connections")
		}
	}
}
