// Command server is a VPN server for tests on one computer. It needs no
// privileges, because its side of the tunnel is a network stack in this
// process with a web server on the addresses in the configuration. There it also answers
// every DNS query for an IPv4 address with 10.99.0.77 and logs the name. With -code it prints the current
// code for a configuration instead. With WebURL in the configuration it serves
// passkeys without TLS and prints a link that adds one for the first user. With
// Fallback it offers the VPN over TLS instead. With
// -wireguard it is a common WireGuard server on 10.98.0.1 without a login, and
// writes a configuration for its client to that file. If a file with the name of the
// configuration and .kick appears, it ends the session of the first user. With
// "silent" in the file, the client gets no message about that.
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/majes-git/dualguard/internal/biometric"
	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/passkey"
	"github.com/majes-git/dualguard/internal/proto"
	"github.com/majes-git/dualguard/internal/relay"
	"github.com/majes-git/dualguard/internal/server"
	"github.com/majes-git/dualguard/internal/totp"
	"github.com/majes-git/dualguard/internal/wg"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func main() {
	config := flag.String("config", "", "server configuration")
	code := flag.Bool("code", false, "print the code of the first user")
	wireGuard := flag.String("wireguard", "", "file for the configuration of a WireGuard client")
	endpoint := flag.String("endpoint", "127.0.0.1", "address of this computer for -wireguard")
	flag.Parse()
	if *wireGuard != "" {
		serveWireGuard(*wireGuard, *endpoint)
		return
	}
	data, err := os.ReadFile(*config)
	check(err)
	c, err := conf.ParseServer(data)
	check(err)
	if *code {
		fmt.Println(totp.Code(c.Users[0].TOTP, time.Now()))
		return
	}
	var addresses []netip.Addr
	for _, a := range c.Addresses {
		addresses = append(addresses, a.Addr())
	}
	n, err := wg.NewNetstack(addresses, c.MTU, c.PrivateKey, 0)
	check(err)
	if c.Fallback {
		l, err := net.Listen("tcp", c.WebListen)
		check(err)
		web := httptest.NewUnstartedServer(relay.NewServer(c.PrivateKey.PublicKey(), c.LoginPort, c.Port, false).Handler(http.NotFoundHandler()))
		web.Listener.Close()
		web.Listener = l
		web.StartTLS()
	}
	var passkeys *passkey.Service
	if c.WebURL != "" && !c.Fallback {
		passkeys, err = passkey.New(c.WebURL, c.Issuer, *config+".passkeys")
		check(err)
		go func() { log.Fatal(http.ListenAndServe(c.WebListen, passkeys.Handler())) }()
	}
	biometrics, err := biometric.New(*config+".biometrics", c.PrivateKey)
	check(err)
	s, err := server.New(c, n.Device(), passkeys, biometrics, "")
	check(err)
	if passkeys != nil {
		link, err := s.Passkey(c.Users[0].Name, false)
		check(err)
		fmt.Println(link)
	}
	service, err := n.Listen(proto.Port)
	check(err)
	go s.ServeTunnel(service)
	go kick(s, n, c.Users[0].Name, *config+".kick")
	go serveDNS(n)
	serveWeb(n)
}

func kick(s *server.Server, n *wg.Netstack, name, file string) {
	for ; ; time.Sleep(100 * time.Millisecond) {
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		if strings.TrimSpace(string(data)) == "silent" {
			peers, err := n.Device().Stats()
			check(err)
			for key := range peers {
				check(n.RemovePeer(key))
			}
		}
		log.Printf("kick: %v", s.Kick(name))
		os.Remove(file)
	}
}

func serveWireGuard(file, endpoint string) {
	const port = 51840
	server, err := wgtypes.GeneratePrivateKey()
	check(err)
	client, err := wgtypes.GeneratePrivateKey()
	check(err)
	psk, err := wgtypes.GenerateKey()
	check(err)
	n, err := wg.NewNetstack([]netip.Addr{netip.MustParseAddr("10.98.0.1")}, conf.DefaultMTU, server, port)
	check(err)
	check(n.SetPeer(&wg.Peer{
		PublicKey: client.PublicKey(), PresharedKey: psk,
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.98.0.2/32")},
	}))
	check(os.WriteFile(file, fmt.Appendf(nil, `[Interface]
PrivateKey = %s
Address = 10.98.0.2/24
DNS = 10.98.0.1, example.com
PostUp = exit 1

[Peer]
PublicKey = %s
PresharedKey = %s
Endpoint = %s:%d
AllowedIPs = 0.0.0.0/0
`, client, server.PublicKey(), psk, endpoint, port), 0o600))
	serveWeb(n)
}

func serveDNS(n *wg.Netstack) {
	c, err := n.ListenPacket(53)
	check(err)
	buf := make([]byte, 1500)
	for {
		size, from, err := c.ReadFrom(buf)
		check(err)
		query := buf[:size]
		if len(query) < 17 || query[5] != 1 {
			continue
		}
		var name []string
		pos := 12
		for pos < size && query[pos] != 0 && pos+1+int(query[pos]) < size {
			name = append(name, string(query[pos+1:pos+1+int(query[pos])]))
			pos += 1 + int(query[pos])
		}
		if pos+5 > size {
			continue
		}
		kind := int(query[pos+1])<<8 | int(query[pos+2])
		log.Printf("dns: %s type %d", strings.ToLower(strings.Join(name, ".")), kind)
		answer := append([]byte(nil), query[:pos+5]...) // without EDNS
		copy(answer[2:], []byte{0x85, 0x80, 0, 1, 0, 0, 0, 0, 0, 0})
		if kind == 1 {
			answer[7] = 1
			answer = append(answer, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 10, 99, 0, 77)
		}
		c.WriteTo(answer, from)
	}
}

func serveWeb(n *wg.Netstack) {
	web, err := n.Listen(80)
	check(err)
	log.Print("ready")
	log.Fatal(http.Serve(web, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "hello "+r.RemoteAddr+"\n")
	})))
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
