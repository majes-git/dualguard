package mux

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	dnsPort     = 53
	dnsTimeout  = 3 * time.Second // for one server
	dnsParallel = 128             // queries at the same time
	dnsMTU      = 1280
	// Linux takes the ports for connections of apps below these, so a query of the DNS
	// server and one of an app never have the same.
	firstPort, lastPort = 61000, 65535
)

// Resolver asks the DNS servers that the system uses without the VPN.
type Resolver func(ctx context.Context, query []byte) ([]byte, error)

// dnsServer sends each query to the DNS server that is responsible for the name. Android
// has only one list of servers for all names. It is a network stack of its own, which
// makes UDP and TCP possible without an address on this device.
type dnsServer struct {
	mux    *Mux
	system Resolver
	tun    tun.Device
	net    *netstack.Net
	slots  chan struct{}
}

func newDNSServer(m *Mux, system Resolver) (*dnsServer, error) {
	t, n, err := netstack.CreateNetTUN([]netip.Addr{DNS, dns6}, nil, dnsMTU)
	if err != nil {
		return nil, err
	}
	s := &dnsServer{mux: m, system: system, tun: t, net: n, slots: make(chan struct{}, dnsParallel)}
	udp, err := n.ListenUDPAddrPort(netip.AddrPortFrom(DNS, dnsPort))
	if err != nil {
		t.Close()
		return nil, err
	}
	tcp, err := n.ListenTCPAddrPort(netip.AddrPortFrom(DNS, dnsPort))
	if err != nil {
		t.Close()
		return nil, err
	}
	go s.readPackets()
	go s.serveUDP(udp)
	go s.serveTCP(tcp)
	return s, nil
}

func (s *dnsServer) close() { s.tun.Close() }

// write takes a packet for the DNS server.
func (s *dnsServer) write(b []byte) { s.tun.Write([][]byte{b}, 0) }

// readPackets distributes what the DNS server sends: answers to the device, and queries
// to the tunnel with the DNS server.
func (s *dnsServer) readPackets() {
	buf, sizes := make([]byte, offset+maxPacket), make([]int, 1)
	for {
		if _, err := s.tun.Read([][]byte{buf}, sizes, offset); err != nil {
			return
		}
		b := buf[:offset+sizes[0]]
		p, ok := parse(b[offset:])
		switch {
		case !ok:
		case p.dst == Address4:
			s.mux.toDevice(b)
		default:
			if t := s.mux.tunnelWithDNS(p.dst); t != nil {
				t.sendDNS(&p)
			}
		}
	}
}

// tunnelWithDNS comes before the routes, because those of two tunnels can overlap.
func (m *Mux) tunnelWithDNS(server netip.Addr) *Tunnel {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, t := range m.tunnels {
		for _, a := range t.dns {
			if a == server {
				return t
			}
		}
	}
	return nil
}

// serversFor returns the DNS servers for a name, or none if the system has to answer.
// The longest domain wins. A tunnel without domains answers the names that are left.
func (m *Mux) serversFor(name string) (servers []netip.Addr) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	m.mu.RLock()
	defer m.mu.RUnlock()
	best := -1
	for _, t := range m.tunnels {
		if len(t.dns) == 0 {
			continue
		}
		if len(t.domains) == 0 && best < 0 {
			best, servers = 0, t.dns
		}
		for _, d := range t.domains {
			d = strings.ToLower(strings.TrimSuffix(d, "."))
			if len(d) > best && (name == d || strings.HasSuffix(name, "."+d)) {
				best, servers = len(d), t.dns
			}
		}
	}
	return servers
}

func (s *dnsServer) serveUDP(conn net.PacketConn) {
	buf := make([]byte, maxPacket)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		query := append([]byte(nil), buf[:n]...)
		select {
		case s.slots <- struct{}{}:
		default:
			continue // the device asks again
		}
		go func() {
			defer func() { <-s.slots }()
			if answer := s.answer(query, false); answer != nil {
				conn.WriteTo(answer, from)
			}
		}()
	}
}

func (s *dnsServer) serveTCP(l net.Listener) {
	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		select {
		case s.slots <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		go func() {
			defer func() { conn.Close(); <-s.slots }()
			for {
				conn.SetDeadline(time.Now().Add(10 * time.Second))
				query, err := readMessage(conn)
				if err != nil {
					return
				}
				answer := s.answer(query, true)
				if answer == nil || writeMessage(conn, answer) != nil {
					return
				}
			}
		}()
	}
}

func readMessage(r io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(size[:]))
	_, err := io.ReadFull(r, b)
	return b, err
}

func writeMessage(w io.Writer, b []byte) error {
	_, err := w.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...))
	return err
}

// answer returns nil for what is no query.
func (s *dnsServer) answer(query []byte, tcp bool) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil || h.Response {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return failure(h, nil)
	}
	answer, err := s.ask(q.Name.String(), query, tcp)
	if err != nil {
		return failure(h, &q)
	}
	if !tcp && len(answer) > udpSize(&p) {
		return truncated(answer, h, q)
	}
	return answer
}

func (s *dnsServer) ask(name string, query []byte, tcp bool) ([]byte, error) {
	servers := s.mux.serversFor(name)
	if len(servers) == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 2*dnsTimeout)
		defer cancel()
		return s.system(ctx, query)
	}
	err := errors.New("no DNS server")
	for _, server := range servers {
		var answer []byte
		if answer, err = s.exchange(netip.AddrPortFrom(server, dnsPort), query, tcp); err == nil {
			return answer, nil
		}
	}
	return nil, err
}

func (s *dnsServer) exchange(server netip.AddrPort, query []byte, tcp bool) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dnsTimeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	if tcp {
		conn, err := s.net.DialContextTCPAddrPort(ctx, server)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		conn.SetDeadline(deadline)
		if err := writeMessage(conn, query); err != nil {
			return nil, err
		}
		answer, err := readMessage(conn)
		if err == nil && !answers(answer, query) {
			err = errors.New("wrong answer")
		}
		return answer, err
	}
	local := pick(server.Addr(), DNS, dns6)
	var conn net.Conn
	var err error
	for range 5 { // another query may use the port
		port := uint16(firstPort + rand.IntN(lastPort-firstPort+1))
		if conn, err = s.net.DialUDPAddrPort(netip.AddrPortFrom(local, port), server); err == nil {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(deadline)
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, maxPacket)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		if answers(buf[:n], query) {
			return buf[:n], nil
		}
	}
}

func answers(answer, query []byte) bool {
	return len(answer) >= 12 && answer[0] == query[0] && answer[1] == query[1] && answer[2]&0x80 != 0
}

// udpSize returns how much the sender of a query accepts. p is behind the question.
func udpSize(p *dnsmessage.Parser) int {
	const least = 512
	if p.SkipAllQuestions() != nil || p.SkipAllAnswers() != nil || p.SkipAllAuthorities() != nil {
		return least
	}
	for {
		h, err := p.AdditionalHeader()
		if err != nil {
			return least
		}
		if h.Type == dnsmessage.TypeOPT {
			return max(least, int(h.Class))
		}
		if p.SkipAdditional() != nil {
			return least
		}
	}
}

func failure(h dnsmessage.Header, q *dnsmessage.Question) []byte {
	m := dnsmessage.Message{Header: dnsmessage.Header{
		ID: h.ID, Response: true, OpCode: h.OpCode, RecursionDesired: h.RecursionDesired,
		RecursionAvailable: true, RCode: dnsmessage.RCodeServerFailure,
	}}
	if q != nil {
		m.Questions = []dnsmessage.Question{*q}
	}
	b, _ := m.Pack()
	return b
}

// truncated makes the sender ask again with TCP.
func truncated(answer []byte, h dnsmessage.Header, q dnsmessage.Question) []byte {
	var p dnsmessage.Parser
	full, err := p.Start(answer)
	if err != nil {
		return failure(h, &q)
	}
	full.Truncated = true
	b, _ := (&dnsmessage.Message{Header: full, Questions: []dnsmessage.Question{q}}).Pack()
	return b
}
