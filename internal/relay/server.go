package relay

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	maxConnections = 1024
	// A client sends a keepalive every 25 seconds.
	clientTimeout = 90 * time.Second
	// WireGuard answers at least once in two and a half minutes, but only to
	// its own users.
	serverTimeout = 4 * time.Minute
	loginTimeout  = time.Minute
)

// Server passes packets on to the UDP ports of WireGuard on this computer.
type Server struct {
	path         string
	ports        map[string]uint16
	trustForward bool

	mu     sync.Mutex
	closed bool
	links  map[netip.AddrPort]*link
}

type link struct {
	remote string
	cancel context.CancelFunc
	done   chan struct{}
}

// NewServer needs the public key of the login tunnel. Behind a reverse proxy,
// the addresses of the clients come from its X-Forwarded-For header.
func NewServer(key wgtypes.Key, loginPort, dataPort uint16, behindProxy bool) *Server {
	return &Server{
		path: secretPath(key), ports: map[string]uint16{Login: loginPort, Data: dataPort},
		trustForward: behindProxy, links: map[netip.AddrPort]*link{},
	}
}

// Handler serves the relay and leaves all other requests to next.
func (s *Server) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kind, ok := strings.CutPrefix(r.URL.Path, s.path)
		if port := s.ports[kind]; ok && port != 0 {
			s.serve(w, r, kind, port)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request, kind string, port uint16) {
	id := r.Header.Get(idHeader)
	if len(id) < 16 || len(id) > 64 {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(maxPacket)

	ctx, cancel := context.WithCancel(context.Background()) // the one of the request ends with a reverse proxy
	defer cancel()
	if kind == Login {
		ctx, cancel = context.WithTimeout(ctx, loginTimeout)
		defer cancel()
	}
	local := localAddress(kind + id)
	l := &link{remote: s.remote(r), cancel: cancel, done: make(chan struct{})}
	if !s.add(local, l) {
		c.Close(websocket.StatusTryAgainLater, "")
		return
	}
	defer s.remove(local, l)

	target := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), port))
	udp, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(local), target)
	if err != nil { // in use by another program, or macOS, which only has 127.0.0.1
		if udp, err = net.DialUDP("udp4", nil, target); err != nil {
			return
		}
	}
	defer udp.Close()

	go func() {
		defer cancel()
		packet := make([]byte, maxPacket)
		for {
			udp.SetReadDeadline(time.Now().Add(serverTimeout))
			n, err := udp.Read(packet)
			if err != nil || write(c, packet[:n]) != nil {
				return
			}
		}
	}()
	for {
		wait, stop := context.WithTimeout(ctx, clientTimeout)
		_, packet, err := c.Read(wait)
		stop()
		if err != nil {
			return
		}
		udp.Write(packet)
	}
}

func (s *Server) remote(r *http.Request) string {
	if forwarded := r.Header.Values("X-Forwarded-For"); s.trustForward && len(forwarded) > 0 {
		list := strings.Split(forwarded[len(forwarded)-1], ",") // the proxy appends to it
		if a, err := netip.ParseAddr(strings.TrimSpace(list[len(list)-1])); err == nil {
			return a.String()
		}
	}
	return r.RemoteAddr
}

// add takes over the address from an earlier connection of the same client,
// which may not have noticed yet that it is dead.
func (s *Server) add(local netip.AddrPort, l *link) bool {
	for {
		s.mu.Lock()
		old := s.links[local]
		if old == nil {
			ok := !s.closed && len(s.links) < maxConnections
			if ok {
				s.links[local] = l
			}
			s.mu.Unlock()
			return ok
		}
		s.mu.Unlock()
		old.cancel()
		<-old.done
	}
}

func (s *Server) remove(local netip.AddrPort, l *link) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.links, local)
	close(l.done)
}

// Endpoint describes the address of a client for the administrator. It
// replaces the address of the relay by the one of the client.
func (s *Server) Endpoint(a netip.AddrPort) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if l := s.links[a]; l != nil {
		return l.remote + " (TLS)"
	}
	return a.String()
}

// Close ends all connections.
func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for _, l := range s.links {
		l.cancel()
	}
}
