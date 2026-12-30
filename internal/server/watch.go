package server

import (
	"log"
	"net"
	"time"

	"github.com/majes-git/dualguard/internal/proto"
)

// Clients keep a connection open on which the server tells them about the end of
// their session. Afterwards nothing gets through the tunnel, and WireGuard itself
// notices that only after more than three minutes.

// Reasons for the end of a session.
const (
	expired      = "expired"
	loggedOut    = "logout"
	newLogin     = "new login"
	newTunnelKey = "new TunnelKey"
	userChanged  = "user changed"
	userRemoved  = "user removed"
	userDisabled = "user disabled"
	endedByAdmin = "ended by administrator"
	endedByPeer  = "ended on the other server"
)

// farewellTime is how long a peer stays after the end of its session, if its
// client does not confirm the message before.
const farewellTime = time.Second

// watcher is the connection of a client that waits for the end of its session.
type watcher struct {
	conn net.Conn
	gone chan struct{} // closed when the client has closed it
}

// watch keeps the connection, unless it returns a refusal.
func (s *Server) watch(u *user, req *proto.Request, c net.Conn) (refused *proto.Response, keep bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if req.Version != proto.Version {
		return &proto.Response{Error: proto.ErrVersion}, false
	}
	if s.users[u.PublicKey] != u || !u.owns(req.Token) {
		return &proto.Response{Error: proto.ErrNoSession}, false
	}
	// With the lock, so that this comes before the end of the session.
	if err := proto.WriteMessage(c, &proto.Response{}); err != nil {
		return nil, false
	}
	c.SetDeadline(time.Time{})
	// The client checks the connection. Packets from here would look to it as if the
	// way to the server were free, although only its own packets get lost.
	if t, ok := c.(*net.TCPConn); ok {
		t.SetKeepAlive(false)
	}
	if old := u.session.watcher; old != nil {
		old.conn.Close()
	}
	w := &watcher{c, make(chan struct{})}
	u.session.watcher = w
	go func() {
		c.Read(make([]byte, 1)) // the client sends nothing more
		c.Close()
		close(w.gone)
		s.mu.Lock()
		defer s.mu.Unlock()
		if u.session != nil && u.session.watcher == w {
			u.session.watcher = nil
		}
	}()
	return nil, true
}

// dismiss removes the peer of a session that ends. If its client is waiting for
// that, it gets a message first. The caller holds the lock and sets another session
// or none.
func (s *Server) dismiss(u *user, reason string) {
	name, key, w := u.Name, u.session.publicKey, u.session.watcher
	remove := func() {
		if err := s.dev.RemovePeer(key); err != nil {
			log.Printf("%s: removing peer: %v", name, err)
		}
	}
	// After a new login, the address belongs to the new peer already.
	if w == nil || reason == loggedOut || reason == newLogin {
		if w != nil {
			w.conn.Close()
		}
		remove()
		return
	}
	resp := &proto.Response{Error: proto.ErrNoSession}
	switch reason {
	case endedByAdmin, userChanged, userRemoved, userDisabled:
		resp.Kicked = true
	}
	s.leaving++
	go func() {
		w.conn.SetDeadline(time.Now().Add(farewellTime))
		if err := proto.WriteMessage(w.conn, resp); err == nil {
			<-w.gone // at the deadline at the latest
		}
		w.conn.Close()
		s.mu.Lock()
		defer s.mu.Unlock()
		s.leaving--
		for _, other := range s.users {
			if other.session != nil && other.session.publicKey == key {
				return // logged in again with the same key
			}
		}
		remove()
	}()
}
