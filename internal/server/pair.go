package server

import (
	"encoding/json"
	"log"
	"net/netip"
	"os"
	"time"

	"github.com/majes-git/dualguard/internal/conf"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Two servers can serve the same users, like the two nodes of a router. Each
// has the sessions of both, so a client only needs a new handshake after its
// server has failed.

// SharedSession is what the other server needs to know about a session.
type SharedSession struct {
	User        wgtypes.Key
	Updated     time.Time // the later version wins
	Fingerprint []byte
	Ended       bool // the rest is empty

	Token        []byte
	PublicKey    wgtypes.Key
	PresharedKey wgtypes.Key
	PreviousKey  wgtypes.Key // if the client may still have it
	Started      time.Time
	Expires      time.Time
	NextStep     uint64 // of the TOTP codes
}

// PeerStats tells about the traffic of a user with one of the servers.
type PeerStats struct {
	User          wgtypes.Key
	Endpoint      string
	LastHandshake time.Time
	Rx, Tx        uint64
}

// peerTimeout is the age at which the numbers of the other server are ignored.
const peerTimeout = 30 * time.Second

// after returns the current time, but always a later one than t. So a change
// wins against everything that this server knew before, whatever the clock of
// the other server says.
func (s *Server) after(t time.Time) time.Time {
	now := time.Now().Round(0)
	if !now.After(t) {
		now = t.Add(time.Microsecond)
	}
	return now
}

// OnChange sets a function that is called when a session starts, changes or
// ends. It must not wait.
func (s *Server) OnChange(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onChange = f
}

func (s *Server) change() {
	if s.onChange != nil {
		s.onChange()
	}
}

// Shared returns the sessions and the traffic for the other server.
func (s *Server) Shared() ([]SharedSession, []PeerStats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stats, err := s.dev.Stats()
	if err != nil {
		return nil, nil, err
	}
	var sessions []SharedSession
	var traffic []PeerStats
	for key, u := range s.users {
		n := u.session
		if n == nil {
			continue
		}
		if p := stats[n.publicKey]; !p.LastHandshake.IsZero() {
			t := PeerStats{User: key, LastHandshake: p.LastHandshake, Rx: p.Rx, Tx: p.Tx}
			if p.Endpoint.IsValid() {
				t.Endpoint = p.Endpoint.String()
				if s.Relay != nil {
					t.Endpoint = s.Relay.Endpoint(p.Endpoint)
				}
			}
			traffic = append(traffic, t)
		}
		if !u.WireGuard {
			sessions = append(sessions, SharedSession{
				User: key, Updated: n.updated, Fingerprint: fingerprint(u.User), Token: n.token,
				PublicKey: n.publicKey, PresharedKey: n.presharedKey, PreviousKey: n.previousKey,
				Started: n.started, Expires: n.expires, NextStep: u.verifier.NextStep(),
			})
		}
	}
	for key, updated := range s.ended {
		if time.Since(updated) > s.conf.Lifetime { // its session has expired everywhere
			delete(s.ended, key)
			continue
		}
		sessions = append(sessions, SharedSession{User: key, Updated: updated, Ended: true})
	}
	return sessions, traffic, nil
}

// Merge takes over what is newer on the other server.
func (s *Server) Merge(sessions []SharedSession, traffic []PeerStats) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.peerSeen, s.peerStats = time.Now(), map[wgtypes.Key]PeerStats{}
	for _, t := range traffic {
		s.peerStats[t.User] = t
	}
	changed := false
	for _, other := range sessions {
		u := s.users[other.User]
		if u == nil || u.WireGuard {
			continue
		}
		known := s.ended[other.User]
		if u.session != nil {
			known = u.session.updated
		}
		if !other.Updated.After(known) || s.closing {
			continue
		}
		if other.Ended {
			if u.session != nil {
				if err := s.dev.RemovePeer(u.session.publicKey); err != nil {
					log.Printf("%s: removing peer: %v", u.Name, err)
				}
				u.session = nil
			}
			s.ended[other.User], changed = other.Updated, true
			continue
		}
		if string(other.Fingerprint) != string(fingerprint(u.User)) || !time.Now().Before(other.Expires) {
			continue
		}
		next := &session{
			token: other.Token, publicKey: other.PublicKey, presharedKey: other.PresharedKey, previousKey: other.PreviousKey,
			started: other.Started, expires: other.Expires, updated: other.Updated,
		}
		var err error
		if u.session != nil && u.session.publicKey == next.publicKey {
			next.endpoint = u.session.endpoint
			// The client has renewed its key there, so it needs a new handshake
			// to come back.
			if stats, err := s.dev.Stats(); err == nil {
				p := stats[next.publicKey]
				next.outdated, next.traffic = p.LastHandshake, p.Rx+p.Tx
			}
			err = s.dev.SetPresharedKey(next.publicKey, next.presharedKey)
		} else {
			if u.session != nil {
				err = s.dev.RemovePeer(u.session.publicKey)
			}
			if err == nil {
				err = s.dev.SetPeer(next.peer(u, 0))
			}
		}
		if err != nil {
			log.Printf("%s: session of the other server: %v", u.Name, err)
			continue
		}
		u.verifier.Skip(other.NextStep)
		u.session, changed = next, true
		delete(s.ended, other.User)
	}
	if changed {
		s.save()
	}
}

// A client answers within ten seconds, even if it has nothing to say. After 15
// seconds without an answer, WireGuard starts a new handshake.
const silentTime = 13 * time.Second

// letGo forgets where a silent client is. It may be with the other server, but
// the handshakes from here would keep it from starting its own. The caller holds
// the lock.
func (s *Server) letGo(now time.Time) {
	stats, err := s.dev.Stats()
	if err != nil {
		return
	}
	for _, u := range s.users {
		n := u.session
		if n == nil {
			continue
		}
		p := stats[n.publicKey]
		switch {
		case p.Rx != n.received || !p.Endpoint.IsValid():
			// If data went in both directions, assume that the client was first
			// and still has to answer. After a handshake it does not have to.
			n.silent = time.Time{}
			if p.Tx != n.sent && p.LastHandshake.Equal(n.handshake) {
				n.silent = now
			}
			n.received, n.sent, n.handshake = p.Rx, p.Tx, p.LastHandshake
		case p.Tx != n.sent && n.silent.IsZero():
			n.silent = now
		case !n.silent.IsZero() && now.Sub(n.silent) >= silentTime:
			n.endpoint, n.silent = netip.AddrPort{}, time.Time{}
			err := s.dev.RemovePeer(n.publicKey)
			if err == nil {
				err = s.dev.SetPeer(n.peer(u, 0))
			}
			if err != nil {
				log.Printf("%s: %v", u.Name, err)
			}
		}
	}
}

// ForgetMoved prepares the sessions in a file for the next process: clients
// that are with the other server by now must stay there.
func ForgetMoved(file string, traffic []PeerStats) error {
	info, err := os.Stat(file)
	state := readState(file)
	if err != nil || state == nil {
		return nil
	}
	changed := false
	for i := range state.Sessions {
		for _, t := range traffic {
			if t.User == state.Sessions[i].User && t.LastHandshake.After(info.ModTime()) {
				state.Sessions[i].Endpoint, changed = netip.AddrPort{}, true
			}
		}
	}
	if !changed {
		return nil
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return conf.WriteFile(file, data)
}
