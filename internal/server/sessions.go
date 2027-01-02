package server

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"time"

	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/wg"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Sessions survive a restart of the server, for example for an upgrade. The
// next process continues with the same keys and starts the handshakes, so
// clients only notice a short interruption. The file holds secrets and belongs
// on a file system in memory.

const (
	// The new process sends keepalives for this long to trigger a handshake
	// with everyone who is still there.
	resumeTime = 30 * time.Second
	// An answer needs this long to leave through the tunnel.
	lingerTime = 600 * time.Millisecond
	// Endpoints of clients can change at any time.
	endpointInterval = 10 * time.Second
	// WireGuard repeats a handshake after a bit more than five seconds, so
	// each key is there for at least one attempt.
	tryKeyTime = 7 * time.Second
	// With traffic, there is a new handshake after two minutes.
	staleHandshake = 130 * time.Second
)

type savedState struct {
	PrivateKey wgtypes.Key
	Port       uint16
	Service    netip.Addr
	Sessions   []savedSession
	Ended      []endedSession // for the other server of a pair
}

type endedSession struct {
	User    wgtypes.Key
	Updated time.Time
}

type savedSession struct {
	User         wgtypes.Key
	Fingerprint  []byte // of the user, whose session ends with any change
	Token        []byte
	PublicKey    wgtypes.Key
	PresharedKey wgtypes.Key
	PreviousKey  wgtypes.Key
	Endpoint     netip.AddrPort
	Started      time.Time
	Expires      time.Time
	Updated      time.Time
}

func fingerprint(u *conf.User) []byte {
	text := fmt.Appendf(nil, "%q %s %x %v", u.Name, u.PresharedKey, u.TOTP, u.Addresses)
	if u.WireGuard {
		text = append(text, " WireGuard"...)
	}
	if u.Basic {
		text = append(text, " Basic"...)
	}
	sum := sha256.Sum256(text)
	return sum[:]
}

// loadState returns the sessions of the previous process, if clients can
// still use them.
func loadState(file string, c *conf.Server) *savedState {
	state := readState(file)
	if state == nil || state.Port != c.Port || state.Service != c.Addresses[0].Addr() ||
		c.TunnelKey != (wgtypes.Key{}) && c.TunnelKey != state.PrivateKey {
		return nil
	}
	return state
}

// SavedKey returns the key of the data tunnel that the sessions in the file
// use, or zero.
func SavedKey(file string) wgtypes.Key {
	if state := readState(file); state != nil {
		return state.PrivateKey
	}
	return wgtypes.Key{}
}

func readState(file string) *savedState {
	if file == "" {
		return nil
	}
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var state savedState
	if err == nil {
		err = json.Unmarshal(data, &state)
	}
	if err != nil {
		log.Printf("sessions are lost: %v", err)
		return nil
	}
	if state.PrivateKey == (wgtypes.Key{}) {
		return nil
	}
	return &state
}

// resume continues the sessions of the previous process.
func (s *Server) resume(state *savedState, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, old := range state.Ended {
		if now.Sub(old.Updated) < s.conf.Lifetime {
			s.ended[old.User] = old.Updated
		}
	}
	var resumed []*session
	for _, old := range state.Sessions {
		u := s.users[old.User]
		if u == nil || string(fingerprint(u.User)) != string(old.Fingerprint) {
			continue
		}
		if u.Device() {
			// It is admitted already. Only its address is news.
			if old.Endpoint.IsValid() && u.session != nil {
				u.session.endpoint = old.Endpoint
				if err := s.dev.SetPeer(u.session.peer(u, time.Second)); err != nil {
					log.Printf("%s: %v", u.Name, err)
				}
				resumed = append(resumed, u.session)
			}
			continue
		}
		expires := old.Expires
		if limit := old.Started.Add(s.conf.Lifetime); limit.Before(expires) {
			expires = limit
		}
		if !now.Before(expires) {
			continue
		}
		next := &session{
			token: old.Token, publicKey: old.PublicKey, presharedKey: old.PresharedKey, previousKey: old.PreviousKey,
			endpoint: old.Endpoint,
			started:  old.Started, expires: expires, updated: old.Updated,
		}
		if err := s.dev.SetPeer(next.peer(u, time.Second)); err != nil {
			log.Printf("%s: resuming the session: %v", u.Name, err)
			continue
		}
		u.session = next
		resumed = append(resumed, next)
	}
	s.save()
	if len(resumed) == 0 {
		return
	}
	log.Printf("resumed %d sessions", len(resumed))
	time.AfterFunc(resumeTime, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.closing {
			return
		}
		s.updateEndpoints()
		for _, u := range s.users {
			for _, r := range resumed {
				if u.session != r {
					continue
				}
				if err := s.dev.SetPeer(r.peer(u, 0)); err != nil {
					log.Printf("%s: %v", u.Name, err)
				}
			}
		}
	})
}

func (s *session) peer(u *user, keepalive time.Duration) *wg.Peer {
	return &wg.Peer{
		PublicKey: s.publicKey, PresharedKey: s.deviceKey(), Endpoint: s.endpoint,
		AllowedIPs: u.Addresses, Keepalive: keepalive,
	}
}

func (s *session) deviceKey() wgtypes.Key {
	if s.usePrevious {
		return s.previousKey
	}
	return s.presharedKey
}

// tryKeys alternates between the last two keys of clients whose handshakes fail.
// If the answer to a renewal was lost, the client still has the previous key.
// Usually its next attempt goes through the tunnel that exists, but not if this
// server has just started or taken over. The caller holds the lock.
func (s *Server) tryKeys(now time.Time) {
	stats, err := s.dev.Stats()
	if err != nil {
		return
	}
	for _, u := range s.users {
		n := u.session
		if n == nil || n.previousKey == (wgtypes.Key{}) {
			continue
		}
		// Without an attempt since the last time, the newest key stays, because
		// it is almost always the right one. Attempts of both sides count.
		p := stats[n.publicKey]
		traffic := p.Rx + p.Tx
		tried := traffic > n.traffic
		n.traffic = traffic
		if !tried || !p.LastHandshake.Equal(n.outdated) && now.Sub(p.LastHandshake) < staleHandshake {
			continue
		}
		n.usePrevious = !n.usePrevious
		if err := s.dev.SetPresharedKey(n.publicKey, n.deviceKey()); err != nil {
			log.Printf("%s: %v", u.Name, err)
		}
	}
}

// updateEndpoints reports whether a client has moved. The caller holds the lock.
func (s *Server) updateEndpoints() bool {
	stats, err := s.dev.Stats()
	if err != nil {
		return false
	}
	changed := false
	for _, u := range s.users {
		if u.session == nil {
			continue
		}
		if e := stats[u.session.publicKey].Endpoint; e.IsValid() && e != u.session.endpoint {
			u.session.endpoint, changed = e, true
		}
	}
	return changed
}

// save writes the sessions for the next process. The caller holds the lock.
func (s *Server) save() {
	if s.file == "" {
		return
	}
	state := savedState{PrivateKey: s.privateKey, Port: s.conf.Port, Service: s.conf.Addresses[0].Addr()}
	for key, u := range s.users {
		if n := u.session; n != nil {
			state.Sessions = append(state.Sessions, savedSession{
				User: key, Fingerprint: fingerprint(u.User), Token: n.token,
				PublicKey: n.publicKey, PresharedKey: n.presharedKey, PreviousKey: n.previousKey, Endpoint: n.endpoint,
				Started: n.started, Expires: n.expires, Updated: n.updated,
			})
		}
	}
	for key, updated := range s.ended {
		state.Ended = append(state.Ended, endedSession{key, updated})
	}
	data, err := json.Marshal(state)
	if err == nil {
		err = conf.WriteFile(s.file, data)
	}
	if err != nil {
		log.Printf("saving the sessions: %v", err)
	}
}

// drain waits until all answers have reached their clients. Otherwise a client
// could miss the new key that the next process expects.
func (s *Server) drain() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closing = true
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		busy := time.Since(s.answered) < lingerTime || s.leaving > 0
		for _, u := range s.users {
			busy = busy || u.busy
		}
		if !busy {
			break
		}
		s.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		s.mu.Lock()
	}
	s.updateEndpoints()
	s.save()
}
