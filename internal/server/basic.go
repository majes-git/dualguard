package server

import (
	"bytes"
	"crypto/mlkem"
	"crypto/sha256"
	"log"
	"time"

	"github.com/majes-git/dualguard/internal/proto"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// settings returns what a device without a second factor needs for its tunnel. It is
// admitted already, so this is no login. The caller holds the lock.
func (s *Server) settings(u *user) *proto.Session {
	routes, dns, domains := s.conf.ForDevices()
	return &proto.Session{
		PublicKey: s.publicKey[:], Port: s.conf.Port, Addresses: u.Addresses,
		Routes: routes, DNS: dns, DNSDomains: domains, MTU: s.conf.MTU,
		Commands: s.conf.ClientCommands, Metric: s.conf.ClientMetric, Fallback: s.conf.FallbackURL(),
	}
}

// imported remembers the answer to a one-time code that was used.
type imported struct {
	request [sha256.Size]byte
	answer  *proto.Response // nil while the keys are not stored yet
}

// OnImport sets what stores the keys of a client that has used a one-time code. It gets
// the public key of the code and has to call Reload.
func (s *Server) OnImport(f func(code, client, preshared wgtypes.Key) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onImport = f
}

// importProfile exchanges the keys of a one-time code for those of the client.
func (s *Server) importProfile(u *user, req *proto.Request, now time.Time) *proto.Response {
	request := sha256.Sum256(append(bytes.Clone(req.PublicKey), req.EncapsulationKey...))
	if req.Version != proto.Version {
		return &proto.Response{Error: proto.ErrVersion}
	}
	if u.imported != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		if req.Type == proto.TypeImport && u.imported.request == request && u.imported.answer != nil {
			return u.imported.answer // the first one was lost
		}
		return &proto.Response{Error: proto.ErrImportUsed}
	}
	clientKey, err := proto.Key(req.PublicKey)
	if err != nil || clientKey == u.PublicKey || u.ImportUntil.IsZero() {
		return &proto.Response{Error: proto.ErrBadRequest}
	}
	if !now.Before(u.ImportUntil) {
		log.Printf("%s: import refused: the one-time code has expired", u.Name)
		return &proto.Response{Error: proto.ErrImportExpired}
	}
	ek, err := mlkem.NewEncapsulationKey1024(req.EncapsulationKey)
	if err != nil {
		return &proto.Response{Error: proto.ErrBadRequest}
	}
	secret, ciphertext := ek.Encapsulate()
	preshared, err := proto.ImportedKey(secret, clientKey, s.conf.PrivateKey.PublicKey(), u.PublicKey, req.EncapsulationKey, ciphertext)
	if err != nil {
		return &proto.Response{Error: proto.ErrBadRequest}
	}

	s.mu.Lock()
	store, done := s.onImport, &imported{request: request}
	if s.users[u.PublicKey] != u || store == nil {
		s.mu.Unlock()
		return &proto.Response{Error: proto.ErrServerFault}
	}
	s.imported[u.PublicKey] = done // keeps this tunnel for the answer
	s.mu.Unlock()
	// Without the lock, because it reloads the users.
	err = store(u.PublicKey, clientKey, preshared)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		log.Printf("%s: import: %v", u.Name, err)
		s.forgetImport(u.PublicKey)
		return &proto.Response{Error: proto.ErrServerFault}
	}
	done.answer = &proto.Response{Ciphertext: ciphertext, Basic: u.Basic}
	time.AfterFunc(proto.ImportTimeout, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if !s.closing {
			s.forgetImport(u.PublicKey)
		}
	})
	log.Printf("%s: imported the profile with the one-time code", u.Name)
	return done.answer
}

// forgetImport closes the login tunnel of a one-time code. The caller holds the lock.
func (s *Server) forgetImport(code wgtypes.Key) {
	delete(s.imported, code)
	if s.users[code] != nil { // it is still valid
		return
	}
	if err := s.login.RemovePeer(code); err != nil {
		log.Printf("removing a one-time code: %v", err)
	}
}
