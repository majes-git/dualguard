// Package passkey lets users confirm a login with a passkey in their browser.
//
// The client asks for a login through the login tunnel and gets the address of
// a page on the web server in this package. After the passkey is verified, the
// browser goes on to a listener of the client on the same computer and hands
// over a proof. The client exchanges it for a session through the login tunnel.
// So a link that is sent to somebody else does not log in the sender.
package passkey

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/majes-git/dualguard/internal/conf"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const (
	LoginTimeout = 3 * time.Minute
	// A link from the administrator has to reach the user first.
	AdminRegistrationTimeout = 24 * time.Hour
	RegistrationTimeout      = 10 * time.Minute
)

var ErrNone = errors.New("the user has no passkey")

// Path of the listener on the computer of the user: port and random token.
var callbackPattern = regexp.MustCompile(`^[1-9][0-9]{0,4}/[A-Za-z0-9_-]{16,64}$`)

// ceremony is a login or registration in a browser.
type ceremony struct {
	user         user
	registration bool
	callback     string
	expires      time.Time
	session      *webauthn.SessionData
	proof        []byte // of a finished login
}

// Peer is the other server of a pair. The browser and the client may reach
// different ones, so each asks the other about ceremonies that it does not know.
type Peer interface {
	// Forward answers a request with the LocalHandler of the other server.
	Forward(w http.ResponseWriter, r *http.Request)
	Redeem(key wgtypes.Key, proof []byte) bool
}

type Service struct {
	// Both may be nil. Set them before the first use.
	Peer    Peer
	Changed func() // called when a passkey was added, used or removed

	webauthn *webauthn.WebAuthn
	url      string
	file     string

	mu sync.Mutex
	// credentials by the public key of the user in base64, so that a new user
	// with an old name does not inherit passkeys
	credentials map[string][]webauthn.Credential
	ceremonies  map[string]*ceremony
}

// New loads the passkeys from a file. baseURL is the public address of Handler.
func New(baseURL, title, file string) (*Service, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}
	s := &Service{url: baseURL, file: file, credentials: map[string][]webauthn.Credential{}, ceremonies: map[string]*ceremony{}}
	s.webauthn, err = webauthn.New(&webauthn.Config{
		RPID: u.Hostname(), RPDisplayName: title, RPOrigins: []string{baseURL},
		AttestationPreference: protocol.PreferNoAttestation,
	})
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	} else if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &s.credentials); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return s, nil
}

// save writes the credentials. The caller holds the lock.
func (s *Service) save() error {
	data, err := json.MarshalIndent(s.credentials, "", "  ")
	if err != nil {
		return err
	}
	return conf.WriteFile(s.file, data)
}

// SetUsers forgets the passkeys of users that no longer exist.
func (s *Service) SetUsers(users []*conf.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	known := map[string]bool{}
	for _, u := range users {
		known[u.PublicKey.String()] = true
	}
	changed := false
	for id := range s.credentials {
		if !known[id] {
			delete(s.credentials, id)
			changed = true
		}
	}
	for id, c := range s.ceremonies {
		if !known[c.user.id] {
			delete(s.ceremonies, id)
		}
	}
	if !changed {
		return nil
	}
	return s.save()
}

// Cancel ends the logins and registrations of a user that wait for the browser.
func (s *Service) Cancel(key wgtypes.Key) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, c := range s.ceremonies {
		if c.user.id == key.String() {
			delete(s.ceremonies, id)
		}
	}
}

// Count returns how many passkeys a user has.
func (s *Service) Count(key wgtypes.Key) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.credentials[key.String()])
}

// Remove deletes all passkeys of a user.
func (s *Service) Remove(key wgtypes.Key) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.credentials[key.String()]) == 0 {
		return ErrNone
	}
	delete(s.credentials, key.String())
	return s.saveChange()
}

func (s *Service) saveChange() error {
	err := s.save()
	if s.Changed != nil { // after saving, because the other server gets the file
		s.Changed()
	}
	return err
}

// Update replaces all passkeys by the result of a function, which gets them
// by the public key of the user.
func (s *Service) Update(change func(map[string]json.RawMessage) map[string]json.RawMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := map[string]json.RawMessage{}
	for id, c := range s.credentials {
		data, err := json.Marshal(c)
		if err != nil {
			return err
		}
		old[id] = data
	}
	next, changed := change(old), false
	credentials := map[string][]webauthn.Credential{}
	for id, data := range next {
		if string(old[id]) == string(data) {
			credentials[id] = s.credentials[id]
			continue
		}
		var c []webauthn.Credential
		if err := json.Unmarshal(data, &c); err != nil {
			return err
		}
		credentials[id], changed = c, true
	}
	if !changed && len(credentials) == len(s.credentials) {
		return nil
	}
	s.credentials = credentials
	return s.save()
}

// Register returns the address of a page that adds a passkey.
func (s *Service) Register(u *conf.User, timeout time.Duration) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.start(&ceremony{user: user{id: u.PublicKey.String(), name: u.Name}, registration: true, expires: time.Now().Add(timeout)})
}

// StartLogin returns the address of a page that asks for the passkey.
func (s *Service) StartLogin(u *conf.User, callback string) (string, error) {
	if !callbackPattern.MatchString(callback) {
		return "", errors.New("invalid callback")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.credentials[u.PublicKey.String()]) == 0 {
		return "", ErrNone
	}
	return s.start(&ceremony{user: user{id: u.PublicKey.String(), name: u.Name}, callback: callback, expires: time.Now().Add(LoginTimeout)}), nil
}

// start replaces an earlier ceremony of the same kind and user.
func (s *Service) start(c *ceremony) string {
	for id, old := range s.ceremonies {
		if old.user.id == c.user.id && old.registration == c.registration || time.Now().After(old.expires) {
			delete(s.ceremonies, id)
		}
	}
	id := randomText()
	s.ceremonies[id] = c
	if c.registration {
		return s.url + "/register/" + id
	}
	return s.url + "/login/" + id
}

// Redeem checks the proof of a finished login and uses it up.
func (s *Service) Redeem(key wgtypes.Key, proof []byte) bool {
	return s.RedeemLocal(key, proof) || s.Peer != nil && s.Peer.Redeem(key, proof)
}

// RedeemLocal does not ask the other server.
func (s *Service) RedeemLocal(key wgtypes.Key, proof []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, c := range s.ceremonies {
		if c.user.id == key.String() && c.proof != nil && subtle.ConstantTimeCompare(c.proof, proof) == 1 {
			delete(s.ceremonies, id)
			return time.Now().Before(c.expires)
		}
	}
	return false
}

// options starts the exchange with the authenticator.
func (s *Service) options(id string, registration bool) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.find(id, registration)
	if c == nil {
		return nil, errExpired
	}
	c.user.credentials = s.credentials[c.user.id]
	if registration {
		options, session, err := s.webauthn.BeginRegistration(&c.user,
			webauthn.WithExclusions(webauthn.Credentials(c.user.credentials).CredentialDescriptors()),
			webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
				ResidentKey: protocol.ResidentKeyRequirementPreferred, UserVerification: protocol.VerificationRequired,
			}))
		c.session = session
		return options, err
	}
	options, session, err := s.webauthn.BeginLogin(&c.user, webauthn.WithUserVerification(protocol.VerificationRequired))
	c.session = session
	return options, err
}

// finish verifies the answer of the authenticator. After a login it returns
// where the browser has to go.
func (s *Service) finish(id string, registration bool, answer []byte) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.find(id, registration)
	if c == nil || c.session == nil {
		return "", errExpired
	}
	session := *c.session
	c.session = nil // a challenge works only once
	c.user.credentials = s.credentials[c.user.id]
	if registration {
		parsed, err := protocol.ParseCredentialCreationResponseBytes(answer)
		if err != nil {
			return "", err
		}
		credential, err := s.webauthn.CreateCredential(&c.user, session, parsed)
		if err != nil {
			return "", err
		}
		s.credentials[c.user.id] = append(s.credentials[c.user.id], *credential)
		if err := s.saveChange(); err != nil {
			return "", err
		}
		delete(s.ceremonies, id)
		log.Printf("%s: added a passkey", c.user.name)
		return "", nil
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(answer)
	if err != nil {
		return "", err
	}
	credential, err := s.webauthn.ValidateLogin(&c.user, session, parsed)
	if err != nil {
		return "", err
	}
	if credential.Authenticator.CloneWarning {
		return "", errors.New("the passkey seems to be a copy")
	}
	for i := range c.user.credentials {
		if string(c.user.credentials[i].ID) == string(credential.ID) {
			s.credentials[c.user.id][i] = *credential
		}
	}
	if err := s.saveChange(); err != nil { // the signature counter
		return "", err
	}
	c.proof = make([]byte, 32)
	rand.Read(c.proof)
	return "http://127.0.0.1:" + c.callback + "?proof=" + base64.RawURLEncoding.EncodeToString(c.proof), nil
}

func (s *Service) find(id string, registration bool) *ceremony {
	c := s.ceremonies[id]
	if c == nil || c.registration != registration || c.proof != nil || time.Now().After(c.expires) {
		return nil
	}
	return c
}

func (s *Service) knows(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ceremonies[id] != nil
}

func randomText() string {
	b := make([]byte, 24)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// user implements webauthn.User.
type user struct {
	id, name    string
	credentials []webauthn.Credential
}

func (u *user) WebAuthnID() []byte                         { return []byte(u.id) }
func (u *user) WebAuthnName() string                       { return u.name }
func (u *user) WebAuthnDisplayName() string                { return u.name }
func (u *user) WebAuthnCredentials() []webauthn.Credential { return u.credentials }
