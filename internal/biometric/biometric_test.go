package biometric

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/majes-git/dualguard/internal/conf"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func add(t *testing.T, s *Service, user wgtypes.Key, public []byte, name string, now time.Time) (*Info, error) {
	t.Helper()
	key, err := s.Check(TouchID, public, nil, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	return s.Add(user, key, name)
}

func TestService(t *testing.T) {
	server, user, other := wgtypes.Key{1}, wgtypes.Key{2}, wgtypes.Key{3}
	file := filepath.Join(t.TempDir(), "biometrics.json")
	open := func(file string, server wgtypes.Key) *Service {
		t.Helper()
		s, err := New(file, server)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	newKey := func() (*ecdsa.PrivateKey, []byte) {
		private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		public, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		return private, public
	}
	private, public := newKey()
	now := time.Now()
	s := open(file, server)
	if _, err := add(t, s, user, public, "Mac", now); err != nil {
		t.Fatal(err)
	}
	s = open(file, server) // like a restart
	pair := open(filepath.Join(t.TempDir(), "biometrics.json"), server)
	copyTo := func(to *Service) error {
		return s.Update(func(keys map[string]json.RawMessage) map[string]json.RawMessage {
			if err := to.Update(func(map[string]json.RawMessage) map[string]json.RawMessage { return keys }); err != nil {
				t.Fatal(err)
			}
			return keys
		})
	}
	if err := copyTo(pair); err != nil {
		t.Fatal(err)
	}
	stranger := open(file, wgtypes.Key{9})

	challenge, err := s.Challenge(user, public, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Challenge(other, public, now); !errors.Is(err, ErrNone) {
		t.Errorf("challenge for another user: %v", err)
	}
	message := []byte("message")
	hash := sha256.Sum256(message)
	signature, err := ecdsa.SignASN1(rand.Reader, private, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	changed := append([]byte{}, challenge...)
	changed[7]++
	for _, test := range []struct {
		name      string
		on        *Service
		challenge []byte
		message   string
		now       time.Time
		ok        bool
	}{
		{"right", s, challenge, "message", now, true},
		{"on the other server of a pair", pair, challenge, "message", now.Add(-time.Second), true},
		{"on a server with another key", stranger, challenge, "message", now, false},
		{"another message", s, challenge, "massage", now, false},
		{"another time", s, changed, "message", now, false},
		{"no challenge", s, nil, "message", now, false},
		{"too late", s, challenge, "message", now.Add(ChallengeTimeout + 2*time.Second), false},
		{"too early", s, challenge, "message", now.Add(-time.Hour), false},
	} {
		if err := test.on.Verify(user, public, test.challenge, []byte(test.message), signature, test.now); (err == nil) != test.ok {
			t.Errorf("%s: %v", test.name, err)
		}
	}

	for range maxKeys {
		_, public := newKey()
		if _, err := add(t, s, user, public, "", now); err != nil {
			t.Fatal(err)
		}
	}
	if list := s.List(user); len(list) != maxKeys || list[0].Name != "?" {
		t.Errorf("%d keys, the first is %+v", len(list), list[0])
	}
	if err := s.SetUsers([]*conf.User{{PublicKey: other}}); err != nil {
		t.Fatal(err)
	}
	if list := open(file, server).List(user); len(list) != 0 {
		t.Errorf("a removed user has %d keys", len(list))
	}
}

// The other server gets the file, so a change has to be there when it is told.
func TestChangedAfterSave(t *testing.T) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	user, file := wgtypes.Key{2}, filepath.Join(t.TempDir(), "biometrics.json")
	s, err := New(file, wgtypes.Key{1})
	if err != nil {
		t.Fatal(err)
	}
	var seen []int
	s.Changed = func() {
		saved, err := New(file, wgtypes.Key{1})
		if err != nil {
			t.Fatal(err)
		}
		seen = append(seen, len(saved.List(user)))
	}
	if _, err := add(t, s, user, public, "Mac", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(user, ""); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(seen, []int{1, 0}) {
		t.Fatalf("keys in the file after each change: %v", seen)
	}
}
