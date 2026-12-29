package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/majes-git/dualguard/internal/biometric"
	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/server"
	"github.com/majes-git/dualguard/internal/totp"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// fakeVPN remembers the users of the last reload.
type fakeVPN struct{ users []*conf.User }

func (f *fakeVPN) Reload(c *conf.Server) error                 { f.users = c.Users; return nil }
func (f *fakeVPN) Status() ([]server.UserStatus, error)        { return nil, nil }
func (f *fakeVPN) Kick(name string) error                      { return server.ErrNotConnected }
func (f *fakeVPN) Passkey(name string, _ bool) (string, error) { return "", server.ErrNoWebURL }
func (f *fakeVPN) RemoveBiometric(name, id string) error       { return biometric.ErrNone }

func TestAPIChangesUsersConcurrently(t *testing.T) {
	dir := t.TempDir()
	configPath, stateDir, runtimeDir, socketPath = filepath.Join(dir, "server.conf"), dir, dir, filepath.Join(dir, "none")
	if err := initialize([]string{"--endpoint", "vpn.example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := changeConfig(func(data []byte) ([]byte, error) {
		return append(data, conf.FormatToken("tool", "secret", conf.RoleUsers)...), nil
	}); err != nil {
		t.Fatal(err)
	}
	c, err := load()
	if err != nil {
		t.Fatal(err)
	}
	vpn := &fakeVPN{}
	handler := newDaemon(vpn, c).api()
	request := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer secret")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	names := []string{"a", "b", "c", "d", "e", "f", "g", "h"}
	var wg sync.WaitGroup
	for _, name := range names {
		wg.Go(func() {
			if w := request("POST", "/v1/users", `{"name": "`+name+`"}`); w.Code != http.StatusCreated {
				t.Errorf("%s: %d %s", name, w.Code, w.Body)
			}
		})
	}
	wg.Wait()
	var list struct{ Users []apiUser }
	if err := json.Unmarshal(request("GET", "/v1/users", "").Body.Bytes(), &list); err != nil || len(list.Users) != len(names) {
		t.Errorf("users: %+v, %v", list, err)
	}
	if len(vpn.users) != len(names) {
		t.Errorf("the server has %d users", len(vpn.users))
	}

	w := request("POST", "/v1/users", `{"name": "passkey", "totp": false}`)
	if w.Code != http.StatusCreated || strings.Contains(w.Body.String(), "totp_url") {
		t.Errorf("user without TOTP: %d %s", w.Code, w.Body)
	}
	w = request("POST", "/v1/users", `{"name": "phone", "wireguard": true}`)
	if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"profile":"[Interface]`) ||
		!strings.Contains(w.Body.String(), `"wireguard":true,"totp":false`) || strings.Contains(w.Body.String(), "totp_url") {
		t.Errorf("WireGuard device: %d %s", w.Code, w.Body)
	}
	secrets := func() (key conf.User) {
		c, err := load()
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range c.Users {
			if u.Name == "b" {
				key = *u
			}
		}
		return key
	}
	before := secrets()
	for _, enabled := range []string{"false", "false", "true"} {
		w = request("PATCH", "/v1/users/b", `{"enabled": `+enabled+`}`)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"enabled":`+enabled) {
			t.Errorf("enabled %s: %d %s", enabled, w.Code, w.Body)
		}
		u := secrets()
		if u.Disabled != (enabled == "false") || u.PublicKey != before.PublicKey || string(u.TOTP) != string(before.TOTP) {
			t.Errorf("enabled %s: %+v", enabled, u)
		}
	}
	for name, want := range map[string]string{"b": "[Profile]", "passkey": "[Profile]", "phone": "[Interface]"} {
		find := func() *conf.User {
			c, err := load()
			if err != nil {
				t.Fatal(err)
			}
			return c.Users[slices.IndexFunc(c.Users, func(u *conf.User) bool { return u.Name == name })]
		}
		if w := request("PATCH", "/v1/users/"+name, `{"enabled": false}`); w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
		// A key that is left from the management UI must not stay.
		old := find()
		private, preshared, err := newKeys()
		if err == nil {
			err = changeConfig(func(data []byte) ([]byte, error) { return setKeys(data, name, private, preshared, true) })
		}
		if err != nil {
			t.Fatal(err)
		}
		w := request("POST", "/v1/users/"+name+"/reset", "")
		var answer struct {
			Profile string
			TOTPURL string `json:"totp_url"`
			Enabled bool
		}
		if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil || w.Code != http.StatusOK || answer.Enabled || !strings.Contains(answer.Profile, want) {
			t.Errorf("reset %s: %d %s, %v", name, w.Code, w.Body, err)
		}
		u := find()
		if u.PublicKey == old.PublicKey || u.PublicKey == private.PublicKey() || u.PresharedKey == preshared || u.PrivateKey != (wgtypes.Key{}) {
			t.Errorf("reset %s: the keys are still there", name)
		}
		if !u.Disabled || u.WireGuard != old.WireGuard || !slices.Equal(u.Addresses, old.Addresses) || (u.TOTP == nil) != (old.TOTP == nil) {
			t.Errorf("reset %s: %+v, before %+v", name, u, old)
		}
		if u.TOTP != nil && (string(u.TOTP) == string(old.TOTP) || !strings.Contains(answer.TOTPURL, totp.FormatSecret(u.TOTP))) || (u.TOTP == nil) != (answer.TOTPURL == "") {
			t.Errorf("reset %s: wrong secret", name)
		}
		if name != "phone" {
			p, err := conf.ParseProfile([]byte(answer.Profile))
			if err != nil || p.PrivateKey.PublicKey() != u.PublicKey || p.PresharedKey != u.PresharedKey {
				t.Errorf("reset %s: the profile does not fit, %v", name, err)
			}
		}
	}
	for _, test := range []struct {
		method, path, body string
		status             int
	}{
		{"POST", "/v1/users", `{"name": "x", "unknown": 1}`, http.StatusBadRequest},
		{"POST", "/v1/users", `{"name": "x", "wireguard": true, "totp": true}`, http.StatusBadRequest},
		{"POST", "/v1/users/phone/totp", "", http.StatusConflict},
		{"POST", "/v1/users/a/totp", "", http.StatusOK},
		{"POST", "/v1/users/nobody/totp", "", http.StatusNotFound},
		{"POST", "/v1/users/a/reset", `{"language": "de"}`, http.StatusOK},
		{"POST", "/v1/users/a/reset", `{"language": "xx"}`, http.StatusBadRequest},
		{"POST", "/v1/users/a/reset", `{"totp": true}`, http.StatusBadRequest},
		{"POST", "/v1/users/nobody/reset", "", http.StatusNotFound},
		{"PATCH", "/v1/users/a", `{}`, http.StatusBadRequest},
		{"PATCH", "/v1/users/a", `{"enabled": true, "name": "z"}`, http.StatusBadRequest},
		{"PATCH", "/v1/users/nobody", `{"enabled": true}`, http.StatusNotFound},
		{"DELETE", "/v1/users/a/biometric-keys", "", http.StatusNoContent},
		{"DELETE", "/v1/users/a/biometric-keys/12345678", "", http.StatusNotFound},
		{"DELETE", "/v1/users/a", "", http.StatusNoContent},
		{"DELETE", "/v1/users/a", "", http.StatusNotFound},
		{"GET", "/v1/users/a", "", http.StatusNotFound},
	} {
		if w := request(test.method, test.path, test.body); w.Code != test.status {
			t.Errorf("%s %s: %d %s", test.method, test.path, w.Code, w.Body)
		}
	}
}
