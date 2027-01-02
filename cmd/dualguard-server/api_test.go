package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/majes-git/dualguard/internal/biometric"
	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/proto"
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
			if w := request("POST", "/v1/users", `{"name": "`+name+`", "addresses": "auto"}`); w.Code != http.StatusCreated {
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

	w := request("POST", "/v1/users", `{"name": "passkey", "addresses": "auto", "totp": false}`)
	if w.Code != http.StatusCreated || strings.Contains(w.Body.String(), "totp_url") {
		t.Errorf("user without TOTP: %d %s", w.Code, w.Body)
	}
	w = request("POST", "/v1/users", `{"name": "phone", "addresses": "auto", "wireguard": true}`)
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
			err = changeConfig(func(data []byte) ([]byte, error) {
				return storeKeys(data, &conf.User{Name: name, PublicKey: private.PublicKey(), PresharedKey: preshared, PrivateKey: private})
			})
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
		{"POST", "/v1/users", `{"name": "x", "addresses": "auto", "unknown": 1}`, http.StatusBadRequest},
		{"POST", "/v1/users", `{"name": "x", "addresses": "auto", "wireguard": true, "totp": true}`, http.StatusBadRequest},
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
		{"PATCH", "/v1/users/a", `{"forbid_2fa": ["totp"]}`, http.StatusBadRequest},
		{"PATCH", "/v1/users/a", `{"forbid_2fa": ["passkey"], "allow_2fa": ["passkey"]}`, http.StatusBadRequest},
		{"PATCH", "/v1/users/nobody", `{"forbid_2fa": ["passkey"]}`, http.StatusNotFound},
		{"PATCH", "/v1/users/phone", `{"forbid_2fa": ["passkey"]}`, http.StatusConflict},
		{"PATCH", "/v1/users/passkey", `{"forbid_2fa": ["passkey"]}`, http.StatusConflict}, // has no TOTP
		{"PATCH", "/v1/settings", `{"forbid_2fa": ["passkey"]}`, http.StatusConflict},      // the same
		{"PATCH", "/v1/settings", `{"forbid_2fa": ["nose"]}`, http.StatusBadRequest},
		{"PATCH", "/v1/settings", `{}`, http.StatusBadRequest},
		{"POST", "/v1/users", `{"name": "x", "addresses": "auto", "totp": false, "forbid_2fa": ["passkey"]}`, http.StatusConflict},
		{"POST", "/v1/users", `{"name": "x", "addresses": "auto", "wireguard": true, "allow_2fa": ["passkey"]}`, http.StatusBadRequest},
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

func TestAPIAddresses(t *testing.T) {
	dir := t.TempDir()
	configPath, stateDir, runtimeDir, socketPath = filepath.Join(dir, "server.conf"), dir, dir, filepath.Join(dir, "none")
	if err := initialize([]string{"--endpoint", "vpn.example.com", "--address", "10.9.0.1/32, fd00::1/64"}); err != nil {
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
	d := newDaemon(&fakeVPN{}, c)
	var routes []netip.Prefix
	d.routes = func(c *conf.Server) { routes = c.HostRoutes() }
	handler := d.api()
	for _, step := range []struct {
		method, path, body string
		status             int
		want               string
	}{
		{"POST", "/v1/users", `{"name": "a"}`, 400, "addresses is missing"},
		{"POST", "/v1/users", `{"name": "a", "addresses": []}`, 400, "needs an address"},
		{"POST", "/v1/users", `{"name": "a", "addresses": "auto"}`, 400, "needs an IPv4 address"},
		{"POST", "/v1/users", `{"name": "a", "addresses": ["10.9.1.0/24", "auto"]}`, 201, `"addresses":["10.9.1.1","fd00::2"]`},
		{"POST", "/v1/users", `{"name": "b", "addresses": "10.9.1.0/24"}`, 201, `"addresses":["10.9.1.2"]`},
		{"POST", "/v1/users", `{"name": "c", "addresses": ["10.9.1.2"]}`, 400, "used twice"},
		{"PATCH", "/v1/users/a", `{"addresses": ["10.9.2.0/24", "auto"]}`, 200, `"addresses":["10.9.2.1","fd00::2"]`},
		{"PATCH", "/v1/users/a", `{"addresses": ["10.9.3.1"], "forbid_2fa": ["passkey"], "allow_2fa": ["passkey"]}`, 400, "both"},
		{"GET", "/v1/users/a", "", 200, `"addresses":["10.9.2.1","fd00::2"]`},
		{"PATCH", "/v1/users/a", `{"addresses": "10.9.1.2"}`, 400, "used twice"},
		{"PATCH", "/v1/users/x", `{"addresses": "10.9.1.7"}`, 404, ""},
	} {
		r := httptest.NewRequest(step.method, step.path, strings.NewReader(step.body))
		r.Header.Set("Authorization", "Bearer secret")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != step.status || !strings.Contains(w.Body.String(), step.want) {
			t.Errorf("%s %s %s: %d %s", step.method, step.path, step.body, w.Code, w.Body)
		}
	}
	if fmt.Sprint(routes) != "[10.9.2.1/32 10.9.1.2/32]" {
		t.Errorf("routes: %v", routes)
	}
}

func TestAPIBasic(t *testing.T) {
	dir := t.TempDir()
	configPath, stateDir, runtimeDir, socketPath = filepath.Join(dir, "server.conf"), dir, dir, filepath.Join(dir, "none")
	if err := initialize([]string{"--endpoint", "vpn.example.com", "--address", "10.99.0.1/24"}); err != nil {
		t.Fatal(err)
	}
	if err := changeConfig(func(data []byte) ([]byte, error) {
		data, err := conf.SetServerKey(data, "BasicAddress", "10.99.1.0/24")
		return append(data, conf.FormatToken("tool", "secret", conf.RoleUsers)...), err
	}); err != nil {
		t.Fatal(err)
	}
	c, err := load()
	if err != nil {
		t.Fatal(err)
	}
	handler := newDaemon(&fakeVPN{}, c).api()
	var answer userAccess
	for _, step := range []struct {
		method, path, body string
		status             int
		want               string
	}{
		{"POST", "/v1/users", `{"name": "file", "addresses": "auto", "mode": "basic"}`, 201, `Mode = basic`},
		{"POST", "/v1/users", `{"name": "anna", "addresses": "auto", "import_code": true}`, 201, `"addresses":["10.99.0.2"],"enabled":true,"mode":"strong"`},
		{"POST", "/v1/users", `{"name": "x", "addresses": "auto", "mode": "none"}`, 400, "the mode must be"},
		{"POST", "/v1/users", `{"name": "x", "addresses": "auto", "mode": "basic", "totp": true}`, 400, "no second factor"},
		{"POST", "/v1/users", `{"name": "x", "addresses": "auto", "mode": "basic", "wireguard": true}`, 400, "contradict"},
		{"POST", "/v1/users", `{"name": "x", "addresses": "auto", "mode": "wireguard", "import_code": true}`, 400, "no one-time codes"},
		{"POST", "/v1/users/file/totp", "", 409, "without a login"},
		{"POST", "/v1/users", `{"name": "phone", "addresses": "auto", "mode": "basic", "import_code": true}`, 201, `"import":"[Import]`},
	} {
		r := httptest.NewRequest(step.method, step.path, strings.NewReader(step.body))
		r.Header.Set("Authorization", "Bearer secret")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != step.status || !strings.Contains(w.Body.String(), step.want) {
			t.Errorf("%s %s %s: %d %s", step.method, step.path, step.body, w.Code, w.Body)
		}
		answer = userAccess{apiUser: &apiUser{}}
		json.Unmarshal(w.Body.Bytes(), &answer)
	}
	if answer.Profile != "" || answer.ImportUntil == nil || fmt.Sprint(answer.Addresses) != "[10.99.1.2]" {
		t.Errorf("user with a one-time code: %+v, %+v", answer, answer.apiUser)
	}

	code, err := conf.ParseImport([]byte(answer.Import))
	if err != nil || code == nil || code.Endpoint != "vpn.example.com:51821" {
		t.Fatalf("one-time code: %+v, %v", code, err)
	}
	private, preshared, err := proto.ImportKeys(code.Code)
	if err != nil {
		t.Fatal(err)
	}
	client, clientPSK, _ := newKeys()
	if err := importKeys(private.PublicKey(), client.PublicKey(), clientPSK); err != nil {
		t.Fatal(err)
	}
	if c, err = load(); err != nil {
		t.Fatal(err)
	}
	u := c.Users[len(c.Users)-1]
	if u.PublicKey != client.PublicKey() || u.PresharedKey != clientPSK || u.PresharedKey == preshared || !u.ImportUntil.IsZero() || !u.Basic {
		t.Errorf("after the import: %+v", u)
	}
	if err := importKeys(private.PublicKey(), client.PublicKey(), clientPSK); err == nil {
		t.Error("the one-time code works twice")
	}
}

func TestAPIForbidsFactors(t *testing.T) {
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
	handler := newDaemon(&fakeVPN{}, c).api()
	for _, step := range []struct {
		method, path, body string
		status             int
		want               string
	}{
		{"GET", "/v1/settings", "", 200, `{"forbid_2fa":[]}`},
		{"POST", "/v1/users", `{"name": "anna", "addresses": "auto", "allow_2fa": ["touch_id"]}`, 201, `"forbid_2fa":[],"allow_2fa":["touch_id"],"forbidden_2fa":[]`},
		{"POST", "/v1/users", `{"name": "ben", "addresses": "auto"}`, 201, `"forbid_2fa":[],"allow_2fa":[],"forbidden_2fa":[]`},
		{"PATCH", "/v1/settings", `{"forbid_2fa": ["touch_id", "passkey", "passkey"]}`, 200, `{"forbid_2fa":["touch_id","passkey"]}`},
		{"GET", "/v1/users/anna", "", 200, `"forbidden_2fa":["passkey"]`},
		{"GET", "/v1/users/ben", "", 200, `"forbidden_2fa":["passkey","touch_id"]`},
		{"PATCH", "/v1/users/anna", `{"forbid_2fa": ["security_key"]}`, 200, `"allow_2fa":["touch_id"],"forbidden_2fa":["passkey","security_key"]`},
		{"PATCH", "/v1/users/anna", `{"forbid_2fa": [], "allow_2fa": []}`, 200, `"forbid_2fa":[],"allow_2fa":[],"forbidden_2fa":["passkey","touch_id"]`},
		{"PATCH", "/v1/settings", `{"forbid_2fa": []}`, 200, `{"forbid_2fa":[]}`},
		{"GET", "/v1/users/ben", "", 200, `"forbidden_2fa":[]`},
	} {
		r := httptest.NewRequest(step.method, step.path, strings.NewReader(step.body))
		r.Header.Set("Authorization", "Bearer secret")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != step.status || !strings.Contains(w.Body.String(), step.want) {
			t.Errorf("%s %s %s: %d %s", step.method, step.path, step.body, w.Code, w.Body)
		}
	}

	// A setting of this computer would win, so the API must not pretend a change.
	if err := os.WriteFile(localPath(), []byte("[Server]\nForbid2FA = passkey\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := setForbidden([]string{}); !errors.Is(err, errLocalFactors) {
		t.Errorf("with local.conf: %v", err)
	}
}
