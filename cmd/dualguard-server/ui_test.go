package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/totp"
)

const testPassword = "correct horse battery"

var testSecret, _ = totp.ParseSecret("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")

func testAdmin() *conf.Admin {
	return &conf.Admin{Password: conf.HashPassword(testPassword), TOTP: testSecret}
}

func TestUI(t *testing.T) {
	dir := t.TempDir()
	configPath, stateDir, socketPath = filepath.Join(dir, "server.conf"), dir, filepath.Join(dir, "none")
	if err := initialize([]string{"--endpoint", "vpn.example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := createUser("old", []string{"auto"}, withTOTP, factorRules{}, access{}); err != nil { // the UI is still off
		t.Fatal(err)
	}
	if err := changeConfig(func(data []byte) ([]byte, error) {
		text := strings.Replace(string(data), "#UIListen = :8445\n", "UIListen = 127.0.0.1:8445\nUITLS = off\n", 1)
		return conf.SetAdmin([]byte(text), conf.HashPassword(testPassword), totp.FormatSecret(testSecret))
	}); err != nil {
		t.Fatal(err)
	}
	c, err := load()
	if err != nil {
		t.Fatal(err)
	}
	handler := newDaemon(&fakeVPN{}, c).ui(c)
	var cookie *http.Cookie
	request := func(method, path, body string, header ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if cookie != nil {
			r.AddCookie(cookie)
		}
		if len(header) == 2 {
			r.Header.Set(header[0], header[1])
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	want := func(w *httptest.ResponseRecorder, status int) {
		t.Helper()
		if w.Code != status {
			t.Fatalf("status %d, want %d: %s", w.Code, status, w.Body)
		}
	}
	profile := func(w *httptest.ResponseRecorder) (s userSecrets) {
		t.Helper()
		want(w, http.StatusOK)
		if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil {
			t.Fatal(err)
		}
		return s
	}

	want(request("GET", "/", ""), http.StatusOK)
	for _, path := range []string{"/v1/users", "/v1/users/old/profile"} {
		want(request("GET", path, ""), http.StatusUnauthorized)
	}
	want(request("GET", "/v1/users", "", "Authorization", "Bearer secret"), http.StatusUnauthorized)
	login := `{"password": "` + testPassword + `", "code": "` + totp.Code(testSecret, time.Now()) + `"}`
	want(request("POST", "/session", login, "Sec-Fetch-Site", "same-site"), http.StatusForbidden)
	w := request("POST", "/session", login)
	want(w, http.StatusNoContent)
	cookie = w.Result().Cookies()[0]
	want(request("GET", "/v1/users", ""), http.StatusOK)
	want(request("GET", "/v1/sync", ""), http.StatusNotFound)
	want(request("DELETE", "/v1/users/old", "", "Sec-Fetch-Site", "cross-site"), http.StatusForbidden)

	if s := profile(request("GET", "/v1/users/old/profile", "")); s.Profile != "" || len(s.TOTPQR) == 0 {
		t.Errorf("profile without a stored key: %+v", s)
	}
	replaced := profile(request("POST", "/v1/users/old/profile", ""))
	if s := profile(request("GET", "/v1/users/old/profile", "")); s.Profile == "" || s.Profile != replaced.Profile {
		t.Errorf("new profile: %+v, then %+v", replaced, s)
	}
	german := profile(request("GET", "/v1/users/old/profile?language=de", ""))
	if english := profile(request("GET", "/v1/users/old/profile?language=en", "")); !strings.Contains(german.Profile, "geheim") || english.Profile != replaced.Profile {
		t.Errorf("languages: %q, %q", german.Profile, english.Profile)
	}
	want(request("GET", "/v1/users/old/profile?language=xx", ""), http.StatusBadRequest)
	w = request("POST", "/v1/users", `{"name": "new", "addresses": "auto", "language": "de"}`)
	want(w, http.StatusCreated)
	var created struct{ Profile string }
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	p, err := conf.ParseProfile([]byte(profile(request("GET", "/v1/users/new/profile?language=de", "")).Profile))
	if err != nil {
		t.Fatal(err)
	}
	c, err = load()
	if err != nil {
		t.Fatal(err)
	}
	if string(p.Format()) != created.Profile || p.PrivateKey.PublicKey() != c.Users[1].PublicKey || p.PresharedKey != c.Users[1].PresharedKey {
		t.Error("the stored profile is not the one of the user")
	}

	want(request("DELETE", "/session", ""), http.StatusNoContent)
	want(request("GET", "/v1/users", ""), http.StatusUnauthorized)
}

func TestUILogin(t *testing.T) {
	c := &conf.Server{Admin: testAdmin()}
	d := newDaemon(&fakeVPN{}, c)
	u := newUI(d, c)
	now := time.Now()
	good, bad := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")
	login := func(a netip.Addr, password string, at time.Time) (string, string) {
		token, err := u.logIn(a, password, totp.Code(testSecret, at), at)
		var refused *loginError
		if errors.As(err, &refused) {
			return token, refused.Code
		}
		return token, ""
	}
	for i := range freePasswords {
		if _, code := login(bad, "wrong", now); code != "wrong" {
			t.Fatalf("attempt %d: %q", i, code)
		}
	}
	if _, code := login(bad.Next(), testPassword, now); code != "locked" {
		t.Errorf("same network after %d attempts: %q", freePasswords, code)
	}
	token, code := login(good, testPassword, now)
	if code != "" {
		t.Fatalf("other address: %q", code)
	}
	if _, code := login(good, testPassword, now); code != "reused" {
		t.Errorf("same code again: %q", code)
	}
	if _, code := login(bad, testPassword, now.Add(passwordDelay+time.Second)); code != "" {
		t.Errorf("after the delay: %q", code)
	}

	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: uiCookie, Value: token})
	if !u.valid(r, false, now.Add(uiIdle-time.Second)) || u.valid(r, false, now.Add(uiIdle+time.Second)) {
		t.Error("the session does not end when nobody is there")
	}
	token, _ = login(good, testPassword, now.Add(time.Hour))
	r = httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: uiCookie, Value: token})
	if !u.valid(r, true, now.Add(time.Hour)) {
		t.Error("no session")
	}
	d.admin.Store(testAdmin()) // "ui setup" with another salt
	if u.valid(r, true, now.Add(time.Hour)) {
		t.Error("the session survives a new password")
	}
}
