package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestLocalAPI(t *testing.T) {
	dir := t.TempDir()
	configPath, stateDir, runtimeDir, socketPath = filepath.Join(dir, "server.conf"), dir, dir, filepath.Join(dir, "none")
	if err := initialize([]string{"--endpoint", "vpn.example.com"}); err != nil {
		t.Fatal(err)
	}
	c, err := load()
	if err != nil {
		t.Fatal(err)
	}
	api := newDaemon(&fakeVPN{}, c).localAPI()
	call := func(want int, method, path, body string) (answer struct {
		Profile, File, Error string
		TOTPURL              string `json:"totp_url"`
		TOTPQR               []byte `json:"totp_qr"`
		QR                   []byte
		Users                []struct{ Name string }
		Problems             []string
	}) {
		t.Helper()
		status, data, err := request(api, method, path, body)
		if err != nil || status != want {
			t.Fatalf("%s %s: status %d, %v: %s", method, path, status, err, data)
		}
		if status != http.StatusNoContent {
			if err := json.Unmarshal(data, &answer); err != nil {
				t.Fatal(err)
			}
		}
		return answer
	}
	png := []byte("\x89PNG")

	max := call(http.StatusCreated, "POST", "/v1/users", `{"name": "max", "addresses": "auto", "language": "de"}`)
	if max.File != "max.dgconf" || !strings.Contains(max.Profile, "[Profile]") || !bytes.HasPrefix(max.TOTPQR, png) || max.QR != nil {
		t.Errorf("new user: %+v", max)
	}
	phone := call(http.StatusCreated, "POST", "/v1/users", `{"name": "phone", "addresses": "auto", "wireguard": true}`)
	if phone.File != "phone.conf" || !bytes.HasPrefix(phone.QR, png) || phone.TOTPQR != nil {
		t.Errorf("new device: %+v", phone)
	}
	if again := call(http.StatusOK, "GET", "/v1/users/max/profile", ""); again.TOTPURL != max.TOTPURL || again.Profile != "" {
		t.Errorf("without a stored key: %+v", again)
	}
	if reset := call(http.StatusOK, "POST", "/v1/users/max/reset", ""); reset.TOTPURL == max.TOTPURL || !bytes.HasPrefix(reset.TOTPQR, png) {
		t.Errorf("reset: %+v", reset)
	}
	if status := call(http.StatusOK, "GET", "/v1/status", ""); len(status.Users) != 2 || status.Problems == nil {
		t.Errorf("status: %+v", status)
	}
	if e := call(http.StatusConflict, "POST", "/v1/users", `{"name": "max", "addresses": "auto"}`); e.Error == "" {
		t.Error("no message for a name that exists")
	}
	call(http.StatusNoContent, "DELETE", "/v1/users/max", "")
	if _, _, err := request(api, "GET", "/v1/sync", ""); err == nil {
		t.Error("the local API gives away the secrets of the server")
	}
}

func TestFilterSyslog(t *testing.T) {
	log := `Wed Dec 30 08:19:03 2026 daemon.err dualguard-server[1234]: max: logged in, session ends 2026-12-30 20:19:03
Wed Dec 30 08:19:04 2026 daemon.info dnsmasq[1]: max: no
Fri Jan  1 08:19:05 2027 daemon.err dualguard-server[1234]: max-laptop: login refused: wrong code
`
	first, last := "2026-12-30 08:19:03  ", "2027-01-01 08:19:05  "
	for _, test := range []struct {
		user string
		max  int
		want []string
	}{
		{"max", 9, []string{first + "logged in, session ends 2026-12-30 20:19:03"}},
		{"", 1, []string{last + "max-laptop: login refused: wrong code"}},
		{"eve", 9, nil},
	} {
		if got := filterSyslog(log, test.user, test.max); !slices.Equal(got, test.want) {
			t.Errorf("%q: %q", test.user, got)
		}
	}
}
