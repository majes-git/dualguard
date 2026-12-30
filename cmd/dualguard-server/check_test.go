package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCheck(t *testing.T) {
	dir := t.TempDir()
	configPath, stateDir, runtimeDir, socketPath = filepath.Join(dir, "server.conf"), dir, dir, filepath.Join(dir, "socket")
	if err := initialize([]string{"--endpoint", "vpn.example.com"}); err != nil {
		t.Fatal(err)
	}
	certificate, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	write := func(path string, data []byte) {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	local := func(text string) {
		write(localPath(), []byte("[Server]\nAPIListen = :8444\nWebTLS = "+certificate+" "+key+"\n"+text))
	}
	pair := func(expires time.Time) {
		cert, err := newCertificate(expires)
		if err != nil {
			t.Fatal(err)
		}
		private, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		write(certificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
		write(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
	}
	pair(time.Now().AddDate(1, 0, 0))
	local("")
	c, err := load()
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	d := newDaemon(&fakeVPN{}, c)
	go serveAdmin(l, d)
	problems := func(want ...string) *checkState {
		t.Helper()
		resp, err := admin(adminRequest{Command: "check"})
		if err != nil {
			t.Fatal(err)
		}
		if len(resp.Check.Problems) != len(want) {
			t.Fatalf("got %q, want %q", resp.Check.Problems, want)
		}
		for i, text := range want {
			if !strings.Contains(resp.Check.Problems[i], text) {
				t.Errorf("got %q, want %q", resp.Check.Problems[i], text)
			}
		}
		return resp.Check
	}

	if state := problems(); len(state.Certificates) != 1 || state.Certificates[0].Path != certificate {
		t.Errorf("certificates: %+v", state.Certificates)
	}
	pair(time.Now().Add(time.Hour))
	problems("expires soon")
	pair(time.Now().Add(-time.Hour))
	problems("has expired")
	pair(time.Now().AddDate(1, 0, 0))

	local("RequireTPM = no\n") // applies with a reload
	if _, err := admin(adminRequest{Command: "reload"}); err != nil {
		t.Fatal(err)
	}
	problems()
	local("RequireTPM = no\nMTU = 1200\n")
	problems("after a restart")
	local("RequireTPM = no\nMTU = x\n")
	problems("has an error")
	local("RequireTPM = no\n")

	d.peer = func() *peerState { return &peerState{Address: "192.0.2.1:8446", Error: "timeout"} }
	state := problems("no connection to the other server")
	var out bytes.Buffer
	if err := printCheck(&out, state, 3, 1); err == nil {
		t.Error("no error in spite of a problem")
	}
	for _, text := range []string{"3, 1 connected", "192.0.2.1:8446, not connected: timeout", "\n- There is no connection"} {
		if !strings.Contains(out.String(), text) {
			t.Errorf("%q is missing in\n%s", text, &out)
		}
	}
	state.Problems = nil
	if err := printCheck(&out, state, 3, 1); err != nil {
		t.Error(err)
	}
}

func TestReadLog(t *testing.T) {
	const journal = `{"MESSAGE":"max: session ended (expired)","__REALTIME_TIMESTAMP":"1798600002000000"}
{"MESSAGE":[1,2],"__REALTIME_TIMESTAMP":"1798600001500000"}
{"MESSAGE":"max-laptop: logged in","__REALTIME_TIMESTAMP":"1798600001000000"}
{"MESSAGE":"max: logged in","__REALTIME_TIMESTAMP":"1798600000000000"}
{"MESSAGE":"max: login refused","__REALTIME_TIMESTAMP":"1798599999000000"}
`
	at := func(seconds int64) string { return time.Unix(seconds, 0).Format(time.DateTime) + "  " }
	for _, test := range []struct {
		user string
		max  int
		want []string
	}{
		{"max", 2, []string{at(1798600002) + "session ended (expired)", at(1798600000) + "logged in"}},
		{"max-laptop", 9, []string{at(1798600001) + "logged in"}},
		{"", 2, []string{at(1798600002) + "max: session ended (expired)", at(1798600001) + "max-laptop: logged in"}},
		{"eve", 9, nil},
	} {
		got, err := readLog(strings.NewReader(journal), test.user, test.max)
		if err != nil || !slices.Equal(got, test.want) {
			t.Errorf("%q: %q, %v", test.user, got, err)
		}
	}
	if err := userLog("eve", nil); err == nil {
		t.Error("an unknown user has a log")
	}
}

func newCertificate(expires time.Time) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: expires.AddDate(-2, 0, 0), NotAfter: expires}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, err
}
