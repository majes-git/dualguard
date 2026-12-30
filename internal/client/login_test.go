package client

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/majes-git/dualguard/internal/proto"
)

func TestLoginErrorNamesWrongClock(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for _, test := range []struct {
		code   string
		server int64
		want   string
	}{
		{proto.ErrWrongCode, now.Unix() + 5, proto.ErrWrongCode},
		{proto.ErrWrongCode, now.Unix() + 300, ErrClock},
		{proto.ErrWrongCode, now.Unix() - 300, ErrClock},
		{proto.ErrWrongCode, 0, proto.ErrWrongCode}, // server without this field
		{proto.ErrLocked, 0, proto.ErrLocked},
	} {
		if got := loginError(&proto.Response{Error: test.code, Time: test.server}, now); got.Code != test.want {
			t.Errorf("%s, server time %d: %s, want %s", test.code, test.server, got.Code, test.want)
		}
	}
}

func TestCredentialReport(t *testing.T) {
	for _, test := range []struct {
		credential   Credential
		system, want string
	}{
		{Credential{Code: "123456"}, "darwin", "login with a code from the authenticator app (TOTP)"},
		{Credential{Proof: []byte{1}}, "darwin", "login with a passkey"},
		{Credential{Biometric: &BiometricLogin{}}, "darwin", "login with Touch ID"},
		{Credential{Biometric: &BiometricLogin{}}, "windows", "login with Windows Hello"},
		{Credential{Biometric: &BiometricLogin{}, KeyID: []byte{1}}, "windows", "login with a security key"},
		{Credential{Biometric: &BiometricLogin{}, Hardware: "YubiKey"}, "linux", "login with the hardware key YubiKey"},
	} {
		j := newJournal()
		test.credential.report(steps{j, "work"}, test.system)
		if got := j.after(0, true, "en"); len(got) != 1 || got[0].Text != test.want {
			t.Errorf("got %+v, want %q", got, test.want)
		}
	}
}

func TestCandidates(t *testing.T) {
	a4, b4, a6, b6 := "192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"
	for _, test := range []struct {
		name  string
		addrs []string
		dead  string // has no route
		want  string
	}{
		{"one of each, IPv4 first", []string{a6, b6, a4, b4}, "", "192.0.2.1:9 [2001:db8::1]:9"},
		{"mapped", []string{"::ffff:192.0.2.1"}, "", "192.0.2.1:9"},
		{"only IPv6 here", []string{a4, a6}, a4, "[2001:db8::1]:9"},
		{"only IPv4 here", []string{a4, a6}, a6, "192.0.2.1:9"},
		{"nothing else to try", []string{a4}, a4, "192.0.2.1:9"},
	} {
		var addrs []netip.Addr
		for _, a := range test.addrs {
			addrs = append(addrs, netip.MustParseAddr(a))
		}
		got := candidates(addrs, 9, func(a netip.AddrPort) bool { return a.Addr().String() != test.dead })
		if text := strings.Join(texts(got), " "); text != test.want {
			t.Errorf("%s: got %s, want %s", test.name, text, test.want)
		}
	}
}

// One of two servers may be older than the one that the client has logged in to.
func TestResetNamesOldServer(t *testing.T) {
	loopback := netip.MustParseAddr("127.0.0.1")
	l, err := net.Listen("tcp", netip.AddrPortFrom(loopback, proto.Port).String())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			var req proto.Request
			proto.ReadMessage(c, &req)
			proto.WriteMessage(c, &proto.Response{Error: proto.ErrBadRequest})
			c.Close()
		}
	}()
	s := &Session{Session: proto.Session{Service: loopback, Reset: true}}
	if _, err := s.StartReset(t.Context(), []byte("key")); err != errOldServer {
		t.Errorf("start: %v", err)
	}
	if err := s.ResetWithCode(t.Context(), "123456"); err != errOldServer {
		t.Errorf("code: %v", err)
	}
}
