package server_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/majes-git/dualguard/internal/biometric"
	"github.com/majes-git/dualguard/internal/client"
	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/fido"
	"github.com/majes-git/dualguard/internal/hwkey"
	"github.com/majes-git/dualguard/internal/proto"
	"github.com/majes-git/dualguard/internal/relay"
	"github.com/majes-git/dualguard/internal/server"
	"github.com/majes-git/dualguard/internal/totp"
	"github.com/majes-git/dualguard/internal/wg"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var secret = []byte("12345678901234567890")

type env struct {
	*testing.T
	server     *server.Server
	conf       *conf.Server
	profile    conf.Profile
	data       *wg.Netstack
	biometrics *biometric.Service
}

func key(t *testing.T) wgtypes.Key {
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func start(t *testing.T, port uint16) *env {
	serverKey, userKey, psk := key(t), key(t), key(t)
	addr := netip.MustParsePrefix("10.99.0.1/24")
	e := &env{T: t, conf: &conf.Server{
		PrivateKey: serverKey, Port: port, LoginPort: port + 1, MTU: 1420,
		Lifetime: time.Hour, KeyRenewal: time.Hour,
		Addresses: []netip.Prefix{addr}, Routes: []netip.Prefix{addr.Masked()},
		Users: []*conf.User{{
			Name: "alice", PublicKey: userKey.PublicKey(), PresharedKey: psk, TOTP: secret,
			Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.2/32")},
		}},
	}}
	e.profile = conf.Profile{
		Name: "alice", PrivateKey: userKey, PresharedKey: psk, ServerKey: serverKey.PublicKey(),
		Endpoint: fmt.Sprintf("127.0.0.1:%d", port+1),
	}
	var err error
	if e.data, err = wg.NewNetstack([]netip.Addr{addr.Addr()}, 1420, key(t), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.data.Close() })
	if e.biometrics, err = biometric.New(filepath.Join(t.TempDir(), "biometrics.json"), serverKey); err != nil {
		t.Fatal(err)
	}
	if e.server, err = server.New(e.conf, e.data.Device(), nil, e.biometrics, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.server.Close() })
	l, err := e.data.Listen(proto.Port)
	if err != nil {
		t.Fatal(err)
	}
	go e.server.ServeTunnel(l)
	return e
}

func (e *env) login() *client.Session {
	e.Helper()
	s, err := client.Login(context.Background(), &e.profile, client.Credential{Code: totp.Code(secret, time.Now())})
	if err != nil {
		e.Fatal(err)
	}
	return s
}

// tunnel brings up the data tunnel of a session with the given key.
func (e *env) tunnel(s *client.Session, psk wgtypes.Key) *wg.Netstack {
	e.Helper()
	n, err := wg.NewNetstack([]netip.Addr{s.Addresses[0].Addr()}, s.MTU, s.PrivateKey, 0)
	if err != nil {
		e.Fatal(err)
	}
	e.Cleanup(n.Close)
	if err := n.SetPeer(&wg.Peer{PublicKey: s.ServerKey, PresharedKey: psk, Endpoint: s.Endpoint(), AllowedIPs: s.AllowedIPs()}); err != nil {
		e.Fatal(err)
	}
	return n
}

func request(n *wg.Netstack, addr netip.Addr, req *proto.Request) (string, error) {
	resp, err := exchange(n, addr, req)
	if err != nil {
		return "", err
	}
	return resp.Error, nil
}

func exchange(n *wg.Netstack, addr netip.Addr, req *proto.Request) (*proto.Response, error) {
	// WireGuard ignores a handshake right after another one of the same peer.
	// The next attempt comes after five seconds.
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	c, err := n.Dial(ctx, netip.AddrPortFrom(addr, proto.Port))
	if err != nil {
		return nil, err
	}
	return proto.Do(c, req)
}

func TestDataTunnelNeedsDerivedKey(t *testing.T) {
	t.Parallel()
	e := start(t, 42000)
	s := e.login()
	if _, err := request(e.tunnel(s, wgtypes.Key{}), s.Service, &proto.Request{Type: proto.TypeRenew}); err == nil {
		t.Error("the tunnel works without the key from ML-KEM")
	}
	n := e.tunnel(s, s.PresharedKey)
	if got, err := request(n, s.Service, &proto.Request{Type: proto.TypeRenew, Token: make([]byte, 32)}); err != nil || got != proto.ErrNoSession {
		t.Errorf("renewal with a wrong token: %q, %v", got, err)
	}
	if got, err := request(n, s.Service, &proto.Request{Type: proto.TypeLogin, Code: "123456"}); err != nil || got != proto.ErrBadRequest {
		t.Errorf("login through the data tunnel: %q, %v", got, err)
	}
	if got, err := request(n, s.Service, &proto.Request{Type: proto.TypeRegister, Token: make([]byte, 32)}); err != nil || got != proto.ErrNoSession {
		t.Errorf("new passkey with a wrong token: %q, %v", got, err)
	}
}

func TestLoginTunnelIsOnlyForLogin(t *testing.T) {
	t.Parallel()
	e := start(t, 42010)
	s := e.login()
	n, err := wg.NewNetstack([]netip.Addr{proto.LoginAddr(e.profile.PrivateKey.PublicKey())}, proto.LoginMTU, e.profile.PrivateKey, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	endpoint := netip.MustParseAddrPort(e.profile.Endpoint)
	if err := n.SetPeer(&wg.Peer{
		PublicKey: e.profile.ServerKey, PresharedKey: e.profile.PresharedKey, Endpoint: endpoint,
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("::/0"), netip.MustParsePrefix("0.0.0.0/0")},
	}); err != nil {
		t.Fatal(err)
	}
	if got, err := request(n, proto.LoginServerAddr, &proto.Request{Type: proto.TypeRenew, Token: s.Token}); err != nil || got != proto.ErrBadRequest {
		t.Errorf("renewal through the login tunnel: %q, %v", got, err)
	}
	if got, err := request(n, proto.LoginServerAddr, &proto.Request{Type: proto.TypeRegister, Token: s.Token}); err != nil || got != proto.ErrBadRequest {
		t.Errorf("new passkey through the login tunnel: %q, %v", got, err)
	}
	if _, err := request(n, s.Service, &proto.Request{Type: proto.TypeRenew}); err == nil {
		t.Error("the login tunnel reaches the data network")
	}
}

func TestLoginNeedsProfile(t *testing.T) {
	t.Parallel()
	e := start(t, 42020)
	code := totp.Code(secret, time.Now())
	for name, change := range map[string]func(*conf.Profile){
		"private key":    func(p *conf.Profile) { p.PrivateKey = key(t) },
		"pre-shared key": func(p *conf.Profile) { p.PresharedKey = key(t) },
	} {
		p := e.profile
		change(&p)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if _, err := client.Login(ctx, &p, client.Credential{Code: code}); !errors.Is(err, client.ErrUnreachable) {
			t.Errorf("wrong %s: %v", name, err)
		}
		cancel()
	}
	e.login() // and the code is still unused
}

func TestSessionEnds(t *testing.T) {
	t.Parallel()
	e := start(t, 42030)
	loggedIn := func() bool {
		users, err := e.server.Status()
		if err != nil || len(users) != 1 {
			t.Fatalf("status: %v, %v", users, err)
		}
		return users[0].LoggedIn
	}
	e.login()
	e.server.Expire(time.Now().Add(59 * time.Minute))
	if !loggedIn() {
		t.Error("session ended too early")
	}
	e.server.Expire(time.Now().Add(61 * time.Minute))
	if loggedIn() {
		t.Error("session did not expire")
	}
	var refused *client.ServerError
	if _, err := client.Login(context.Background(), &e.profile, client.Credential{Code: totp.Code(secret, time.Now().Add(-30*time.Second))}); !errors.As(err, &refused) {
		t.Errorf("used or older code: %v", err)
	}
}

// A session is no proof that the client is still there, only a handshake is.
func TestConnected(t *testing.T) {
	t.Parallel()
	e := start(t, 42230)
	check := func(when string, loggedIn, connected bool) {
		t.Helper()
		users := must(e.server.Status())
		if u := users[0]; u.LoggedIn != loggedIn || u.Connected != connected {
			t.Errorf("%s: %+v", when, u)
		}
	}
	check("before the login", false, false)
	s := e.login()
	check("after the login", true, false)
	if _, err := request(e.tunnel(s, s.PresharedKey), s.Service, &proto.Request{Type: proto.TypeRenew}); err != nil {
		t.Fatal(err)
	}
	check("with traffic", true, true)
	if err := e.server.Kick("alice"); err != nil {
		t.Fatal(err)
	}
	check("after the end", false, false)
}

func TestSessionsSurviveRestart(t *testing.T) {
	t.Parallel()
	const port = 42040
	e := start(t, port)
	file := filepath.Join(t.TempDir(), "sessions.json")
	startAgain := func(c conf.Server) (connected bool) {
		t.Helper()
		e.data.Close()
		var err error
		if e.data, err = wg.NewNetstack([]netip.Addr{c.Addresses[0].Addr()}, 1420, key(t), 0); err != nil {
			t.Fatal(err)
		}
		if e.server, err = server.New(&c, e.data.Device(), nil, e.biometrics, file); err != nil {
			t.Fatal(err)
		}
		users, err := e.server.Status()
		if err != nil || len(users) != 1 {
			t.Fatalf("status: %v, %v", users, err)
		}
		return users[0].LoggedIn
	}
	restart := func() bool {
		t.Helper()
		e.server.Close()
		return startAgain(*e.conf)
	}
	restart() // now with a file
	e.login()
	if !restart() || !restart() {
		t.Error("the session is lost")
	}
	saved, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}

	otherPort, shorter, otherUser := *e.conf, *e.conf, *e.conf
	otherPort.Port = port + 2
	shorter.Lifetime = time.Nanosecond
	changed := *e.conf.Users[0]
	changed.TOTP = []byte("another secret of alice")
	otherUser.Users = []*conf.User{&changed}
	for name, c := range map[string]conf.Server{"port": otherPort, "lifetime": shorter, "user": otherUser} {
		e.server.Close()
		if err := os.WriteFile(file, saved, 0o600); err != nil {
			t.Fatal(err)
		}
		if startAgain(c) {
			t.Errorf("the session continues with another %s", name)
		}
	}
}

// The server renews the key, but the client never gets the answer and still has
// the old one when the next server starts.
func TestLostRenewal(t *testing.T) {
	t.Parallel()
	e := start(t, 42080)
	file := filepath.Join(t.TempDir(), "sessions.json")
	restart := func() {
		t.Helper()
		e.server.Close()
		e.data.Close()
		var err error
		if e.data, err = wg.NewNetstack([]netip.Addr{e.conf.Addresses[0].Addr()}, 1420, key(t), 0); err != nil {
			t.Fatal(err)
		}
		if e.server, err = server.New(e.conf, e.data.Device(), nil, e.biometrics, file); err != nil {
			t.Fatal(err)
		}
		l, err := e.data.Listen(proto.Port)
		if err != nil {
			t.Fatal(err)
		}
		go e.server.ServeTunnel(l)
	}
	restart() // now with a file
	s := e.login()
	n := e.tunnel(s, s.PresharedKey)
	for range 2 { // the second time, the last key of the server is unknown to the client, too
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			t.Fatal(err)
		}
		got, err := request(n, s.Service, &proto.Request{
			Type: proto.TypeRenew, Token: s.Token, EncapsulationKey: dk.EncapsulationKey().Bytes(), KeyHash: proto.KeyHash(s.PresharedKey),
		})
		if err != nil || got != "" {
			t.Fatalf("renewal: %q, %v", got, err)
		}
	}
	n.Close()
	restart()
	n = e.tunnel(s, s.PresharedKey)
	for end := time.Now().Add(40 * time.Second); ; {
		e.server.Expire(time.Now())
		_, err := request(n, s.Service, &proto.Request{Type: proto.TypeRenew})
		if err == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("the client cannot come back: %v", err)
		}
	}
}

func TestBiometricLogin(t *testing.T) {
	t.Parallel()
	e := start(t, 42090)
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	unknown := func(when string) {
		t.Helper()
		var refused *client.ServerError
		if _, err := client.StartBiometricLogin(ctx, &e.profile, public); !errors.As(err, &refused) || refused.Code != proto.ErrNoBiometric {
			t.Errorf("%s: %v", when, err)
		}
	}
	unknown("before the registration")

	s := e.login()
	if !slices.Contains(s.Biometrics, biometric.TouchID) {
		t.Errorf("the server offers %q", s.Biometrics)
	}
	n := e.tunnel(s, s.PresharedKey)
	register := func(change func(*proto.Request)) string {
		t.Helper()
		req := &proto.Request{
			Type: proto.TypeRegisterBiometric, Token: s.Token, Code: totp.Code(secret, time.Now().Add(30*time.Second)),
			KeyKind: biometric.TouchID, BiometricKey: public, Device: "Max\n's Mac\x1b[2J",
		}
		change(req)
		got, err := request(n, s.Service, req)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	other, err := x509.MarshalPKIXPublicKey(must(ecdsa.GenerateKey(elliptic.P384(), rand.Reader)).Public())
	if err != nil {
		t.Fatal(err)
	}
	hello, err := x509.MarshalPKIXPublicKey(must(rsa.GenerateKey(rand.Reader, 2048)).Public())
	if err != nil {
		t.Fatal(err)
	}
	e.biometrics.RequireTPM.Store(true)
	for _, test := range []struct {
		name, want string
		change     func(*proto.Request)
	}{
		{"wrong token", proto.ErrNoSession, func(r *proto.Request) { r.Token = make([]byte, 32) }},
		{"unknown kind", proto.ErrBadRequest, func(r *proto.Request) { r.KeyKind = "nose" }},
		{"no key", proto.ErrBadRequest, func(r *proto.Request) { r.BiometricKey = nil }},
		{"other curve", proto.ErrBadRequest, func(r *proto.Request) { r.BiometricKey = other }},
		{"Windows Hello without a proof", proto.ErrNoTPM, func(r *proto.Request) { r.KeyKind, r.BiometricKey = biometric.WindowsHello, hello }},
		{"Windows Hello with a wrong proof", proto.ErrNoTPM, func(r *proto.Request) {
			r.KeyKind, r.BiometricKey = biometric.WindowsHello, hello
			r.Attestation, r.AttestationChain = make([]byte, 2<<10), make([]byte, 50<<10) // larger than a real one
		}},
		{"wrong code", proto.ErrWrongCode, func(r *proto.Request) { r.Code = "000000" }},
	} {
		if got := register(test.change); got != test.want {
			t.Errorf("%s: %q", test.name, got)
		}
	}
	unknown("after refused registrations")
	if got := register(func(*proto.Request) {}); got != "" { // the code is still unused
		t.Fatalf("registration: %q", got)
	}
	if got := register(func(*proto.Request) {}); got != proto.ErrCodeReused {
		t.Errorf("second registration with the same code: %q", got)
	}
	users, err := e.server.Status()
	if err != nil || len(users[0].Biometrics) != 1 || users[0].Biometrics[0].Name != "Max's Mac[2J" {
		t.Fatalf("status: %+v, %v", users, err)
	}

	begin := func() *client.BiometricLogin {
		t.Helper()
		login, err := client.StartBiometricLogin(ctx, &e.profile, public)
		if err != nil {
			t.Fatal(err)
		}
		return login
	}
	sign := func(message []byte) []byte {
		hash := sha256.Sum256(message)
		return must(ecdsa.SignASN1(rand.Reader, private, hash[:]))
	}
	first, second := begin(), begin()
	signature := sign(first.Message)
	var refused *client.ServerError
	if _, err := client.Login(ctx, &e.profile, client.Credential{Biometric: second, Signature: signature}); !errors.As(err, &refused) || refused.Code != proto.ErrNoBiometric {
		t.Errorf("signature of another login: %v", err)
	}
	if _, err := client.Login(ctx, &e.profile, client.Credential{Biometric: first, Signature: signature}); err != nil {
		t.Fatal(err)
	}

	if err := e.server.RemoveBiometric("alice", "00000000"); !errors.Is(err, biometric.ErrNone) {
		t.Errorf("removing an unknown key: %v", err)
	}
	login := begin()
	if err := e.server.RemoveBiometric("alice", users[0].Biometrics[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Login(ctx, &e.profile, client.Credential{Biometric: login, Signature: sign(login.Message)}); !errors.As(err, &refused) || refused.Code != proto.ErrNoBiometric {
		t.Errorf("login with a removed key: %v", err)
	}
	unknown("after the removal")
}

func TestHardwareKeyLogin(t *testing.T) {
	e := start(t, 42140)
	hwkey.AddVirtual(hwkey.NewVirtual(5, 4, 3))
	ctx := context.Background()
	if _, err := hwkey.Find(""); !errors.Is(err, hwkey.ErrNoKey) {
		t.Fatalf("before setting it up: %v", err)
	}
	key, err := hwkey.Generate(ctx, "", hwkey.Options{})
	if err != nil {
		t.Fatal(err)
	}
	logIn := func() error {
		login, err := client.StartBiometricLogin(ctx, &e.profile, key.Key)
		if err != nil {
			return err
		}
		_, err = client.Login(ctx, &e.profile, client.Credential{Biometric: login, Signature: must(key.Sign(login.Message))})
		return err
	}
	register := func(attestation [][]byte) (string, []string) {
		t.Helper()
		s := e.login()
		n := e.tunnel(s, s.PresharedKey)
		defer n.Close()
		got, err := request(n, s.Service, &proto.Request{
			Type: proto.TypeRegisterBiometric, Token: s.Token, Code: totp.Code(secret, time.Now().Add(30*time.Second)),
			KeyKind: biometric.HardwareKey, BiometricKey: key.Key, Device: "router", Attestation: attestation[0], AttestationChain: attestation[1],
		})
		if err != nil {
			t.Fatal(err)
		}
		return got, s.Biometrics
	}
	if got, offered := register(key.Attestation); got != proto.ErrNoBiometric || slices.Contains(offered, biometric.HardwareKey) {
		t.Fatalf("without a permission: %q, offered %q", got, offered)
	}
	allowed := *e.conf
	user := *e.conf.Users[0]
	user.Allow = []string{conf.HardwareKey}
	allowed.Users = []*conf.User{&user}
	allowed.RequireYubiKey = true
	if err := e.server.Reload(&allowed); err != nil {
		t.Fatal(err)
	}
	e.server.Expire(time.Now().Add(24 * time.Hour))
	time.Sleep(time.Until(time.Now().Truncate(30 * time.Second).Add(30 * time.Second))) // for a new code
	if got, offered := register(key.Attestation); got != proto.ErrNoYubiKey || !slices.Contains(offered, biometric.HardwareKey) {
		t.Fatalf("with the certificate of nobody: %q, offered %q", got, offered)
	}
	checked, err := e.biometrics.Check(biometric.HardwareKey, key.Key, nil, nil, time.Now())
	if err == nil {
		t.Fatal("no proof was necessary")
	}
	allowed.RequireYubiKey = false
	if err := e.server.Reload(&allowed); err != nil {
		t.Fatal(err)
	}
	if checked, err = e.biometrics.Check(biometric.HardwareKey, key.Key, nil, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.biometrics.Add(user.PublicKey, checked, "router"); err != nil {
		t.Fatal(err)
	}
	if err := logIn(); err != nil {
		t.Fatalf("login: %v", err)
	}
	allowed.Users = e.conf.Users // the permission ends
	if err := e.server.Reload(&allowed); err != nil {
		t.Fatal(err)
	}
	var refused *client.ServerError
	if err := logIn(); !errors.As(err, &refused) || !refused.Forbidden {
		t.Errorf("login without a permission: %v", err)
	}
}

func TestSecurityKeyLogin(t *testing.T) {
	t.Parallel()
	e := start(t, 42110)
	ctx := context.Background()
	const pin = "123456"
	key, stranger := must(fido.Virtual()), must(fido.Virtual())
	refusedWith := func(err error, code string) bool {
		var refused *client.ServerError
		return errors.As(err, &refused) && refused.Code == code
	}
	begin := func() *client.BiometricLogin {
		t.Helper()
		login, err := client.StartBiometricLogin(ctx, &e.profile, nil)
		if err != nil {
			t.Fatal(err)
		}
		return login
	}
	if _, err := client.StartBiometricLogin(ctx, &e.profile, nil); !refusedWith(err, proto.ErrNoSecurityKey) {
		t.Errorf("before the registration: %v", err)
	}

	s := e.login()
	n := e.tunnel(s, s.PresharedKey)
	known := func(token []byte) *proto.Response {
		t.Helper()
		resp, err := exchange(n, s.Service, &proto.Request{Type: proto.TypeSecurityKeys, Token: token})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	if resp := known(make([]byte, 32)); resp.Error != proto.ErrNoSession {
		t.Errorf("list with a wrong token: %+v", resp)
	}
	if resp := known(s.Token); resp.Error != "" || len(resp.Credentials) != 0 {
		t.Errorf("list before the registration: %+v", resp)
	}
	id, public, err := must(key.Create(ctx, pin, fido.NewCreation("alice", nil))).Credential(fido.RPID)
	if err != nil {
		t.Fatal(err)
	}
	register := func(kind string, credential []byte) string {
		t.Helper()
		return must(request(n, s.Service, &proto.Request{
			Type: proto.TypeRegisterBiometric, Token: s.Token, Code: totp.Code(secret, time.Now().Add(30*time.Second)),
			KeyKind: kind, BiometricKey: public, Credential: credential, Device: "PC",
		}))
	}
	if got := register(biometric.SecurityKey, nil); got != proto.ErrBadRequest {
		t.Errorf("without a credential: %q", got)
	}
	if got := register(biometric.TouchID, id); got != proto.ErrBadRequest {
		t.Errorf("Touch ID with a credential: %q", got)
	}
	if got := register(biometric.SecurityKey, id); got != "" {
		t.Fatalf("registration: %q", got)
	}
	resp := known(s.Token)
	if len(resp.Credentials) != 1 || !bytes.Equal(resp.Credentials[0], id) {
		t.Fatalf("list: %+v", resp)
	}
	if _, err := key.Create(ctx, pin, fido.NewCreation("alice", resp.Credentials)); !errors.Is(err, fido.ErrAlreadyExists) {
		t.Errorf("second registration of the same key: %v", err)
	}
	// It must not pass as a computer, whose signature covers something else.
	if _, err := client.StartBiometricLogin(ctx, &e.profile, public); !refusedWith(err, proto.ErrNoBiometric) {
		t.Errorf("as the key of a computer: %v", err)
	}

	sign := func(login *client.BiometricLogin) client.Credential {
		t.Helper()
		a, err := key.Login(ctx, pin, &fido.Request{RPID: fido.RPID, Challenge: biometric.SecurityKeyChallenge(login.Message), Allow: login.Credentials})
		if err != nil {
			t.Fatal(err)
		}
		return client.Credential{Biometric: login, Signature: a.Signature, KeyID: a.Credential, AuthData: a.AuthData}
	}
	first, second := begin(), begin()
	if _, err := stranger.Login(ctx, pin, &fido.Request{RPID: fido.RPID, Challenge: first.Message, Allow: first.Credentials}); !errors.Is(err, fido.ErrNoCredential) {
		t.Errorf("login with another key: %v", err)
	}
	signed := sign(first)
	for name, change := range map[string]func(*client.Credential){
		"signature of another login": func(c *client.Credential) { c.Biometric = second },
		"unknown credential":         func(c *client.Credential) { c.KeyID = make([]byte, 32) },
		"other data of the key":      func(c *client.Credential) { c.AuthData = append(bytes.Clone(c.AuthData[:36]), 9) },
		"no data of the key":         func(c *client.Credential) { c.AuthData = nil },
	} {
		wrong := signed
		change(&wrong)
		if _, err := client.Login(ctx, &e.profile, wrong); !refusedWith(err, proto.ErrNoSecurityKey) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := client.Login(ctx, &e.profile, signed); err != nil {
		t.Fatal(err)
	}

	login := begin()
	users := must(e.server.Status())
	if keys := users[0].Biometrics; len(keys) != 1 || keys[0].Kind != biometric.SecurityKey || keys[0].Name != "PC" {
		t.Fatalf("status: %+v", keys)
	}
	if err := e.server.RemoveBiometric("alice", users[0].Biometrics[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Login(ctx, &e.profile, sign(login)); !refusedWith(err, proto.ErrNoSecurityKey) {
		t.Errorf("login with a removed key: %v", err)
	}
}

// A forbidden factor must fail at every step, but the key stays for the time after.
func TestForbiddenFactors(t *testing.T) {
	t.Parallel()
	e := start(t, 42130)
	ctx := context.Background()
	private := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	public := must(x509.MarshalPKIXPublicKey(&private.PublicKey))
	alice := e.conf.Users[0]
	reload := func(server, forbid, allow []string) {
		t.Helper()
		c, u := *e.conf, *alice
		u.Forbid, u.Allow = forbid, allow
		c.Forbid, c.Users = server, []*conf.User{&u}
		if err := e.server.Reload(&c); err != nil {
			t.Fatal(err)
		}
	}
	forbidden := func(err error, code string) bool {
		var refused *client.ServerError
		return errors.As(err, &refused) && refused.Code == code && refused.Forbidden
	}

	s := e.login()
	n := e.tunnel(s, s.PresharedKey)
	register := func(kind string) *proto.Response {
		t.Helper()
		resp, err := exchange(n, s.Service, &proto.Request{
			Type: proto.TypeRegisterBiometric, Token: s.Token, Code: totp.Code(secret, time.Now().Add(30*time.Second)), KeyKind: kind, BiometricKey: public,
		})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	reload([]string{conf.TouchID}, nil, nil)
	if got := register(biometric.TouchID); got.Error != proto.ErrNoBiometric || !got.Forbidden {
		t.Errorf("registration: %+v", got)
	}
	reload([]string{conf.TouchID}, nil, []string{conf.TouchID}) // the session goes on, and the code is still unused
	if got := register(biometric.TouchID); got.Error != "" {
		t.Fatalf("registration with an exception: %+v", got)
	}

	sign := func(message []byte) []byte {
		hash := sha256.Sum256(message)
		return must(ecdsa.SignASN1(rand.Reader, private, hash[:]))
	}
	login := must(client.StartBiometricLogin(ctx, &e.profile, public))
	reload(nil, []string{conf.TouchID, conf.Passkey, conf.SecurityKey}, nil)
	if _, err := client.Login(ctx, &e.profile, client.Credential{Biometric: login, Signature: sign(login.Message)}); !forbidden(err, proto.ErrNoBiometric) {
		t.Errorf("login that has already started: %v", err)
	}
	if _, err := client.StartBiometricLogin(ctx, &e.profile, public); !forbidden(err, proto.ErrNoBiometric) {
		t.Errorf("new login: %v", err)
	}
	if _, err := client.StartBiometricLogin(ctx, &e.profile, nil); !forbidden(err, proto.ErrNoSecurityKey) {
		t.Errorf("security key: %v", err)
	}
	if _, err := client.Login(ctx, &e.profile, client.Credential{Proof: []byte("proof")}); !forbidden(err, proto.ErrNoPasskey) {
		t.Errorf("passkey: %v", err)
	}
	users, err := e.server.Status()
	if err != nil || len(users[0].Biometrics) != 1 || !users[0].LoggedIn {
		t.Errorf("the key or the session is gone: %+v, %v", users, err)
	}

	reload(nil, nil, nil)
	login = must(client.StartBiometricLogin(ctx, &e.profile, public))
	reload([]string{conf.WindowsHello, conf.Android}, []string{conf.SecurityKey}, nil)
	next, err := client.Login(ctx, &e.profile, client.Credential{Biometric: login, Signature: sign(login.Message)})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(next.Biometrics, []string{biometric.TouchID}) {
		t.Errorf("the server offers %q", next.Biometrics)
	}
}

// TestReset removes the keys of a user after a confirmation by one of them or by a
// code.
func TestReset(t *testing.T) {
	t.Parallel()
	e := start(t, 42150)
	ctx := context.Background()
	private := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	public := must(x509.MarshalPKIXPublicKey(&private.PublicKey))
	const pin = "123456"
	key := must(fido.Virtual())
	id, keyPublic, err := must(key.Create(ctx, pin, fido.NewCreation("alice", nil))).Credential(fido.RPID)
	if err != nil {
		t.Fatal(err)
	}
	user := e.profile.PrivateKey.PublicKey()
	add := func() {
		t.Helper()
		for _, k := range []*biometric.Key{
			must(e.biometrics.Check(biometric.TouchID, public, nil, nil, time.Now())),
			must(e.biometrics.Check(biometric.SecurityKey, keyPublic, id, nil, time.Now())),
		} {
			if _, err := e.biometrics.Add(user, k, "Mac"); err != nil {
				t.Fatal(err)
			}
		}
	}
	add()
	s := e.login()
	if !s.Reset || !slices.Equal(s.Keys, []string{biometric.TouchID, biometric.SecurityKey}) {
		t.Errorf("session: reset %v, keys %q", s.Reset, s.Keys)
	}
	n := e.tunnel(s, s.PresharedKey)
	send := func(req *proto.Request) *proto.Response {
		t.Helper()
		if req.Token == nil {
			req.Token = s.Token
		}
		return must(exchange(n, s.Service, req))
	}
	keys := func(when string, want int) {
		t.Helper()
		if got := len(e.biometrics.List(user)); got != want {
			t.Errorf("%s: %d keys, want %d", when, got, want)
		}
	}
	server := e.profile.ServerKey
	sign := func(message []byte) []byte {
		hash := sha256.Sum256(message)
		return must(ecdsa.SignASN1(rand.Reader, private, hash[:]))
	}

	wrong := make([]byte, 32)
	if got := send(&proto.Request{Type: proto.TypeBiometric, BiometricKey: public, Token: wrong}); got.Error != proto.ErrNoSession {
		t.Errorf("challenge with a wrong token: %+v", got)
	}
	challenge := send(&proto.Request{Type: proto.TypeBiometric, BiometricKey: public}).Challenge
	signed := func(message []byte) *proto.Request {
		return &proto.Request{Type: proto.TypeReset, BiometricKey: public, Challenge: challenge, Signature: sign(message)}
	}
	message := proto.ResetMessage(challenge, server, user, s.Token)
	for name, test := range map[string]struct {
		want string
		req  *proto.Request
	}{
		"nothing":     {proto.ErrWrongCode, &proto.Request{Type: proto.TypeReset}},
		"wrong code":  {proto.ErrWrongCode, &proto.Request{Type: proto.TypeReset, Code: "000000"}},
		"wrong token": {proto.ErrNoSession, &proto.Request{Type: proto.TypeReset, Token: wrong, Code: totp.Code(secret, time.Now().Add(30*time.Second))}},
		// from another session, and one for a login
		"other session": {proto.ErrNoBiometric, signed(proto.ResetMessage(challenge, server, user, wrong))},
		"login":         {proto.ErrNoBiometric, signed(proto.BiometricMessage(challenge, server, user, user, s.Token))},
	} {
		if got := send(test.req); got.Error != test.want {
			t.Errorf("%s: %q, want %q", name, got.Error, test.want)
		}
	}
	keys("after refused resets", 2)
	if got := send(signed(message)); got.Error != "" {
		t.Fatalf("Touch ID: %q", got.Error)
	}
	keys("after Touch ID", 0)
	if got := send(signed(message)); got.Error != proto.ErrNoBiometric {
		t.Errorf("the same again: %q", got.Error)
	}
	if got := send(&proto.Request{Type: proto.TypeBiometric, KeyKind: biometric.SecurityKey}); got.Error != proto.ErrNoSecurityKey {
		t.Errorf("challenge without a key: %+v", got)
	}

	add()
	resp := send(&proto.Request{Type: proto.TypeBiometric, KeyKind: biometric.SecurityKey})
	a, err := key.Login(ctx, pin, &fido.Request{
		RPID: fido.RPID, Allow: resp.Credentials,
		Challenge: biometric.SecurityKeyChallenge(proto.ResetMessage(resp.Challenge, server, user, s.Token)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := send(&proto.Request{
		Type: proto.TypeReset, Challenge: resp.Challenge, Signature: a.Signature, Credential: a.Credential, AuthData: a.AuthData,
	}); got.Error != "" {
		t.Fatalf("security key: %q", got.Error)
	}
	keys("after the security key", 0)

	add()
	challenge = send(&proto.Request{Type: proto.TypeBiometric, BiometricKey: public}).Challenge
	c := *e.conf
	c.Forbid = []string{conf.Passkey, conf.TouchID, conf.WindowsHello, conf.SecurityKey}
	if err := e.server.Reload(&c); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		want string
		req  *proto.Request
	}{
		"Touch ID":               {proto.ErrNoBiometric, signed(proto.ResetMessage(challenge, server, user, s.Token))},
		"security key":           {proto.ErrNoSecurityKey, &proto.Request{Type: proto.TypeReset, Signature: a.Signature, Credential: a.Credential}},
		"challenge":              {proto.ErrNoBiometric, &proto.Request{Type: proto.TypeBiometric, BiometricKey: public}},
		"security key challenge": {proto.ErrNoSecurityKey, &proto.Request{Type: proto.TypeBiometric, KeyKind: biometric.SecurityKey}},
	} {
		if got := send(test.req); got.Error != test.want || !got.Forbidden {
			t.Errorf("forbidden %s: %+v", name, got)
		}
	}
	keys("after forbidden factors", 2)
	// The code still works, because nobody can forbid it.
	if got := send(&proto.Request{Type: proto.TypeReset, Code: totp.Code(secret, time.Now().Add(30*time.Second))}); got.Error != "" {
		t.Fatalf("code: %q", got.Error)
	}
	keys("after the code", 0)
	if users := must(e.server.Status()); !users[0].LoggedIn {
		t.Error("the session has ended")
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestLoginOverTLS(t *testing.T) {
	t.Parallel()
	e := start(t, 42050)
	r := relay.NewServer(e.profile.ServerKey, e.conf.LoginPort, e.conf.Port, false)
	defer r.Close()
	web := httptest.NewTLSServer(r.Handler(http.NotFoundHandler()))
	defer web.Close()
	e.profile.Endpoint = "127.0.0.1:9" // nobody answers there
	e.profile.Fallback = web.URL
	var refused *client.ServerError
	if _, err := client.Login(context.Background(), &e.profile, client.Credential{Code: "000000"}); !errors.As(err, &refused) || refused.Code != proto.ErrWrongCode {
		t.Errorf("wrong code: %v", err)
	}
	if s := e.login(); !s.Path.TLS {
		t.Error("the session does not start with TLS")
	}
}

func TestDisabledUser(t *testing.T) {
	t.Parallel()
	e := start(t, 42070)
	private, psk := key(t), key(t)
	next := *e.conf
	reload := func(disabled bool) {
		alice := *e.conf.Users[0]
		alice.Disabled = disabled
		next.Users = []*conf.User{&alice, {
			Name: "phone", PublicKey: private.PublicKey(), PresharedKey: psk, WireGuard: true, Disabled: disabled,
			Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.3/32")},
		}}
		if err := e.server.Reload(&next); err != nil {
			t.Fatal(err)
		}
	}
	// The server only answers a device if it is admitted to the data tunnel.
	admitted := func() bool {
		stats, err := e.data.Device().Stats()
		if err != nil {
			t.Fatal(err)
		}
		_, ok := stats[private.PublicKey()]
		return ok
	}
	reload(false)
	s := e.login()
	n := e.tunnel(s, s.PresharedKey)
	if _, err := request(n, s.Service, &proto.Request{Type: proto.TypeRenew, Token: make([]byte, 32)}); err != nil {
		t.Fatal(err)
	}
	if !admitted() {
		t.Error("the device is not admitted")
	}

	reload(true)
	if admitted() {
		t.Error("the disabled device is still admitted")
	}
	if _, err := request(n, s.Service, &proto.Request{Type: proto.TypeRenew, Token: s.Token}); err == nil {
		t.Error("the session of the disabled user continues")
	}
	login := func(code string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		_, err := client.Login(ctx, &e.profile, client.Credential{Code: code})
		return err
	}
	if err := login(totp.Code(secret, time.Now().Add(30*time.Second))); !errors.Is(err, client.ErrUnreachable) {
		t.Errorf("login of a disabled user: %v", err)
	}
	users, err := e.server.Status()
	if err != nil || len(users) != 2 || !users[0].Disabled || users[0].LoggedIn || !users[1].Disabled {
		t.Errorf("status: %+v, %v", users, err)
	}
	if err := e.server.Kick("alice"); !errors.Is(err, server.ErrNotConnected) {
		t.Errorf("Kick = %v", err)
	}

	reload(false)
	if !admitted() {
		t.Error("the device is not admitted again")
	}
	if err := login(totp.Code(secret, time.Now().Add(30*time.Second))); err != nil {
		t.Errorf("the old profile does not work again: %v", err)
	}
}

func TestWireGuardDevice(t *testing.T) {
	t.Parallel()
	const port = 42060
	e := start(t, port)
	e.server.Close()
	e.data.Close()
	file := filepath.Join(t.TempDir(), "sessions.json")
	var err error
	if e.data, err = wg.NewNetstack([]netip.Addr{netip.MustParseAddr("10.99.0.1")}, 1420, key(t), 0); err != nil {
		t.Fatal(err)
	}
	if e.server, err = server.New(e.conf, e.data.Device(), nil, e.biometrics, file); err != nil {
		t.Fatal(err)
	}
	l, err := e.data.Listen(proto.Port)
	if err != nil {
		t.Fatal(err)
	}
	go e.server.ServeTunnel(l)
	private, psk := key(t), key(t)
	device := &conf.User{
		Name: "phone", PublicKey: private.PublicKey(), PresharedKey: psk, WireGuard: true,
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.3/32")},
	}
	s := e.login()
	next := *e.conf
	next.Users = append(next.Users, device)
	next.TunnelKey = server.SavedKey(file)
	if err := e.server.Reload(&next); err != nil {
		t.Fatal(err)
	}
	statuses := map[string]server.UserStatus{}
	status := func() map[string]server.UserStatus {
		users, err := e.server.Status()
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range users {
			statuses[u.Name] = u
		}
		return statuses
	}
	if st := status(); !st["alice"].LoggedIn || st["phone"].Connected {
		t.Errorf("after adding the device: %+v", st)
	}
	e.server.Expire(time.Now().Add(1000 * time.Hour)) // ends only sessions
	if status()["alice"].LoggedIn {
		t.Error("the session of the user continues")
	}

	tunnel := func(address string) *wg.Netstack {
		n, err := wg.NewNetstack([]netip.Addr{netip.MustParseAddr(address)}, 1420, private, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(n.Close)
		if err := n.SetPeer(&wg.Peer{
			PublicKey: s.ServerKey, PresharedKey: psk, Endpoint: s.Endpoint(),
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")},
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// The connection arrives, but the server has no answer for a device.
	n := tunnel("10.99.0.3")
	if got, err := request(n, s.Service, &proto.Request{Type: proto.TypeRenew}); err == nil {
		t.Errorf("the device got an answer: %q", got)
	}
	if !status()["phone"].Connected {
		t.Error("the device is not connected")
	}

	// The profile of a device is of no use for a login.
	p := e.profile
	p.PrivateKey, p.PresharedKey = private, psk
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := client.Login(ctx, &p, client.Credential{Code: totp.Code(secret, time.Now())}); !errors.Is(err, client.ErrUnreachable) {
		t.Errorf("login of a device: %v", err)
	}
	if err := e.server.Kick("phone"); !errors.Is(err, server.ErrDevice) {
		t.Errorf("Kick = %v", err)
	}

	// A user who becomes a device cannot log in anymore, and the reverse.
	alice, phone := *e.conf.Users[0], *device
	alice.WireGuard, alice.TOTP = true, nil
	phone.WireGuard = false
	next.Users = []*conf.User{&alice, &phone}
	if err := e.server.Reload(&next); err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := client.Login(ctx, &e.profile, client.Credential{Code: "123456"}); !errors.Is(err, client.ErrUnreachable) {
		t.Errorf("login of a user who is a device now: %v", err)
	}
	if status()["phone"].Connected {
		t.Error("the former device is still admitted")
	}
}

func TestWatch(t *testing.T) {
	t.Parallel()
	e := start(t, 42190)
	s := e.login()
	n := e.tunnel(s, s.PresharedKey)
	watch := func(token []byte) (net.Conn, *json.Decoder, *proto.Response) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		c := must[net.Conn](n.Dial(ctx, netip.AddrPortFrom(s.Service, proto.Port)))
		c.SetDeadline(time.Now().Add(8 * time.Second))
		if err := proto.WriteMessage(c, &proto.Request{Version: proto.Version, Type: proto.TypeWatch, Token: token}); err != nil {
			t.Fatal(err)
		}
		var resp proto.Response
		d := json.NewDecoder(c)
		if err := d.Decode(&resp); err != nil {
			t.Fatal(err)
		}
		return c, d, &resp
	}
	check := func() string {
		t.Helper()
		login := must(wg.NewNetstack([]netip.Addr{proto.LoginAddr(e.profile.PrivateKey.PublicKey())}, proto.LoginMTU, e.profile.PrivateKey, 0))
		defer login.Close()
		if err := login.SetPeer(&wg.Peer{
			PublicKey: e.profile.ServerKey, PresharedKey: e.profile.PresharedKey, Endpoint: netip.MustParseAddrPort(e.profile.Endpoint),
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("::/0")},
		}); err != nil {
			t.Fatal(err)
		}
		return must(request(login, proto.LoginServerAddr, &proto.Request{Type: proto.TypeCheck, Token: s.Token}))
	}
	peer := func() bool {
		_, ok := must(e.data.Device().Stats())[s.PrivateKey.PublicKey()]
		return ok
	}

	if _, _, resp := watch(make([]byte, 32)); resp.Error != proto.ErrNoSession {
		t.Errorf("wrong token: %+v", resp)
	}
	old, oldMessages, _ := watch(s.Token)
	defer old.Close()
	c, messages, resp := watch(s.Token)
	if resp.Error != "" {
		t.Fatalf("watch: %+v", resp)
	}
	var end proto.Response
	if err := oldMessages.Decode(&end); err == nil {
		t.Error("the first connection still exists")
	}
	if got := must(request(n, s.Service, &proto.Request{Type: proto.TypeSecurityKeys, Token: s.Token})); got != "" {
		t.Errorf("another request while the client waits: %q", got)
	}
	if got := check(); got != "" {
		t.Errorf("check of a session: %q", got)
	}

	if err := e.server.Kick("alice"); err != nil {
		t.Fatal(err)
	}
	if err := messages.Decode(&end); err != nil || end.Error != proto.ErrNoSession || !end.Kicked {
		t.Errorf("end of the session: %+v, %v", end, err)
	}
	// Without a confirmation, too, the peer has to go.
	time.Sleep(1500 * time.Millisecond)
	if peer() {
		t.Error("the client is still in the tunnel")
	}
	c.Close()
	if got := check(); got != proto.ErrNoSession {
		t.Errorf("check after the end: %q", got)
	}
}
