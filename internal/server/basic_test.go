package server_test

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/majes-git/dualguard/internal/client"
	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/proto"
	"github.com/majes-git/dualguard/internal/totp"
	"github.com/majes-git/dualguard/internal/wg"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// A device in the mode Basic imports a one-time code, gets its settings and is in the
// VPN without a login.
func TestImportBasic(t *testing.T) {
	t.Parallel()
	e := start(t, 42300)
	next := *e.conf
	next.TunnelKey = key(t)
	next.Basic = conf.Basic{Allow: []netip.Prefix{netip.MustParsePrefix("10.20.0.15/32")}, DNS: []netip.Addr{netip.MustParseAddr("10.20.0.53")}}
	*e.conf = next

	code := bytes.Repeat([]byte{7}, proto.ImportCodeSize)
	private, psk, err := proto.ImportKeys(code)
	if err != nil {
		t.Fatal(err)
	}
	phone := &conf.User{
		Name: "phone", Basic: true, PublicKey: private.PublicKey(), PresharedKey: psk,
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.99.0.3/32")}, ImportUntil: time.Now().Add(-time.Second),
	}
	reload := func(u conf.User) {
		t.Helper()
		next.Users = []*conf.User{e.conf.Users[0], &u}
		if err := e.server.Reload(&next); err != nil {
			t.Fatal(err)
		}
	}
	reload(*phone)
	text := &conf.Import{Name: "phone", Code: code, ServerKey: e.profile.ServerKey, Endpoint: e.profile.Endpoint}
	var refused *client.ServerError
	if _, err := client.Import(context.Background(), text); !errors.As(err, &refused) || refused.Code != proto.ErrImportExpired {
		t.Errorf("expired code: %v", err)
	}

	phone.ImportUntil = time.Now().Add(time.Hour)
	reload(*phone)
	e.server.OnImport(func(wgtypes.Key, wgtypes.Key, wgtypes.Key) error { return errors.New("disk full") })
	if _, err := client.Import(context.Background(), text); !errors.As(err, &refused) || refused.Code != proto.ErrServerFault {
		t.Errorf("without storing: %v", err)
	}
	e.server.OnImport(func(code, public, preshared wgtypes.Key) error {
		if code != private.PublicKey() {
			return fmt.Errorf("unexpected code")
		}
		imported := *phone
		imported.PublicKey, imported.PresharedKey, imported.ImportUntil = public, preshared, time.Time{}
		reload(imported)
		return nil
	})
	// Before the import, the keys of the code are of no use for anything else.
	once := conf.Profile{Name: "phone", PrivateKey: private, PresharedKey: psk, ServerKey: e.profile.ServerKey, Endpoint: e.profile.Endpoint}
	if _, err := client.FetchSettings(context.Background(), &once); !errors.As(err, &refused) || refused.Code != proto.ErrBadRequest {
		t.Errorf("settings before the import: %v", err)
	}
	if _, ok := must(e.data.Device().Stats())[private.PublicKey()]; ok {
		t.Error("the code is admitted to the data tunnel")
	}

	p, err := client.Import(context.Background(), text)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Basic || p.PrivateKey == private || p.PresharedKey == psk {
		t.Errorf("profile: %+v", p)
	}
	if _, err := client.Import(context.Background(), text); !errors.As(err, &refused) || refused.Code != proto.ErrImportUsed {
		t.Errorf("second import: %v", err)
	}

	s, err := client.FetchSettings(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(s.AllowedIPs(), s.DNS) != "[10.20.0.15/32 10.20.0.53/32] [10.20.0.53]" {
		t.Errorf("settings: %v %v", s.AllowedIPs(), s.DNS)
	}
	n := e.tunnel(s, s.PresharedKey)
	if err := n.SetPeer(&wg.Peer{PublicKey: s.ServerKey, PresharedKey: s.PresharedKey, Endpoint: s.Endpoint(), AllowedIPs: e.conf.Routes, Keepalive: time.Second}); err != nil {
		t.Fatal(err)
	}
	if !n.WaitForHandshake(context.Background(), 8*time.Second) {
		t.Error("the device is not admitted")
	}
	if _, err := client.Login(context.Background(), p, client.Credential{Code: totp.Code(secret, time.Now())}); !errors.As(err, &refused) || refused.Code != proto.ErrBadRequest {
		t.Errorf("login of a device: %v", err)
	}
	if _, err := client.FetchSettings(context.Background(), &e.profile); !errors.As(err, &refused) || refused.Code != proto.ErrBadRequest {
		t.Errorf("settings without a login of a user who needs one: %v", err)
	}
}

// If the answer to an import is lost, the same request gets it again, but no other one.
func TestImportRepeated(t *testing.T) {
	t.Parallel()
	e := start(t, 42310)
	private, psk, err := proto.ImportKeys(make([]byte, proto.ImportCodeSize))
	if err != nil {
		t.Fatal(err)
	}
	next := *e.conf
	user := *e.conf.Users[0]
	user.PublicKey, user.PresharedKey, user.ImportUntil = private.PublicKey(), psk, time.Now().Add(time.Hour)
	next.Users = []*conf.User{&user}
	if err := e.server.Reload(&next); err != nil {
		t.Fatal(err)
	}
	stored := 0
	e.server.OnImport(func(_, public, preshared wgtypes.Key) error {
		stored++
		imported := user
		imported.PublicKey, imported.PresharedKey, imported.ImportUntil = public, preshared, time.Time{}
		next.Users = []*conf.User{&imported}
		return e.server.Reload(&next)
	})
	n := must(wg.NewNetstack([]netip.Addr{proto.LoginAddr(private.PublicKey())}, proto.LoginMTU, private, 0))
	defer n.Close()
	if err := n.SetPeer(&wg.Peer{
		PublicKey: e.profile.ServerKey, PresharedKey: psk, Endpoint: netip.MustParseAddrPort(e.profile.Endpoint),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("::/0")},
	}); err != nil {
		t.Fatal(err)
	}
	public := key(t).PublicKey()
	req := &proto.Request{Type: proto.TypeImport, PublicKey: public[:], EncapsulationKey: must(mlkem.GenerateKey1024()).EncapsulationKey().Bytes()}
	first := must(exchange(n, proto.LoginServerAddr, req))
	second := must(exchange(n, proto.LoginServerAddr, req))
	if first.Error != "" || len(first.Ciphertext) == 0 || !bytes.Equal(first.Ciphertext, second.Ciphertext) || first.Basic || stored != 1 {
		t.Errorf("answers: %+v, %+v, stored %d times", first, second, stored)
	}
	other := key(t).PublicKey()
	req.PublicKey = other[:]
	if got := must(exchange(n, proto.LoginServerAddr, req)); got.Error != proto.ErrImportUsed {
		t.Errorf("another client: %+v", got)
	}
}
