package client

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/ipc"
	"github.com/majes-git/dualguard/internal/wg"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func wireGuardText(t *testing.T) (string, wgtypes.Key, wgtypes.Key) {
	a, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := wgtypes.GeneratePrivateKey()
	return "[Interface]\nPrivateKey = " + a.String() + "\nAddress = 10.8.0.2/32\nPostUp = touch /tmp/x\n" +
		"[Peer]\nPublicKey = " + a.PublicKey().String() + "\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0, 10.8.0.0/24\n" +
		"[Peer]\nPublicKey = " + b.PublicKey().String() + "\nEndpoint = 192.0.2.1:51821\nAllowedIPs = 10.8.0.0/24\nPersistentKeepalive = 5\n", a.PublicKey(), b.PublicKey()
}

func TestImportWireGuard(t *testing.T) {
	m := &Manager{dir: t.TempDir(), state: ipc.Disconnected}
	text, _, _ := wireGuardText(t)
	for _, want := range []string{"wg0", "wg0-2", "wg0-3"} {
		resp := m.Handle(&ipc.Request{Command: ipc.CmdImport, File: "wg0.conf", Profile: text})
		if resp.Error != nil || resp.Name != want || !slices.Equal(resp.Ignored, []string{"PostUp"}) {
			t.Fatalf("got %q, %v, %v, want %q", resp.Name, resp.Ignored, resp.Error, want)
		}
	}
	if resp := m.Handle(&ipc.Request{Command: ipc.CmdImport, Name: "wg0", Profile: text}); resp.Error == nil {
		t.Error("an explicit name replaced a profile")
	}
	edited := strings.Replace(m.Handle(&ipc.Request{Command: ipc.CmdProfile, Name: "wg0-2"}).Profile, "Name = wg0-2", "Name = office", 1)
	resp := m.Handle(&ipc.Request{Command: ipc.CmdEdit, Name: "wg0-2", Profile: edited})
	if want := []string{"office", "wg0", "wg0-3"}; resp.Error != nil || !slices.Equal(resp.Status.WireGuard, want) {
		t.Errorf("got %v, %v, want %v", resp.Status.WireGuard, resp.Error, want)
	}
	if resp := m.Handle(&ipc.Request{Command: ipc.CmdPasskey, Name: "office"}); resp.Error == nil {
		t.Error("a passkey was accepted")
	}
}

func TestWireGuardConfig(t *testing.T) {
	text, first, _ := wireGuardText(t)
	p, err := conf.ParseProfile([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	c, quiet, err := wireGuardConfig(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(quiet, []wgtypes.Key{first}) || c.Peers[0].Keepalive == 0 || c.Peers[1].Keepalive != 5*time.Second {
		t.Errorf("quiet %v, peers %+v, %+v", quiet, c.Peers[0], c.Peers[1])
	}
	if got := texts(c.AllowedIPs()); !slices.Equal(got, []string{"0.0.0.0/0", "10.8.0.0/24"}) {
		t.Errorf("AllowedIPs: %v", got)
	}
	if got := texts(c.servers()); !slices.Equal(got, []string{"192.0.2.1"}) {
		t.Errorf("servers: %v", got)
	}
}

func TestIdleTunnelIsNotInterrupted(t *testing.T) {
	var idle idleCheck
	start := time.Now()
	for _, test := range []struct {
		handshake, now time.Duration
		tx             uint64
		want           bool
	}{
		{0, time.Minute, 100, false},
		{0, 10 * time.Minute, 200, false}, // idle
		{0, 20 * time.Minute, 200, false},
		{0, 21 * time.Minute, 348, true}, // a packet needs a handshake
		{0, 22 * time.Minute, 348, true},
		{22 * time.Minute, 23 * time.Minute, 500, false},
		{22 * time.Minute, 40 * time.Minute, 500, false},
	} {
		stats := wg.Stats{LastHandshake: start.Add(test.handshake), Tx: test.tx}
		if got := idle.waiting(stats, start.Add(test.now)); got != test.want {
			t.Errorf("after %v: %v, want %v", test.now, got, test.want)
		}
	}
}
