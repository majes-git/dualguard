package client

import (
	"crypto/sha256"
	"slices"
	"strings"
	"testing"

	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/ipc"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestExport(t *testing.T) {
	m := &Manager{dir: t.TempDir(), state: ipc.Disconnected}
	k, _ := wgtypes.GeneratePrivateKey()
	profile := &conf.Profile{Name: "a", PrivateKey: k, PresharedKey: k, ServerKey: k, Endpoint: "vpn.example.com:51821"}
	wireGuard := "[Interface]\nPrivateKey = " + k.String() + "\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + k.String() + "\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 10.0.0.0/8\n"
	do := func(req *ipc.Request, code string) *ipc.Response {
		t.Helper()
		resp := m.Handle(req)
		if got := resp.Error; (got == nil) != (code == "") || got != nil && got.Code != code {
			t.Fatalf("%s: %v", req.Command, got)
		}
		return resp
	}
	do(&ipc.Request{Command: ipc.CmdImport, Profile: string(profile.Format())}, "")
	do(&ipc.Request{Command: ipc.CmdImport, File: "wg0.conf", Profile: wireGuard}, "")

	ticket, password := []byte("ticket"), "correct horse"
	hash := sha256.Sum256(ticket)
	export := &ipc.Request{Command: ipc.CmdExport, Key: ticket, Password: password}
	do(export, ipc.ErrNotAllowed)
	do(&ipc.Request{Command: ipc.CmdAllowExport, Key: hash[:], Admin: true}, ipc.ErrNotAllowed) // not elevated
	do(export, ipc.ErrNotAllowed)
	do(&ipc.Request{Command: ipc.CmdAllowExport, Key: hash[:], Elevated: true}, "")
	do(&ipc.Request{Command: ipc.CmdExport, Key: hash[:], Password: password}, ipc.ErrNotAllowed)
	do(&ipc.Request{Command: ipc.CmdExport, Key: ticket, Password: "short"}, ipc.ErrOther)
	archive := do(export, "").Archive
	do(export, ipc.ErrNotAllowed) // only once

	do(&ipc.Request{Command: ipc.CmdImportArchive, Archive: archive}, ipc.ErrPassword)
	do(&ipc.Request{Command: ipc.CmdImportArchive, Archive: archive, Password: "wrong"}, ipc.ErrPassword)
	do(&ipc.Request{Command: ipc.CmdImportArchive, Archive: []byte("x")}, ipc.ErrOther)
	again := &ipc.Request{Command: ipc.CmdImportArchive, Archive: archive, Password: password}
	if resp := do(again, ""); len(resp.Names) != 0 || resp.Skipped != 2 {
		t.Errorf("the same profiles: %v, %d skipped", resp.Names, resp.Skipped)
	}
	// Another profile with the same name keeps it.
	text := do(&ipc.Request{Command: ipc.CmdProfile, Name: "a"}, "").Profile
	do(&ipc.Request{Command: ipc.CmdEdit, Name: "a", Profile: strings.ReplaceAll(text, "vpn.", "vpn2.")}, "")
	do(&ipc.Request{Command: ipc.CmdRemove, Name: "wg0"}, "")
	if resp := do(again, ""); !slices.Equal(resp.Names, []string{"a-2", "wg0"}) || resp.Skipped != 0 {
		t.Errorf("got %v, %d skipped", resp.Names, resp.Skipped)
	}
	if p, err := m.load("a-2"); err != nil || p.PrivateKey != k || p.Endpoint != profile.Endpoint {
		t.Errorf("got %+v, %v", p, err)
	}

	// Spaces and umlauts, also in the form of file names from macOS.
	name, mac := "Büro Süd", "Bu\u0308ro Su\u0308d"
	if resp := do(&ipc.Request{Command: ipc.CmdImport, File: mac + ".conf", Profile: wireGuard}, ""); resp.Name != name {
		t.Errorf("got %q", resp.Name)
	}
	do(&ipc.Request{Command: ipc.CmdImport, Name: mac, Profile: wireGuard}, ipc.ErrOther) // exists
	do(&ipc.Request{Command: ipc.CmdAllowExport, Key: hash[:], Elevated: true}, "")
	archive = do(export, "").Archive
	do(&ipc.Request{Command: ipc.CmdRemove, Name: mac}, "")
	if resp := do(&ipc.Request{Command: ipc.CmdImportArchive, Archive: archive, Password: password}, ""); !slices.Equal(resp.Names, []string{name}) {
		t.Errorf("got %q", resp.Names)
	}
}
