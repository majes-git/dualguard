package client

import (
	"slices"
	"strings"
	"testing"

	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/ipc"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestEditProfile(t *testing.T) {
	m := &Manager{dir: t.TempDir(), state: ipc.Disconnected}
	k, _ := wgtypes.GeneratePrivateKey()
	profile := &conf.Profile{Name: "a", PrivateKey: k, PresharedKey: k, ServerKey: k, Endpoint: "vpn.example.com:51821"}
	do := func(req *ipc.Request, fails bool) *ipc.Response {
		t.Helper()
		resp := m.Handle(req)
		if (resp.Error != nil) != fails {
			t.Fatalf("%s: %v", req.Command, resp.Error)
		}
		return resp
	}
	do(&ipc.Request{Command: ipc.CmdImport, Name: "a", Profile: string(profile.Format())}, false)
	do(&ipc.Request{Command: ipc.CmdImport, Name: "b", Profile: string(profile.Format())}, false)

	text := do(&ipc.Request{Command: ipc.CmdProfile, Name: "a"}, false).Profile
	text = strings.ReplaceAll(text, "vpn.example.com", "192.0.2.1")
	do(&ipc.Request{Command: ipc.CmdEdit, Name: "a", Profile: text}, false)
	do(&ipc.Request{Command: ipc.CmdEdit, Name: "a", Profile: strings.Replace(text, "Name = a", "Name = b", 1)}, true)
	do(&ipc.Request{Command: ipc.CmdEdit, Name: "a", Profile: strings.Replace(text, ":51821", "", 1)}, true)
	st := do(&ipc.Request{Command: ipc.CmdEdit, Name: "a", Profile: strings.Replace(text, "Name = a", "Name = c", 1)}, false).Status
	if !slices.Equal(st.Profiles, []string{"b", "c"}) {
		t.Errorf("profiles: %v", st.Profiles)
	}
	p, err := m.load("c")
	if err != nil || p.PrivateKey != k || p.PresharedKey != k || p.Endpoint != "192.0.2.1:51821" {
		t.Errorf("got %+v, %v", p, err)
	}

	st = do(&ipc.Request{Command: ipc.CmdLocal, Name: "c", Allow: true}, false).Status
	if p, err := m.load("c"); err != nil || !p.LocalNetwork || p.PrivateKey != k || !slices.Equal(st.LocalNetwork, []string{"c"}) {
		t.Errorf("got %+v, %v, status %v", p, err, st.LocalNetwork)
	}
	if st = do(&ipc.Request{Command: ipc.CmdLocal, Name: "c"}, false).Status; len(st.LocalNetwork) != 0 {
		t.Errorf("still allowed: %v", st.LocalNetwork)
	}
}
