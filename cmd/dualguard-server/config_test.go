package main

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/majes-git/dualguard/internal/conf"
)

func TestConfigShowsWhatIsInUse(t *testing.T) {
	dir := t.TempDir()
	configPath, stateDir, runtimeDir, socketPath = filepath.Join(dir, "server.conf"), dir, dir, filepath.Join(dir, "socket")
	if err := initialize([]string{"--endpoint", "vpn.example.com"}); err != nil {
		t.Fatal(err)
	}
	local := func(text string) {
		if err := os.WriteFile(localPath(), []byte("[Server]\n"+text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	local("MTU = 1300\n")
	c, err := load()
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go serveAdmin(l, newDaemon(&fakeVPN{}, c))
	show := func(secrets bool) string {
		resp, err := admin(adminRequest{Command: "config", Secrets: secrets})
		if err != nil {
			t.Fatal(err)
		}
		return resp.Config
	}
	if text := show(false); !strings.Contains(text, "\nMTU = 1300\n") || strings.Contains(text, c.PrivateKey.String()) {
		t.Errorf("at the start:\n%s", text)
	}

	local("MTU = 1200\nRequireTPM = no\nForbid2FA = passkey\n")
	if err := changeConfig(func(data []byte) ([]byte, error) {
		return append(bytes.Clone(data), conf.FormatToken("tool", "secret", conf.RoleUsers)...), nil
	}); err != nil {
		t.Fatal(err)
	}
	if text := show(false); strings.Contains(text, "[Token]") {
		t.Errorf("before the reload:\n%s", text)
	}
	if _, err := admin(adminRequest{Command: "reload"}); err != nil {
		t.Fatal(err)
	}
	text := show(true)
	for _, line := range []string{"MTU = 1300", "RequireTPM = no", "Forbid2FA = passkey", "Name = tool", "PrivateKey = " + c.PrivateKey.String()} { // MTU needs a restart
		if !strings.Contains(text, "\n"+line+"\n") {
			t.Errorf("%s is missing after the reload:\n%s", line, text)
		}
	}
	if _, err := conf.ParseServer([]byte(text)); err != nil {
		t.Error(err)
	}
}
