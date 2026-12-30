//go:build !windows

package client

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/majes-git/dualguard/internal/conf"
	"github.com/majes-git/dualguard/internal/wg"
	"net/netip"
)

func TestHooks(t *testing.T) {
	dir := t.TempDir()
	m := &Manager{dir: filepath.Join(dir, "profiles")}
	m.createCommandsFile()
	if h, err := m.loadHooks("a"); err != nil || h.preUp() != nil {
		t.Fatalf("template: %v", err)
	}
	out := filepath.Join(dir, "out")
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(m.commandsPath(), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("[a]\nPostUp = echo up %i >>" + out + "\nPreDown = echo down >>" + out + "\nPostDown = echo gone %i >>" + out + "\n[b]\nPostUp = false\nPostUp = touch " + out + "2\n")
	h, err := m.loadHooks("a")
	if err != nil {
		t.Fatal(err)
	}
	h.beforeDown() // nothing, because the tunnel was never up
	if err := h.afterUp("tun7"); err != nil {
		t.Fatal(err)
	}
	h.beforeDown()
	h.afterDown()
	if got, _ := os.ReadFile(out); string(got) != "up tun7\ndown\ngone tun7\n" {
		t.Errorf("got %q", got)
	}
	if h, err = m.loadHooks("b"); err != nil {
		t.Fatal(err)
	}
	if err := h.afterUp("tun7"); err == nil || !strings.Contains(err.Error(), "command 1 failed") {
		t.Errorf("got %v", err)
	}
	if _, err := os.Stat(out + "2"); err == nil {
		t.Error("a command ran after the one that failed")
	}
	h.forbid()
	if err := h.afterUp("tun7"); err != nil {
		t.Errorf("a forbidden command ran: %v", err)
	}
	os.Chmod(m.commandsPath(), 0o622)
	if _, err := m.loadHooks("a"); err == nil {
		t.Error("a file that others can change was accepted")
	}
}

func TestMetricRoutes(t *testing.T) {
	prefixes := func(all ...string) (list []netip.Prefix) {
		for _, p := range all {
			list = append(list, netip.MustParsePrefix(p))
		}
		return list
	}
	c := &tunnelConfig{Peers: []*wg.Peer{{AllowedIPs: prefixes("0.0.0.0/0", "::/0", "::/1")}}}
	if got := strings.Join(texts(c.routesOf(c.Peers[0])), " "); got != "0.0.0.0/0 ::/0 ::/1" {
		t.Errorf("without a metric: %s", got)
	}
	c.Metric = 100
	if got := strings.Join(texts(c.routesOf(c.Peers[0])), " "); got != "0.0.0.0/0 ::/0 ::/1 0.0.0.0/1 128.0.0.0/1 8000::/1" {
		t.Errorf("with a metric: %s", got)
	}

	s := &Session{}
	s.Metric = 50
	for _, test := range []struct {
		profile conf.Profile
		want    int
	}{{conf.Profile{}, 50}, {conf.Profile{Metric: 7}, 7}, {conf.Profile{NoMetric: true}, 0}} {
		s.Metric, s.ownMetric = 50, false
		if s.customize(&test.profile); s.Metric != test.want {
			t.Errorf("%+v: %d", test.profile, s.Metric)
		}
		c := s.config()
		j := newJournal()
		c.steps = steps{j, "work"}
		c.reportMetric("1")
		want := map[int]string{50: "set by the server", 7: "set in the profile", 0: "chosen automatically"}[test.want]
		if got := j.after(0, true, "en"); len(got) != 1 || !strings.HasSuffix(got[0].Text, want) {
			t.Errorf("%+v: logged %+v", test.profile, got)
		}
	}
}
