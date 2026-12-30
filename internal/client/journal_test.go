package client

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/majes-git/dualguard/internal/ipc"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestHideSecrets(t *testing.T) {
	k, _ := wgtypes.GenerateKey()
	for text, want := range map[string]string{
		"private key: " + k.String():                   "private key: (hidden)",
		"wg set wg0 peer " + k.String() + " up":        "wg set wg0 peer (hidden) up",
		"DB_PASSWORD=a b c":                            "DB_PASSWORD=(hidden)",
		`{"access_token": "abc", "x": 1}`:              `{"access_token": (hidden)`,
		"net use Z: --password geheim /y":              "net use Z: --password (hidden) /y",
		"https://max:geheim@example.com/a":             "https://max:(hidden)@example.com/a",
		"Authorization: Bearer abcdefghijkl":           "Authorization: (hidden)",
		"sent Bearer abcdefghijkl":                     "sent Bearer (hidden)",
		"Kennwort: geheim":                             "Kennwort: (hidden)",
		"key " + strings.Repeat("0a", 32) + " loaded":  "key (hidden) loaded",
		"DNS: vpn.example.com has the address 1.2.3.4": "DNS: vpn.example.com has the address 1.2.3.4",
		"the code is wrong":                            "the code is wrong",
		"route add 10.0.0.0/8 via 10.8.0.1 dev tun0":   "route add 10.0.0.0/8 via 10.8.0.1 dev tun0",
	} {
		if got := hideSecrets(text); got != want {
			t.Errorf("%q: got %q", text, got)
		}
	}
	if got := hideSecrets(strings.Repeat("ä", 2*journalLine)); len([]rune(got)) != journalLine+1 {
		t.Errorf("a long line has %d characters", len([]rune(got)))
	}
}

func texts2(entries []ipc.LogEntry) string {
	var all []string
	for _, e := range entries {
		all = append(all, e.Level+":"+e.Text)
	}
	return strings.Join(all, "\n")
}

func TestJournal(t *testing.T) {
	j := newJournal()
	s := steps{j, "a"}
	start := j.lastID()
	s.output("PostUp 1", "\x1b[31mred\x1b[0m\r\n\r\n-----BEGIN PRIVATE KEY-----\nMC4CAQ\n-----END PRIVATE KEY-----\nlast\n")
	s.info("%s: command %d returned 0", "PostUp", 1)
	if got := texts2(j.after(start, true, "en")); got != "output:red\noutput:(hidden)\noutput:last\n:PostUp: command 1 returned 0" {
		t.Errorf("administrator: %q", got)
	}
	if got := texts2(j.after(start, false, "de")); got != ":die Ausgabe dieses Befehls sehen nur Administratoren\n:PostUp: Befehl 1 beendet, Rückgabewert 0" {
		t.Errorf("others: %q", got)
	}
	// Everything of the output but its first line is new.
	if got := j.after(start+1, false, "en"); len(got) != 1 {
		t.Errorf("others: %q", texts2(got))
	}
	s.output("PostUp 1", strings.Repeat("x\n", journalOutput+7))
	if got := texts2(j.after(j.lastID()-1, true, "en")); got != "warning:PostUp 1: 7 more lines are in the log of the service" {
		t.Errorf("got %q", got)
	}
	for range 2 * journalSize {
		s.info("%s", strings.Repeat("\u2028", journalLine))
	}
	if len(j.entries) != journalSize {
		t.Errorf("%d entries", len(j.entries))
	}
	got := j.after(0, true, "en")
	if len(got) == 0 || len(got) > 40 || got[len(got)-1].ID != j.lastID() {
		t.Errorf("%d entries for one answer", len(got))
	}
}

func TestHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), historyFile)
	h := loadHistory(path)
	h.connected("a")
	h.disconnected("a")
	h.connected("b")
	h.rename("b", "c")
	h = loadHistory(path)
	if a := h.of("a"); a.Connected == 0 || a.Disconnected == 0 {
		t.Errorf("a: %+v", a)
	}
	if c := h.of("c"); c.Connected == 0 || c.Disconnected != 0 || h.of("b") != (connectionTimes{}) {
		t.Errorf("c: %+v", c)
	}
	h.times["a"] = connectionTimes{Connected: 5, Disconnected: 3}
	h.remove("c")
	h = loadHistory(path)
	if h.of("a") != (connectionTimes{Connected: 5}) || h.of("c") != (connectionTimes{}) {
		t.Errorf("got %+v", h.times)
	}
}
