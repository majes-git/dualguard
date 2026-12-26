package client

import (
	"strings"
	"testing"
)

func TestDefaultRoute(t *testing.T) {
	head := "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\n"
	for table, want := range map[string]string{
		"default            192.168.1.1        UGScg                 en0\n":                                         "-gateway 192.168.1.1",
		"default            10.8.0.1           UGScg               utun4\ndefault 192.168.1.1 UGScIg en0\n":         "-gateway 192.168.1.1",
		"default link#41 UCSg utun18\ndefault 192.168.1.1 UGScIg en0\ndefault 192.168.2.1 UGScIg en1\n":             "-gateway 192.168.1.1",
		"default            link#20            UCSg                 ppp0\n":                                         "-interface ppp0",
		"default            fe80::1%en0        UGcg                  en0\n":                                         "-gateway fe80::1%en0",
		"0/1 utun5 UScg utun5\ndefault 192.168.1.1 UGScIg en1\ndefault            172.16.0.1  UGScg          en0\n": "-gateway 172.16.0.1",
		"127                127.0.0.1          UCS                   lo0\n":                                         "",
	} {
		if got := strings.Join(defaultRoute(parseRoutes(head+table)), " "); got != want {
			t.Errorf("%q: got %q, want %q", table, got, want)
		}
	}
}

func TestHasHostRoute(t *testing.T) {
	table := parseRoutes("default 192.168.1.1 UGScg en0\n203.0.113.1 192.168.1.1 UGHS en0\n203.0.113.2 192.168.1.1 UGHWIi en0\n192.168.1.5 link#6 UHLSr en0\n")
	for _, test := range []struct {
		host, via string
		want      bool
	}{
		{"203.0.113.1", "192.168.1.1", true},
		{"203.0.113.1", "192.168.2.1", false}, // the network has changed
		{"203.0.113.2", "192.168.1.1", false}, // cloned from another route
		{"203.0.113.3", "192.168.1.1", false},
		{"192.168.1.5", "en0", true},
		{"192.168.1.5", "", false},
		{"203.0.113.1", "", true},
	} {
		if got := hasHostRoute(table, test.host, test.via); got != test.want {
			t.Errorf("%s via %s: %v", test.host, test.via, got)
		}
	}
}
